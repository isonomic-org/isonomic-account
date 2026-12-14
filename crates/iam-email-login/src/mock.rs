// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A stand-in email login that runs in memory, for tests.
//!
//! It answers every [`Call`] the way the email login is meant to, with the
//! same limits, and never leaves the process: codes and notices go to an
//! outbox a test reads, the clock is set by hand, and its managed keys
//! live in a memory key store and sign once each. It is not the email
//! login: it keeps nothing after the process ends and protects nothing.

use crate::client::CHECKS;
use crate::{
    AccountCopy, AdmissionRecord, Answer, Approval, Call, ChallengeId, Code, Found, Refusal, Reply,
    Request, Service, Unreachable, ADMISSIONS_PER_DAY, APPROVAL_SECS, CLOCK_SKEW_SECS,
    CODES_PER_DAY, CODES_PER_HOUR, CODE_SECS, CODE_TRIES, MAX_BYTES, RESEND_SECS,
};
use iam_account::managed::{admission_next, admit_entry, has_managed, Handover, Joining};
use iam_account::Email;
use id_core::log::{replay, Log, State};
use id_core::{Digest, KeyAlg, PrincipalId, PublicKey, Signed, Signer, Timestamp};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use std::sync::Arc;

/// What a piece of mail says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailKind {
    /// A one-time code.
    Code(Code),
    /// A new computer signed in to the account.
    NewComputer,
}

/// One piece of mail the mock would have sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mail {
    pub to: String,
    pub kind: MailKind,
    pub at: Timestamp,
}

enum Stage {
    /// The code is not checked yet.
    Open,
    /// The code was right.
    Verified,
    /// A first managed key waits for the log that commits it.
    Reserved(PrincipalId, StoredKey),
}

struct Pending {
    email: String,
    device: PublicKey,
    salt: [u8; 16],
    code: Digest,
    expires_at: Timestamp,
    resend_at: Timestamp,
    tries: u8,
    stage: Stage,
}

struct Row {
    email: String,
    log: Vec<Signed>,
    managed: StoredKey,
    strict: bool,
    admissions: Vec<AdmissionRecord>,
    /// When each computer was let in on the code alone, for the daily limit.
    let_in: Vec<Timestamp>,
}

/// The mock email login. See the module text.
pub struct MockService {
    now: Timestamp,
    offline: bool,
    store: Arc<dyn KeyStore>,
    rng: SystemRandom,
    made: u64,
    pending: BTreeMap<ChallengeId, Pending>,
    sent: BTreeMap<String, Vec<Timestamp>>,
    accounts: BTreeMap<PrincipalId, Row>,
    emails: BTreeMap<String, PrincipalId>,
    outbox: Vec<Mail>,
}

fn refuse<T>(why: Refusal) -> Result<T, Refusal> {
    Err(why)
}

fn code_digest(salt: &[u8; 16], code: &str) -> Digest {
    Digest::of(
        "email-login-code",
        &[salt.as_slice(), code.as_bytes()].concat(),
    )
}

impl MockService {
    /// An empty email login whose clock reads `now`.
    pub fn new(now: Timestamp) -> Self {
        MockService {
            now,
            offline: false,
            store: Arc::new(MemoryKeyStore::new()),
            rng: SystemRandom::new(),
            made: 0,
            pending: BTreeMap::new(),
            sent: BTreeMap::new(),
            accounts: BTreeMap::new(),
            emails: BTreeMap::new(),
            outbox: Vec::new(),
        }
    }

    /// The clock.
    pub fn now(&self) -> Timestamp {
        self.now
    }

    /// Moves the clock forward.
    pub fn advance(&mut self, secs: u64) {
        self.now += secs;
    }

    /// Makes the mock unreachable, or reachable again.
    pub fn set_offline(&mut self, offline: bool) {
        self.offline = offline;
    }

    /// Every piece of mail so far, oldest first.
    pub fn outbox(&self) -> &[Mail] {
        &self.outbox
    }

    /// The newest code mailed to `email`, as the person would read it.
    pub fn last_code(&self, email: &Email) -> Option<Code> {
        let mut mail = self.outbox.iter().rev().filter(|m| m.to == email.as_str());
        mail.find_map(|m| match &m.kind {
            MailKind::Code(code) => Some(code.clone()),
            MailKind::NewComputer => None,
        })
    }

    /// The account `email` signs in to.
    pub fn account_of(&self, email: &Email) -> Option<&PrincipalId> {
        self.emails.get(email.as_str())
    }

    /// The key log held for an account.
    pub fn log_of(&self, id: &PrincipalId) -> Option<&[Signed]> {
        self.accounts.get(id).map(|row| row.log.as_slice())
    }

    /// How many managed keys the mock holds right now: one for each
    /// account and one for each first sign-in under way. A used key is
    /// destroyed, so this does not grow with admissions.
    pub fn managed_keys(&self) -> usize {
        self.store.handles().len()
    }

    fn random<const N: usize>(&self) -> [u8; N] {
        let mut out = [0u8; N];
        // The system generator failing is not a state the mock can run in.
        self.rng.fill(&mut out).expect("system random generator");
        out
    }

    fn new_code(&self) -> String {
        loop {
            let n = u32::from_be_bytes(self.random());
            // Drop the top of the range so every code is as likely.
            if n < 4_294_000_000 {
                return format!("{:06}", n % 1_000_000);
            }
        }
    }

    fn new_key(&mut self) -> StoredKey {
        self.made += 1;
        let label = format!("managed-{}", self.made);
        // The memory store makes P-256 keys and the label is new.
        StoredKey::generate(self.store.clone(), KeyAlg::P256, &label).expect("managed key")
    }

    /// Drops every request for a code that `keep` does not keep. A first
    /// managed key that waited for its log is destroyed unused.
    fn forget(&mut self, keep: impl Fn(&ChallengeId, &Pending) -> bool) {
        let all = std::mem::take(&mut self.pending);
        for (id, pending) in all {
            if keep(&id, &pending) {
                self.pending.insert(id, pending);
            } else if let Stage::Reserved(_, unused) = pending.stage {
                let _ = unused.destroy();
            }
        }
    }

    fn handle(&mut self, bytes: &[u8]) -> Result<Answer, Refusal> {
        if bytes.len() > MAX_BYTES {
            return refuse(Refusal::BadRequest);
        }
        let (request, device) = Request::open(bytes).map_err(|_| Refusal::BadRequest)?;
        if request.at.abs_diff(self.now) > CLOCK_SKEW_SECS {
            return refuse(Refusal::Clock);
        }
        let now = self.now;
        self.forget(|_, p| p.expires_at > now);
        match request.call {
            Call::Begin { email } => self.begin(&email, device),
            Call::Verify { challenge, code } => self.verify(challenge, &code, &device),
            Call::NewAccount { challenge, id } => self.new_account(challenge, id, &device),
            Call::Register { challenge, log } => self.register(challenge, log, &device),
            Call::Join {
                challenge,
                head,
                rotation,
                approval,
            } => self.join(challenge, head, rotation, approval, device),
            Call::Fetch { id } => self.fetch(&id, &device),
            Call::Update { log } => self.update(log, &device),
            Call::SetStrict { id, on } => self.set_strict(&id, on, &device),
        }
    }

    fn begin(&mut self, email: &str, device: PublicKey) -> Result<Answer, Refusal> {
        let email = Email::parse(email).map_err(|_| Refusal::BadEmail)?;
        let email = email.as_str().to_string();
        let same = |p: &Pending| p.email == email && p.device == device;
        if let Some(open) = self.pending.values().find(|p| same(p)) {
            if self.now < open.resend_at {
                return refuse(Refusal::TooSoon(open.resend_at));
            }
        }
        let times = self.sent.entry(email.clone()).or_default();
        times.retain(|t| self.now - t < 86_400);
        let in_hour = times.iter().filter(|t| self.now - **t < 3_600).count();
        if in_hour >= CODES_PER_HOUR || times.len() >= CODES_PER_DAY {
            return refuse(Refusal::TooManyCodes);
        }
        times.push(self.now);
        // A fresh code replaces the one asked for before.
        self.forget(|_, p| !same(p));
        let (code, salt) = (self.new_code(), self.random());
        let challenge = ChallengeId(self.random());
        let (expires_at, resend_at) = (self.now + CODE_SECS, self.now + RESEND_SECS);
        self.pending.insert(
            challenge,
            Pending {
                email: email.clone(),
                device,
                salt,
                code: code_digest(&salt, &code),
                expires_at,
                resend_at,
                tries: CODE_TRIES,
                stage: Stage::Open,
            },
        );
        self.outbox.push(Mail {
            to: email,
            kind: MailKind::Code(Code::parse(&code).map_err(|_| Refusal::BadRequest)?),
            at: self.now,
        });
        Ok(Answer::CodeSent {
            challenge,
            expires_at,
            resend_at,
        })
    }

    /// The request for a code, if it is this computer's.
    fn own(&mut self, id: ChallengeId, device: &PublicKey) -> Result<&mut Pending, Refusal> {
        let pending = self.pending.get_mut(&id).ok_or(Refusal::NoChallenge)?;
        if pending.device != *device {
            return refuse(Refusal::OtherComputer);
        }
        Ok(pending)
    }

    /// The same, once its code was checked.
    fn checked(&mut self, id: ChallengeId, device: &PublicKey) -> Result<&mut Pending, Refusal> {
        let pending = self.own(id, device)?;
        match pending.stage {
            Stage::Open => refuse(Refusal::NotVerified),
            _ => Ok(pending),
        }
    }

    fn verify(
        &mut self,
        id: ChallengeId,
        code: &str,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let pending = self.own(id, device)?;
        if code_digest(&pending.salt, code) != pending.code {
            pending.tries -= 1;
            let left = pending.tries;
            if left == 0 {
                self.forget(|other, _| *other != id);
                return refuse(Refusal::NoTriesLeft);
            }
            return refuse(Refusal::WrongCode(left));
        }
        if matches!(pending.stage, Stage::Open) {
            pending.stage = Stage::Verified;
        }
        let email = pending.email.clone();
        Ok(Answer::Verified(match self.emails.get(&email) {
            None => Found::NoAccount,
            Some(account) => Found::Account(self.copy(account)?),
        }))
    }

    fn copy(&self, id: &PrincipalId) -> Result<AccountCopy, Refusal> {
        let row = self.accounts.get(id).ok_or(Refusal::NoAccount)?;
        Ok(AccountCopy {
            log: row.log.clone(),
            managed: row.managed.public_key().fingerprint(),
            strict: row.strict,
            admissions: row.admissions.clone(),
        })
    }

    fn new_account(
        &mut self,
        challenge: ChallengeId,
        id: PrincipalId,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let email = self.checked(challenge, device)?.email.clone();
        if self.emails.contains_key(&email) || self.accounts.contains_key(&id) {
            return refuse(Refusal::HasAccount);
        }
        let fresh = self.new_key();
        let key = fresh.public_key().fingerprint();
        let pending = self.checked(challenge, device)?;
        let stage = std::mem::replace(&mut pending.stage, Stage::Reserved(id, fresh));
        if let Stage::Reserved(_, unused) = stage {
            // Asked twice: the key made first is never used.
            let _ = unused.destroy();
        }
        Ok(Answer::ManagedKey(key))
    }

    fn register(
        &mut self,
        challenge: ChallengeId,
        log: Vec<Signed>,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let pending = self.checked(challenge, device)?;
        let Stage::Reserved(id, key) = &pending.stage else {
            return refuse(Refusal::NotVerified);
        };
        let (id, key) = (id.clone(), key.public_key().fingerprint());
        let email = pending.email.clone();
        let state = replay(&log, CHECKS).map_err(|_| Refusal::BadLog)?;
        if state.id != id || !has_managed(&state, &key) {
            return refuse(Refusal::BadLog);
        }
        if !state.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        if self.emails.contains_key(&email) || self.accounts.contains_key(&id) {
            return refuse(Refusal::HasAccount);
        }
        let Some(pending) = self.pending.remove(&challenge) else {
            return refuse(Refusal::NoChallenge);
        };
        let Stage::Reserved(id, managed) = pending.stage else {
            return refuse(Refusal::NotVerified);
        };
        self.emails.insert(pending.email.clone(), id.clone());
        self.accounts.insert(
            id,
            Row {
                email: pending.email,
                log,
                managed,
                strict: false,
                admissions: Vec::new(),
                let_in: Vec::new(),
            },
        );
        Ok(Answer::Registered)
    }

    /// True when `approval` is a fresh approval of `device` for `account`,
    /// signed by a computer in the account.
    fn approved(&self, approval: &Signed, account: &State, device: &PublicKey) -> bool {
        let Ok(said) = Approval::open(approval) else {
            return false;
        };
        said.account == account.id
            && said.device == *device
            && account.keys.contains_key(approval.signer())
            && said.at <= self.now + CLOCK_SKEW_SECS
            && self.now <= said.at + APPROVAL_SECS
    }

    fn join(
        &mut self,
        challenge: ChallengeId,
        head: Digest,
        rotation: Digest,
        approval: Option<Signed>,
        device: PublicKey,
    ) -> Result<Answer, Refusal> {
        let email = self.checked(challenge, &device)?.email.clone();
        let id = self.emails.get(&email).ok_or(Refusal::NoAccount)?.clone();
        let row = self.accounts.get(&id).ok_or(Refusal::NoAccount)?;
        let mut log = Log::open(row.log.clone(), CHECKS).map_err(|_| Refusal::BadLog)?;
        if log.state().head != head {
            return refuse(Refusal::NotAContinuation);
        }
        let approved = match &approval {
            Some(approval) if self.approved(approval, log.state(), &device) => true,
            Some(_) => return refuse(Refusal::BadApproval),
            None => false,
        };
        let today = row.let_in.iter().filter(|t| self.now - **t < 86_400);
        if row.strict && !approved {
            return refuse(Refusal::NeedsApproval);
        }
        if !approved && today.count() >= ADMISSIONS_PER_DAY {
            return refuse(Refusal::TooManyComputers);
        }
        if log.state().keys.contains_key(&device) {
            return refuse(Refusal::AlreadyIn);
        }
        let then = self.new_key();
        let row = self.accounts.get_mut(&id).ok_or(Refusal::NoAccount)?;
        let keys = Handover {
            now: row.managed.public_key().fingerprint(),
            then: then.public_key().fingerprint(),
        };
        let next = admission_next(log.state(), keys, rotation);
        let at = self.now.max(log.state().at);
        let joining = Joining {
            key: device.clone(),
            rotation,
        };
        if admit_entry(&mut log, joining, keys, next, at, &row.managed, CHECKS).is_err() {
            let _ = then.destroy();
            return refuse(Refusal::AlreadyIn);
        }
        // The managed key signed once: it is destroyed and the next one,
        // which the entry commits, takes its place.
        let used = std::mem::replace(&mut row.managed, then);
        let _ = used.destroy();
        row.log = log.entries().to_vec();
        row.admissions.push(AdmissionRecord {
            device,
            seq: log.state().seq,
            at,
        });
        if !approved {
            row.let_in.push(self.now);
        }
        let entry = row.log.last().cloned().ok_or(Refusal::BadLog)?;
        self.outbox.push(Mail {
            to: row.email.clone(),
            kind: MailKind::NewComputer,
            at: self.now,
        });
        self.forget(|other, _| *other != challenge);
        Ok(Answer::Admitted {
            entry,
            managed: keys.then,
        })
    }

    /// The account's row and verified state, for a computer in it.
    fn member(&self, id: &PrincipalId, device: &PublicKey) -> Result<(&Row, State), Refusal> {
        let row = self.accounts.get(id).ok_or(Refusal::NoAccount)?;
        let state = replay(&row.log, CHECKS).map_err(|_| Refusal::BadLog)?;
        if !state.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        Ok((row, state))
    }

    fn fetch(&self, id: &PrincipalId, device: &PublicKey) -> Result<Answer, Refusal> {
        self.member(id, device)?;
        Ok(Answer::Account(self.copy(id)?))
    }

    fn update(&mut self, log: Vec<Signed>, device: &PublicKey) -> Result<Answer, Refusal> {
        let state = replay(&log, CHECKS).map_err(|_| Refusal::BadLog)?;
        let (row, _) = self.member(&state.id, device)?;
        if log.len() < row.log.len() || row.log.iter().zip(&log).any(|(a, b)| a != b) {
            return refuse(Refusal::NotAContinuation);
        }
        if has_managed(&state, &row.managed.public_key().fingerprint()) {
            let row = self.accounts.get_mut(&state.id).ok_or(Refusal::NoAccount)?;
            row.log = log;
            row.admissions
                .retain(|a| state.keys.contains_key(&a.device));
            return Ok(Answer::Updated { managed: true });
        }
        // The log no longer commits the managed key: forget the account,
        // its address and the key.
        if let Some(row) = self.accounts.remove(&state.id) {
            self.emails.remove(&row.email);
            let _ = row.managed.destroy();
        }
        Ok(Answer::Updated { managed: false })
    }

    fn set_strict(
        &mut self,
        id: &PrincipalId,
        on: bool,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        self.member(id, device)?;
        let row = self.accounts.get_mut(id).ok_or(Refusal::NoAccount)?;
        row.strict = on;
        Ok(Answer::Strict(on))
    }
}

impl Service for MockService {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        if self.offline {
            return Err(Unreachable);
        }
        let answer = self.handle(request).unwrap_or_else(Answer::Refused);
        Reply::encode(answer)
            .or_else(|_| Reply::encode(Answer::Refused(Refusal::BadRequest)))
            .map_err(|_| Unreachable)
    }
}
