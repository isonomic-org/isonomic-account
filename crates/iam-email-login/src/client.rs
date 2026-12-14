// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The steps a computer takes with the email login.

use crate::wire::entry_of;
use crate::{
    AccountCopy, AdmissionRecord, Answer, Approval, Call, Challenge, Code, Found, LoginError,
    Reply, Request, Service,
};
use iam_account::managed::{admission_next, has_managed, Handover};
use iam_account::{Email, Reach};
use id_core::log::{BindingCheck, Commitment, Log, Op};
use id_core::{Digest, PrincipalId, PublicKey, Signed, Signer, Timestamp};
use id_eth::EthBinding;

/// The checks a key log's wallet bindings are verified with.
pub(crate) const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

/// An account as the email login holds it, verified on this computer.
#[derive(Clone, Debug)]
pub struct Held {
    /// The key log, verified entry by entry.
    pub log: Log,
    /// The fingerprint of the managed key the log commits now.
    pub managed: Digest,
    /// Whether strict sign-in is on.
    pub strict: bool,
    /// The computers the email login says it let in.
    pub admissions: Vec<AdmissionRecord>,
}

impl Held {
    fn read(copy: AccountCopy) -> Result<Self, LoginError> {
        let log = Log::open(copy.log, CHECKS).map_err(LoginError::Log)?;
        if !has_managed(log.state(), &copy.managed) {
            return Err(LoginError::NotManaged);
        }
        Ok(Held {
            log,
            managed: copy.managed,
            strict: copy.strict,
            admissions: copy.admissions,
        })
    }
}

/// What a checked code found.
#[derive(Clone, Debug)]
pub enum Verified {
    /// No account signs in with the address. This computer's identity can
    /// become one: [`Client::new_account`], then [`Client::register`].
    NoAccount,
    /// The address signs in to this account: [`Client::join`].
    Account(Box<Held>),
}

/// This computer after the email login let it in.
#[derive(Clone, Debug)]
pub struct Joined {
    /// The account's key log, now with this computer in it.
    pub log: Log,
    /// The fingerprint of the managed key the log commits now.
    pub managed: Digest,
}

/// One computer talking to the email login. Every request is signed by its
/// device key, and nothing is signed or sent while "Only this device" is on.
pub struct Client<'a> {
    device: &'a dyn Signer,
    reach: Reach,
}

impl<'a> Client<'a> {
    /// A client for the computer whose device key is `device`.
    pub fn new(device: &'a dyn Signer, reach: Reach) -> Self {
        Client { device, reach }
    }

    fn ask(
        &self,
        service: &mut dyn Service,
        call: Call,
        at: Timestamp,
    ) -> Result<Answer, LoginError> {
        if !self.reach.email_login() {
            return Err(LoginError::OnlyThisDevice);
        }
        let request = Request::seal(call, at, self.device).map_err(LoginError::Request)?;
        let reply = service
            .call(&request)
            .map_err(|_| LoginError::Unreachable)?;
        match Reply::decode(&reply).map_err(|_| LoginError::BadAnswer)? {
            Answer::Refused(why) => Err(LoginError::Refused(why)),
            answer => Ok(answer),
        }
    }

    /// Asks for a code to be sent to `email`. Asking again for the same
    /// address sends a fresh code once [`Challenge::can_resend`] is true;
    /// the earlier code then stops working.
    pub fn begin(
        &self,
        service: &mut dyn Service,
        email: &Email,
        at: Timestamp,
    ) -> Result<Challenge, LoginError> {
        let email = email.as_str().to_string();
        match self.ask(service, Call::Begin { email }, at)? {
            Answer::CodeSent {
                challenge,
                expires_at,
                resend_at,
            } => Ok(Challenge {
                id: challenge,
                expires_at,
                resend_at,
            }),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// Sends the code the person typed. When the address has an account,
    /// its key log is verified here before anything is returned.
    pub fn verify(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        code: &Code,
        at: Timestamp,
    ) -> Result<Verified, LoginError> {
        let call = Call::Verify {
            challenge: challenge.id,
            code: code.digits().to_string(),
        };
        match self.ask(service, call, at)? {
            Answer::Verified(Found::NoAccount) => Ok(Verified::NoAccount),
            Answer::Verified(Found::Account(copy)) => {
                Ok(Verified::Account(Box::new(Held::read(copy)?)))
            }
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// First sign-in: asks for the first managed key of the identity `id`
    /// and returns its fingerprint. The computer then commits it with
    /// [`iam_account::managed::commit_managed_entry`] and calls
    /// [`Client::register`].
    pub fn new_account(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        id: &PrincipalId,
        at: Timestamp,
    ) -> Result<Digest, LoginError> {
        let call = Call::NewAccount {
            challenge: challenge.id,
            id: id.clone(),
        };
        match self.ask(service, call, at)? {
            Answer::ManagedKey(key) => Ok(key),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// First sign-in, last step: sends the key log that now commits the
    /// managed key. Afterwards the address signs in to this identity, and
    /// [`iam_account::Account::sign_in_with_email`] records it here.
    ///
    /// The log is checked first: this computer must be in it and it must
    /// commit `managed`.
    pub fn register(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        log: &Log,
        managed: Digest,
        at: Timestamp,
    ) -> Result<(), LoginError> {
        self.in_log(log)?;
        if !has_managed(log.state(), &managed) {
            return Err(LoginError::NotManaged);
        }
        let call = Call::Register {
            challenge: challenge.id,
            log: log.entries().to_vec(),
        };
        match self.ask(service, call, at)? {
            Answer::Registered => Ok(()),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// Signs this computer in to the account `held`, which
    /// [`Client::verify`] found. `rotation` is the fingerprint of this
    /// computer's first rotation key. `approval` is one made by
    /// [`Client::approve`] on a computer already in the account, needed
    /// when strict sign-in is on.
    ///
    /// The entry the email login signed is accepted only if it is exactly
    /// this admission: signed by the managed key, adding this computer's
    /// device key and nothing else, committing `rotation` and the next
    /// managed key, and leaving every other commitment as it was.
    ///
    /// If the account's log moved on after `held` was read, the email login
    /// signs nothing and answers [`crate::Refusal::NotAContinuation`]:
    /// [`Client::verify`] with the same code reads the newer log, and the
    /// join is asked again.
    pub fn join(
        &self,
        service: &mut dyn Service,
        challenge: &Challenge,
        held: &Held,
        rotation: Digest,
        approval: Option<Signed>,
        at: Timestamp,
    ) -> Result<Joined, LoginError> {
        let call = Call::Join {
            challenge: challenge.id,
            head: held.log.state().head,
            rotation,
            approval,
        };
        let (entry, then) = match self.ask(service, call, at)? {
            Answer::Admitted { entry, managed } => (entry, managed),
            _ => return Err(LoginError::BadAnswer),
        };
        let before = held.log.state();
        let keys = Handover {
            now: held.managed,
            then,
        };
        let body = entry_of(&entry).map_err(|_| LoginError::BadAdmission)?;
        let own = self.device.public_key();
        let fresh = |key: &Digest| !before.next.iter().any(|c| c.key == *key);
        if entry.signer().fingerprint() != held.managed
            || body.ops != [Op::add(own.clone())]
            || before.keys.contains_key(&own)
            || then == rotation
            || !fresh(&then)
            || !fresh(&rotation)
            || sorted(&body.next) != sorted(&admission_next(before, keys, rotation))
        {
            return Err(LoginError::BadAdmission);
        }
        let mut entries = held.log.entries().to_vec();
        entries.push(entry);
        let log = Log::open(entries, CHECKS).map_err(LoginError::Log)?;
        Ok(Joined { log, managed: then })
    }

    /// Reads the account from the email login, to learn of computers that
    /// signed in since. `have` is the key log this computer holds; the
    /// one fetched must be the same log or a longer continuation of it.
    /// Pass the result to [`crate::notices`].
    pub fn fetch(
        &self,
        service: &mut dyn Service,
        have: &Log,
        at: Timestamp,
    ) -> Result<Held, LoginError> {
        let call = Call::Fetch {
            id: have.id().clone(),
        };
        let held = match self.ask(service, call, at)? {
            Answer::Account(copy) => Held::read(copy)?,
            _ => return Err(LoginError::BadAnswer),
        };
        let (old, new) = (have.entries(), held.log.entries());
        if old.iter().zip(new).any(|(a, b)| a != b) {
            return Err(LoginError::Fork);
        }
        if new.len() < old.len() {
            return Err(LoginError::Behind);
        }
        Ok(held)
    }

    /// Sends the key log after this computer added to it, so the email
    /// login's copy keeps up: after signing out
    /// ([`iam_account::sign_out_entry`]), a new rotation key or a linked
    /// wallet. `before` is the log as it was, with this computer in it.
    ///
    /// Returns whether the email login still holds a managed key for the
    /// account. It is false after the recovery kit took the managed key
    /// out: the email login then forgot the account and its address.
    pub fn update(
        &self,
        service: &mut dyn Service,
        before: &Log,
        log: &Log,
        at: Timestamp,
    ) -> Result<bool, LoginError> {
        self.in_log(before)?;
        let (old, new) = (before.entries(), log.entries());
        if new.len() <= old.len() || old.iter().zip(new).any(|(a, b)| a != b) {
            return Err(LoginError::NotThisAccount);
        }
        let call = Call::Update { log: new.to_vec() };
        match self.ask(service, call, at)? {
            Answer::Updated { managed } => Ok(managed),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// Turns strict sign-in on or off for the account `log` is the key log
    /// of. Returns what it now is. Afterwards
    /// [`iam_account::Account::set_strict`] records it here.
    pub fn set_strict(
        &self,
        service: &mut dyn Service,
        log: &Log,
        on: bool,
        at: Timestamp,
    ) -> Result<bool, LoginError> {
        self.in_log(log)?;
        let id = log.id().clone();
        match self.ask(service, Call::SetStrict { id, on }, at)? {
            Answer::Strict(now) => Ok(now),
            _ => Err(LoginError::BadAnswer),
        }
    }

    /// On a computer already in the account: approves the computer whose
    /// device key is `device`, so it can join while strict sign-in is on.
    /// Nothing is sent; the approval is handed to the other computer.
    pub fn approve(
        &self,
        log: &Log,
        device: PublicKey,
        at: Timestamp,
    ) -> Result<Signed, LoginError> {
        if !self.reach.email_login() {
            return Err(LoginError::OnlyThisDevice);
        }
        self.in_log(log)?;
        let approval = Approval {
            account: log.id().clone(),
            device,
            at,
        };
        approval.seal(self.device).map_err(LoginError::Request)
    }

    fn in_log(&self, log: &Log) -> Result<(), LoginError> {
        if log.state().keys.contains_key(&self.device.public_key()) {
            Ok(())
        } else {
            Err(LoginError::NotThisAccount)
        }
    }
}

fn sorted(next: &[Commitment]) -> Vec<Commitment> {
    let mut out = next.to_vec();
    out.sort();
    out
}
