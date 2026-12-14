// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! "Only this device" on every account path, and resuming once it is off.

use iam_account::managed::{
    admission_next, admit_entry, commit_managed_entry, managed, Handover, Joining,
};
use iam_account::{
    anchor_status, devices, new_computers, sign_out_entry, Account, AccountError, AccountKind,
    Admission, Anchor, AnchorStatus, ChainStatus, Device, Email, Gate, JoinWay, Network, Reach,
    Step, NEW_COMPUTER_NOTICE,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op, State, DOMAIN};
use id_core::{Digest, KeyAlg, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

const ON: Reach = Reach {
    only_this_device: true,
};
const OFF: Reach = Reach {
    only_this_device: false,
};

const EMAIL: &str = "ana@example.com";
const NEW_EMAIL: &str = "bea@example.com";

fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

/// Every answer the background check can have left behind, and none.
fn every_answer() -> [Option<AnchorStatus>; 6] {
    [
        None,
        Some(AnchorStatus::NotAnchored),
        Some(AnchorStatus::Anchored),
        Some(AnchorStatus::Pending { anchored: 0 }),
        Some(AnchorStatus::Behind { anchored: 9 }),
        Some(AnchorStatus::Fork { at: 0 }),
    ]
}

/// The chain as the engine sees it: it counts reads and answers with the
/// head it holds. `published` is the account's log as its other computers
/// wrote it, taken in by the check when this computer's log is behind.
#[derive(Default)]
struct Chain {
    reads: usize,
    anchor: Option<Anchor>,
    published: Option<Log>,
}

impl Chain {
    fn read(&mut self) -> Option<Anchor> {
        self.reads += 1;
        self.anchor
    }
}

/// The email login: it records every call.
#[derive(Default)]
struct EmailLogin {
    calls: Vec<&'static str>,
}

/// One way the engine reaches for the network, under the step that gates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    ChainCheck,
    SignInWithEmail,
    ConnectWallet,
    JoinWithEmailCode,
    JoinWithKit,
    SignOut,
    LinkWallet,
    UnlinkWallet,
    AddEmail,
    ChangeEmail,
    RemoveEmail,
    SetStrict,
    Approve,
    Close,
}

impl Path {
    /// The step a path is gated by.
    fn step(self) -> Step {
        match self {
            Path::ChainCheck => Step::ChainCheck,
            Path::SignInWithEmail
            | Path::ConnectWallet
            | Path::JoinWithEmailCode
            | Path::JoinWithKit => Step::SignIn,
            Path::SignOut => Step::SignOut,
            Path::LinkWallet | Path::UnlinkWallet => Step::LinkWallet,
            Path::AddEmail | Path::ChangeEmail | Path::RemoveEmail => Step::ChangeEmail,
            Path::SetStrict => Step::SetStrict,
            Path::Approve => Step::Approve,
            Path::Close => Step::Close,
        }
    }
}

/// The engine's paths under each step. No wildcard: a new step does not
/// compile until it has its paths.
fn paths(step: Step) -> &'static [Path] {
    match step {
        Step::ChainCheck => &[Path::ChainCheck],
        Step::SignIn => &[
            Path::SignInWithEmail,
            Path::ConnectWallet,
            Path::JoinWithEmailCode,
            Path::JoinWithKit,
        ],
        Step::SignOut => &[Path::SignOut],
        Step::LinkWallet => &[Path::LinkWallet, Path::UnlinkWallet],
        Step::ChangeEmail => &[Path::AddEmail, Path::ChangeEmail, Path::RemoveEmail],
        Step::SetStrict => &[Path::SetStrict],
        Step::Approve => &[Path::Approve],
        Step::Close => &[Path::Close],
    }
}

/// What a computer starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    Local,
    EmailAccount,
    WalletAccount,
}

const STARTS: [Start; 3] = [Start::Local, Start::EmailAccount, Start::WalletAccount];

/// A small engine: it asks the gate first, and only then touches the chain
/// or the email login and keeps the account's own change.
struct Engine {
    reach: Reach,
    account: Account,
    log: Log,
    network: Network,
    last: Option<AnchorStatus>,
    chain: Chain,
    login: EmailLogin,
    store: Arc<dyn KeyStore>,
    labels: u32,
    device: StoredKey,
    rotation: StoredKey,
    managed: Option<StoredKey>,
    wallet: EthKey,
    admissions: Vec<Admission>,
    signed_out_of: Option<Log>,
    closed: bool,
    seen: Vec<Device>,
}

/// Everything a refused step must leave as it was.
#[derive(Debug, PartialEq)]
struct Snapshot {
    account: Account,
    state: State,
    last: Option<AnchorStatus>,
    admissions: Vec<Admission>,
    signed_out: bool,
    closed: bool,
}

/// A log of the engine's own, before the gate lets it be kept.
struct Draft {
    log: Log,
    rotation: Option<StoredKey>,
}

impl Engine {
    fn new(start: Start, reach: Reach) -> Self {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
        let mut labels = 0;
        let (log, device, rotation) = identity(&store, &mut labels);
        let mut e = Engine {
            reach: OFF,
            account: Account::local(log.id().clone()),
            log,
            network: Network::Live,
            last: None,
            chain: Chain::default(),
            login: EmailLogin::default(),
            store,
            labels,
            device,
            rotation,
            managed: None,
            wallet: EthKey::generate(),
            admissions: Vec::new(),
            signed_out_of: None,
            closed: false,
            seen: Vec::new(),
        };
        match start {
            Start::Local => {}
            Start::EmailAccount => e.run(Path::SignInWithEmail).expect("email account"),
            Start::WalletAccount => e.run(Path::ConnectWallet).expect("wallet account"),
        }
        // The account was made before the test begins.
        e.chain = Chain::default();
        e.login = EmailLogin::default();
        e.seen = devices(&e.log);
        e.reach = reach;
        e
    }

    fn key(&mut self, name: &str) -> StoredKey {
        self.labels += 1;
        key(&self.store, &format!("{name}-{}", self.labels))
    }

    fn at(&self) -> u64 {
        self.log.state().at + 10
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            account: self.account.clone(),
            state: self.log.state().clone(),
            last: self.last,
            admissions: self.admissions.clone(),
            signed_out: self.signed_out_of.is_some(),
            closed: self.closed,
        }
    }

    fn status(&self) -> Option<ChainStatus> {
        self.account
            .chain_status_with(self.network, self.last, self.reach)
    }

    /// The anchor of the head this computer holds.
    fn head_anchor(&self) -> Option<Anchor> {
        let state = self.log.state();
        Some(Anchor {
            position: state.seq,
            head: state.head,
        })
    }

    /// The current commitments without this computer's rotation key, plus
    /// `extra`.
    fn next_with(&self, extra: &[Commitment]) -> Vec<Commitment> {
        let signer = fp(&self.rotation);
        let kept = self.log.state().next.iter().filter(|c| c.key != signer);
        kept.chain(extra).copied().collect()
    }

    /// An entry signed by this computer's rotation key, which is replaced.
    /// Nothing is kept until [`Engine::keep`].
    fn draft(&mut self, ops: Vec<Op>) -> Result<Draft, AccountError> {
        let fresh = self.key("rotation");
        let next = self.next_with(&[Commitment::device(&fresh.public_key())]);
        let mut log = self.log.clone();
        let at = self.at();
        log.append(ops, next, at, &self.rotation, CHECKS)
            .map_err(AccountError::Log)?;
        Ok(Draft {
            log,
            rotation: Some(fresh),
        })
    }

    fn unchanged(&self) -> Draft {
        Draft {
            log: self.log.clone(),
            rotation: None,
        }
    }

    fn keep(&mut self, draft: Draft) {
        self.log = draft.log;
        if let Some(rotation) = draft.rotation {
            self.rotation = rotation;
        }
    }

    fn with_binding(&mut self) -> Result<Draft, AccountError> {
        if id_eth::bound_address(self.log.state()).is_some() {
            return Ok(self.unchanged());
        }
        let binding = self.wallet.bind(self.log.id());
        self.draft(vec![Op::Bind(binding)])
    }

    fn without_binding(&mut self) -> Result<Draft, AccountError> {
        if id_eth::bound_address(self.log.state()).is_none() {
            return Ok(self.unchanged());
        }
        self.draft(vec![Op::Unbind(id_eth::SCHEME.to_string())])
    }

    /// A change made on this computer alone, such as replacing its next
    /// rotation key. It needs no network, so no step gates it.
    fn write_here(&mut self) {
        let draft = self.draft(Vec::new()).expect("entry");
        self.keep(draft);
    }

    /// The computers to show [`NEW_COMPUTER_NOTICE`] for, once each.
    fn notices(&mut self) -> Vec<(&'static str, Device)> {
        let now = devices(&self.log);
        let fresh = new_computers(&self.seen, &now);
        self.seen = now;
        fresh
            .into_iter()
            .map(|d| (NEW_COMPUTER_NOTICE, d))
            .collect()
    }

    /// One engine path. The gate comes first: a paused check is skipped
    /// quietly, and a person's step is refused before anything is sent.
    fn run(&mut self, path: Path) -> Result<(), AccountError> {
        match self.reach.gate(path.step()) {
            Gate::Go => {}
            Gate::Paused => return Ok(()),
            Gate::TurnOffFirst => return Err(AccountError::OnlyThisDevice),
        }
        match path {
            Path::ChainCheck => self.check(),
            Path::SignInWithEmail => {
                let next = self.account.sign_in_with_email(email(EMAIL))?;
                let (m, own) = (self.key("managed"), self.key("rotation"));
                let commitments =
                    self.next_with(&[Commitment::device(&own.public_key()), managed(fp(&m))]);
                let mut log = self.log.clone();
                let at = self.at();
                commit_managed_entry(&mut log, fp(&m), commitments, at, &self.rotation, CHECKS)?;
                self.login.calls.push("sign in with email");
                self.keep(Draft {
                    log,
                    rotation: Some(own),
                });
                self.managed = Some(m);
                self.account = next;
            }
            Path::ConnectWallet => {
                let draft = self.with_binding()?;
                let next = self.account.connect_wallet(draft.log.state())?;
                self.keep(draft);
                self.account = next;
            }
            Path::JoinWithEmailCode => {
                let admission = self.account.admit(JoinWay::EmailCode)?;
                self.login.calls.push("join with email code");
                self.admissions.push(admission);
            }
            Path::JoinWithKit => {
                let admission = self.account.admit(JoinWay::RecoveryKit)?;
                self.admissions.push(admission);
            }
            Path::Approve => {
                let admission = self.account.admit(JoinWay::Approval)?;
                self.admissions.push(admission);
            }
            Path::SignOut => {
                self.account
                    .sign_out_guard(devices(&self.log).len(), true)?;
                let mut log = self.log.clone();
                let next = self.next_with(&[]);
                let at = self.at();
                let own = self.device.public_key();
                sign_out_entry(&mut log, &own, next, at, &self.rotation, CHECKS)?;
                if self.account.methods().email.is_some() {
                    self.login.calls.push("sign out");
                }
                self.signed_out_of = Some(log);
                // Back to a local identity of its own.
                let (log, device, rotation) = identity(&self.store, &mut self.labels);
                self.account = Account::local(log.id().clone());
                self.log = log;
                self.device = device;
                self.rotation = rotation;
                self.managed = None;
            }
            Path::LinkWallet => {
                let draft = self.with_binding()?;
                let next = self.account.link_wallet(draft.log.state())?;
                self.keep(draft);
                self.account = next;
            }
            Path::UnlinkWallet => {
                let draft = self.without_binding()?;
                let next = self.account.unlink_wallet(draft.log.state())?;
                self.keep(draft);
                self.account = next;
            }
            Path::AddEmail => {
                let next = self.account.add_email(email(EMAIL))?;
                self.login.calls.push("add email");
                self.account = next;
            }
            Path::ChangeEmail => {
                let next = self.account.change_email(email(NEW_EMAIL))?;
                self.login.calls.push("change email");
                self.account = next;
            }
            Path::RemoveEmail => {
                let next = self.account.remove_email()?;
                self.login.calls.push("remove email");
                self.account = next;
            }
            Path::SetStrict => {
                let next = self.account.set_strict(!self.account.strict())?;
                self.login.calls.push("set strict");
                self.account = next;
            }
            Path::Close => {
                // The crate has no change of its own for closing; the engine
                // keeps the fact.
                if !self.account.kind().is_account() {
                    return Err(AccountError::NotSignedIn);
                }
                if self.account.methods().email.is_some() {
                    self.login.calls.push("close account");
                }
                self.closed = true;
            }
        }
        Ok(())
    }

    /// The background check: one chain read, newer entries taken in when
    /// this computer is behind, and the answer kept for the account page.
    /// A local identity and a network not yet live have nothing to check.
    fn check(&mut self) {
        if !self.account.kind().is_account() || self.network == Network::NotLive {
            return;
        }
        let anchor = self.chain.read();
        if let Some(published) = &self.chain.published {
            let behind = matches!(
                anchor_status(&self.log, anchor),
                AnchorStatus::Behind { .. }
            );
            if behind && continues(published, &self.log) {
                self.log = Log::open(published.entries().to_vec(), CHECKS).expect("verified");
            }
        }
        self.last = Some(anchor_status(&self.log, anchor));
    }
}

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

/// A new identity: one device key, its rotation key and a recovery kit.
fn identity(store: &Arc<dyn KeyStore>, labels: &mut u32) -> (Log, StoredKey, StoredKey) {
    *labels += 1;
    let n = *labels;
    let (d, r, kit) = (
        key(store, &format!("device-{n}")),
        key(store, &format!("rotation-{n}")),
        key(store, &format!("kit-{n}")),
    );
    let next = vec![
        Commitment::device(&r.public_key()),
        Commitment::recovery(&kit.public_key()),
    ];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d.public_key())],
        next,
        100,
        &d,
    )
    .expect("create");
    (log, d, r)
}

/// True when `newer` holds every entry of `held`, in order, and more.
fn continues(newer: &Log, held: &Log) -> bool {
    let ids = |l: &Log| -> Vec<Digest> { l.entries().iter().map(|e| e.id(DOMAIN)).collect() };
    let (newer, held) = (ids(newer), ids(held));
    newer.len() > held.len() && newer.starts_with(&held)
}

/// Runs `path` with the switch off and checks that the account changed
/// exactly as the crate's own method says, and that the fakes were called
/// as the path needs.
fn run_and_check_off(e: &mut Engine, path: Path) {
    assert_eq!(e.reach.gate(path.step()), Gate::Go);
    let before = e.account.clone();
    let before_log = e.log.clone();
    let reads = e.chain.reads;
    let calls = e.login.calls.len();
    let result = e.run(path);
    let new_calls: Vec<&str> = e.login.calls[calls..].to_vec();
    let call = |name: &'static str, ok: bool| if ok { vec![name] } else { vec![] };
    let admitted = |r: &Result<(), AccountError>, e: &Engine| {
        r.clone().map(|()| *e.admissions.last().expect("admission"))
    };
    match path {
        Path::ChainCheck => {
            assert_eq!(result, Ok(()));
            let checked = before.kind().is_account();
            assert_eq!(e.chain.reads, reads + usize::from(checked), "{path:?}");
            if checked {
                assert_eq!(e.last, Some(anchor_status(&e.log, e.chain.anchor)));
            }
            assert_eq!(e.account, before);
            assert!(new_calls.is_empty());
        }
        Path::SignInWithEmail => {
            let expected = before.sign_in_with_email(email(EMAIL));
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("sign in with email", result.is_ok()));
        }
        Path::ConnectWallet => {
            let expected = before.connect_wallet(e.log.state());
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert!(new_calls.is_empty());
        }
        Path::JoinWithEmailCode => {
            assert_eq!(admitted(&result, e), before.admit(JoinWay::EmailCode));
            assert_eq!(new_calls, call("join with email code", result.is_ok()));
            assert_eq!(e.account, before);
        }
        Path::JoinWithKit => {
            assert_eq!(admitted(&result, e), before.admit(JoinWay::RecoveryKit));
            assert!(new_calls.is_empty());
            assert_eq!(e.account, before);
        }
        Path::Approve => {
            assert_eq!(admitted(&result, e), before.admit(JoinWay::Approval));
            assert!(new_calls.is_empty());
            assert_eq!(e.account, before);
        }
        Path::SignOut => {
            let guard = before.sign_out_guard(devices(&before_log).len(), true);
            assert_eq!(result.clone(), guard.map(|_| ()));
            if result.is_ok() {
                let left = e.signed_out_of.as_ref().expect("signed out");
                assert!(devices(left).is_empty(), "this computer's key is gone");
                assert_eq!(e.account.kind(), AccountKind::Local);
                assert_ne!(e.account.id(), before.id());
            }
            let told = result.is_ok() && before.methods().email.is_some();
            assert_eq!(new_calls, call("sign out", told));
        }
        Path::LinkWallet => {
            let expected = before.link_wallet(e.log.state());
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert!(new_calls.is_empty());
        }
        Path::UnlinkWallet => {
            let expected = before.unlink_wallet(e.log.state());
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert!(new_calls.is_empty());
        }
        Path::AddEmail => {
            let expected = before.add_email(email(EMAIL));
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("add email", result.is_ok()));
        }
        Path::ChangeEmail => {
            let expected = before.change_email(email(NEW_EMAIL));
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("change email", result.is_ok()));
        }
        Path::RemoveEmail => {
            let expected = before.remove_email();
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("remove email", result.is_ok()));
        }
        Path::SetStrict => {
            let expected = before.set_strict(!before.strict());
            assert_eq!(result.clone().map(|()| e.account.clone()), expected);
            assert_eq!(new_calls, call("set strict", result.is_ok()));
        }
        Path::Close => {
            let open = before.kind().is_account();
            assert_eq!(result.is_ok(), open);
            assert_eq!(e.closed, open);
            let told = open && before.methods().email.is_some();
            assert_eq!(new_calls, call("close account", told));
        }
    }
    if path != Path::ChainCheck {
        assert_eq!(e.chain.reads, reads, "{path:?} reads no chain");
    }
    if result.is_err() {
        assert_eq!(e.log.state(), before_log.state(), "{path:?} kept nothing");
        assert_eq!(e.account, before);
    }
}

#[test]
fn every_step_is_listed_once_and_only_the_chain_check_is_background() {
    // No wildcard: a new step does not compile until it has a place here.
    fn index(step: Step) -> usize {
        match step {
            Step::ChainCheck => 0,
            Step::SignIn => 1,
            Step::SignOut => 2,
            Step::LinkWallet => 3,
            Step::ChangeEmail => 4,
            Step::SetStrict => 5,
            Step::Approve => 6,
            Step::Close => 7,
        }
    }
    let mut found: Vec<usize> = Step::ALL.iter().map(|s| index(*s)).collect();
    found.sort_unstable();
    let expected: Vec<usize> = (0..Step::ALL.len()).collect();
    assert_eq!(found, expected, "each step once, none missing");

    let background: Vec<Step> = Step::ALL
        .into_iter()
        .filter(|s| s.is_background())
        .collect();
    assert_eq!(background, [Step::ChainCheck]);

    // Every step has paths, and each path is gated by the step it is under.
    for step in Step::ALL {
        assert!(!paths(step).is_empty(), "{step:?} has a path");
        for path in paths(step) {
            assert_eq!(path.step(), step);
        }
    }
}

#[test]
fn only_this_device_refuses_every_step_and_changes_nothing() {
    for start in STARTS {
        let mut e = Engine::new(start, ON);
        e.last = Some(AnchorStatus::Anchored);
        e.chain.anchor = e.head_anchor();
        let before = e.snapshot();
        for step in Step::ALL {
            let expected = if step.is_background() {
                Gate::Paused
            } else {
                Gate::TurnOffFirst
            };
            assert_eq!(e.reach.gate(step), expected);
            assert_eq!(e.reach.allow(step), Err(AccountError::OnlyThisDevice));
            for &path in paths(step) {
                let result = e.run(path);
                if step.is_background() {
                    assert_eq!(result, Ok(()), "a paused check is quiet");
                } else {
                    assert_eq!(result, Err(AccountError::OnlyThisDevice), "{path:?}");
                }
                assert_eq!(e.chain.reads, 0, "{start:?} {path:?}");
                assert!(e.login.calls.is_empty(), "{start:?} {path:?}");
                assert_eq!(e.snapshot(), before, "{start:?} {path:?}");
            }
        }
    }
}

#[test]
fn only_this_device_pauses_background_checks_and_reads_checking_paused() {
    for start in [Start::EmailAccount, Start::WalletAccount] {
        let mut e = Engine::new(start, ON);
        e.chain.anchor = e.head_anchor();
        for answer in every_answer() {
            e.last = answer;
            for _ in 0..50 {
                e.run(Path::ChainCheck).expect("quiet");
            }
            assert_eq!(e.chain.reads, 0);
            assert_eq!(e.last, answer, "the last answer stays as it was");
            let status = e.status().expect("an account has a line");
            assert_eq!(status, ChainStatus::CheckingPaused);
            assert_eq!(status.label(), "Checking paused");
            assert!(!status.is_alarming());
        }
        e.network = Network::NotLive;
        for answer in every_answer() {
            e.last = answer;
            e.run(Path::ChainCheck).expect("quiet");
            assert_eq!(e.status(), Some(ChainStatus::NotOnChainYet));
        }
        assert_eq!(e.chain.reads, 0);
    }
    let mut local = Engine::new(Start::Local, ON);
    for answer in every_answer() {
        local.last = answer;
        assert_eq!(local.status(), None, "a local identity has no line");
    }
}

#[test]
fn with_only_this_device_off_every_path_goes_and_does_what_the_account_says() {
    for start in STARTS {
        for step in Step::ALL {
            for &path in paths(step) {
                let mut e = Engine::new(start, OFF);
                e.chain.anchor = e.head_anchor();
                run_and_check_off(&mut e, path);
            }
        }
        // Each background check reads the chain exactly once.
        let mut e = Engine::new(start, OFF);
        let checked = usize::from(e.account.kind().is_account());
        for n in 1..=5 {
            e.run(Path::ChainCheck).expect("check");
            assert_eq!(e.chain.reads, n * checked, "{start:?}");
        }
    }
}

#[test]
fn turning_only_this_device_off_shows_the_last_answer_then_reads_once() {
    let mut e = Engine::new(Start::EmailAccount, OFF);
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.last, Some(AnchorStatus::Anchored));
    let anchored = e.log.state().seq;

    // Paused, the person keeps working here: two entries are written.
    e.reach = ON;
    e.write_here();
    e.write_here();
    e.run(Path::ChainCheck).expect("quiet");
    assert_eq!(e.status(), Some(ChainStatus::CheckingPaused));

    // Turned off, the last answer shows again before any new read.
    e.reach = OFF;
    assert_eq!(e.chain.reads, 1);
    assert_eq!(e.status(), Some(ChainStatus::OnChain));
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 2);
    assert_eq!(e.last, Some(AnchorStatus::Pending { anchored }));
    assert_eq!(e.status(), Some(ChainStatus::OnChain));

    // Once their statements reach the chain, they are anchored.
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 3);
    assert_eq!(e.last, Some(AnchorStatus::Anchored));
}

#[test]
fn an_anchor_that_moved_on_while_paused_reads_checking_after_resume() {
    let mut e = Engine::new(Start::EmailAccount, OFF);
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    e.reach = ON;
    let further = e.log.state().seq + 2;
    e.chain.anchor = Some(Anchor {
        position: further,
        head: Digest::of("test", b"newer"),
    });
    e.run(Path::ChainCheck).expect("quiet");
    assert_eq!(e.chain.reads, 1);

    e.reach = OFF;
    assert_eq!(e.status(), Some(ChainStatus::OnChain), "the last answer");
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 2);
    assert_eq!(e.last, Some(AnchorStatus::Behind { anchored: further }));
    assert_eq!(e.status(), Some(ChainStatus::Checking));
}

#[test]
fn a_fork_that_appeared_while_paused_is_found_on_the_first_check_after() {
    let mut e = Engine::new(Start::WalletAccount, OFF);
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    e.reach = ON;
    e.chain.anchor = Some(Anchor {
        position: 1,
        head: Digest::of("test", b"another history"),
    });
    for _ in 0..10 {
        e.run(Path::ChainCheck).expect("quiet");
    }
    let paused = e.status().expect("line");
    assert!(!paused.is_alarming(), "nothing is known while paused");

    e.reach = OFF;
    assert_eq!(e.status(), Some(ChainStatus::OnChain));
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 2);
    assert_eq!(e.last, Some(AnchorStatus::Fork { at: 1 }));
    let found = e.status().expect("line");
    assert_eq!(found, ChainStatus::ForkFound);
    assert!(found.is_alarming());
}

#[test]
fn a_step_refused_while_paused_goes_through_unchanged_once_the_switch_is_off() {
    let cases = [
        (Start::EmailAccount, Path::SetStrict),
        (Start::EmailAccount, Path::SignOut),
        (Start::EmailAccount, Path::LinkWallet),
        (Start::EmailAccount, Path::ChangeEmail),
        (Start::EmailAccount, Path::Approve),
        (Start::EmailAccount, Path::JoinWithEmailCode),
        (Start::EmailAccount, Path::Close),
        (Start::WalletAccount, Path::AddEmail),
        (Start::Local, Path::SignInWithEmail),
        (Start::Local, Path::ConnectWallet),
    ];
    for (start, path) in cases {
        let mut e = Engine::new(start, ON);
        e.chain.anchor = e.head_anchor();
        let before = e.snapshot();
        assert_eq!(e.run(path), Err(AccountError::OnlyThisDevice));
        assert_eq!(e.snapshot(), before);

        // Turning the switch off sends nothing on its own.
        e.reach = OFF;
        assert!(e.login.calls.is_empty(), "{path:?}");
        assert_eq!(e.chain.reads, 0, "{path:?}");
        assert_eq!(e.snapshot(), before);

        // The person tries again, and the step does what it always does.
        run_and_check_off(&mut e, path);
        assert_ne!(e.snapshot(), before, "{path:?} went through");
    }

    // Linking, then unlinking once the log drops the binding.
    let mut e = Engine::new(Start::EmailAccount, ON);
    assert_eq!(e.run(Path::LinkWallet), Err(AccountError::OnlyThisDevice));
    e.reach = OFF;
    run_and_check_off(&mut e, Path::LinkWallet);
    e.reach = ON;
    assert_eq!(e.run(Path::UnlinkWallet), Err(AccountError::OnlyThisDevice));
    assert!(e.account.methods().wallet.is_some());
    e.reach = OFF;
    run_and_check_off(&mut e, Path::UnlinkWallet);
    assert_eq!(e.account.methods().wallet, None);
}

#[test]
fn a_computer_that_joined_while_paused_is_shown_once_after_resume() {
    let mut e = Engine::new(Start::EmailAccount, OFF);
    e.chain.anchor = e.head_anchor();
    e.run(Path::ChainCheck).expect("check");
    assert!(e.notices().is_empty());

    // While this computer is paused, the email login lets another one in.
    e.reach = ON;
    let mut published = e.log.clone();
    let (d2, r2, m2) = (e.key("d2"), e.key("r2"), e.key("m2"));
    let m1 = e.managed.take().expect("managed key");
    let keys = Handover {
        now: fp(&m1),
        then: fp(&m2),
    };
    let joining = Joining {
        key: d2.public_key(),
        rotation: fp(&r2),
    };
    let next = admission_next(published.state(), keys, fp(&r2));
    let at = e.at();
    admit_entry(&mut published, joining, keys, next, at, &m1, CHECKS).expect("admit");
    e.chain.anchor = Some(Anchor {
        position: published.state().seq,
        head: published.state().head,
    });
    e.chain.published = Some(published);
    for _ in 0..10 {
        e.run(Path::ChainCheck).expect("quiet");
        assert!(e.notices().is_empty(), "nothing read while paused");
    }
    assert_eq!(e.chain.reads, 1);

    // After resume the first check takes in the entry, and the computer
    // is shown once.
    e.reach = OFF;
    assert!(e.notices().is_empty(), "not before a check");
    e.run(Path::ChainCheck).expect("check");
    assert_eq!(e.chain.reads, 2);
    assert_eq!(e.last, Some(AnchorStatus::Anchored));
    let shown = e.notices();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].0, NEW_COMPUTER_NOTICE);
    assert_eq!(shown[0].1.key, d2.public_key());
    assert_eq!(shown[0].1.added_at, at);
    e.run(Path::ChainCheck).expect("check");
    assert!(e.notices().is_empty(), "not again once seen");
}

#[test]
fn toggling_only_this_device_only_counts_while_off() {
    assert_eq!(Reach::default(), OFF, "off by default");
    for reach in [ON, OFF] {
        for step in Step::ALL {
            let go = reach.gate(step) == Gate::Go;
            assert_eq!(reach.chain(), go, "{reach:?} {step:?}");
            assert_eq!(reach.email_login(), go, "{reach:?} {step:?}");
            assert_eq!(reach.allow(step).is_ok(), go);
        }
    }

    let mut e = Engine::new(Start::EmailAccount, OFF);
    e.chain.anchor = e.head_anchor();
    let mut reads = 0;
    let mut calls = 0;
    for round in 0..6 {
        e.reach = if round % 2 == 0 { ON } else { OFF };
        let off = !e.reach.only_this_device;
        for _ in 0..3 {
            e.run(Path::ChainCheck).expect("check");
        }
        let strict = e.run(Path::SetStrict);
        if off {
            assert_eq!(strict, Ok(()));
            reads += 3;
            calls += 1;
        } else {
            assert_eq!(strict, Err(AccountError::OnlyThisDevice));
            assert_eq!(e.status(), Some(ChainStatus::CheckingPaused));
        }
        assert_eq!(e.chain.reads, reads, "round {round}");
        assert_eq!(e.login.calls.len(), calls, "round {round}");
    }
    assert!(e.account.strict(), "turned on, off and on again");
    assert_eq!(e.last, Some(AnchorStatus::Anchored));
}
