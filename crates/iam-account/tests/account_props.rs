// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The account held to plain models over many generated cases: what lets
//! a new computer in, strict sign-in, wallet linking and "Only this
//! device". The seeds are fixed, so a failure repeats.

use iam_account::{
    Account, AccountError, AccountKind, AnchorStatus, ChainStatus, Email, Gate, JoinRule, JoinWay,
    KeyHolder, Network, Reach, SignOutGuard, Step,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op};
use id_core::{KeyAlg, Signer};
use id_eth::{Address, EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

mod common;

use common::Rng;

// ---------------------------------------------------------------------------
// A person's key log, and accounts of every kind

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

struct Person {
    log: Log,
    store: Arc<dyn KeyStore>,
    rotation: StoredKey,
    kit: StoredKey,
}

impl Person {
    fn new() -> Self {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
        let (d, r, k) = (key(&store, "d"), key(&store, "r"), key(&store, "k"));
        let next = vec![
            Commitment::device(&r.public_key()),
            Commitment::recovery(&k.public_key()),
        ];
        let add = vec![Op::add(d.public_key())];
        let log = Log::create(Kind::Person, None, add, next, 100, &d).expect("create");
        Person {
            log,
            store,
            rotation: r,
            kit: k,
        }
    }

    fn append(&mut self, ops: Vec<Op>) {
        let fresh = key(&self.store, &format!("r{}", self.log.state().seq + 1));
        let next = vec![
            Commitment::device(&fresh.public_key()),
            Commitment::recovery(&self.kit.public_key()),
        ];
        let at = self.log.state().at + 1;
        let log = &mut self.log;
        log.append(ops, next, at, &self.rotation, CHECKS)
            .expect("append");
        self.rotation = fresh;
    }

    fn bind(&mut self) -> Address {
        let wallet = EthKey::generate();
        self.append(vec![Op::Bind(wallet.bind(self.log.id()))]);
        wallet.address()
    }

    fn unbind(&mut self) {
        self.append(vec![Op::Unbind(id_eth::SCHEME.to_string())]);
    }
}

fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

// ---------------------------------------------------------------------------
// Who lets a new computer in

const WAYS: [JoinWay; 3] = [JoinWay::EmailCode, JoinWay::RecoveryKit, JoinWay::Approval];

/// The plain rule: the email code alone only for an email account with
/// strict sign-in off; the kit and an approval for every account.
fn expected_admission(
    kind: AccountKind,
    strict: bool,
    way: JoinWay,
) -> Result<KeyHolder, AccountError> {
    match (kind, way) {
        (AccountKind::Local, _) => Err(AccountError::NotSignedIn),
        (AccountKind::Email, JoinWay::EmailCode) if !strict => Ok(KeyHolder::EmailLogin),
        (AccountKind::Email, JoinWay::EmailCode) => Err(AccountError::NeedsKitOrApproval),
        (AccountKind::Wallet, JoinWay::EmailCode) => {
            Err(AccountError::WrongKind(AccountKind::Wallet))
        }
        (_, JoinWay::RecoveryKit) => Ok(KeyHolder::RecoveryKit),
        (_, JoinWay::Approval) => Ok(KeyHolder::Computer),
    }
}

fn check_join(account: &Account) {
    let (kind, strict) = (account.kind(), account.strict());
    assert_eq!(account.join_rule(), JoinRule::of(kind, strict));
    if let Ok(rule) = account.join_rule() {
        assert_eq!(rule.refusal().is_some(), !rule.admits(JoinWay::EmailCode));
    }
    for way in WAYS {
        let got = account.admit(way);
        let want = expected_admission(kind, strict, way);
        assert_eq!(
            got.clone().map(|a| a.signer),
            want,
            "{kind:?} strict {strict} {way:?}"
        );
        if let Ok(a) = got {
            assert!(a.notify_computers, "every computer is told");
            assert_eq!(a.send_email, way == JoinWay::EmailCode);
            assert!(!a.signer.outranks(KeyHolder::RecoveryKit));
            assert_eq!(
                a.signer == KeyHolder::RecoveryKit,
                a.signer.can_replace_recovery()
            );
        }
    }
}

#[test]
fn the_join_rule_over_every_kind_switch_and_way() {
    let mut p = Person::new();
    p.bind();
    let local = Account::local(p.log.id().clone());
    let mail = local
        .sign_in_with_email(email("a@example.com"))
        .expect("in");
    let wallet = local.connect_wallet(p.log.state()).expect("wallet");
    let wallet_mail = wallet.add_email(email("a@example.com")).expect("add");
    for account in [&local, &wallet, &wallet_mail] {
        check_join(account);
    }
    for strict in [false, true] {
        let account = mail.set_strict(strict).expect("strict");
        check_join(&account);
        let linked = account.link_wallet(p.log.state()).expect("link");
        assert_eq!(linked.strict(), strict, "linking keeps the switch");
        check_join(&linked);
    }
    for kind in [AccountKind::Local, AccountKind::Email, AccountKind::Wallet] {
        for strict in [false, true] {
            for way in WAYS {
                let rule = JoinRule::of(kind, strict);
                let ok = expected_admission(kind, strict, way).is_ok();
                assert_eq!(rule.map(|r| r.admits(way)).unwrap_or(false), ok);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Random histories of account changes, held to a model

/// What the account should be after each change.
#[derive(Clone, Debug)]
struct Model {
    kind: AccountKind,
    email: Option<Email>,
    wallet: Option<Address>,
    managed: bool,
    strict: bool,
}

impl Model {
    fn check(&self, account: &Account, id: &id_core::PrincipalId) {
        assert_eq!(account.id(), id, "the identity never changes");
        assert_eq!(account.kind(), self.kind);
        assert_eq!(account.methods().email, self.email);
        assert_eq!(account.methods().wallet, self.wallet);
        assert_eq!(account.methods().managed_key, self.managed);
        assert_eq!(account.strict(), self.strict);
        let own = (self.kind == AccountKind::Wallet)
            .then_some(self.wallet)
            .flatten();
        assert_eq!(account.wallet_address(), own);
        assert_eq!(
            account.methods().list().len(),
            self.email.iter().count() + self.wallet.iter().count()
        );
        check_join(account);
        for computers in 0..3 {
            for kit in [false, true] {
                let want = match self.kind {
                    AccountKind::Local => Err(AccountError::NotSignedIn),
                    _ if computers > 1 || kit => Ok(SignOutGuard::Proceed),
                    AccountKind::Wallet => Ok(SignOutGuard::WarnWalletBringsBack),
                    AccountKind::Email if !self.strict => Ok(SignOutGuard::WarnEmailBringsBack),
                    AccountKind::Email => Ok(SignOutGuard::SaveKitFirst),
                };
                assert_eq!(account.sign_out_guard(computers, kit), want);
            }
        }
    }

    /// The expected answer to `op`, given what the log binds.
    fn apply(&self, op: Change, bound: Option<Address>) -> Result<Model, AccountError> {
        use AccountKind::{Email as Mail, Local, Wallet};
        let mut next = self.clone();
        let kind_is = |k: AccountKind| match self.kind {
            x if x == k => Ok(()),
            Local => Err(AccountError::NotSignedIn),
            other => Err(AccountError::WrongKind(other)),
        };
        match op {
            Change::SignIn(e) => {
                (self.kind == Local)
                    .then_some(())
                    .ok_or(AccountError::NotLocal)?;
                (next.kind, next.email, next.managed) = (Mail, Some(e), true);
            }
            Change::Connect => {
                (self.kind == Local)
                    .then_some(())
                    .ok_or(AccountError::NotLocal)?;
                next.kind = Wallet;
                next.wallet = Some(bound.ok_or(AccountError::NoWallet)?);
            }
            Change::Link => {
                kind_is(Mail)?;
                next.wallet = Some(bound.ok_or(AccountError::NoWallet)?);
            }
            Change::Unlink => {
                if self.kind == Wallet {
                    return Err(AccountError::WalletIsAccount);
                }
                kind_is(Mail)?;
                let linked = self.wallet.ok_or(AccountError::NoWallet)?;
                if bound == Some(linked) {
                    return Err(AccountError::StillBound);
                }
                next.wallet = None;
            }
            Change::AddEmail(e) => {
                kind_is(Wallet)?;
                next.email = Some(e);
            }
            Change::NewEmail(e) => {
                if self.kind == Local {
                    return Err(AccountError::NotSignedIn);
                }
                self.email.as_ref().ok_or(AccountError::NoEmail)?;
                next.email = Some(e);
            }
            Change::RemoveEmail => {
                kind_is(Wallet)?;
                self.email.as_ref().ok_or(AccountError::NoEmail)?;
                next.email = None;
            }
            Change::Strict(on) => {
                kind_is(Mail)?;
                next.strict = on;
            }
        }
        Ok(next)
    }
}

#[derive(Clone, Debug)]
enum Change {
    SignIn(Email),
    Connect,
    Link,
    Unlink,
    AddEmail(Email),
    NewEmail(Email),
    RemoveEmail,
    Strict(bool),
}

fn run(account: &Account, op: &Change, log: &id_core::log::State) -> Result<Account, AccountError> {
    match op.clone() {
        Change::SignIn(e) => account.sign_in_with_email(e),
        Change::Connect => account.connect_wallet(log),
        Change::Link => account.link_wallet(log),
        Change::Unlink => account.unlink_wallet(log),
        Change::AddEmail(e) => account.add_email(e),
        Change::NewEmail(e) => account.change_email(e),
        Change::RemoveEmail => account.remove_email(),
        Change::Strict(on) => account.set_strict(on),
    }
}

#[test]
fn account_changes_match_the_model_over_random_histories() {
    let mut rng = Rng(0x5eed_0fac_c00e_0007);
    let mut other = Person::new();
    other.bind();
    let mut seen_ok = [0usize; 8];
    for history in 0..24 {
        let mut p = Person::new();
        let id = p.log.id().clone();
        let mut bound: Option<Address> = None;
        let mut account = Account::local(id.clone());
        let mut model = Model {
            kind: AccountKind::Local,
            email: None,
            wallet: None,
            managed: false,
            strict: false,
        };
        model.check(&account, &id);
        for step in 0..30 {
            // Now and then the log binds a new wallet, or drops the one it binds.
            match rng.below(6) {
                0 => bound = Some(p.bind()),
                1 => {
                    p.unbind();
                    bound = None;
                }
                _ => {}
            }
            let e = email(&format!("p{history}.{step}@Example.com"));
            let op = match rng.below(8) {
                0 => Change::SignIn(e),
                1 => Change::Connect,
                2 => Change::Link,
                3 => Change::Unlink,
                4 => Change::AddEmail(e),
                5 => Change::NewEmail(e),
                6 => Change::RemoveEmail,
                _ => Change::Strict(rng.coin()),
            };
            // Another identity's log proves nothing, whatever it binds.
            let foreign = run(&account, &op, other.log.state());
            if let Err(err) = &foreign {
                if matches!(op, Change::Connect | Change::Link | Change::Unlink) {
                    let refused = model.apply(op.clone(), bound).err();
                    let early = matches!(
                        refused,
                        Some(AccountError::NotLocal)
                            | Some(AccountError::NotSignedIn)
                            | Some(AccountError::WrongKind(_))
                            | Some(AccountError::WalletIsAccount)
                    );
                    if early {
                        assert_eq!(Some(err.clone()), refused, "{op:?}");
                    } else {
                        assert_eq!(*err, AccountError::OtherIdentity, "{op:?}");
                    }
                }
            } else {
                assert!(
                    !matches!(op, Change::Connect | Change::Link | Change::Unlink),
                    "{op:?}"
                );
            }

            let want = model.apply(op.clone(), bound);
            let got = run(&account, &op, p.log.state());
            match (got, want) {
                (Ok(a), Ok(m)) => {
                    seen_ok[slot(&op)] += 1;
                    (account, model) = (a, m);
                }
                (Err(g), Err(w)) => assert_eq!(g, w, "{op:?} on {model:?}"),
                (got, want) => panic!("{op:?} on {model:?}: got {got:?}, want {want:?}"),
            }
            model.check(&account, &id);
        }
    }
    assert!(
        seen_ok.iter().all(|&n| n > 0),
        "every change went through: {seen_ok:?}"
    );
}

fn slot(op: &Change) -> usize {
    match op {
        Change::SignIn(_) => 0,
        Change::Connect => 1,
        Change::Link => 2,
        Change::Unlink => 3,
        Change::AddEmail(_) => 4,
        Change::NewEmail(_) => 5,
        Change::RemoveEmail => 6,
        Change::Strict(_) => 7,
    }
}

#[test]
fn a_wallet_the_log_no_longer_binds_can_be_unlinked() {
    let mut p = Person::new();
    let first = p.bind();
    let account = Account::local(p.log.id().clone())
        .sign_in_with_email(email("a@example.com"))
        .and_then(|a| a.link_wallet(p.log.state()))
        .expect("linked");
    assert_eq!(account.methods().wallet, Some(first));
    // The log binds another wallet in its place, in one entry.
    let second = p.bind();
    assert_ne!(first, second);
    let unlinked = account.unlink_wallet(p.log.state()).expect("unlink");
    assert_eq!(unlinked.methods().wallet, None);
    // Linking again takes the wallet the log binds now.
    let relinked = unlinked.link_wallet(p.log.state()).expect("relink");
    assert_eq!(relinked.methods().wallet, Some(second));
    assert_eq!(
        relinked.unlink_wallet(p.log.state()),
        Err(AccountError::StillBound)
    );
}

// ---------------------------------------------------------------------------
// "Only this device"

const STEPS: [Step; 7] = [
    Step::ChainCheck,
    Step::SignIn,
    Step::SignOut,
    Step::LinkWallet,
    Step::ChangeEmail,
    Step::SetStrict,
    Step::Close,
];

/// True for a step a person asks for. This match stops compiling when a
/// step is added, so the list above is checked to be whole.
fn asked_for(step: Step) -> bool {
    match step {
        Step::ChainCheck => false,
        Step::SignIn
        | Step::SignOut
        | Step::LinkWallet
        | Step::ChangeEmail
        | Step::SetStrict
        | Step::Close => true,
    }
}

#[test]
fn only_this_device_holds_every_step_and_pauses_only_the_background_check() {
    for on in [false, true] {
        let reach = Reach {
            only_this_device: on,
        };
        assert_eq!(reach.chain(), !on);
        assert_eq!(reach.email_login(), !on);
        for step in STEPS {
            let gate = reach.gate(step);
            let want = match (on, asked_for(step)) {
                (false, _) => Gate::Go,
                (true, false) => Gate::Paused,
                (true, true) => Gate::TurnOffFirst,
            };
            assert_eq!(gate, want, "{step:?}, switch {on}");
            let allowed = reach.allow(step);
            assert_eq!(allowed.is_ok(), gate == Gate::Go);
            if on {
                assert_eq!(allowed, Err(AccountError::OnlyThisDevice));
            }
        }
    }
}

#[test]
fn the_status_line_under_the_switch_for_every_answer() {
    let mut p = Person::new();
    p.bind();
    let local = Account::local(p.log.id().clone());
    let accounts = [
        local
            .sign_in_with_email(email("a@example.com"))
            .expect("in"),
        local.connect_wallet(p.log.state()).expect("wallet"),
    ];
    let answers = [
        None,
        Some(AnchorStatus::NotAnchored),
        Some(AnchorStatus::Anchored),
        Some(AnchorStatus::Pending { anchored: 0 }),
        Some(AnchorStatus::Behind { anchored: 9 }),
        Some(AnchorStatus::Fork { at: 1 }),
    ];
    for network in [Network::NotLive, Network::Live] {
        for anchor in answers {
            for on in [false, true] {
                let reach = Reach {
                    only_this_device: on,
                };
                assert_eq!(local.chain_status_with(network, anchor, reach), None);
                for account in &accounts {
                    let line = account.chain_status_with(network, anchor, reach);
                    let plain = account.chain_status(network, anchor);
                    let want = match (network, on) {
                        (Network::NotLive, _) => Some(ChainStatus::NotOnChainYet),
                        (Network::Live, false) => plain,
                        (Network::Live, true) => Some(ChainStatus::CheckingPaused),
                    };
                    assert_eq!(line, want, "{network:?} {anchor:?} switch {on}");
                    assert_eq!(line, Some(ChainStatus::with_reach(network, anchor, reach)));
                }
            }
        }
    }
}
