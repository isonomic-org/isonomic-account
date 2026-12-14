// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! New computers, the email login's managed key, who outranks whom, and
//! "Only this device".

use iam_account::managed::{
    admit_entry, commit_managed_entry, has_managed, managed, remove_managed_entry, Handover,
};
use iam_account::{
    devices, new_computers, Account, AccountError, AccountKind, Admission, AnchorStatus,
    ChainStatus, Email, Gate, JoinRule, JoinWay, KeyHolder, Network, Reach, Step,
    NEW_COMPUTER_NOTICE,
};
use id_core::log::{Commitment, Kind, Log, LogError, Op, Role};
use id_core::{KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn keys(now: &StoredKey, then: &StoredKey) -> Handover {
    Handover {
        now: fp(now),
        then: fp(then),
    }
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

fn fp(k: &StoredKey) -> id_core::Digest {
    k.public_key().fingerprint()
}

/// One computer that signed in with email: the genesis entry, then the
/// entry that commits the email login's first managed key `m1`.
struct Email1 {
    store: Arc<dyn KeyStore>,
    log: Log,
    rot: StoredKey,
    kit: StoredKey,
    m1: StoredKey,
}

fn email_account() -> Email1 {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = Op::add(d1.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], vec![dev(&r1), rec], 100, &d1).expect("new");
    let (r2, m1) = (key(&store, "r2"), key(&store, "m1"));
    let next = vec![dev(&r2), managed(fp(&m1)), rec];
    let state = commit_managed_entry(&mut log, fp(&m1), next, 110, &r1, &[]).expect("commit");
    assert!(has_managed(state, &fp(&m1)));
    assert_eq!(state.keys.len(), 1, "no key added or removed");
    Email1 {
        store,
        log,
        rot: r2,
        kit,
        m1,
    }
}

fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

fn signed_in(strict: bool) -> Account {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d, r) = (key(&store, "d"), key(&store, "r"));
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d.public_key())],
        vec![dev(&r)],
        1,
        &d,
    )
    .expect("new");
    let a = Account::local(log.id().clone());
    let a = a.sign_in_with_email(email("ana@example.com")).expect("in");
    a.set_strict(strict).expect("strict")
}

#[test]
fn the_email_code_alone_signs_a_new_computer_into_an_email_account() {
    let account = signed_in(false);
    assert!(!account.strict(), "strict sign-in is off by default");
    assert_eq!(account.join_rule(), Ok(JoinRule::EmailCodeAlone));
    assert_eq!(
        account.admit(JoinWay::EmailCode),
        Ok(Admission {
            signer: KeyHolder::EmailLogin,
            notify_computers: true,
            send_email: true,
        })
    );
    for way in [JoinWay::RecoveryKit, JoinWay::Approval] {
        let admitted = account.admit(way).expect("kit or approval");
        assert!(admitted.notify_computers);
        assert!(!admitted.send_email);
    }
    assert_eq!(JoinRule::EmailCodeAlone.refusal(), None);
}

#[test]
fn strict_sign_in_asks_for_the_kit_or_an_approval() {
    let account = signed_in(true);
    assert_eq!(account.join_rule(), Ok(JoinRule::KitOrApproval));
    assert_eq!(
        account.admit(JoinWay::EmailCode),
        Err(AccountError::NeedsKitOrApproval)
    );
    let kit = account.admit(JoinWay::RecoveryKit).expect("kit");
    assert_eq!(kit.signer, KeyHolder::RecoveryKit);
    let approved = account.admit(JoinWay::Approval).expect("approval");
    assert_eq!(approved.signer, KeyHolder::Computer);
    assert_eq!(
        JoinRule::KitOrApproval.refusal(),
        Some("This account asks for more than the email code")
    );
    let off = account.set_strict(false).expect("off");
    assert!(off.admit(JoinWay::EmailCode).is_ok());
}

#[test]
fn a_wallet_account_always_needs_the_kit_or_an_approval() {
    for strict in [false, true] {
        assert_eq!(
            JoinRule::of(AccountKind::Wallet, strict),
            Ok(JoinRule::KitOrApproval)
        );
    }
    assert!(!JoinRule::KitOrApproval.admits(JoinWay::EmailCode));
    assert!(JoinRule::KitOrApproval.admits(JoinWay::RecoveryKit));
    assert!(JoinRule::KitOrApproval.admits(JoinWay::Approval));
    assert_eq!(
        JoinRule::of(AccountKind::Local, false),
        Err(AccountError::NotSignedIn)
    );
}

#[test]
fn the_recovery_kit_outranks_the_email_login_and_the_computers() {
    use KeyHolder::*;
    assert_eq!(EmailLogin.role(), Role::Device, "a device key, no more");
    assert_eq!(Computer.role(), Role::Device);
    assert_eq!(RecoveryKit.role(), Role::Recovery);
    assert!(RecoveryKit.outranks(EmailLogin));
    assert!(RecoveryKit.outranks(Computer));
    assert!(!EmailLogin.outranks(RecoveryKit));
    assert!(!EmailLogin.outranks(Computer));
    assert!(!Computer.outranks(EmailLogin));
    assert!(RecoveryKit.can_replace_recovery());
    assert!(!EmailLogin.can_replace_recovery());
}

#[test]
fn the_managed_key_adds_a_computer_once_and_commits_the_next() {
    let mut a = email_account();
    let before = devices(&a.log);
    let (d2, m2) = (key(&a.store, "d2"), key(&a.store, "m2"));
    let rec = Commitment::recovery(&a.kit.public_key());
    let next = vec![dev(&a.rot), managed(fp(&m2)), rec];
    let d2_key = d2.public_key();
    let state = admit_entry(
        &mut a.log,
        d2_key.clone(),
        keys(&a.m1, &m2),
        next.clone(),
        120,
        &a.m1,
        &[],
    )
    .expect("admit");
    assert!(state.keys.contains_key(&d2_key));
    assert!(has_managed(state, &fp(&m2)));
    assert!(!has_managed(state, &fp(&a.m1)));

    let fresh = new_computers(&before, &devices(&a.log));
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].key, d2_key);
    assert_eq!(fresh[0].added_at, 120);
    assert!(new_computers(&devices(&a.log), &devices(&a.log)).is_empty());
    assert_eq!(
        NEW_COMPUTER_NOTICE,
        "A new computer signed in to your account"
    );

    // A used managed key signs nothing more.
    let d3 = key(&a.store, "d3");
    let m3 = key(&a.store, "m3");
    let next = vec![dev(&a.rot), managed(fp(&m3)), rec];
    assert_eq!(
        admit_entry(
            &mut a.log,
            d3.public_key(),
            keys(&a.m1, &m3),
            next,
            130,
            &a.m1,
            &[]
        ),
        Err(AccountError::NotManaged)
    );
}

#[test]
fn the_managed_key_does_only_what_admission_needs() {
    let mut a = email_account();
    let rec = Commitment::recovery(&a.kit.public_key());
    let (d2, m2, other) = (key(&a.store, "d2"), key(&a.store, "m2"), key(&a.store, "o"));
    let seq = a.log.state().seq;

    // It may not drop the recovery commitment.
    let next = vec![dev(&a.rot), managed(fp(&m2))];
    let r = admit_entry(
        &mut a.log,
        d2.public_key(),
        keys(&a.m1, &m2),
        next,
        120,
        &a.m1,
        &[],
    );
    assert_eq!(r, Err(AccountError::BadEntry));
    // Nor add a recovery key of its own.
    let next = vec![
        dev(&a.rot),
        managed(fp(&m2)),
        rec,
        Commitment::recovery(&other.public_key()),
    ];
    let r = admit_entry(
        &mut a.log,
        d2.public_key(),
        keys(&a.m1, &m2),
        next,
        120,
        &a.m1,
        &[],
    );
    assert_eq!(r, Err(AccountError::BadEntry));
    // It must commit the next managed key, as a device key only.
    let next = vec![dev(&a.rot), rec];
    let r = admit_entry(
        &mut a.log,
        d2.public_key(),
        keys(&a.m1, &m2),
        next,
        120,
        &a.m1,
        &[],
    );
    assert_eq!(r, Err(AccountError::BadEntry));
    let next = vec![dev(&a.rot), Commitment::recovery(&m2.public_key()), rec];
    let r = admit_entry(
        &mut a.log,
        d2.public_key(),
        keys(&a.m1, &m2),
        next,
        120,
        &a.m1,
        &[],
    );
    assert_eq!(r, Err(AccountError::BadEntry));
    // It may not commit itself again.
    let next = vec![dev(&a.rot), managed(fp(&m2)), managed(fp(&a.m1)), rec];
    let r = admit_entry(
        &mut a.log,
        d2.public_key(),
        keys(&a.m1, &m2),
        next,
        120,
        &a.m1,
        &[],
    );
    assert_eq!(r, Err(AccountError::BadEntry));
    // A computer's rotation key is not the managed key.
    let next = vec![managed(fp(&m2)), rec];
    let r = admit_entry(
        &mut a.log,
        d2.public_key(),
        keys(&a.m1, &m2),
        next,
        120,
        &a.rot,
        &[],
    );
    assert_eq!(r, Err(AccountError::NotManaged));
    // A key already in the account is not a new computer.
    let current = a.log.state().keys.keys().next().cloned().expect("key");
    let next = vec![dev(&a.rot), managed(fp(&m2)), rec];
    let r = admit_entry(&mut a.log, current, keys(&a.m1, &m2), next, 120, &a.m1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    assert_eq!(a.log.state().seq, seq, "nothing was appended");
}

#[test]
fn committing_the_managed_key_needs_exactly_one_device_commitment() {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, m1) = (key(&store, "d1"), key(&store, "r1"), key(&store, "m1"));
    let mut log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d1.public_key())],
        vec![dev(&r1)],
        1,
        &d1,
    )
    .expect("new");
    let r2 = key(&store, "r2");
    let missing = vec![dev(&r2)];
    let r = commit_managed_entry(&mut log, fp(&m1), missing, 2, &r1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    let twice = vec![
        dev(&r2),
        managed(fp(&m1)),
        Commitment::recovery(&m1.public_key()),
    ];
    let r = commit_managed_entry(&mut log, fp(&m1), twice, 2, &r1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    assert_eq!(log.state().seq, 0);
}

#[test]
fn only_the_recovery_kit_removes_the_managed_key() {
    let mut a = email_account();
    let rec = Commitment::recovery(&a.kit.public_key());
    let r3 = key(&a.store, "r3");
    let next = vec![dev(&a.rot), rec];
    assert_eq!(
        remove_managed_entry(&mut a.log, fp(&a.m1), next.clone(), 120, &a.rot, &[]),
        Err(AccountError::NotRecovery)
    );
    assert_eq!(
        remove_managed_entry(&mut a.log, fp(&a.m1), next.clone(), 120, &a.m1, &[]),
        Err(AccountError::NotRecovery)
    );
    let kit2 = key(&a.store, "kit2");
    let keeps = vec![
        dev(&a.rot),
        managed(fp(&a.m1)),
        Commitment::recovery(&kit2.public_key()),
    ];
    assert_eq!(
        remove_managed_entry(&mut a.log, fp(&a.m1), keeps, 120, &a.kit, &[]),
        Err(AccountError::BadEntry)
    );
    let next = vec![
        dev(&a.rot),
        dev(&r3),
        Commitment::recovery(&kit2.public_key()),
    ];
    let state = remove_managed_entry(&mut a.log, fp(&a.m1), next, 120, &a.kit, &[]).expect("out");
    assert!(!has_managed(state, &fp(&a.m1)));
    // The removed key can no longer let anyone in.
    let (d9, m9) = (key(&a.store, "d9"), key(&a.store, "m9"));
    let next = vec![
        dev(&r3),
        managed(fp(&m9)),
        Commitment::recovery(&kit2.public_key()),
    ];
    assert_eq!(
        admit_entry(
            &mut a.log,
            d9.public_key(),
            keys(&a.m1, &m9),
            next,
            130,
            &a.m1,
            &[]
        ),
        Err(AccountError::NotManaged)
    );
}

#[test]
fn the_log_itself_keeps_the_managed_key_from_the_recovery_commitments() {
    // Even if the managed key signed an entry outside this crate, the log
    // refuses one that changes the recovery commitments.
    let mut a = email_account();
    let m2 = key(&a.store, "m2");
    let r = a
        .log
        .append(Vec::new(), vec![managed(fp(&m2))], 120, &a.m1, &[]);
    assert!(matches!(r, Err(LogError::RecoveryChanged(_))));
}

#[test]
fn only_this_device_pauses_chain_checks_and_the_email_login() {
    let on = Reach {
        only_this_device: true,
    };
    let off = Reach::default();
    assert!(!off.only_this_device, "off by default");
    assert!(off.chain() && off.email_login());
    assert!(!on.chain() && !on.email_login());
    assert_eq!(on.gate(Step::ChainCheck), Gate::Paused);
    for step in [
        Step::SignIn,
        Step::SignOut,
        Step::LinkWallet,
        Step::ChangeEmail,
        Step::SetStrict,
        Step::Close,
    ] {
        assert_eq!(on.gate(step), Gate::TurnOffFirst);
        assert_eq!(on.allow(step), Err(AccountError::OnlyThisDevice));
        assert_eq!(off.gate(step), Gate::Go);
        assert_eq!(off.allow(step), Ok(()));
    }
}

#[test]
fn the_chain_line_reads_checking_paused_once_the_network_is_live() {
    let account = signed_in(false);
    let on = Reach {
        only_this_device: true,
    };
    let anchored = Some(AnchorStatus::Anchored);
    assert_eq!(
        account.chain_status_with(Network::NotLive, anchored, on),
        Some(ChainStatus::NotOnChainYet)
    );
    let paused = account.chain_status_with(Network::Live, anchored, on);
    assert_eq!(paused, Some(ChainStatus::CheckingPaused));
    assert_eq!(ChainStatus::CheckingPaused.label(), "Checking paused");
    assert!(!ChainStatus::CheckingPaused.is_alarming());
    assert_eq!(
        account.chain_status_with(Network::Live, anchored, Reach::default()),
        Some(ChainStatus::OnChain)
    );
    let local = Account::local(account.id().clone());
    assert_eq!(local.chain_status_with(Network::Live, anchored, on), None);
}
