// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! New computers, the email login's managed key, who outranks whom, and
//! "Only this device".

use iam_account::managed::{
    admission_next, admit_entry, commit_managed_entry, has_managed, managed, remove_managed_entry,
    Handover, Joining,
};
use iam_account::{
    devices, new_computers, sign_out_entry, Account, AccountError, AccountKind, Admission,
    AnchorStatus, ChainStatus, Email, Gate, JoinRule, JoinWay, KeyHolder, Network, Reach, Step,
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

/// The joining computer's device key and first rotation key.
fn joining(a: &Email1, name: &str) -> (StoredKey, StoredKey, Joining) {
    let d = key(&a.store, &format!("{name}-device"));
    let r = key(&a.store, &format!("{name}-rotation"));
    let j = Joining {
        key: d.public_key(),
        rotation: fp(&r),
    };
    (d, r, j)
}

#[test]
fn the_managed_key_adds_a_computer_once_and_commits_the_next() {
    let mut a = email_account();
    let before = devices(&a.log);
    let (d2, r2, j2) = joining(&a, "d2");
    let m2 = key(&a.store, "m2");
    let rec = Commitment::recovery(&a.kit.public_key());
    let next = vec![dev(&a.rot), managed(fp(&m2)), dev(&r2), rec];
    assert_eq!(
        sorted(admission_next(a.log.state(), keys(&a.m1, &m2), fp(&r2))),
        sorted(next.clone())
    );
    let d2_key = d2.public_key();
    let state =
        admit_entry(&mut a.log, j2, keys(&a.m1, &m2), next, 120, &a.m1, &[]).expect("admit");
    assert!(state.keys.contains_key(&d2_key));
    assert!(has_managed(state, &fp(&m2)));
    assert!(!has_managed(state, &fp(&a.m1)));
    assert!(
        state.next.contains(&dev(&a.rot)),
        "the first computer keeps its key"
    );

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
    let (_, r3, j3) = joining(&a, "d3");
    let m3 = key(&a.store, "m3");
    let next = admission_next(a.log.state(), keys(&a.m1, &m3), fp(&r3));
    assert_eq!(
        admit_entry(&mut a.log, j3, keys(&a.m1, &m3), next, 130, &a.m1, &[]),
        Err(AccountError::NotManaged)
    );

    // The computer let in has a rotation key of its own, so it can sign
    // itself out later, leaving everyone else's commitments as they were.
    let mut after = a.log.state().next.clone();
    after.retain(|c| *c != dev(&r2));
    let state = sign_out_entry(&mut a.log, &d2_key, after, 140, &r2, &[]).expect("out");
    assert!(!state.keys.contains_key(&d2_key));
    assert!(has_managed(state, &fp(&m2)));
}

fn sorted(mut v: Vec<Commitment>) -> Vec<Commitment> {
    v.sort();
    v
}

#[test]
fn the_managed_key_does_only_what_admission_needs() {
    let mut a = email_account();
    let rec = Commitment::recovery(&a.kit.public_key());
    let (_, r2, j2) = joining(&a, "d2");
    let (m2, other) = (key(&a.store, "m2"), key(&a.store, "o"));
    let seq = a.log.state().seq;
    let k = keys(&a.m1, &m2);
    let mut try_next = |next: Vec<Commitment>| {
        admit_entry(&mut a.log, j2.clone(), k, next, 120, &a.m1, &[]).map(|_| ())
    };

    // It may not drop the recovery commitment.
    let r = try_next(vec![dev(&a.rot), managed(fp(&m2)), dev(&r2)]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // Nor add a recovery key of its own.
    let extra = Commitment::recovery(&other.public_key());
    let r = try_next(vec![dev(&a.rot), managed(fp(&m2)), dev(&r2), rec, extra]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // Nor drop another computer's commitment.
    let r = try_next(vec![managed(fp(&m2)), dev(&r2), rec]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // Nor add a device commitment of its own.
    let r = try_next(vec![
        dev(&a.rot),
        managed(fp(&m2)),
        dev(&r2),
        dev(&other),
        rec,
    ]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // Nor swap another computer's commitment for one of its own.
    let r = try_next(vec![dev(&other), managed(fp(&m2)), dev(&r2), rec]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // It must commit the new computer's rotation key.
    let r = try_next(vec![dev(&a.rot), managed(fp(&m2)), rec]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // It must commit the next managed key, as a device key only.
    let r = try_next(vec![dev(&a.rot), dev(&r2), rec]);
    assert_eq!(r, Err(AccountError::BadEntry));
    let as_recovery = Commitment::recovery(&m2.public_key());
    let r = try_next(vec![dev(&a.rot), as_recovery, dev(&r2), rec]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // It may not commit itself again.
    let r = try_next(vec![
        dev(&a.rot),
        managed(fp(&m2)),
        managed(fp(&a.m1)),
        dev(&r2),
        rec,
    ]);
    assert_eq!(r, Err(AccountError::BadEntry));

    // The next managed key and the new computer's key must be two new keys.
    let same = Joining {
        key: j2.key.clone(),
        rotation: fp(&m2),
    };
    let next = admission_next(a.log.state(), k, fp(&m2));
    let r = admit_entry(&mut a.log, same, k, next, 120, &a.m1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    let reused = keys(&a.m1, &a.rot);
    let next = admission_next(a.log.state(), reused, fp(&r2));
    let r = admit_entry(&mut a.log, j2.clone(), reused, next, 120, &a.m1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // A computer's rotation key is not the managed key.
    let next = admission_next(a.log.state(), k, fp(&r2));
    let r = admit_entry(&mut a.log, j2.clone(), k, next, 120, &a.rot, &[]);
    assert_eq!(r, Err(AccountError::NotManaged));
    // A key already in the account is not a new computer.
    let current = a.log.state().keys.keys().next().cloned().expect("key");
    let again = Joining {
        key: current,
        rotation: fp(&r2),
    };
    let next = admission_next(a.log.state(), k, fp(&r2));
    let r = admit_entry(&mut a.log, again, k, next, 120, &a.m1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    assert_eq!(a.log.state().seq, seq, "nothing was appended");

    // The same entry with every commitment kept, in another order, is fine.
    let next = vec![rec, dev(&r2), managed(fp(&m2)), dev(&a.rot)];
    admit_entry(&mut a.log, j2, k, next, 120, &a.m1, &[]).expect("admit");
}

#[test]
fn committing_the_managed_key_needs_exactly_one_device_commitment() {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, m1) = (key(&store, "d1"), key(&store, "r1"), key(&store, "m1"));
    let (d2, r2, other) = (key(&store, "d2"), key(&store, "r2"), key(&store, "o"));
    let mut log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d1.public_key()), Op::add(d2.public_key())],
        vec![dev(&r1), dev(&r2)],
        1,
        &d1,
    )
    .expect("new");
    let r1b = key(&store, "r1b");
    let missing = vec![dev(&r1b), dev(&r2)];
    let r = commit_managed_entry(&mut log, fp(&m1), missing, 2, &r1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    let twice = vec![
        dev(&r1b),
        dev(&r2),
        managed(fp(&m1)),
        Commitment::recovery(&m1.public_key()),
    ];
    let r = commit_managed_entry(&mut log, fp(&m1), twice, 2, &r1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // Another computer's rotation key, passed by mistake, is refused.
    let mistaken = vec![dev(&r1b), dev(&r2)];
    let r = commit_managed_entry(&mut log, fp(&r2), mistaken, 2, &r1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // The entry may not drop the other computer's commitment.
    let dropped = vec![dev(&r1b), managed(fp(&m1))];
    let r = commit_managed_entry(&mut log, fp(&m1), dropped, 2, &r1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    // Nor add more than this computer's next rotation key.
    let more = vec![dev(&r1b), dev(&r2), dev(&other), managed(fp(&m1))];
    let r = commit_managed_entry(&mut log, fp(&m1), more, 2, &r1, &[]);
    assert_eq!(r, Err(AccountError::BadEntry));
    assert_eq!(log.state().seq, 0);
    let next = vec![dev(&r2), managed(fp(&m1)), dev(&r1b)];
    let state = commit_managed_entry(&mut log, fp(&m1), next, 2, &r1, &[]).expect("commit");
    assert!(has_managed(state, &fp(&m1)));
}

#[test]
fn only_the_recovery_kit_removes_the_managed_key() {
    let mut a = email_account();
    let rec = Commitment::recovery(&a.kit.public_key());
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
    let rec2 = Commitment::recovery(&kit2.public_key());
    let keeps = vec![dev(&a.rot), managed(fp(&a.m1)), rec2];
    assert_eq!(
        remove_managed_entry(&mut a.log, fp(&a.m1), keeps, 120, &a.kit, &[]),
        Err(AccountError::BadEntry)
    );
    // It removes the managed key and nothing else of the computers'.
    let r3 = key(&a.store, "r3");
    let drops = vec![rec2];
    assert_eq!(
        remove_managed_entry(&mut a.log, fp(&a.m1), drops, 120, &a.kit, &[]),
        Err(AccountError::BadEntry)
    );
    let adds = vec![dev(&a.rot), dev(&r3), rec2];
    assert_eq!(
        remove_managed_entry(&mut a.log, fp(&a.m1), adds, 120, &a.kit, &[]),
        Err(AccountError::BadEntry)
    );
    let next = vec![dev(&a.rot), rec2];
    let state = remove_managed_entry(&mut a.log, fp(&a.m1), next, 120, &a.kit, &[]).expect("out");
    assert!(!has_managed(state, &fp(&a.m1)));
    assert!(state.next.contains(&dev(&a.rot)));
    // The removed key can no longer let anyone in.
    let (_, r9, j9) = joining(&a, "d9");
    let m9 = key(&a.store, "m9");
    let next = vec![dev(&a.rot), managed(fp(&m9)), dev(&r9), rec2];
    assert_eq!(
        admit_entry(&mut a.log, j9, keys(&a.m1, &m9), next, 130, &a.m1, &[]),
        Err(AccountError::NotManaged)
    );
}

#[test]
fn a_computer_key_passed_as_the_managed_key_changes_only_that_commitment() {
    // The log cannot tell the two apart, so the kit's entry goes through,
    // but it takes out that one commitment and nothing else: the computer
    // stays in the account and the email login's key stays committed.
    let mut a = email_account();
    let rec = Commitment::recovery(&a.kit.public_key());
    let device_keys = a.log.state().keys.clone();
    let kit2 = key(&a.store, "kit2");
    let rec2 = Commitment::recovery(&kit2.public_key());
    let also_managed = vec![rec2];
    assert_eq!(
        remove_managed_entry(&mut a.log, fp(&a.rot), also_managed, 120, &a.kit, &[]),
        Err(AccountError::BadEntry)
    );
    let next = vec![managed(fp(&a.m1)), rec2];
    let state = remove_managed_entry(&mut a.log, fp(&a.rot), next, 120, &a.kit, &[]).expect("kit");
    assert_eq!(state.keys, device_keys, "no computer left the account");
    assert!(has_managed(state, &fp(&a.m1)));
    assert!(!state.next.contains(&rec));
    // A recovery key is never taken for the managed key.
    assert_eq!(
        remove_managed_entry(&mut a.log, fp(&kit2), vec![], 130, &kit2, &[]),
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
fn signing_out_waits_for_the_switch_though_the_entry_needs_no_network() {
    // Signing out also tells the email login and the other computers, so
    // the person is asked to turn "Only this device" off first.
    let on = Reach {
        only_this_device: true,
    };
    assert_eq!(on.gate(Step::SignOut), Gate::TurnOffFirst);
    assert_eq!(on.allow(Step::SignOut), Err(AccountError::OnlyThisDevice));
    // Once it is off, the entry is written here with no network at all.
    let off = Reach::default();
    assert_eq!(off.allow(Step::SignOut), Ok(()));
    let mut a = email_account();
    let own = a.log.state().keys.keys().next().cloned().expect("key");
    let rec = Commitment::recovery(&a.kit.public_key());
    let next = vec![managed(fp(&a.m1)), rec];
    let state = sign_out_entry(&mut a.log, &own, next, 120, &a.rot, &[]).expect("out");
    assert!(state.keys.is_empty());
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

#[test]
fn signing_out_leaves_every_other_commitment_as_it_was() {
    let mut a = email_account();
    let own = a.log.state().keys.keys().next().cloned().expect("key");
    let rec = Commitment::recovery(&a.kit.public_key());
    let before = a.log.state().clone();
    // Dropping the email login's key, or the recovery kit's, is more than
    // signing out.
    for next in [vec![rec], vec![managed(fp(&a.m1))], Vec::new()] {
        assert_eq!(
            sign_out_entry(&mut a.log, &own, next, 120, &a.rot, &[]),
            Err(AccountError::BadEntry)
        );
    }
    // So is committing a new key on the way out.
    let extra = key(&a.store, "extra");
    let next = vec![managed(fp(&a.m1)), rec, dev(&extra)];
    assert_eq!(
        sign_out_entry(&mut a.log, &own, next, 120, &a.rot, &[]),
        Err(AccountError::BadEntry)
    );
    // The recovery kit is not this computer's rotation key.
    let next = vec![managed(fp(&a.m1)), dev(&a.rot)];
    assert_eq!(
        sign_out_entry(&mut a.log, &own, next, 120, &a.kit, &[]),
        Err(AccountError::BadEntry)
    );
    assert_eq!(a.log.state(), &before);
}

#[test]
fn signing_out_keeps_the_other_computers_commitments() {
    let mut a = email_account();
    let (_, r2, j2) = joining(&a, "d2");
    let m2 = key(&a.store, "m2");
    let next = admission_next(a.log.state(), keys(&a.m1, &m2), fp(&r2));
    admit_entry(&mut a.log, j2, keys(&a.m1, &m2), next, 120, &a.m1, &[]).expect("in");
    let first = devices(&a.log)[0].key.clone();
    // The first computer signs out and tries to take the second one's
    // rotation key with it: refused.
    let rec = Commitment::recovery(&a.kit.public_key());
    let drops = vec![managed(fp(&m2)), rec];
    assert_eq!(
        sign_out_entry(&mut a.log, &first, drops, 130, &a.rot, &[]),
        Err(AccountError::BadEntry)
    );
    let mut next = a.log.state().next.clone();
    next.retain(|c| *c != dev(&a.rot));
    let state = sign_out_entry(&mut a.log, &first, next, 130, &a.rot, &[]).expect("out");
    assert!(state.next.contains(&dev(&r2)));
    assert!(has_managed(state, &fp(&m2)));
}

#[test]
fn a_fork_found_stays_shown_while_checking_is_paused() {
    let account = signed_in(false);
    let on = Reach {
        only_this_device: true,
    };
    let fork = Some(AnchorStatus::Fork { at: 2 });
    let status = account.chain_status_with(Network::Live, fork, on);
    assert_eq!(status, Some(ChainStatus::ForkFound));
    assert!(status.is_some_and(ChainStatus::is_alarming));
    assert_eq!(
        account.chain_status_with(Network::Live, None, on),
        Some(ChainStatus::CheckingPaused)
    );
}

#[test]
fn managing_the_account_oneself_ends_the_email_way_in() {
    let mut a = email_account();
    let account = Account::local(a.log.id().clone())
        .sign_in_with_email(email("ana@example.com"))
        .expect("in")
        .set_strict(true)
        .expect("strict");

    // Refused while the log still commits the managed key.
    assert_eq!(
        account.leave_managed(a.log.state(), &fp(&a.m1)),
        Err(AccountError::StillManaged)
    );
    let kit2 = key(&a.store, "kit2");
    let next = vec![dev(&a.rot), Commitment::recovery(&kit2.public_key())];
    remove_managed_entry(&mut a.log, fp(&a.m1), next, 120, &a.kit, &[]).expect("out");

    let other = signed_in(false);
    assert_eq!(
        other.leave_managed(a.log.state(), &fp(&a.m1)),
        Err(AccountError::OtherIdentity)
    );
    let mine = account
        .leave_managed(a.log.state(), &fp(&a.m1))
        .expect("leave");
    assert_eq!(mine.kind(), AccountKind::Email);
    assert_eq!(mine.id(), account.id());
    assert!(!mine.methods().managed_key);
    assert_eq!(mine.methods().email, None);
    assert!(!mine.strict());

    // The email code no longer lets a computer in; the kit and an approval
    // still do.
    assert_eq!(mine.join_rule(), Ok(JoinRule::KitOrApproval));
    assert_eq!(
        mine.admit(JoinWay::EmailCode),
        Err(AccountError::NeedsKitOrApproval)
    );
    assert!(mine.admit(JoinWay::RecoveryKit).is_ok());
    assert!(mine.admit(JoinWay::Approval).is_ok());
    // Email cannot bring it back, so the last computer saves the kit first.
    assert_eq!(
        mine.sign_out_guard(1, false),
        Ok(iam_account::SignOutGuard::SaveKitFirst)
    );
    assert_eq!(
        mine.sign_out_guard(1, true),
        Ok(iam_account::SignOutGuard::Proceed)
    );
    // Nothing is left to leave, and no strict sign-in to set.
    assert_eq!(
        mine.leave_managed(a.log.state(), &fp(&a.m1)),
        Err(AccountError::NotManaged)
    );
    assert_eq!(mine.set_strict(true), Err(AccountError::NotManaged));
    assert_eq!(
        Account::local(a.log.id().clone()).leave_managed(a.log.state(), &fp(&a.m1)),
        Err(AccountError::NotSignedIn)
    );
}
