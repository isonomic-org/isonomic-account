// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The everyday ways to use an account: typing an email address in any of
//! the usual forms, showing kinds and chain lines as words, reading why a
//! change was refused, the "Only this device" switch, strict sign-in, email
//! sign-in checked against the key log, letting a computer in with the
//! email login's key and signing a computer out.

use iam_account::managed::{
    admission_next, admit_computer, commit_managed_entry, commitment, has_managed, Handover,
    Joining,
};
use iam_account::{
    devices, sign_out_entry, sign_out_next, Account, AccountError, AccountKind, ChainStatus, Email,
    Gate, Reach, Step,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, LogError, Op, Role};
use id_core::{Digest, KeyAlg, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::error::Error;
use std::sync::Arc;

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

fn sorted(mut v: Vec<Commitment>) -> Vec<Commitment> {
    v.sort();
    v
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
    let next = vec![dev(&r2), commitment(fp(&m1)), rec];
    commit_managed_entry(&mut log, fp(&m1), next, 110, &r1, &[]).expect("commit");
    Email1 {
        store,
        log,
        rot: r2,
        kit,
        m1,
    }
}

/// A person with one computer, then a second one added, then the first
/// replacing its key: three entries.
struct World {
    log: Log,
    d1b: StoredKey,
    d2: StoredKey,
    r1: StoredKey,
    r2: StoredKey,
    kit: StoredKey,
}

fn world() -> World {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let next = vec![dev(&r1), rec];
    let add = |k: &StoredKey| Op::add(k.public_key());
    let mut log = Log::create(Kind::Person, None, vec![add(&d1)], next, 100, &d1).expect("new");

    let (d2, r1b, r2) = (key(&store, "d2"), key(&store, "r1b"), key(&store, "r2"));
    let next = vec![dev(&r1b), dev(&r2), rec];
    log.append(vec![add(&d2)], next, 110, &r1, &[]).expect("d2");

    let (d1b, r1c) = (key(&store, "d1b"), key(&store, "r1c"));
    let next = vec![dev(&r1c), dev(&r2), rec];
    let ops = vec![Op::RemoveKey(d1.public_key()), add(&d1b)];
    log.append(ops, next, 120, &r1b, &[]).expect("replace");
    World {
        log,
        d1b,
        d2,
        r1: r1c,
        r2,
        kit,
    }
}

/// A local identity whose key log has just one computer and no managed key.
fn local_log() -> (Log, StoredKey) {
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
    (log, r)
}

#[test]
fn an_email_address_parses_the_same_way_from_every_form_of_text() {
    for text in ["a@B.example", "  Ana@Mail.Example.org ", "x+y@example.com"] {
        let parsed = Email::parse(text);
        assert!(parsed.is_ok(), "{text:?}");
        assert_eq!(text.parse::<Email>(), parsed, "{text:?}");
        assert_eq!(Email::try_from(text), parsed, "{text:?}");
        assert_eq!(Email::try_from(text.to_string()), parsed, "{text:?}");
    }
    assert_eq!(email("a@B.example").as_str(), "a@b.example");
    for bad in ["", "ana", "ana@", "ana@example", "ana b@example.com"] {
        assert_eq!(Email::parse(bad), Err(AccountError::BadEmail), "{bad:?}");
        assert_eq!(bad.parse::<Email>(), Err(AccountError::BadEmail), "{bad:?}");
        assert_eq!(Email::try_from(bad), Err(AccountError::BadEmail), "{bad:?}");
        assert_eq!(
            Email::try_from(bad.to_string()),
            Err(AccountError::BadEmail),
            "{bad:?}"
        );
    }
}

#[test]
fn an_email_address_reads_as_the_same_text_however_it_is_borrowed() {
    let e = email("Ana.B+tag@Example.COM");
    let borrowed: &str = e.as_ref();
    assert_eq!(borrowed, e.as_str());
    assert_eq!(borrowed, "Ana.B+tag@example.com");
}

#[test]
fn account_kinds_and_chain_lines_show_their_labels() {
    for kind in [AccountKind::Local, AccountKind::Email, AccountKind::Wallet] {
        assert_eq!(kind.to_string(), kind.label());
    }
    assert_eq!(AccountKind::Email.to_string(), "Email account");
    for status in [
        ChainStatus::NotOnChainYet,
        ChainStatus::Checking,
        ChainStatus::OnChain,
        ChainStatus::ForkFound,
        ChainStatus::CheckingPaused,
    ] {
        assert_eq!(status.to_string(), status.label());
        assert_eq!(format!("{status}"), status.label());
    }
    assert_eq!(ChainStatus::ForkFound.to_string(), "Fork found");
}

#[test]
fn a_refusal_by_the_key_log_carries_its_cause() {
    let refused = LogError::NotCommitted(4);
    let e = AccountError::from(refused.clone());
    assert_eq!(e, AccountError::Log(refused.clone()));
    let source = e.source().expect("the key log's refusal");
    assert_eq!(source.to_string(), refused.to_string());
    assert!(AccountError::NotManaged.source().is_none());
    assert!(AccountError::BadEmail.source().is_none());
}

#[test]
fn a_refusal_by_the_key_log_passes_through_a_step() {
    fn step() -> Result<(), AccountError> {
        Err(LogError::Empty)?;
        Ok(())
    }
    assert_eq!(step(), Err(AccountError::Log(LogError::Empty)));
}

#[test]
fn the_switch_has_a_name_for_each_position() {
    assert_eq!(Reach::EVERYWHERE, Reach::default());
    const { assert!(!Reach::EVERYWHERE.only_this_device) };
    const { assert!(Reach::ONLY_THIS_DEVICE.only_this_device) };
    assert!(Reach::EVERYWHERE.chain() && Reach::EVERYWHERE.email_login());
    assert!(!Reach::ONLY_THIS_DEVICE.chain() && !Reach::ONLY_THIS_DEVICE.email_login());
    assert_eq!(Reach::ONLY_THIS_DEVICE.gate(Step::ChainCheck), Gate::Paused);
    assert_eq!(Reach::EVERYWHERE.gate(Step::ChainCheck), Gate::Go);
    for step in [
        Step::SignIn,
        Step::SignOut,
        Step::LinkWallet,
        Step::ChangeEmail,
        Step::SetStrict,
        Step::Close,
    ] {
        assert_eq!(Reach::EVERYWHERE.gate(step), Gate::Go);
        assert!(Reach::EVERYWHERE.gate(step).is_go());
        assert_eq!(Reach::ONLY_THIS_DEVICE.gate(step), Gate::TurnOffFirst);
        assert!(!Reach::ONLY_THIS_DEVICE.gate(step).is_go());
    }
}

#[test]
fn only_go_lets_a_step_go_ahead() {
    assert!(Gate::Go.is_go());
    assert!(!Gate::Paused.is_go());
    assert!(!Gate::TurnOffFirst.is_go());
}

#[test]
fn a_local_identity_has_no_sign_in_method_and_an_email_account_has_one() {
    let (log, _) = local_log();
    let local = Account::local(log.id().clone());
    assert!(local.methods().is_empty());
    let account = local
        .sign_in_with_email(email("a@example.com"))
        .expect("in");
    assert!(!account.methods().is_empty());
}

#[test]
fn strict_sign_in_turns_on_and_off_leaving_the_account_it_came_from() {
    let (log, _) = local_log();
    let account = Account::local(log.id().clone())
        .sign_in_with_email(email("a@example.com"))
        .expect("in");
    assert!(!account.strict_sign_in(), "off by default");
    let on = account.with_strict_sign_in(true).expect("on");
    assert!(on.strict_sign_in());
    assert!(!account.strict_sign_in(), "the original is as it was");
    let off = on.with_strict_sign_in(false).expect("off");
    assert!(!off.strict_sign_in());
    assert!(on.strict_sign_in(), "the original is as it was");
    assert_eq!(off, account);
}

#[test]
fn strict_sign_in_is_refused_to_a_local_identity_and_a_wallet_account() {
    let (log, _) = local_log();
    let local = Account::local(log.id().clone());
    for on in [false, true] {
        assert_eq!(
            local.with_strict_sign_in(on),
            Err(AccountError::NotSignedIn)
        );
    }
    assert!(!local.strict_sign_in());

    // A wallet account, proved by a key log that binds the wallet.
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d, r1, r2) = (key(&store, "d"), key(&store, "r1"), key(&store, "r2"));
    let mut log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d.public_key())],
        vec![dev(&r1)],
        1,
        &d,
    )
    .expect("new");
    let wallet = EthKey::generate();
    let binding = wallet.bind(log.id());
    let checks: &[&dyn BindingCheck] = &[&EthBinding];
    log.append(vec![Op::Bind(binding)], vec![dev(&r2)], 2, &r1, checks)
        .expect("bind");
    let account = Account::local(log.id().clone())
        .connect_wallet(log.state())
        .expect("connect");
    for on in [false, true] {
        assert_eq!(
            account.with_strict_sign_in(on),
            Err(AccountError::WrongKind(AccountKind::Wallet))
        );
    }
}

#[test]
#[allow(deprecated)]
fn the_old_names_for_strict_sign_in_still_answer_the_same() {
    let (log, _) = local_log();
    let local = Account::local(log.id().clone());
    let account = local
        .sign_in_with_email(email("a@example.com"))
        .expect("in");
    assert_eq!(account.strict(), account.strict_sign_in());
    for on in [false, true] {
        let old = account.set_strict(on).expect("old");
        let new = account.with_strict_sign_in(on).expect("new");
        assert_eq!(old, new);
        assert_eq!(old.strict(), on);
        assert_eq!(old.strict(), new.strict_sign_in());
    }
    assert_eq!(local.set_strict(true), local.with_strict_sign_in(true));
    assert_eq!(local.strict(), local.strict_sign_in());
}

#[test]
fn email_sign_in_checked_against_the_log_marks_the_managed_key() {
    let a = email_account();
    let local = Account::local(a.log.id().clone());
    let account = local
        .sign_in_with_email_checked(email("a@example.com"), a.log.state(), &fp(&a.m1))
        .expect("in");
    assert_eq!(account.kind(), AccountKind::Email);
    assert!(account.methods().managed_key);
    assert_eq!(account.methods().email, Some(email("a@example.com")));
    assert_eq!(account.id(), local.id());
    assert_eq!(
        account,
        local
            .sign_in_with_email(email("a@example.com"))
            .expect("unchecked")
    );
}

#[test]
fn email_sign_in_is_refused_when_the_log_does_not_commit_the_managed_key() {
    let a = email_account();
    let local = Account::local(a.log.id().clone());
    let state = a.log.state();
    let stranger = key(&a.store, "stranger");
    assert_eq!(
        local.sign_in_with_email_checked(email("a@example.com"), state, &fp(&stranger)),
        Err(AccountError::NotManaged)
    );
    // The recovery kit's key is never taken for the managed key.
    assert_eq!(
        local.sign_in_with_email_checked(email("a@example.com"), state, &fp(&a.kit)),
        Err(AccountError::NotManaged)
    );
    // A log where only a computer's rotation key is committed holds no
    // managed key for a fingerprint it does not hold.
    let (log, _) = local_log();
    let fresh = Account::local(log.id().clone());
    assert_eq!(
        fresh.sign_in_with_email_checked(email("a@example.com"), log.state(), &fp(&a.m1)),
        Err(AccountError::NotManaged)
    );
}

#[test]
fn email_sign_in_is_refused_for_another_identitys_log_or_an_account() {
    let a = email_account();
    let (other, _) = local_log();
    let local = Account::local(other.id().clone());
    assert_eq!(
        local.sign_in_with_email_checked(email("a@example.com"), a.log.state(), &fp(&a.m1)),
        Err(AccountError::OtherIdentity)
    );
    let account = Account::local(a.log.id().clone())
        .sign_in_with_email_checked(email("a@example.com"), a.log.state(), &fp(&a.m1))
        .expect("in");
    assert_eq!(
        account.sign_in_with_email_checked(email("b@example.com"), a.log.state(), &fp(&a.m1)),
        Err(AccountError::NotLocal)
    );
}

#[test]
#[allow(deprecated)]
fn the_managed_key_commitment_is_a_device_commitment() {
    let a = email_account();
    let d = fp(&a.m1);
    let expected = Commitment {
        key: d,
        role: Role::Device,
    };
    assert_eq!(commitment(d), expected);
    assert_eq!(iam_account::managed::managed(d), expected);
}

#[test]
fn the_email_login_lets_a_computer_in_with_the_commitments_worked_out() {
    let mut a = email_account();
    let d2 = key(&a.store, "d2-device");
    let r2 = key(&a.store, "d2-rotation");
    let m2 = key(&a.store, "m2");
    let joining = Joining {
        key: d2.public_key(),
        rotation: fp(&r2),
    };
    let keys = Handover {
        now: fp(&a.m1),
        then: fp(&m2),
    };
    let expected = admission_next(a.log.state(), keys, fp(&r2));
    let before = a.log.state().seq;
    let state = admit_computer(&mut a.log, joining, keys, 120, &a.m1, &[]).expect("admit");
    assert_eq!(state.seq, before + 1);
    assert_eq!(sorted(state.next.clone()), sorted(expected));
    assert!(state.keys.contains_key(&d2.public_key()));
    assert!(has_managed(state, &fp(&m2)));
    assert!(!has_managed(state, &fp(&a.m1)));
    assert!(
        state.next.contains(&dev(&a.rot)),
        "the first computer stays"
    );
    assert!(state
        .next
        .contains(&Commitment::recovery(&a.kit.public_key())));
}

#[test]
fn only_the_managed_key_lets_a_computer_in() {
    let mut a = email_account();
    let d2 = key(&a.store, "d2-device");
    let r2 = key(&a.store, "d2-rotation");
    let m2 = key(&a.store, "m2");
    let joining = Joining {
        key: d2.public_key(),
        rotation: fp(&r2),
    };
    let keys = Handover {
        now: fp(&a.m1),
        then: fp(&m2),
    };
    let before = a.log.state().clone();
    // A computer's rotation key is not the managed key.
    assert_eq!(
        admit_computer(&mut a.log, joining.clone(), keys, 120, &a.rot, &[]).map(|_| ()),
        Err(AccountError::NotManaged)
    );
    // Nor is a key the log does not commit at all.
    assert_eq!(
        admit_computer(&mut a.log, joining, keys, 120, &m2, &[]).map(|_| ()),
        Err(AccountError::NotManaged)
    );
    assert_eq!(a.log.state(), &before, "nothing changed");
}

#[test]
fn signing_out_keeps_every_other_commitment_in_order() {
    let w = world();
    let state = w.log.state();
    let next = sign_out_next(state, &fp(&w.r2));
    let mut expected = state.next.clone();
    expected.retain(|c| c.key != fp(&w.r2));
    assert_eq!(next, expected);
    assert_eq!(
        next,
        vec![dev(&w.r1), Commitment::recovery(&w.kit.public_key())]
    );
}

#[test]
fn the_worked_out_commitments_sign_a_computer_out() {
    let mut w = world();
    let own = w.d2.public_key();
    let next = sign_out_next(w.log.state(), &fp(&w.r2));
    let state = sign_out_entry(&mut w.log, &own, next.clone(), 130, &w.r2, &[]).expect("out");
    assert!(!state.keys.contains_key(&own));
    assert!(state.keys.contains_key(&w.d1b.public_key()));
    assert_eq!(state.next, next);
    assert!(state.next.contains(&dev(&w.r1)), "the other computer stays");
    assert!(state
        .next
        .contains(&Commitment::recovery(&w.kit.public_key())));
    assert_eq!(devices(&w.log).len(), 1);
}

#[test]
fn signing_out_with_a_key_the_log_does_not_commit_changes_no_commitment() {
    let w = world();
    let state = w.log.state();
    let unknown = Digest::of("test", b"not committed");
    assert_eq!(sign_out_next(state, &unknown), state.next);
}
