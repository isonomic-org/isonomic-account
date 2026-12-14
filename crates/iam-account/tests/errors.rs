// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The words and codes of every account refusal, and the fixed words the account shows.

use iam_account::managed::{admit_entry, commit_managed_entry, managed, remove_managed_entry};
use iam_account::managed::{Handover, Joining};
use iam_account::{
    sign_out_entry, Account, AccountError, AccountKind, Email, JoinWay, Reach, Step,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, LogError, Op};
use id_core::{KeyAlg, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::collections::BTreeMap;
use std::error::Error as _;
use std::mem::discriminant;
use std::sync::Arc;

/// Every refusal with its exact words and code. A refusal by the key log
/// is listed once here; [`log_errors`] lists them all.
fn errors() -> Vec<(AccountError, &'static str, &'static str)> {
    vec![
        (
            AccountError::NotLocal,
            "already signed in to an account",
            "already_signed_in",
        ),
        (
            AccountError::NotSignedIn,
            "not signed in to an account",
            "not_signed_in",
        ),
        (
            AccountError::WrongKind(AccountKind::Local),
            "not available for a local identity",
            "wrong_account_kind",
        ),
        (
            AccountError::WrongKind(AccountKind::Email),
            "not available for an email account",
            "wrong_account_kind",
        ),
        (
            AccountError::WrongKind(AccountKind::Wallet),
            "not available for a wallet account",
            "wrong_account_kind",
        ),
        (AccountError::BadEmail, "not an email address", "bad_email"),
        (
            AccountError::NoEmail,
            "the account has no email address",
            "no_email",
        ),
        (
            AccountError::NoWallet,
            "the key log binds no wallet",
            "no_wallet",
        ),
        (
            AccountError::StillBound,
            "the key log still binds the wallet",
            "wallet_still_bound",
        ),
        (
            AccountError::WalletIsAccount,
            "a wallet account cannot unlink its own wallet",
            "wallet_is_account",
        ),
        (
            AccountError::OtherIdentity,
            "the key log belongs to another identity",
            "other_identity",
        ),
        (
            AccountError::NotADevice,
            "not a device key of the account",
            "not_a_device",
        ),
        (
            AccountError::NeedsKitOrApproval,
            "the recovery kit or an approval from another computer is needed",
            "needs_kit_or_approval",
        ),
        (
            AccountError::NotManaged,
            "not the email login's key",
            "not_managed_key",
        ),
        (
            AccountError::NotRecovery,
            "a recovery key is needed",
            "needs_recovery_key",
        ),
        (
            AccountError::BadEntry,
            "the entry does not do exactly what the step asks",
            "bad_entry",
        ),
        (
            AccountError::OnlyThisDevice,
            "turn off \"Only this device\" first",
            "only_this_device",
        ),
        (
            AccountError::Log(LogError::NotCommitted(4)),
            "key log entry 4 is signed by a key the entry before it did not commit to",
            "log_not_committed",
        ),
    ]
}

/// One of every key log refusal, as an account change can pass it on.
fn log_errors() -> Vec<LogError> {
    vec![
        LogError::Empty,
        LogError::TooLong,
        LogError::Malformed(17),
        LogError::BadSignature(23),
        LogError::BrokenChain(31),
        LogError::GenesisSigner,
        LogError::NotCommitted(43),
        LogError::Reused(57),
        LogError::RecoveryChanged(61),
        LogError::Binding(79),
        LogError::Signing,
        LogError::Fork {
            at: 83,
            by_recovery: false,
        },
        LogError::Fork {
            at: 97,
            by_recovery: true,
        },
    ]
}

/// The variant's name, and the entry position it carries if any. There is
/// no catch-all arm: a new variant does not compile until it is named here,
/// and [`VARIANTS`] and the table above are extended with it.
fn variant(e: &AccountError) -> (&'static str, Option<u64>) {
    match e {
        AccountError::NotLocal => ("NotLocal", None),
        AccountError::NotSignedIn => ("NotSignedIn", None),
        AccountError::WrongKind(_) => ("WrongKind", None),
        AccountError::BadEmail => ("BadEmail", None),
        AccountError::NoEmail => ("NoEmail", None),
        AccountError::NoWallet => ("NoWallet", None),
        AccountError::StillBound => ("StillBound", None),
        AccountError::WalletIsAccount => ("WalletIsAccount", None),
        AccountError::OtherIdentity => ("OtherIdentity", None),
        AccountError::NotADevice => ("NotADevice", None),
        AccountError::NeedsKitOrApproval => ("NeedsKitOrApproval", None),
        AccountError::NotManaged => ("NotManaged", None),
        AccountError::NotRecovery => ("NotRecovery", None),
        AccountError::BadEntry => ("BadEntry", None),
        AccountError::OnlyThisDevice => ("OnlyThisDevice", None),
        AccountError::Log(e) => ("Log", position(e)),
    }
}

const VARIANTS: usize = 16;

fn position(e: &LogError) -> Option<u64> {
    match e {
        LogError::Malformed(n)
        | LogError::BadSignature(n)
        | LogError::BrokenChain(n)
        | LogError::NotCommitted(n)
        | LogError::Reused(n)
        | LogError::RecoveryChanged(n)
        | LogError::Binding(n) => Some(*n),
        LogError::Fork { at, .. } => Some(*at),
        LogError::Empty | LogError::TooLong | LogError::GenesisSigner | LogError::Signing => None,
    }
}

fn is_snake_case(code: &str) -> bool {
    let mut bytes = code.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[test]
fn every_refusal_has_its_words_and_code() {
    for (e, message, code) in errors() {
        assert_eq!(e.to_string(), message, "{e:?}");
        assert_eq!(e.code(), code, "{e:?}");
    }
    let mut names: Vec<&str> = errors().iter().map(|(e, ..)| variant(e).0).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), VARIANTS, "a variant is missing: {names:?}");
    let kinds: Vec<AccountKind> = errors()
        .iter()
        .filter_map(|(e, ..)| match e {
            AccountError::WrongKind(kind) => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(
        kinds,
        [AccountKind::Local, AccountKind::Email, AccountKind::Wallet]
    );
}

#[test]
fn a_key_log_refusal_keeps_its_own_words_and_code() {
    for inner in log_errors() {
        let e = AccountError::Log(inner.clone());
        assert_eq!(e.to_string(), inner.to_string(), "{e:?}");
        assert_eq!(e.code(), inner.code(), "{e:?}");
        // Shown as itself, so not also a cause: the words are said once.
        assert!(e.source().is_none(), "{e:?}");
    }
    for (e, ..) in errors() {
        assert!(e.source().is_none(), "{e:?} has no source");
    }
}

#[test]
fn codes_are_stable_names_apart_from_the_key_log_codes() {
    let log_codes: Vec<&str> = log_errors().iter().map(LogError::code).collect();
    let mut by_code: BTreeMap<&str, _> = BTreeMap::new();
    for (e, _, code) in errors() {
        assert!(is_snake_case(code), "{e:?}: {code:?}");
        if matches!(e, AccountError::Log(_)) {
            continue;
        }
        assert!(!code.starts_with("log_"), "{e:?}: {code:?}");
        assert!(!log_codes.contains(&code), "{e:?}: {code:?}");
        let kind = discriminant(&e);
        assert_eq!(
            *by_code.entry(code).or_insert(kind),
            kind,
            "{code} is shared"
        );
    }
    assert_eq!(by_code.len(), VARIANTS - 1);
}

#[test]
fn messages_are_plain_words_with_their_entry_position() {
    let passed_on = log_errors().into_iter().map(AccountError::Log);
    let all = errors()
        .into_iter()
        .map(|(e, ..)| e)
        .chain(passed_on)
        .collect::<Vec<_>>();
    for e in all {
        let (message, debug) = (e.to_string(), format!("{e:?}"));
        assert!(!message.is_empty(), "{debug}: empty message");
        assert!(
            !message.starts_with(|c: char| c.is_uppercase()),
            "{debug}: {message:?} starts with a capital"
        );
        assert!(
            !message.ends_with('.'),
            "{debug}: {message:?} ends with '.'"
        );
        assert!(
            !message.contains('\n'),
            "{debug}: {message:?} has a newline"
        );
        assert_ne!(message, debug, "the message is the debug form");
        if let Some(n) = variant(&e).1 {
            assert!(
                message.contains(&n.to_string()),
                "{debug}: {message:?} leaves out entry {n}"
            );
        }
    }
}

#[test]
fn account_kinds_have_their_words() {
    assert_eq!(AccountKind::Local.label(), "Local");
    assert_eq!(AccountKind::Email.label(), "Email account");
    assert_eq!(AccountKind::Wallet.label(), "Wallet account");
}

// What follows reaches each refusal through the public calls.

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

fn fp(k: &StoredKey) -> id_core::Digest {
    k.public_key().fingerprint()
}

/// A person with one device `d1`, its rotation key `r1` and a kit key `kit`.
struct Person {
    store: Arc<dyn KeyStore>,
    log: Log,
    d1: StoredKey,
    r1: StoredKey,
    kit: StoredKey,
}

fn person() -> Person {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let next = vec![dev(&r1), Commitment::recovery(&kit.public_key())];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d1.public_key())],
        next,
        100,
        &d1,
    )
    .expect("create");
    Person {
        store,
        log,
        d1,
        r1,
        kit,
    }
}

impl Person {
    fn rec(&self) -> Commitment {
        Commitment::recovery(&self.kit.public_key())
    }

    /// Binds a wallet, in one entry signed by the device's rotation key.
    fn bind(&mut self, wallet: &EthKey) {
        let fresh = key(&self.store, "r1-next");
        let next = vec![dev(&fresh), self.rec()];
        let ops = vec![Op::Bind(wallet.bind(self.log.id()))];
        self.log
            .append(ops, next, 110, &self.r1, CHECKS)
            .expect("bind");
        self.r1 = fresh;
    }

    fn local(&self) -> Account {
        Account::local(self.log.id().clone())
    }
}

fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

fn assert_refusal(got: Result<impl std::fmt::Debug, AccountError>, message: &str, code: &str) {
    let e = got.expect_err("refused");
    assert_eq!(e.to_string(), message, "{e:?}");
    assert_eq!(e.code(), code, "{e:?}");
}

#[test]
fn sign_in_and_kind_refusals_have_their_words() {
    let p = person();
    let local = p.local();
    let account = local
        .sign_in_with_email(email("ana@example.com"))
        .expect("sign in");
    assert_refusal(
        account.sign_in_with_email(email("ana@example.com")),
        "already signed in to an account",
        "already_signed_in",
    );
    assert_refusal(
        local.set_strict(true),
        "not signed in to an account",
        "not_signed_in",
    );
    assert_refusal(
        local.sign_out_guard(1, false),
        "not signed in to an account",
        "not_signed_in",
    );
    assert_refusal(
        account.add_email(email("b@example.com")),
        "not available for an email account",
        "wrong_account_kind",
    );
    assert_refusal(
        Email::parse("no-at-sign"),
        "not an email address",
        "bad_email",
    );
}

#[test]
fn wallet_refusals_have_their_words() {
    let mut p = person();
    let local = p.local();
    assert_refusal(
        local.connect_wallet(p.log.state()),
        "the key log binds no wallet",
        "no_wallet",
    );
    let mut other = person();
    other.bind(&EthKey::generate());
    assert_refusal(
        local.connect_wallet(other.log.state()),
        "the key log belongs to another identity",
        "other_identity",
    );

    p.bind(&EthKey::generate());
    let wallet = local.connect_wallet(p.log.state()).expect("connect");
    assert_refusal(
        wallet.unlink_wallet(p.log.state()),
        "a wallet account cannot unlink its own wallet",
        "wallet_is_account",
    );
    assert_refusal(
        wallet.link_wallet(p.log.state()),
        "not available for a wallet account",
        "wrong_account_kind",
    );
    assert_refusal(
        wallet.change_email(email("b@example.com")),
        "the account has no email address",
        "no_email",
    );
    assert_refusal(
        wallet.remove_email(),
        "the account has no email address",
        "no_email",
    );

    let by_email = local
        .sign_in_with_email(email("ana@example.com"))
        .expect("sign in")
        .link_wallet(p.log.state())
        .expect("link");
    assert_refusal(
        by_email.unlink_wallet(p.log.state()),
        "the key log still binds the wallet",
        "wallet_still_bound",
    );
}

#[test]
fn joining_and_reach_refusals_have_their_words() {
    let p = person();
    let account = p
        .local()
        .sign_in_with_email(email("ana@example.com"))
        .expect("sign in");
    let strict = account.set_strict(true).expect("strict");
    assert_refusal(
        strict.admit(JoinWay::EmailCode),
        "the recovery kit or an approval from another computer is needed",
        "needs_kit_or_approval",
    );
    assert_refusal(
        p.local().admit(JoinWay::RecoveryKit),
        "not signed in to an account",
        "not_signed_in",
    );

    let mut w = person();
    w.bind(&EthKey::generate());
    let wallet = w.local().connect_wallet(w.log.state()).expect("connect");
    assert_refusal(
        wallet.admit(JoinWay::EmailCode),
        "not available for a wallet account",
        "wrong_account_kind",
    );

    let reach = Reach {
        only_this_device: true,
    };
    for step in [Step::SignIn, Step::SignOut, Step::ChangeEmail] {
        assert_refusal(
            reach.allow(step),
            "turn off \"Only this device\" first",
            "only_this_device",
        );
    }
}

#[test]
fn managed_key_refusals_have_their_words() {
    let mut p = person();
    let (r2, m1) = (key(&p.store, "r2"), key(&p.store, "m1"));

    // The managed key left out of the commitments.
    let missing = vec![dev(&r2), p.rec()];
    assert_refusal(
        commit_managed_entry(&mut p.log, fp(&m1), missing, 110, &p.r1, &[]),
        "the entry does not do exactly what the step asks",
        "bad_entry",
    );
    // Signed by a key that is not a device rotation key.
    let next = vec![dev(&r2), managed(fp(&m1)), p.rec()];
    assert_refusal(
        commit_managed_entry(&mut p.log, fp(&m1), next.clone(), 110, &p.d1, &[]),
        "not a device key of the account",
        "not_a_device",
    );
    commit_managed_entry(&mut p.log, fp(&m1), next, 110, &p.r1, &[]).expect("commit");

    // Only the current managed key lets a computer in.
    let (d3, r3, m2) = (
        key(&p.store, "d3"),
        key(&p.store, "r3"),
        key(&p.store, "m2"),
    );
    let joining = Joining {
        key: d3.public_key(),
        rotation: fp(&r3),
    };
    let handover = Handover {
        now: fp(&m1),
        then: fp(&m2),
    };
    assert_refusal(
        admit_entry(&mut p.log, joining, handover, vec![], 120, &r2, &[]),
        "not the email login's key",
        "not_managed_key",
    );

    // Only the kit takes the managed key out.
    let without = vec![dev(&r2), p.rec()];
    assert_refusal(
        remove_managed_entry(&mut p.log, fp(&m2), without.clone(), 120, &p.kit, &[]),
        "not the email login's key",
        "not_managed_key",
    );
    assert_refusal(
        remove_managed_entry(&mut p.log, fp(&m1), without, 120, &r2, &[]),
        "a recovery key is needed",
        "needs_recovery_key",
    );
    assert_eq!(p.log.state().seq, 1, "nothing was added");
}

#[test]
fn signing_out_refusals_have_their_words() {
    let mut p = person();
    let stranger = key(&p.store, "stranger");
    let next = vec![dev(&key(&p.store, "r2")), p.rec()];
    assert_refusal(
        sign_out_entry(
            &mut p.log,
            &stranger.public_key(),
            next.clone(),
            110,
            &p.r1,
            &[],
        ),
        "not a device key of the account",
        "not_a_device",
    );

    // Refusals by the key log keep its words and code.
    let own = p.d1.public_key();
    let e = sign_out_entry(&mut p.log, &own, next.clone(), 110, &stranger, &[])
        .expect_err("not committed");
    assert_eq!(e, AccountError::Log(LogError::NotCommitted(1)));
    assert_eq!(
        e.to_string(),
        "key log entry 1 is signed by a key the entry before it did not commit to"
    );
    assert_eq!(e.code(), "log_not_committed");

    assert_refusal(
        sign_out_entry(&mut p.log, &own, next.clone(), 99, &p.r1, &[]),
        "key log entry 1 does not follow the entry before it",
        "log_broken_chain",
    );
    let gone = p.r1.clone();
    gone.clone().destroy().expect("destroy");
    assert_refusal(
        sign_out_entry(&mut p.log, &own, next, 110, &gone, &[]),
        "the key store refused to sign the key log entry",
        "log_signing_failed",
    );
    assert_eq!(p.log.state().seq, 0, "nothing was added");
}
