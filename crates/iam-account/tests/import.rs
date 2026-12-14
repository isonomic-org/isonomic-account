// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What an import refuses: files that are not exports, other versions,
//! logs that do not verify, and settings the log does not bear out.

mod common;

use ciborium::Value;
use common::{edited, email_state, local_state, log_of, set, wallet_state, with, CHECKS};
use iam_account::{
    AccountError, AccountState, ExportError, EXPORT_FORMAT, EXPORT_VERSION, MAX_EXPORT_BYTES,
};
use id_core::log::LogError;
use id_eth::EthKey;

fn import(bytes: &[u8]) -> Result<AccountState, ExportError> {
    AccountState::import(bytes, CHECKS)
}

fn refused(bytes: &[u8]) -> ExportError {
    import(bytes).expect_err("refused")
}

fn text(s: &str) -> Option<Value> {
    Some(Value::Text(s.into()))
}

fn bytes_of(state: &AccountState) -> Vec<u8> {
    state.export().expect("export")
}

#[test]
fn what_is_not_an_export_is_refused() {
    let good = bytes_of(&email_state().1);
    assert!(import(&good).is_ok());

    assert_eq!(refused(b""), ExportError::Malformed);
    assert_eq!(refused(b"not cbor at all"), ExportError::Malformed);
    assert_eq!(refused(&[0x80]), ExportError::Malformed, "an empty array");
    assert_eq!(refused(&[0xa0]), ExportError::Malformed, "an empty map");
    // The same values in an array and not a map.
    let Value::Map(map) = ciborium::de::from_reader(good.as_slice()).expect("cbor") else {
        panic!("an export is a map")
    };
    let values = Value::Array(map.into_iter().map(|(_, v)| v).collect());
    let mut array = Vec::new();
    ciborium::ser::into_writer(&values, &mut array).expect("encode");
    assert_eq!(refused(&array), ExportError::Malformed, "an array");
    let mut long = good.clone();
    long.push(0);
    assert_eq!(refused(&long), ExportError::Malformed, "trailing bytes");
    assert_eq!(refused(&good[..good.len() - 1]), ExportError::Malformed);
    let huge = vec![0u8; MAX_EXPORT_BYTES + 1];
    assert_eq!(refused(&huge), ExportError::TooLarge);

    // Another format's file, however well formed.
    let other = with(&good, "f", text("something-else"));
    assert_eq!(refused(&other), ExportError::NotAnExport);
    // No name, or no version.
    assert_eq!(refused(&with(&good, "f", None)), ExportError::Malformed);
    assert_eq!(refused(&with(&good, "v", None)), ExportError::Malformed);
}

#[test]
fn another_version_is_named_and_not_read() {
    let good = bytes_of(&local_state());
    for v in [0u64, 2, u64::MAX] {
        let other = with(&good, "v", Some(Value::Integer(v.into())));
        assert_eq!(refused(&other), ExportError::UnsupportedVersion(v));
    }
    // A later version may have fields this one has never heard of, and
    // lack ones it needs: it is still named as a later version.
    let later = edited(&good, |map| {
        set(map, "v", Some(Value::Integer(2.into())));
        set(map, "kind", None);
        set(map, "new", Some(Value::Array(vec![Value::Bool(true)])));
    });
    assert_eq!(refused(&later), ExportError::UnsupportedVersion(2));
    assert_eq!(EXPORT_VERSION, 1);
    assert_eq!(EXPORT_FORMAT, "iam-account");
}

#[test]
fn version_one_has_exactly_its_fields() {
    let good = bytes_of(&email_state().1);
    let extra = with(&good, "note", text("hello"));
    assert_eq!(refused(&extra), ExportError::Malformed);
    for name in ["id", "kind", "managed", "strict", "only", "log"] {
        let missing = with(&good, name, None);
        assert_eq!(refused(&missing), ExportError::Malformed, "{name}");
    }
    let wrong = [
        ("kind", Value::Text("passkey".into())),
        ("kind", Value::Integer(1.into())),
        ("strict", Value::Integer(1.into())),
        ("only", Value::Null),
        ("id", Value::Text("Not An ID".into())),
        ("wallet", Value::Text("0xabc".into())),
        ("mk", Value::Bytes(vec![7; 31])),
        ("log", Value::Bool(true)),
        ("log", Value::Array(vec![Value::Text("entry".into())])),
        ("log", Value::Array(vec![Value::Bytes(vec![1, 2, 3])])),
    ];
    for (name, value) in wrong {
        let bad = with(&good, name, Some(value.clone()));
        assert_eq!(refused(&bad), ExportError::Malformed, "{name}: {value:?}");
    }
    // The order of the fields is the writer's business, not the reader's.
    let reversed = edited(&good, |map| map.reverse());
    assert_ne!(reversed, good);
    let back = import(&reversed).expect("any order");
    assert_eq!(bytes_of(&back), good);
}

#[test]
fn the_log_is_verified_from_its_first_entry() {
    let (_, state) = email_state();
    let good = bytes_of(&state);
    let log = log_of(&good);
    assert_eq!(log.len(), 3);
    let with_log = |entries: Vec<Value>| with(&good, "log", Some(Value::Array(entries)));

    assert_eq!(
        refused(&with_log(vec![])),
        ExportError::Log(LogError::Empty)
    );
    // An entry taken out of the middle, or the first one.
    let gap = with_log(vec![log[0].clone(), log[2].clone()]);
    assert!(matches!(refused(&gap), ExportError::Log(_)));
    let headless = with_log(log[1..].to_vec());
    assert!(matches!(refused(&headless), ExportError::Log(_)));
    // One byte of an entry changed.
    let mut entry = log[1].as_bytes().expect("bytes").clone();
    let last = entry.len() - 1;
    entry[last] ^= 1;
    let forged = with_log(vec![log[0].clone(), Value::Bytes(entry), log[2].clone()]);
    assert_eq!(
        refused(&forged),
        ExportError::Log(LogError::BadSignature(1))
    );
    // More entries than a log may have.
    let endless = with_log(vec![log[0].clone(); id_core::log::MAX_ENTRIES + 1]);
    assert_eq!(refused(&endless), ExportError::Log(LogError::TooLong));
    // A wallet binding is proved only by a check for its scheme.
    assert_eq!(
        AccountState::import(&good, &[]).expect_err("no check"),
        ExportError::Log(LogError::Binding(2))
    );

    // A shorter log that verifies, and no longer bears the settings out:
    // the wallet is not bound yet, then the managed key not committed.
    let earlier = with_log(log[..2].to_vec());
    let no_wallet = ExportError::Settings(AccountError::NoWallet);
    assert_eq!(refused(&earlier), no_wallet);
    let earliest = edited(&good, |map| {
        set(map, "log", Some(Value::Array(log[..1].to_vec())));
        set(map, "wallet", None);
    });
    assert_eq!(refused(&earliest), ExportError::ManagedKey);

    // Another identity's log under this identity's name, and the reverse.
    let other = bytes_of(&local_state());
    let swapped = with_log(log_of(&other));
    assert_eq!(refused(&swapped), ExportError::OtherIdentity);
    let id = state.account.id().as_str();
    let renamed = with(&other, "id", text(id));
    assert_eq!(refused(&renamed), ExportError::OtherIdentity);
}

#[test]
fn settings_the_log_does_not_bear_out_are_refused() {
    let wallet = |key: &EthKey| Some(Value::Bytes(key.address().to_vec()));
    let stranger = EthKey::generate();
    let yes = Some(Value::Bool(true));

    // A local identity has no settings at all.
    let local = bytes_of(&local_state());
    for (name, value) in [
        ("email", text("ana@example.com")),
        ("wallet", wallet(&stranger)),
        ("managed", yes.clone()),
        ("strict", yes.clone()),
    ] {
        let bad = with(&local, name, value);
        assert_eq!(refused(&bad), ExportError::Inconsistent, "{name}");
    }
    let only = import(&with(&local, "only", yes.clone())).expect("a local switch");
    assert!(only.reach.only_this_device);
    // It cannot be called an account without what makes one.
    let no_email = ExportError::Settings(AccountError::NoEmail);
    assert_eq!(refused(&with(&local, "kind", text("email"))), no_email);
    let no_wallet = ExportError::Settings(AccountError::NoWallet);
    assert_eq!(refused(&with(&local, "kind", text("wallet"))), no_wallet);
    let claimed = edited(&local, |map| {
        set(map, "kind", text("wallet"));
        set(map, "wallet", wallet(&stranger));
    });
    assert_eq!(refused(&claimed), no_wallet, "an address with no proof");

    // A wallet account is at the wallet its log binds, and no other.
    let (_, state) = wallet_state();
    let good = bytes_of(&state);
    let moved = with(&good, "wallet", wallet(&stranger));
    assert_eq!(refused(&moved), ExportError::Inconsistent);
    let short = with(&good, "wallet", Some(Value::Bytes(vec![1; 19])));
    assert_eq!(refused(&short), ExportError::Inconsistent);
    assert_eq!(
        refused(&with(&good, "wallet", None)),
        ExportError::Inconsistent
    );
    // It has no strict sign-in and no managed key.
    let strict = with(&good, "strict", yes.clone());
    assert_eq!(refused(&strict), ExportError::Inconsistent);
    let managed = with(&good, "managed", yes.clone());
    assert_eq!(refused(&managed), ExportError::Inconsistent);
    let fingerprint = Some(Value::Bytes(vec![9; 32]));
    let mk = with(&good, "mk", fingerprint.clone());
    assert_eq!(refused(&mk), ExportError::ManagedKey);
    // Called an email account, it would gain a managed key: refused.
    let as_email = with(&good, "kind", text("email"));
    assert_eq!(refused(&as_email), ExportError::Inconsistent);

    // An email account: the address in its kept form, the managed key
    // marked, the wallet the log's, the fingerprint a commitment.
    let (p, state) = email_state();
    let good = bytes_of(&state);
    let bad_email = ExportError::Settings(AccountError::BadEmail);
    assert_eq!(refused(&with(&good, "email", text("ana"))), bad_email);
    for unkept in ["Ana@EXAMPLE.com", " Ana@example.com"] {
        let bad = with(&good, "email", text(unkept));
        assert_eq!(refused(&bad), ExportError::Inconsistent, "{unkept}");
    }
    assert_eq!(refused(&with(&good, "email", None)), no_email);
    let unmanaged = with(&good, "managed", Some(Value::Bool(false)));
    assert_eq!(refused(&unmanaged), ExportError::Inconsistent);
    let moved = with(&good, "wallet", wallet(&stranger));
    assert_eq!(refused(&moved), ExportError::Inconsistent);
    assert_eq!(
        refused(&with(&good, "mk", fingerprint)),
        ExportError::ManagedKey
    );
    // A recovery commitment is not the managed key.
    let kit = p
        .log
        .state()
        .next
        .iter()
        .find(|c| c.role == id_core::log::Role::Recovery);
    let kit = Value::Bytes(kit.expect("kit").key.as_bytes().to_vec());
    assert_eq!(
        refused(&with(&good, "mk", Some(kit))),
        ExportError::ManagedKey
    );
    // Called a wallet account, it would lose its managed key: refused.
    let as_wallet = with(&good, "kind", text("wallet"));
    assert_eq!(refused(&as_wallet), ExportError::Inconsistent);
    // Unlinking in the file what the log still binds is only a setting
    // left out: the account reads as one with no wallet linked.
    let unlinked = import(&with(&good, "wallet", None)).expect("no wallet linked");
    assert_eq!(unlinked.account.methods().wallet, None);
}
