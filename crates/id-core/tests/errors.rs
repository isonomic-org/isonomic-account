// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The words and codes of every error and key log refusal, reached through the public calls.

use id_core::log::{replay, Binding, Commitment, Directory, Kind, Log, LogError, Op};
use id_core::transfer::{Consent, SignedConsent};
use id_core::{
    from_cbor, to_cbor, Digest, Error, KeyAlg, PrincipalId, PublicKey, Signed, Signer,
    MAX_ENCODED_BYTES,
};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::collections::BTreeMap;
use std::mem::discriminant;
use std::sync::Arc;

/// Every error with its exact words and code.
fn errors() -> Vec<(Error, &'static str, &'static str)> {
    vec![
        (
            Error::BadSignature,
            "signature does not verify",
            "bad_signature",
        ),
        (Error::BadKey, "public key is not valid", "bad_key"),
        (
            Error::Malformed("value to encode"),
            "malformed value to encode",
            "malformed",
        ),
        (
            Error::Malformed("encoding"),
            "malformed encoding",
            "malformed",
        ),
        (
            Error::Malformed("encoding: trailing bytes"),
            "malformed encoding: trailing bytes",
            "malformed",
        ),
        (
            Error::Malformed("consent: unsupported version"),
            "malformed consent: unsupported version",
            "malformed",
        ),
        (
            Error::Malformed("principal id"),
            "malformed principal id",
            "malformed",
        ),
        (Error::TooLarge, "encoded value is too large", "too_large"),
        (
            Error::Signer("no such key".into()),
            "signing failed: no such key",
            "signing_failed",
        ),
    ]
}

/// Every key log refusal with its exact words and code. Positions are
/// chosen so that each shows up in the words.
fn log_errors() -> Vec<(LogError, &'static str, &'static str)> {
    vec![
        (LogError::Empty, "the key log is empty", "log_empty"),
        (LogError::TooLong, "the key log is too long", "log_too_long"),
        (
            LogError::Malformed(17),
            "key log entry 17 is malformed",
            "log_malformed",
        ),
        (
            LogError::BadSignature(23),
            "the signature of key log entry 23 does not verify",
            "log_bad_signature",
        ),
        (
            LogError::BrokenChain(31),
            "key log entry 31 does not follow the entry before it",
            "log_broken_chain",
        ),
        (
            LogError::GenesisSigner,
            "the first key log entry is not signed by a key it adds",
            "log_genesis_signer",
        ),
        (
            LogError::NotCommitted(43),
            "key log entry 43 is signed by a key the entry before it did not commit to",
            "log_not_committed",
        ),
        (
            LogError::Reused(57),
            "key log entry 57 commits again to the key that signed it",
            "log_key_reused",
        ),
        (
            LogError::RecoveryChanged(61),
            "key log entry 61 changes the recovery keys without a recovery key",
            "log_recovery_changed",
        ),
        (
            LogError::Binding(79),
            "a binding in key log entry 79 has no checker or its proof does not verify",
            "log_bad_binding",
        ),
        (
            LogError::Signing,
            "the key store refused to sign the key log entry",
            "log_signing_failed",
        ),
        (
            LogError::Fork {
                at: 83,
                by_recovery: false,
            },
            "the key log parts ways with the one accepted before at entry 83",
            "log_fork",
        ),
        (
            LogError::Fork {
                at: 97,
                by_recovery: true,
            },
            "the key log parts ways with the one accepted before at entry 97, \
             with an entry signed by a recovery key",
            "log_fork",
        ),
    ]
}

/// The variant's name, and the entry position it carries if any. There is
/// no catch-all arm: a new variant does not compile until it is named here,
/// and [`ERROR_VARIANTS`] and the table above are extended with it.
fn error_variant(e: &Error) -> (&'static str, Option<u64>) {
    match e {
        Error::BadSignature => ("BadSignature", None),
        Error::BadKey => ("BadKey", None),
        Error::Malformed(_) => ("Malformed", None),
        Error::TooLarge => ("TooLarge", None),
        Error::Signer(_) => ("Signer", None),
    }
}

const ERROR_VARIANTS: usize = 5;

/// As [`error_variant`], for key log refusals.
fn log_variant(e: &LogError) -> (&'static str, Option<u64>) {
    match e {
        LogError::Empty => ("Empty", None),
        LogError::TooLong => ("TooLong", None),
        LogError::Malformed(n) => ("Malformed", Some(*n)),
        LogError::BadSignature(n) => ("BadSignature", Some(*n)),
        LogError::BrokenChain(n) => ("BrokenChain", Some(*n)),
        LogError::GenesisSigner => ("GenesisSigner", None),
        LogError::NotCommitted(n) => ("NotCommitted", Some(*n)),
        LogError::Reused(n) => ("Reused", Some(*n)),
        LogError::RecoveryChanged(n) => ("RecoveryChanged", Some(*n)),
        LogError::Binding(n) => ("Binding", Some(*n)),
        LogError::Signing => ("Signing", None),
        LogError::Fork { at, .. } => ("Fork", Some(*at)),
    }
}

const LOG_VARIANTS: usize = 12;

fn is_snake_case(code: &str) -> bool {
    let mut bytes = code.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The rules every message follows, whatever its words.
fn check_message(message: &str, debug: &str, position: Option<u64>) {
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
    if let Some(n) = position {
        assert!(
            message.contains(&n.to_string()),
            "{debug}: {message:?} leaves out entry {n}"
        );
    }
}

#[test]
fn every_error_has_its_words_and_code() {
    for (e, message, code) in errors() {
        assert_eq!(e.to_string(), message, "{e:?}");
        assert_eq!(e.code(), code, "{e:?}");
    }
    let mut names: Vec<&str> = errors().iter().map(|(e, ..)| error_variant(e).0).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(
        names.len(),
        ERROR_VARIANTS,
        "a variant is missing: {names:?}"
    );
}

#[test]
fn every_key_log_refusal_has_its_words_and_code() {
    for (e, message, code) in log_errors() {
        assert_eq!(e.to_string(), message, "{e:?}");
        assert_eq!(e.code(), code, "{e:?}");
    }
    let mut names: Vec<&str> = log_errors()
        .iter()
        .map(|(e, ..)| log_variant(e).0)
        .collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), LOG_VARIANTS, "a variant is missing: {names:?}");
    let forks = log_errors()
        .iter()
        .filter_map(|(e, ..)| match e {
            LogError::Fork { by_recovery, .. } => Some(*by_recovery),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(forks, [false, true], "both kinds of fork are listed");
}

#[test]
fn malformed_lists_every_label_this_crate_uses() {
    let labels: Vec<&str> = errors()
        .iter()
        .filter_map(|(e, ..)| match e {
            Error::Malformed(what) => Some(*what),
            _ => None,
        })
        .collect();
    assert_eq!(
        labels,
        [
            "value to encode",
            "encoding",
            "encoding: trailing bytes",
            "consent: unsupported version",
            "principal id",
        ]
    );
}

#[test]
fn codes_are_stable_names_one_per_variant() {
    let mut by_code: BTreeMap<&str, _> = BTreeMap::new();
    for (e, _, code) in errors() {
        assert!(is_snake_case(code), "{e:?}: {code:?}");
        let kind = discriminant(&e);
        assert_eq!(
            *by_code.entry(code).or_insert(kind),
            kind,
            "{code} is shared"
        );
    }
    assert_eq!(by_code.len(), ERROR_VARIANTS);

    let mut by_code: BTreeMap<&str, _> = BTreeMap::new();
    for (e, _, code) in log_errors() {
        assert!(is_snake_case(code), "{e:?}: {code:?}");
        assert!(code.starts_with("log_"), "{e:?}: {code:?}");
        let kind = discriminant(&e);
        assert_eq!(
            *by_code.entry(code).or_insert(kind),
            kind,
            "{code} is shared"
        );
    }
    assert_eq!(by_code.len(), LOG_VARIANTS);
}

#[test]
fn messages_are_plain_words_with_their_entry_position() {
    for (e, message, _) in errors() {
        check_message(message, &format!("{e:?}"), error_variant(&e).1);
        check_message(&e.to_string(), &format!("{e:?}"), None);
    }
    for (e, message, _) in log_errors() {
        check_message(message, &format!("{e:?}"), log_variant(&e).1);
        check_message(&e.to_string(), &format!("{e:?}"), log_variant(&e).1);
    }
}

// What follows reaches each error through the public calls.

struct Keys(Arc<dyn KeyStore>);

impl Keys {
    fn new() -> Self {
        Keys(Arc::new(MemoryKeyStore::new()))
    }
    fn make(&self, label: &str) -> StoredKey {
        StoredKey::generate(self.0.clone(), KeyAlg::P256, label).expect("key")
    }
    /// A key whose store no longer holds it, so it cannot sign.
    fn gone(&self, label: &str) -> StoredKey {
        let key = self.make(label);
        key.clone().destroy().expect("destroy");
        key
    }
}

fn dev(key: &StoredKey) -> Commitment {
    Commitment::device(&key.public_key())
}

fn kit(key: &StoredKey) -> Commitment {
    Commitment::recovery(&key.public_key())
}

fn add(key: &StoredKey) -> Op {
    Op::add(key.public_key())
}

/// A person with one device `d1`, its rotation key `r1` and a kit key `k1`.
fn person(keys: &Keys) -> (Log, StoredKey, StoredKey, StoredKey) {
    let (d1, r1, k1) = (keys.make("d1"), keys.make("r1"), keys.make("k1"));
    let next = vec![dev(&r1), kit(&k1)];
    let log = Log::create(Kind::Person, None, vec![add(&d1)], next, 100, &d1).expect("create");
    (log, d1, r1, k1)
}

fn assert_error(got: Result<impl std::fmt::Debug, Error>, message: &str, code: &str) {
    let e = got.expect_err("refused");
    assert_eq!(e.to_string(), message, "{e:?}");
    assert_eq!(e.code(), code, "{e:?}");
}

fn assert_log_error(got: Result<impl std::fmt::Debug, LogError>, message: &str, code: &str) {
    let e = got.expect_err("refused");
    assert_eq!(e.to_string(), message, "{e:?}");
    assert_eq!(e.code(), code, "{e:?}");
}

/// A value whose encoding always fails.
struct Unencodable;

impl serde::Serialize for Unencodable {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("refused"))
    }
}

#[test]
fn the_codec_refuses_with_its_words() {
    assert_error(
        to_cbor(&Unencodable),
        "malformed value to encode",
        "malformed",
    );
    let big = serde_bytes::ByteBuf::from(vec![0u8; MAX_ENCODED_BYTES + 1]);
    assert_error(to_cbor(&big), "encoded value is too large", "too_large");
    assert_error(
        from_cbor::<u8>(&vec![0u8; MAX_ENCODED_BYTES + 1]),
        "encoded value is too large",
        "too_large",
    );
    assert_error(
        from_cbor::<Signed>(&[0xff, 0x00, 0x13]),
        "malformed encoding",
        "malformed",
    );
    let sealed = Signed::seal("test", vec![7; 8], &Keys::new().make("s")).expect("seal");
    let mut bytes = sealed.to_bytes().expect("encode");
    bytes.push(0);
    assert_error(
        Signed::from_bytes(&bytes),
        "malformed encoding: trailing bytes",
        "malformed",
    );
}

#[test]
fn ids_and_keys_refuse_with_their_words() {
    for bad in ["", "Has Upper", "space here", &"x".repeat(129)] {
        assert_error(PrincipalId::new(bad), "malformed principal id", "malformed");
    }
    // Decoded, a bad ID is refused as a bad encoding.
    let bytes = to_cbor(&"NOT OK").expect("encode");
    assert_error(
        from_cbor::<PrincipalId>(&bytes),
        "malformed encoding",
        "malformed",
    );
    for (alg, len) in [(KeyAlg::Ed25519, 31), (KeyAlg::P256, 64)] {
        assert_error(
            PublicKey::new(alg, vec![0; len]),
            "public key is not valid",
            "bad_key",
        );
    }
}

#[test]
fn signatures_and_signers_fail_with_their_words() {
    let keys = Keys::new();
    let signer = keys.make("s");
    let sealed = Signed::seal("grant", b"hello".to_vec(), &signer).expect("seal");
    assert_error(
        sealed.verify("log"),
        "signature does not verify",
        "bad_signature",
    );
    let mut bytes = sealed.to_bytes().expect("encode");
    let at = bytes
        .windows(5)
        .position(|w| w == b"hello")
        .expect("payload");
    bytes[at..at + 5].copy_from_slice(b"hullo");
    let tampered = Signed::from_bytes(&bytes).expect("decode");
    assert_error(
        tampered.verify("grant"),
        "signature does not verify",
        "bad_signature",
    );
    assert_error(
        Signed::seal("grant", b"hello".to_vec(), &keys.gone("gone")),
        "signing failed: no such key",
        "signing_failed",
    );
}

#[test]
fn a_consent_of_another_version_is_refused_with_its_words() {
    let keys = Keys::new();
    let id = |text: &str| PrincipalId::new(text).expect("id");
    let mut consent = Consent::new(
        id("iso:a"),
        id("iso:agent"),
        None,
        id("iso:a"),
        Digest::of("test", b"entry"),
    );
    consent.version = 2;
    let signed = consent.sign(&keys.make("a")).expect("sign");
    let bytes = signed.to_bytes().expect("encode");
    assert_error(
        SignedConsent::from_bytes(&bytes),
        "malformed consent: unsupported version",
        "malformed",
    );
}

#[test]
fn empty_long_and_disordered_logs_are_refused_with_their_words() {
    let keys = Keys::new();
    let (mut log, _d1, r1, k1) = person(&keys);
    let next = vec![dev(&keys.make("r1b")), kit(&k1)];
    log.append(vec![], next, 110, &r1, &[]).expect("append");
    let entries = log.entries().to_vec();

    assert_log_error(replay(&[], &[]), "the key log is empty", "log_empty");
    assert_log_error(Log::open(vec![], &[]), "the key log is empty", "log_empty");
    let long = vec![entries[0].clone(); id_core::log::MAX_ENTRIES + 1];
    assert_log_error(
        replay(&long, &[]),
        "the key log is too long",
        "log_too_long",
    );

    let reversed = vec![entries[1].clone(), entries[0].clone()];
    assert_log_error(
        replay(&reversed, &[]),
        "key log entry 0 is malformed",
        "log_malformed",
    );
    let doubled = vec![entries[0].clone(), entries[0].clone()];
    assert_log_error(
        replay(&doubled, &[]),
        "key log entry 1 is malformed",
        "log_malformed",
    );

    let mut bytes = entries[1].to_bytes().expect("encode");
    let at = bytes.len() - 1;
    bytes[at] ^= 1;
    let tampered = Signed::from_bytes(&bytes).expect("decode");
    assert_log_error(
        replay(&[entries[0].clone(), tampered], &[]),
        "the signature of key log entry 1 does not verify",
        "log_bad_signature",
    );
}

#[test]
fn a_bad_first_entry_is_refused_with_its_words() {
    let keys = Keys::new();
    let (d1, other) = (keys.make("d1"), keys.make("other"));
    assert_log_error(
        Log::create(Kind::Person, None, vec![add(&d1)], vec![], 100, &other),
        "the first key log entry is not signed by a key it adds",
        "log_genesis_signer",
    );
    let short = PublicKey {
        alg: KeyAlg::P256,
        bytes: vec![4; 33],
    };
    assert_log_error(
        Log::create(Kind::Person, None, vec![Op::add(short)], vec![], 100, &d1),
        "key log entry 0 is malformed",
        "log_malformed",
    );
    // An entry too large to encode is refused as malformed too.
    let many: Vec<Op> = (0..2_000u32)
        .map(|i| {
            let mut bytes = vec![0u8; 32];
            bytes[..4].copy_from_slice(&i.to_be_bytes());
            Op::add(PublicKey::new(KeyAlg::Ed25519, bytes).expect("key"))
        })
        .collect();
    assert_log_error(
        Log::create(Kind::Person, None, many, vec![], 100, &d1),
        "key log entry 0 is malformed",
        "log_malformed",
    );
    assert_log_error(
        Log::create(
            Kind::Person,
            None,
            vec![add(&d1)],
            vec![],
            100,
            &keys.gone("gone"),
        ),
        "the key store refused to sign the key log entry",
        "log_signing_failed",
    );
}

#[test]
fn an_entry_that_breaks_the_rules_is_refused_with_its_words() {
    let keys = Keys::new();
    let (mut log, d1, r1, k1) = person(&keys);
    let r1b = keys.make("r1b");
    let good = vec![dev(&r1b), kit(&k1)];

    assert_log_error(
        log.append(vec![], good.clone(), 99, &r1, &[]),
        "key log entry 1 does not follow the entry before it",
        "log_broken_chain",
    );
    assert_log_error(
        log.append(vec![], good.clone(), 110, &d1, &[]),
        "key log entry 1 is signed by a key the entry before it did not commit to",
        "log_not_committed",
    );
    assert_log_error(
        log.append(vec![], vec![dev(&r1), kit(&k1)], 110, &r1, &[]),
        "key log entry 1 commits again to the key that signed it",
        "log_key_reused",
    );
    assert_log_error(
        log.append(vec![], vec![dev(&r1b)], 110, &r1, &[]),
        "key log entry 1 changes the recovery keys without a recovery key",
        "log_recovery_changed",
    );
    let binding = Binding {
        scheme: "eth".into(),
        subject: vec![1; 20],
        proof: vec![2; 65],
    };
    assert_log_error(
        log.append(vec![Op::Bind(binding)], good.clone(), 110, &r1, &[]),
        "a binding in key log entry 1 has no checker or its proof does not verify",
        "log_bad_binding",
    );
    assert_log_error(
        log.append(vec![], good, 110, &keys.gone("gone"), &[]),
        "the key store refused to sign the key log entry",
        "log_signing_failed",
    );
    assert_eq!(log.state().seq, 0, "nothing was added");
}

#[test]
fn a_fork_is_refused_with_its_words_either_way_round() {
    let keys = Keys::new();
    let (mut real, _d1, r1, k1) = person(&keys);
    let mut forged = real.clone();
    let next = vec![dev(&keys.make("r1b")), kit(&k1)];
    real.append(vec![], next, 110, &r1, &[]).expect("real");
    let next = vec![dev(&keys.make("x")), kit(&keys.make("k2"))];
    forged.append(vec![], next, 110, &k1, &[]).expect("forged");

    let mut directory = Directory::default();
    directory.accept(real.entries(), &[]).expect("real first");
    assert_log_error(
        directory.accept(forged.entries(), &[]),
        "the key log parts ways with the one accepted before at entry 1, \
         with an entry signed by a recovery key",
        "log_fork",
    );

    let mut directory = Directory::default();
    directory
        .accept(forged.entries(), &[])
        .expect("forged first");
    assert_log_error(
        directory.accept(real.entries(), &[]),
        "the key log parts ways with the one accepted before at entry 1",
        "log_fork",
    );
}
