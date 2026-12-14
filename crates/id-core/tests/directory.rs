// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A verifier's directory takes a continuation of a log it knows by
//! verifying only the new entries and the known bindings, and still refuses
//! anything changed.

use id_core::log::{replay, Binding, BindingCheck, Commitment, Directory, Kind, Log, LogError};
use id_core::{Error, KeyAlg, PrincipalId, PublicKey, Signed, Signer};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::cell::Cell;

struct Ed(Ed25519KeyPair);

impl Ed {
    fn new(n: u8) -> Self {
        Ed(Ed25519KeyPair::from_seed_unchecked(&[n; 32]).expect("seed"))
    }
}

impl Signer for Ed {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyAlg::Ed25519, self.0.public_key().as_ref().to_vec()).expect("key")
    }
    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(framed).as_ref().to_vec())
    }
}

/// Accepts every binding of the scheme `test` and counts the checks.
#[derive(Default)]
struct Counting(Cell<usize>);

impl BindingCheck for Counting {
    fn scheme(&self) -> &str {
        "test"
    }
    fn verify(&self, _id: &PrincipalId, _binding: &Binding) -> bool {
        self.0.set(self.0.get() + 1);
        true
    }
}

fn next(n: u8) -> Vec<Commitment> {
    vec![
        Commitment::device(&Ed::new(n).public_key()),
        Commitment::recovery(&Ed::new(200).public_key()),
    ]
}

/// A log of `len` entries: entry `n` is signed by key `n` and commits key
/// `n + 1`. Entry 1 binds an account of the scheme `test`.
fn log(len: u8, checks: &[&dyn BindingCheck]) -> Log {
    let add = id_core::log::Op::add(Ed::new(100).public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], next(1), 10, &Ed::new(100)).expect("genesis");
    for n in 1..len {
        let ops = if n == 1 {
            vec![id_core::log::Op::Bind(Binding {
                scheme: "test".into(),
                subject: vec![1],
                proof: vec![2],
            })]
        } else {
            Vec::new()
        };
        let at = 10 + u64::from(n);
        log.append(ops, next(n + 1), at, &Ed::new(n), checks)
            .expect("entry");
    }
    log
}

/// The envelope with the last byte of its signature changed.
fn tampered(signed: &Signed) -> Signed {
    let mut bytes = signed.to_bytes().expect("encode");
    *bytes.last_mut().expect("bytes") ^= 1;
    let back = Signed::from_bytes(&bytes).expect("decode");
    assert_eq!(back.payload(), signed.payload());
    back
}

#[test]
fn a_continuation_verifies_only_its_new_entries() {
    let check = Counting::default();
    let full = log(6, &[&check]);
    let entries = full.entries();
    let mut directory = Directory::default();
    check.0.set(0);
    directory.accept(&entries[..4], &[&check]).expect("first");
    assert_eq!(check.0.get(), 1, "entry 1's binding was checked");
    let state = directory.accept(entries, &[&check]).expect("longer");
    assert_eq!(
        check.0.get(),
        2,
        "entry 1's binding is checked again, as replay would"
    );
    assert_eq!(*state, replay(entries, &[&check]).expect("replays"));
    assert_eq!(directory.version(), 2);
    // The same log again, and an older copy, change nothing.
    directory.accept(entries, &[&check]).expect("same");
    let older = directory.accept(&entries[..2], &[&check]).expect("older");
    assert_eq!(older.seq, 5);
    assert_eq!(directory.version(), 2);
}

#[test]
fn a_known_binding_without_its_checker_is_still_refused() {
    let check = Counting::default();
    let full = log(5, &[&check]);
    let mut directory = Directory::default();
    directory
        .accept(&full.entries()[..3], &[&check])
        .expect("first");
    for shown in [full.entries(), &full.entries()[..3], &full.entries()[..2]] {
        assert_eq!(
            directory.accept(shown, &[]).err(),
            Some(LogError::Binding(1)),
            "{} entries",
            shown.len()
        );
    }
    // A copy that ends before the binding has nothing to check.
    let older = directory.accept(&full.entries()[..1], &[]).expect("older");
    assert_eq!(older.seq, 2);
    assert_eq!(directory.version(), 1);
}

#[test]
fn a_changed_signature_on_a_known_entry_is_still_refused() {
    let check = Counting::default();
    let full = log(5, &[&check]);
    let mut directory = Directory::default();
    directory
        .accept(&full.entries()[..3], &[&check])
        .expect("first");
    let mut shown = full.entries().to_vec();
    shown[2] = tampered(&shown[2]);
    assert_eq!(
        directory.accept(&shown, &[&check]).err(),
        Some(LogError::BadSignature(2))
    );
    // An older copy with a changed signature is refused too.
    assert_eq!(
        directory.accept(&shown[..3], &[&check]).err(),
        Some(LogError::BadSignature(2))
    );
    assert_eq!(directory.version(), 1);
    assert_eq!(
        directory.state(full.id()).map(|s| s.seq),
        Some(2),
        "the known log is kept"
    );
}

#[test]
fn a_bad_new_entry_is_refused_and_nothing_changes() {
    let check = Counting::default();
    let full = log(5, &[&check]);
    let mut directory = Directory::default();
    directory
        .accept(&full.entries()[..3], &[&check])
        .expect("first");
    let mut shown = full.entries().to_vec();
    shown[4] = tampered(&shown[4]);
    assert_eq!(
        directory.accept(&shown, &[&check]).err(),
        Some(LogError::BadSignature(4))
    );
    // Entry 4 in entry 3's place.
    let mut skipped = full.entries()[..3].to_vec();
    skipped.push(full.entries()[4].clone());
    assert_eq!(
        directory.accept(&skipped, &[&check]).err(),
        Some(LogError::Malformed(3))
    );
    assert_eq!(directory.version(), 1);
    assert_eq!(directory.state(full.id()).map(|s| s.seq), Some(2));
    // The good continuation is still taken.
    directory.accept(full.entries(), &[&check]).expect("good");
    assert_eq!(directory.state(full.id()).map(|s| s.seq), Some(4));
}

#[test]
fn a_fork_of_a_known_log_is_still_a_fork() {
    let check = Counting::default();
    let full = log(4, &[&check]);
    let mut directory = Directory::default();
    directory.accept(full.entries(), &[&check]).expect("first");
    let mut other = Log::open(full.entries()[..3].to_vec(), &[&check]).expect("open");
    other
        .append(Vec::new(), next(77), 99, &Ed::new(3), &[&check])
        .expect("other entry");
    assert_eq!(
        directory.accept(other.entries(), &[&check]).err(),
        Some(LogError::Fork {
            at: 3,
            by_recovery: false
        })
    );
}

#[test]
fn an_empty_log_is_refused() {
    let mut directory = Directory::default();
    assert_eq!(directory.accept(&[], &[]).err(), Some(LogError::Empty));
}
