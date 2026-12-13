// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log under load: the longest log, random histories checked against
//! a model of the rules, and logs with random bytes changed.

use id_core::log::{replay, Commitment, Directory, Kind, Log, LogError, Op, Role, MAX_ENTRIES};
use id_core::{Error, KeyAlg, PublicKey, Signed, Signer};
use ring::signature::{Ed25519KeyPair, KeyPair};

/// An Ed25519 key made from a number, so every run is the same.
struct Ed(Ed25519KeyPair);

impl Ed {
    fn new(n: u64) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&n.to_be_bytes());
        seed[31] = 0x5a;
        Ed(Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed"))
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

/// A small, fixed pseudo-random sequence (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn dev(key: &Ed) -> Commitment {
    Commitment::device(&key.public_key())
}

fn kit(key: &Ed) -> Commitment {
    Commitment::recovery(&key.public_key())
}

/// A log of `len` entries, each signed by the device rotation key the entry
/// before committed to. Returns the log and the key the head commits to.
fn long_log(len: usize) -> (Log, Ed) {
    let signing = Ed::new(1);
    let recovery = Ed::new(2);
    let mut rotation = Ed::new(1_000);
    let next = vec![dev(&rotation), kit(&recovery)];
    let mut log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(signing.public_key())],
        next,
        0,
        &signing,
    )
    .expect("create");
    for i in 1..len as u64 {
        let following = Ed::new(1_000 + i);
        let next = vec![dev(&following), kit(&recovery)];
        log.append(Vec::new(), next, i, &rotation, &[])
            .expect("append");
        rotation = following;
    }
    (log, rotation)
}

#[test]
fn the_longest_log_replays_and_is_accepted_twice() {
    let (log, _) = long_log(MAX_ENTRIES);
    let state = replay(log.entries(), &[]).expect("replays");
    assert_eq!(state.seq, MAX_ENTRIES as u64 - 1);
    let mut directory = Directory::default();
    directory.accept(log.entries(), &[]).expect("accepted");
    directory.accept(log.entries(), &[]).expect("again");
    assert_eq!(directory.version(), 1, "the same log twice changes nothing");
    let mut longer = log.entries().to_vec();
    longer.push(longer[1].clone());
    assert_eq!(replay(&longer, &[]), Err(LogError::TooLong));
}

/// `Log::append` should refuse to grow a log past what `replay` accepts.
#[test]
fn append_stops_at_the_longest_log() {
    let (mut log, rotation) = long_log(MAX_ENTRIES);
    let next = vec![dev(&Ed::new(99_999)), kit(&Ed::new(2))];
    let appended = log.append(Vec::new(), next, u64::MAX, &rotation, &[]);
    assert_eq!(appended.err(), Some(LogError::TooLong));
    assert_eq!(log.entries().len(), MAX_ENTRIES, "nothing was added");
    assert_eq!(log.state().seq, MAX_ENTRIES as u64 - 1);
    Log::open(log.entries().to_vec(), &[]).expect("still opens");
}

/// What the model expects of one attempted entry.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Try {
    Device,
    Recovery,
    Uncommitted,
    Reuse,
    DeviceSwapsKit,
    Backwards,
}

#[test]
fn random_histories_follow_the_rules_and_replay_to_the_same_state() {
    for seed in 1..=40u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut fresh = 10_000 * seed;
        let mut key = || {
            fresh += 1;
            Ed::new(fresh)
        };
        let first = key();
        let (mut device, mut recovery) = (key(), key());
        let next = vec![dev(&device), kit(&recovery)];
        let mut log = Log::create(
            Kind::Person,
            None,
            vec![Op::add(first.public_key())],
            next,
            100,
            &first,
        )
        .expect("create");
        let mut signing = vec![first.public_key()];
        let mut at = 100;
        let mut directory = Directory::default();
        directory.accept(log.entries(), &[]).expect("first");

        for _ in 0..30 {
            let attempt = match rng.below(6) {
                0 => Try::Device,
                1 => Try::Recovery,
                2 => Try::Uncommitted,
                3 => Try::Reuse,
                4 => Try::DeviceSwapsKit,
                _ => Try::Backwards,
            };
            let (new_device, new_recovery, new_signing) = (key(), key(), key());
            let mut ops = vec![Op::add(new_signing.public_key())];
            if signing.len() > 1 && rng.below(2) == 0 {
                ops.push(Op::RemoveKey(signing[0].clone()));
            }
            let when = if attempt == Try::Backwards {
                at - 1
            } else {
                at + rng.below(3)
            };
            let stranger = key();
            let (signer, next, expected) = match attempt {
                Try::Device => (
                    &device,
                    vec![dev(&new_device), kit(&recovery)],
                    Ok(Role::Device),
                ),
                Try::Recovery => (
                    &recovery,
                    vec![dev(&new_device), kit(&new_recovery)],
                    Ok(Role::Recovery),
                ),
                Try::Uncommitted => (
                    &stranger,
                    vec![dev(&new_device), kit(&recovery)],
                    Err(LogError::NotCommitted(log.state().seq + 1)),
                ),
                Try::Reuse => (
                    &device,
                    vec![dev(&device), kit(&recovery)],
                    Err(LogError::Reused(log.state().seq + 1)),
                ),
                Try::DeviceSwapsKit => (
                    &device,
                    vec![dev(&new_device), kit(&new_recovery)],
                    Err(LogError::RecoveryChanged(log.state().seq + 1)),
                ),
                Try::Backwards => (
                    &device,
                    vec![dev(&new_device), kit(&recovery)],
                    Err(LogError::BrokenChain(log.state().seq + 1)),
                ),
            };
            let ok = expected.is_ok();
            let before = log.state().clone();
            let got = log.append(ops.clone(), next, when, signer, &[]).cloned();
            match expected {
                Ok(role) => {
                    let state = got.unwrap_or_else(|e| panic!("{attempt:?} refused: {e}"));
                    at = when;
                    for op in &ops {
                        match op {
                            Op::AddKey { key, .. } => signing.push(key.clone()),
                            Op::RemoveKey(key) => signing.retain(|k| k != key),
                            _ => {}
                        }
                    }
                    let mut want: Vec<_> = signing.clone();
                    want.sort();
                    let have: Vec<_> = state.keys.keys().cloned().collect();
                    assert_eq!(have, want, "seed {seed}: signing keys");
                    device = new_device;
                    if role == Role::Recovery {
                        recovery = new_recovery;
                    }
                }
                Err(e) => {
                    assert_eq!(got.err(), Some(e), "seed {seed}: {attempt:?}");
                    assert_eq!(*log.state(), before, "a refused entry changes nothing");
                }
            }
            let version = directory.version();
            let known = directory
                .accept(log.entries(), &[])
                .expect("accepted")
                .clone();
            assert_eq!(known, *log.state());
            assert_eq!(directory.version() > version, ok);
        }
        let shown: Vec<Signed> = log
            .entries()
            .iter()
            .map(|e| Signed::from_bytes(&e.to_bytes().expect("encode")).expect("decode"))
            .collect();
        assert_eq!(replay(&shown, &[]).expect("replays"), *log.state());
    }
}

#[test]
fn a_log_with_any_byte_changed_never_verifies_as_something_else() {
    let (log, _) = long_log(12);
    let bytes: Vec<Vec<u8>> = log
        .entries()
        .iter()
        .map(|e| e.to_bytes().expect("encode"))
        .collect();
    let mut rng = Rng(77);
    let mut decoded = 0;
    for _ in 0..4_000 {
        let mut copy = bytes.clone();
        let entry = rng.below(copy.len() as u64) as usize;
        let at = rng.below(copy[entry].len() as u64) as usize;
        copy[entry][at] ^= 1 << rng.below(8);
        let Ok(shown) = copy
            .iter()
            .map(|b| Signed::from_bytes(b))
            .collect::<Result<Vec<_>, _>>()
        else {
            continue;
        };
        decoded += 1;
        if let Ok(state) = replay(&shown, &[]) {
            assert_eq!(shown, log.entries(), "only the real log verifies");
            assert_eq!(state, *log.state());
        }
    }
    assert!(decoded > 1_000, "most changes still decode: {decoded}");
}

#[test]
fn a_directory_keeps_the_first_branch_it_saw() {
    let (log, rotation) = long_log(6);
    let mut real = log.clone();
    let mut forged = log.clone();
    let kit_key = Ed::new(2);
    real.append(
        Vec::new(),
        vec![dev(&Ed::new(50)), kit(&kit_key)],
        10,
        &rotation,
        &[],
    )
    .expect("real");
    forged
        .append(
            vec![Op::add(Ed::new(66).public_key())],
            vec![dev(&Ed::new(51)), kit(&kit_key)],
            10,
            &rotation,
            &[],
        )
        .expect("forged");
    let mut directory = Directory::default();
    directory.accept(real.entries(), &[]).expect("real");
    assert_eq!(
        directory.accept(forged.entries(), &[]).err(),
        Some(LogError::Fork {
            at: 6,
            by_recovery: false
        })
    );
    // An older copy is answered with what the directory already knows.
    let known = directory.accept(&log.entries()[..3], &[]).expect("older");
    assert_eq!(known.seq, 6);
    assert_eq!(directory.version(), 1);
}

/// The specification gives every scheme one key length. A log should not
/// accept a signing key that no signature can ever match.
#[test]
fn a_log_refuses_a_key_of_the_wrong_length() {
    // Empty, far too short, one byte either side of the right length, and
    // for P-256 the compressed form, which version 1 does not use.
    let wrong = [
        (KeyAlg::P256, vec![0, 3, 33, 64, 66]),
        (KeyAlg::Ed25519, vec![0, 3, 31, 33, 65]),
    ];
    for (alg, lens) in wrong {
        for len in lens {
            let bad = PublicKey {
                alg,
                bytes: vec![4; len],
            };
            assert!(!bad.has_valid_len(), "{alg:?} of {len} bytes");
            let first = Ed::new(7);
            let made = Log::create(
                Kind::Person,
                None,
                vec![Op::add(first.public_key()), Op::add(bad.clone())],
                vec![dev(&Ed::new(8))],
                0,
                &first,
            );
            assert_eq!(
                made.err(),
                Some(LogError::Malformed(0)),
                "{alg:?} of {len} bytes in the first entry"
            );

            // The same key added in a later entry is refused there, and the
            // log stays as it was.
            let (mut log, rotation) = long_log(3);
            let before = log.state().clone();
            let next = vec![dev(&Ed::new(99_999)), kit(&Ed::new(2))];
            let added = log.append(vec![Op::add(bad)], next, u64::MAX, &rotation, &[]);
            assert_eq!(
                added.err(),
                Some(LogError::Malformed(3)),
                "{alg:?} of {len} bytes in a later entry"
            );
            assert_eq!(*log.state(), before);
            assert_eq!(log.entries().len(), 3);
        }
    }
}
