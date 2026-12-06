// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Recovering an identity from the words alone.

use id_core::log::{Commitment, Directory, Kind, Log, LogError, Op};
use id_core::{KeyAlg, KeyResolver, Signed, Signer};
use id_eth::{bound_address, EthBinding};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use id_recovery::RecoveryKit;
use std::sync::Arc;

struct Keys(Arc<dyn KeyStore>);

impl Keys {
    fn new() -> Self {
        Keys(Arc::new(MemoryKeyStore::new()))
    }
    fn make(&self, label: &str) -> StoredKey {
        StoredKey::generate(self.0.clone(), KeyAlg::P256, label).expect("key")
    }
}

fn dev(key: &StoredKey) -> Commitment {
    Commitment::device(&key.public_key())
}

fn add(key: &StoredKey) -> Op {
    Op::add(key.public_key())
}

/// A person with one device and a kit. Only the words are returned: the
/// kit itself is dropped, as it is after setup.
fn person(keys: &Keys) -> (Log, StoredKey, StoredKey, String) {
    let kit = RecoveryKit::generate();
    let (d1, r1) = (keys.make("d1"), keys.make("r1"));
    let next = vec![dev(&r1), kit.commitment(0)];
    let log = Log::create(Kind::Person, None, vec![add(&d1)], next, 100, &d1).expect("create");
    let words = kit.phrase().reveal().to_string();
    (log, d1, r1, words)
}

#[test]
fn a_lost_device_is_replaced_from_the_words_alone_twice() {
    let keys = Keys::new();
    let (mut log, d1, _lost_r1, words) = person(&keys);
    let id = log.id().clone();

    // The device binds the kit's Ethereum key while it still has the kit.
    // (Here the kit is typed back in to do it.)
    let kit = RecoveryKit::restore(&words).expect("the words");
    let address = kit.eth_key().address();

    // The device is lost. On a new computer the words find recovery key 0,
    // which removes the old device, admits a new one, brings the Ethereum
    // key back and commits to key 1.
    let key = kit.find(log.state()).expect("this kit's turn");
    assert_eq!(key.index(), 0);
    let (d2, r2) = (keys.make("d2"), keys.make("r2"));
    let ops = vec![
        Op::RemoveKey(d1.public_key()),
        add(&d2),
        Op::Bind(kit.eth_key().bind(&id)),
    ];
    let next = vec![dev(&r2), kit.commitment(1)];
    log.append(ops, next, 110, &key, &[&EthBinding])
        .expect("recover");
    drop(kit);

    // That device is lost too. The same words work again, with key 1.
    let kit = RecoveryKit::restore(&words).expect("the words");
    let key = kit.find(log.state()).expect("still this kit's turn");
    assert_eq!(key.index(), 1);
    let (d3, r3) = (keys.make("d3"), keys.make("r3"));
    let ops = vec![Op::RemoveKey(d2.public_key()), add(&d3)];
    let next = vec![dev(&r3), kit.commitment(2)];
    let state = log
        .append(ops, next, 120, &key, &[&EthBinding])
        .expect("again");
    assert_eq!(state.id, id);
    assert_eq!(bound_address(state), Some(address));
    assert_eq!(kit.eth_key().address(), address);

    // A verifier that gets only bytes agrees.
    let shown: Vec<Signed> = log
        .entries()
        .iter()
        .map(|e| Signed::from_bytes(&e.to_bytes().expect("encode")).expect("decode"))
        .collect();
    let mut directory = Directory::default();
    directory.accept(&shown, &[&EthBinding]).expect("verifies");
    assert!(directory.is_current_key(&id, &d3.public_key(), 0));
    assert!(!directory.is_current_key(&id, &d1.public_key(), 0));
    assert!(!directory.is_current_key(&id, &d2.public_key(), 0));
}

#[test]
fn a_used_recovery_key_and_a_strange_kit_cannot_sign() {
    let keys = Keys::new();
    let (mut log, _d1, _r1, words) = person(&keys);
    let kit = RecoveryKit::restore(&words).expect("the words");

    // Another person's kit finds nothing and its keys are refused.
    let other = RecoveryKit::generate();
    assert!(other.find(log.state()).is_none());
    let r = keys.make("r");
    let next = vec![dev(&r), kit.commitment(0)];
    let tried = log.append(vec![], next, 110, &other.recovery_key(0), &[]);
    assert_eq!(tried.err(), Some(LogError::NotCommitted(1)));

    // A recovery key may not commit to itself again.
    let key = kit.find(log.state()).expect("key 0");
    let tried = log.append(vec![], vec![dev(&r), kit.commitment(0)], 110, &key, &[]);
    assert_eq!(tried.err(), Some(LogError::Reused(1)));

    // Used properly, key 0 is spent: only key 1 signs next.
    let next = vec![dev(&r), kit.commitment(1)];
    log.append(vec![], next, 110, &key, &[]).expect("rotate");
    let r2 = keys.make("r2");
    let next = vec![dev(&r2), kit.commitment(2)];
    let tried = log.append(vec![], next, 120, &kit.recovery_key(0), &[]);
    assert_eq!(tried.err(), Some(LogError::NotCommitted(2)));
    assert_eq!(kit.find(log.state()).expect("key 1").index(), 1);
}

#[test]
fn a_recovery_can_replace_the_kit_and_the_old_words_are_spent() {
    let keys = Keys::new();
    let (mut log, d1, _r1, words) = person(&keys);
    let old = RecoveryKit::restore(&words).expect("the words");
    let new = RecoveryKit::generate();

    let key = old.find(log.state()).expect("key 0");
    let (d2, r2) = (keys.make("d2"), keys.make("r2"));
    let ops = vec![Op::RemoveKey(d1.public_key()), add(&d2)];
    let next = vec![dev(&r2), new.commitment(0)];
    log.append(ops, next, 110, &key, &[]).expect("recover");

    assert!(old.find(log.state()).is_none(), "the old words are spent");
    assert_eq!(new.find(log.state()).expect("the new kit").index(), 0);
}

#[test]
fn a_device_cannot_swap_the_kit_and_a_stolen_kit_shows_as_a_fork() {
    let keys = Keys::new();
    let (mut log, _d1, r1, words) = person(&keys);
    let kit = RecoveryKit::restore(&words).expect("the words");
    let thief = RecoveryKit::generate();

    // A device rotation key may not drop the kit or commit to another.
    let r1b = keys.make("r1b");
    for next in [vec![dev(&r1b)], vec![dev(&r1b), thief.commitment(0)]] {
        let tried = log.append(vec![], next, 110, &r1, &[]);
        assert_eq!(tried.err(), Some(LogError::RecoveryChanged(1)));
    }

    // A verifier has seen the owner's next entry.
    let before = log.clone();
    let next = vec![dev(&r1b), kit.commitment(0)];
    log.append(vec![], next, 110, &r1, &[]).expect("rotate");
    let mut directory = Directory::default();
    directory.accept(log.entries(), &[]).expect("verifies");

    // Someone with the words writes a competing entry from the same place.
    // The verifier refuses it and says a recovery key signed it; a person
    // decides.
    let mut stolen = before;
    let key = kit.find(stolen.state()).expect("key 0");
    let t = keys.make("t");
    let next = vec![dev(&t), kit.commitment(1)];
    stolen
        .append(vec![add(&t)], next, 110, &key, &[])
        .expect("signs");
    let refused = directory.accept(stolen.entries(), &[]).err();
    let fork = LogError::Fork {
        at: 1,
        by_recovery: true,
    };
    assert_eq!(refused, Some(fork));
}

#[test]
fn an_identity_with_no_recovery_commitment_has_no_kit() {
    let keys = Keys::new();
    let (d1, r1) = (keys.make("d1"), keys.make("r1"));
    let log =
        Log::create(Kind::Person, None, vec![add(&d1)], vec![dev(&r1)], 100, &d1).expect("create");
    assert!(RecoveryKit::generate().find(log.state()).is_none());
}
