// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One identity through many years: device rotations and recoveries from
//! words typed carelessly, an Ethereum binding brought back by the kit, a
//! kit replaced, and a second verifier that only ever sees bytes.

use id_core::log::{replay, Commitment, Directory, Kind, Log, LogError, Op};
use id_core::{KeyAlg, KeyResolver, Signed, Signer};
use id_eth::{bound_address, EthBinding};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use id_recovery::{Phrase, PhraseError, RecoveryKit};
use std::sync::Arc;
use std::time::Instant;

/// The words of `kit.1` in `vectors/kit/vectors.txt`.
const KIT_1: &str = "legal winner thank year wave sausage worth useful legal winner thank \
                     year wave sausage worth useful legal winner thank year wave sausage \
                     worth title";

/// The same words, as someone might type them.
fn carelessly(words: &str) -> String {
    words
        .split(' ')
        .enumerate()
        .map(|(i, w)| match i % 3 {
            0 => w.to_uppercase(),
            1 => format!("\t{w}  "),
            _ => format!("\n{}", w[..1].to_uppercase() + &w[1..]),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn an_identity_survives_fifty_recoveries_and_a_new_kit() {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let mut n = 0;
    let mut make = || {
        n += 1;
        StoredKey::generate(store.clone(), KeyAlg::Ed25519, &format!("k{n}")).expect("key")
    };
    let kit = RecoveryKit::restore(KIT_1).expect("the vector words");
    let (mut device, mut rotation) = (make(), make());
    let next = vec![
        Commitment::device(&rotation.public_key()),
        kit.commitment(0),
    ];
    let ops = vec![Op::add(device.public_key())];
    let mut log = Log::create(Kind::Person, None, ops, next, 1_000, &device).expect("create");
    let id = log.id().clone();
    let checks: [&dyn id_core::log::BindingCheck; 1] = [&EthBinding];
    let bind = kit.eth_key().bind(&id);
    let address = kit.eth_key().address();
    drop(kit);

    let mut verifier = Directory::default();
    let mut at = 1_000;
    for round in 0..50u32 {
        // An everyday change from the device: a new signing key.
        at += 10;
        let (new_device, new_rotation) = (make(), make());
        let mut ops = vec![
            Op::RemoveKey(device.public_key()),
            Op::add(new_device.public_key()),
        ];
        if round == 0 {
            ops.push(Op::Bind(bind.clone()));
        }
        let kit_now = log.state().next[1];
        let next = vec![Commitment::device(&new_rotation.public_key()), kit_now];
        log.append(ops, next, at, &rotation, &checks)
            .expect("device change");
        rotation.destroy().expect("used once");
        (device, rotation) = (new_device, new_rotation);

        // The device is lost. The words, typed in again, sign the next entry.
        at += 10;
        let kit = RecoveryKit::restore(&carelessly(KIT_1)).expect("careless words");
        let key = kit.find(log.state()).expect("this kit's turn");
        assert_eq!(key.index(), round);
        let (new_device, new_rotation) = (make(), make());
        let ops = vec![
            Op::RemoveKey(device.public_key()),
            Op::add(new_device.public_key()),
        ];
        let next = vec![
            Commitment::device(&new_rotation.public_key()),
            kit.commitment(round + 1),
        ];
        log.append(ops, next, at, &key, &checks).expect("recovery");
        // The lost device's rotation key can no longer sign anything.
        let stale = log.append(Vec::new(), Vec::new(), at, &rotation, &checks);
        assert!(matches!(stale, Err(LogError::NotCommitted(_))));
        (device, rotation) = (new_device, new_rotation);

        let bytes: Vec<Vec<u8>> = log
            .entries()
            .iter()
            .map(|e| e.to_bytes().expect("encode"))
            .collect();
        let shown: Vec<Signed> = bytes
            .iter()
            .map(|b| Signed::from_bytes(b).expect("decode"))
            .collect();
        let state = verifier.accept(&shown, &checks).expect("a continuation");
        assert_eq!(state.id, id);
        assert_eq!(bound_address(state), Some(address));
        assert_eq!(state.keys.len(), 1);
        assert!(verifier.is_current_key(&id, &device.public_key(), at));
    }
    assert_eq!(log.state().seq, 100);

    // The kit is replaced; the old words are spent from then on.
    let old = RecoveryKit::restore(KIT_1).expect("words");
    let key = old.find(log.state()).expect("still the old kit's turn");
    let new = RecoveryKit::generate();
    let next = vec![Commitment::device(&make().public_key()), new.commitment(0)];
    log.append(Vec::new(), next, at + 1, &key, &checks)
        .expect("new kit");
    let started = Instant::now();
    assert!(old.find(log.state()).is_none(), "the old words are spent");
    let searched = started.elapsed();
    assert!(
        searched.as_secs() < 30,
        "searching every key took {searched:?}"
    );
    assert_eq!(new.find(log.state()).map(|k| k.index()), Some(0));
    assert_eq!(
        replay(log.entries(), &checks).expect("replays"),
        *log.state()
    );
    assert_eq!(
        verifier
            .accept(log.entries(), &checks)
            .expect("accepted")
            .seq,
        101
    );
}

#[test]
fn phrases_with_one_word_changed_are_refused_without_naming_it() {
    let words: Vec<&str> = KIT_1.split_whitespace().collect();
    let list = id_recovery::word_list();
    let mut passed = 0;
    for position in 0..words.len() {
        for step in [1, 7, 300, 2047] {
            let mut changed = words.clone();
            let index = list.binary_search(&words[position]).expect("on the list");
            changed[position] = list[(index + step) % list.len()];
            match Phrase::parse(&changed.join(" ")) {
                Err(PhraseError::Checksum) => {}
                // About one change in 256 still adds up by chance.
                Ok(_) => passed += 1,
                Err(e) => panic!("unexpected {e:?}"),
            }
            let shown = Phrase::parse(&changed.join(" "))
                .err()
                .map(|e| e.to_string());
            for word in &changed {
                assert!(!shown.as_deref().unwrap_or("").contains(word));
            }
        }
    }
    assert!(passed < 4, "{passed} changed phrases still added up");
}
