// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Opening an identity with a kit, and the kit against the device keys:
//! which recovery key a kit finds, what a wrong phrase can do (nothing),
//! and what a device rotation key may never change.

mod common;

use common::{indices_of, join, kit, seed, words_of};
use id_core::log::{replay, Commitment, Directory, Kind, Log, LogError, Op, Role, State};
use id_core::{KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use id_recovery::{RecoveryKit, MAX_RECOVERY_KEYS};
use std::sync::Arc;

struct Keys(Arc<dyn KeyStore>, u32);

impl Keys {
    fn new() -> Self {
        Keys(Arc::new(MemoryKeyStore::new()), 0)
    }
    fn make(&mut self) -> StoredKey {
        self.1 += 1;
        StoredKey::generate(self.0.clone(), KeyAlg::Ed25519, &format!("k{}", self.1)).expect("key")
    }
}

fn dev(key: &dyn Signer) -> Commitment {
    Commitment::device(&key.public_key())
}

/// The kit's recovery key `index`, committed under the role `device`.
fn as_device(kit: &RecoveryKit, index: u32) -> Commitment {
    dev(&kit.recovery_key(index))
}

/// A new identity whose first entry commits to `next`.
fn start(keys: &mut Keys, next: Vec<Commitment>) -> Log {
    let device = keys.make();
    let ops = vec![Op::add(device.public_key())];
    Log::create(Kind::Person, None, ops, next, 100, &device).expect("create")
}

/// A person with one device rotation key and key 0 of `kit`.
fn person(keys: &mut Keys, kit: &RecoveryKit) -> (Log, StoredKey) {
    let rotation = keys.make();
    let log = start(keys, vec![dev(&rotation), kit.commitment(0)]);
    (log, rotation)
}

/// `attempt` must be refused with `error` and leave the log as it was.
fn refused(
    log: &mut Log,
    error: LogError,
    attempt: impl FnOnce(&mut Log) -> Result<State, LogError>,
) {
    let (state, entries) = (log.state().clone(), log.entries().len());
    assert_eq!(attempt(log).err(), Some(error));
    assert_eq!(*log.state(), state);
    assert_eq!(log.entries().len(), entries);
}

fn sign(
    log: &mut Log,
    ops: Vec<Op>,
    next: Vec<Commitment>,
    key: &dyn Signer,
) -> Result<State, LogError> {
    let at = log.state().at + 1;
    log.append(ops, next, at, key, &[]).cloned()
}

#[test]
fn a_kit_finds_its_key_wherever_the_commitment_stands() {
    let mut keys = Keys::new();
    let kit = kit(1);
    let (a, b, c) = (keys.make(), keys.make(), keys.make());
    let orders = [
        vec![kit.commitment(0)],
        vec![kit.commitment(0), dev(&a)],
        vec![dev(&a), kit.commitment(0), dev(&b)],
        vec![dev(&a), dev(&b), dev(&c), kit.commitment(0)],
        vec![kit.commitment(0), kit.commitment(0)],
    ];
    for next in orders {
        let log = start(&mut keys, next);
        let key = kit.find(log.state()).expect("this kit's turn");
        assert_eq!(key.index(), 0);
        // Looking changes nothing and gives the same key again.
        let again = kit.find(log.state()).expect("still");
        assert_eq!(again.public_key(), key.public_key());
        assert_eq!(key.public_key(), kit.recovery_key(0).public_key());
    }
    // Only device commitments, or none at all: no kit.
    for next in [vec![], vec![dev(&a)], vec![dev(&a), dev(&b)]] {
        let log = start(&mut keys, next);
        assert!(kit.find(log.state()).is_none());
    }
}

#[test]
fn a_kit_finds_a_key_that_was_committed_out_of_turn() {
    let mut keys = Keys::new();
    let kit = kit(2);
    let rotation = keys.make();
    // Key 5 with nothing before it.
    let log = start(&mut keys, vec![dev(&rotation), kit.commitment(5)]);
    assert_eq!(kit.find(log.state()).map(|k| k.index()), Some(5));
    // Two of its keys at once: the earlier one, whatever the order.
    for next in [
        vec![kit.commitment(7), kit.commitment(3)],
        vec![kit.commitment(3), kit.commitment(7)],
    ] {
        let mut log = start(&mut keys, next);
        let key = kit.find(log.state()).expect("a key");
        assert_eq!(key.index(), 3);
        // Signing with it and keeping key 7 leaves key 7 to be found.
        sign(&mut log, vec![], vec![kit.commitment(7)], &key).expect("signs");
        assert_eq!(kit.find(log.state()).map(|k| k.index()), Some(7));
    }
}

#[test]
fn the_last_key_a_kit_looks_for_is_the_last_a_log_has_room_for() {
    let mut keys = Keys::new();
    let kit = kit(3);
    let last = MAX_RECOVERY_KEYS - 1;
    let log = start(&mut keys, vec![kit.commitment(last)]);
    assert_eq!(kit.find(log.state()).map(|k| k.index()), Some(last));
    let log = start(&mut keys, vec![kit.commitment(MAX_RECOVERY_KEYS)]);
    assert!(kit.find(log.state()).is_none(), "past the end");
}

#[test]
fn each_of_two_kits_finds_its_own_key_and_either_can_drop_the_other() {
    let mut keys = Keys::new();
    let (first, second, stranger) = (kit(4), kit(5), kit(6));
    for dropped in [0, 1] {
        let rotation = keys.make();
        let next = vec![first.commitment(0), dev(&rotation), second.commitment(2)];
        let mut log = start(&mut keys, next);
        assert_eq!(first.find(log.state()).map(|k| k.index()), Some(0));
        assert_eq!(second.find(log.state()).map(|k| k.index()), Some(2));
        assert!(stranger.find(log.state()).is_none());

        let (signer, index, other) = match dropped {
            0 => (&second, 2, &first),
            _ => (&first, 0, &second),
        };
        let key = signer.find(log.state()).expect("its key");
        let next = vec![dev(&rotation), signer.commitment(index + 1)];
        sign(&mut log, vec![], next, &key).expect("a recovery key may");
        assert!(other.find(log.state()).is_none(), "dropped");
        assert_eq!(signer.find(log.state()).map(|k| k.index()), Some(index + 1));
        // The dropped kit's keys sign nothing from here on.
        for i in 0..4 {
            let next = vec![dev(&rotation), other.commitment(i + 1)];
            let error = LogError::NotCommitted(2);
            refused(&mut log, error, |log| {
                sign(log, vec![], next, &other.recovery_key(i))
            });
        }
    }
}

#[test]
fn a_wrong_phrase_that_adds_up_opens_nothing() {
    let mut keys = Keys::new();
    let right = indices_of(&seed(7));
    let owner = RecoveryKit::restore(&join(&right)).expect("valid");
    let (mut log, rotation) = person(&mut keys, &owner);

    // The seven other last words that add up with the same first 23, and
    // the nearest phrases with an earlier word changed that add up.
    let mut wrong = Vec::new();
    for last in (0..2048).filter(|&last| last != right[23]) {
        let mut indices = right;
        indices[23] = last;
        wrong.extend(RecoveryKit::restore(&join(&indices)).ok());
    }
    assert_eq!(wrong.len(), 7);
    for position in [0, 11, 22] {
        let found = (1..2048).find_map(|step| {
            let mut indices = right;
            indices[position] = (right[position] + step) % 2048;
            RecoveryKit::restore(&join(&indices)).ok()
        });
        wrong.push(found.expect("one in 256 adds up"));
    }

    for kit in &wrong {
        assert_ne!(kit.phrase().reveal(), owner.phrase().reveal());
        assert!(kit.find(log.state()).is_none());
        // Its keys are not the owner's, at any index tried, and sign nothing.
        for index in [0, 1] {
            let key = kit.recovery_key(index);
            assert_ne!(key.public_key(), owner.recovery_key(index).public_key());
            for next in [
                vec![dev(&rotation), kit.commitment(index + 1)],
                vec![dev(&rotation), owner.commitment(0)],
                vec![],
            ] {
                let error = LogError::NotCommitted(1);
                refused(&mut log, error, |log| sign(log, vec![], next, &key));
            }
        }
        assert_ne!(kit.eth_key().address(), owner.eth_key().address());
    }
    // The right words still open it.
    let again = RecoveryKit::restore(&words_of(&seed(7)).to_uppercase()).expect("valid");
    assert_eq!(again.find(log.state()).map(|k| k.index()), Some(0));
}

#[test]
fn a_kit_key_committed_as_a_device_key_is_a_device_key() {
    let mut keys = Keys::new();
    let (kit, other) = (kit(8), kit(9));
    // Key 0 stands under the role `device` and nothing is under `recovery`.
    let mut log = start(&mut keys, vec![as_device(&kit, 0)]);
    assert!(kit.find(log.state()).is_none(), "no recovery commitment");
    let key = kit.recovery_key(0);
    for next in [
        vec![kit.commitment(1)],
        vec![as_device(&kit, 1), other.commitment(0)],
    ] {
        let error = LogError::RecoveryChanged(1);
        refused(&mut log, error, |log| sign(log, vec![], next, &key));
    }
    // As a device key it moves the log on.
    sign(&mut log, vec![], vec![as_device(&kit, 1)], &key).expect("a device entry");
    assert!(kit.find(log.state()).is_none());
}

#[test]
fn a_key_committed_under_both_roles_signs_as_the_kit() {
    let mut keys = Keys::new();
    let (kit, new) = (kit(10), kit(11));
    let rotation = keys.make();
    let orders = [
        vec![as_device(&kit, 0), kit.commitment(0), dev(&rotation)],
        vec![kit.commitment(0), dev(&rotation), as_device(&kit, 0)],
    ];
    for next in orders {
        let mut log = start(&mut keys, next);
        let before = log.clone();
        let key = kit.find(log.state()).expect("found as a recovery key");
        assert_eq!(key.index(), 0);
        // It may replace the kit, which only a recovery key may.
        let next = vec![dev(&rotation), new.commitment(0)];
        sign(&mut log, vec![], next, &key).expect("as a recovery key");
        assert_eq!(new.find(log.state()).map(|k| k.index()), Some(0));
        assert!(kit.find(log.state()).is_none());

        // And a verifier that saw another entry first says so.
        let mut seen = before;
        let rotation2 = keys.make();
        let next = vec![as_device(&kit, 0), kit.commitment(0), dev(&rotation2)];
        sign(&mut seen, vec![], next, &rotation).expect("device entry");
        let mut directory = Directory::default();
        directory.accept(seen.entries(), &[]).expect("verifies");
        let fork = LogError::Fork {
            at: 1,
            by_recovery: true,
        };
        assert_eq!(directory.accept(log.entries(), &[]).err(), Some(fork));
    }
}

#[test]
fn a_device_key_cannot_touch_the_recovery_commitments_in_any_way() {
    let mut keys = Keys::new();
    let (kit, thief) = (kit(12), kit(13));
    let (mut log, rotation) = person(&mut keys, &kit);
    let new = keys.make();
    let own = Commitment::recovery(&new.public_key());
    let attempts = [
        // Dropping the kit, with and without a new device key.
        vec![],
        vec![dev(&new)],
        // Another kit instead, or as well.
        vec![dev(&new), thief.commitment(0)],
        vec![dev(&new), kit.commitment(0), thief.commitment(0)],
        vec![thief.commitment(0), kit.commitment(0)],
        // This kit's next key, or its key 0 put under the role `device`.
        vec![dev(&new), kit.commitment(1)],
        vec![dev(&new), kit.commitment(0), kit.commitment(1)],
        vec![dev(&new), as_device(&kit, 0)],
        // The device's own next key as a recovery key.
        vec![own, kit.commitment(0)],
        vec![dev(&new), own, kit.commitment(0)],
        vec![own],
    ];
    for next in attempts {
        let error = LogError::RecoveryChanged(1);
        let ops = vec![Op::add(new.public_key())];
        refused(&mut log, error, |log| sign(log, ops, next, &rotation));
    }
    // Nor may it sign again by committing to itself next to the kit.
    let next = vec![dev(&rotation), kit.commitment(0)];
    refused(&mut log, LogError::Reused(1), |log| {
        sign(log, vec![], next, &rotation)
    });

    // What it may do: move on, in any order, and the kit is still there.
    let next = vec![kit.commitment(0), dev(&new)];
    sign(&mut log, vec![], next, &rotation).expect("a device entry");
    assert_eq!(kit.find(log.state()).map(|k| k.index()), Some(0));
    // The same holds for every device key after it.
    let later = keys.make();
    let error = LogError::RecoveryChanged(2);
    refused(&mut log, error, |log| {
        sign(log, vec![], vec![dev(&later)], &new)
    });
}

#[test]
fn the_kit_shuts_a_device_out_and_the_device_cannot_shut_the_kit_out() {
    let mut keys = Keys::new();
    let kit = kit(14);
    let (mut log, stolen) = person(&mut keys, &kit);
    let device = log.state().keys.keys().next().expect("one key").clone();

    // The kit removes the device and its rotation key in one entry.
    let (new_device, new_rotation) = (keys.make(), keys.make());
    let key = kit.find(log.state()).expect("key 0");
    let ops = vec![
        Op::RemoveKey(device.clone()),
        Op::add(new_device.public_key()),
    ];
    let next = vec![dev(&new_rotation), kit.commitment(1)];
    let state = sign(&mut log, ops, next, &key).expect("recovery");
    assert!(!state.keys.contains_key(&device));
    assert!(state.keys.contains_key(&new_device.public_key()));

    // The stolen rotation key is no longer committed, so nothing it signs
    // is taken: not an entry that keeps the kit, not one that drops it.
    for next in [vec![kit.commitment(1)], vec![dev(&stolen)], vec![]] {
        let ops = vec![Op::add(device.clone())];
        let error = LogError::NotCommitted(2);
        refused(&mut log, error, |log| sign(log, ops, next, &stolen));
    }
    // The spent recovery key is refused the same way.
    let next = vec![dev(&new_rotation), kit.commitment(2)];
    let error = LogError::NotCommitted(2);
    refused(&mut log, error, |log| sign(log, vec![], next, &key));
    assert_eq!(kit.find(log.state()).map(|k| k.index()), Some(1));
}

#[test]
fn a_verifier_says_which_side_of_a_fork_the_kit_signed_and_takes_neither() {
    let mut keys = Keys::new();
    let kit = kit(15);
    let (start, rotation) = person(&mut keys, &kit);

    // From the same entry: the device moves on twice, and the kit recovers.
    let (r2, r3) = (keys.make(), keys.make());
    let mut by_device = start.clone();
    let next = vec![dev(&r2), kit.commitment(0)];
    sign(&mut by_device, vec![], next, &rotation).expect("device");
    let short = by_device.clone();
    let next = vec![dev(&r3), kit.commitment(0)];
    sign(&mut by_device, vec![], next, &r2).expect("device again");

    let mut by_kit = start.clone();
    let key = kit.find(by_kit.state()).expect("key 0");
    let new = keys.make();
    let next = vec![dev(&new), kit.commitment(1)];
    sign(&mut by_kit, vec![Op::add(new.public_key())], next, &key).expect("kit");

    let fork = |by_recovery| LogError::Fork { at: 1, by_recovery };
    // A verifier that saw the device's entries is shown the kit's.
    let mut directory = Directory::default();
    directory
        .accept(by_device.entries(), &[])
        .expect("verifies");
    let (version, state) = (directory.version(), by_device.state().clone());
    let refusal = directory.accept(by_kit.entries(), &[]).err();
    assert_eq!(refusal, Some(fork(true)));
    assert_eq!(directory.state(start.id()), Some(&state));
    assert_eq!(directory.version(), version, "it switched to neither");
    // Older copies of what it knows are not forks.
    for copy in [&short, &start] {
        directory
            .accept(copy.entries(), &[])
            .expect("an older copy");
        assert_eq!(directory.state(start.id()), Some(&state));
    }

    // A verifier that saw the kit's entry is shown the device's.
    let mut directory = Directory::default();
    directory.accept(by_kit.entries(), &[]).expect("verifies");
    let (version, state) = (directory.version(), by_kit.state().clone());
    for shown in [&by_device, &short] {
        let refusal = directory.accept(shown.entries(), &[]).err();
        assert_eq!(refusal, Some(fork(false)));
    }
    assert_eq!(directory.state(start.id()), Some(&state));
    assert_eq!(directory.version(), version);

    // Later on the kit's side, its next key forks from its own first entry.
    let mut again = by_kit.clone();
    let key = kit.find(again.state()).expect("key 1");
    let next = vec![dev(&new), kit.commitment(2)];
    sign(&mut again, vec![], next, &key).expect("kit");
    let mut other = by_kit.clone();
    let next = vec![dev(&r3), kit.commitment(1)];
    sign(&mut other, vec![], next, &new).expect("device");
    directory
        .accept(other.entries(), &[])
        .expect("a continuation");
    let refusal = directory.accept(again.entries(), &[]).err();
    let fork = LogError::Fork {
        at: 2,
        by_recovery: true,
    };
    assert_eq!(refusal, Some(fork));
}

/// What the walk below expects of the log at every step.
struct Model {
    kit: RecoveryKit,
    index: u32,
    spent: Vec<RecoveryKit>,
    rotation: StoredKey,
}

#[test]
fn through_any_run_of_rotations_and_recoveries_only_the_current_kit_opens() {
    let mut keys = Keys::new();
    let first = kit(100);
    let (mut log, rotation) = person(&mut keys, &first);
    let mut model = Model {
        kit: first,
        index: 0,
        spent: Vec::new(),
        rotation,
    };
    let mut verifier = Directory::default();
    let (mut recoveries, mut refusals) = (0, 0);

    for step in 0..160u32 {
        let choice = seed(5_000 + step);
        let next_seq = log.state().seq + 1;
        let new = keys.make();
        let current = model.kit.commitment(model.index);
        match choice[0] % 6 {
            // The device moves on and keeps the kit, in either order.
            0 | 1 => {
                let mut next = vec![dev(&new), current];
                if choice[1] % 2 == 1 {
                    next.reverse();
                }
                sign(&mut log, vec![], next, &model.rotation).expect("device");
                model.rotation = new;
            }
            // The device tries to change the recovery commitments.
            2 => {
                let stranger = kit(20_000 + step);
                let next = match choice[1] % 5 {
                    0 => vec![dev(&new)],
                    1 => vec![dev(&new), model.kit.commitment(model.index + 1)],
                    2 => vec![dev(&new), stranger.commitment(0)],
                    3 => vec![dev(&new), current, stranger.commitment(0)],
                    _ => vec![dev(&new), Commitment::recovery(&new.public_key())],
                };
                let error = LogError::RecoveryChanged(next_seq);
                refused(&mut log, error, |log| {
                    sign(log, vec![], next, &model.rotation)
                });
                refusals += 1;
            }
            // The kit recovers and keeps itself: its next key.
            3 | 4 => {
                let key = model.kit.find(log.state()).expect("the kit's turn");
                let next = vec![dev(&new), model.kit.commitment(model.index + 1)];
                sign(&mut log, vec![], next, &key).expect("recovery");
                // The device key from before the recovery is shut out.
                let stale = vec![dev(&new), model.kit.commitment(model.index + 1)];
                let error = LogError::NotCommitted(next_seq + 1);
                refused(&mut log, error, |log| {
                    sign(log, vec![], stale, &model.rotation)
                });
                model.rotation = new;
                model.index += 1;
                recoveries += 1;
            }
            // The kit recovers and hands over to a new kit.
            _ => {
                let key = model.kit.find(log.state()).expect("the kit's turn");
                let replacement = kit(10_000 + step);
                let next = vec![replacement.commitment(0), dev(&new)];
                sign(&mut log, vec![], next, &key).expect("a new kit");
                let old = std::mem::replace(&mut model.kit, replacement);
                // A full search by a spent kit derives every key it has, so
                // only the first few are searched in full; see the end.
                if model.spent.len() < 2 {
                    assert!(old.find(log.state()).is_none(), "the old words are spent");
                }
                model.spent.push(old);
                model.rotation = new;
                model.index = 0;
            }
        }

        // The current kit finds exactly the key the model expects.
        let found = model.kit.find(log.state()).expect("the current kit");
        assert_eq!(found.index(), model.index);
        let committed: Vec<&Commitment> = log
            .state()
            .next
            .iter()
            .filter(|c| c.role == Role::Recovery)
            .collect();
        assert_eq!(committed, [&model.kit.commitment(model.index)]);
        // A verifier that only follows along agrees at every step.
        let state = verifier.accept(log.entries(), &[]).expect("a continuation");
        assert_eq!(state, log.state());
    }

    assert!(recoveries > 20 && refusals > 10 && model.spent.len() > 10);
    // No key a spent kit ever committed, or came near, is committed now.
    for old in &model.spent {
        for index in 0..12 {
            let key = old.commitment(index).key;
            assert!(log.state().next.iter().all(|c| c.key != key));
        }
    }
    let last = model.spent.last().expect("a spent kit");
    assert!(last.find(log.state()).is_none());
    assert_eq!(replay(log.entries(), &[]).expect("replays"), *log.state());
    let reopened = Log::open(log.entries().to_vec(), &[]).expect("opens");
    let found = model.kit.find(reopened.state()).expect("the current kit");
    assert_eq!(found.index(), model.index);
}
