// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! When each key was an author's, and checkpoints from removed keys.

mod common;

use common::*;
use id_core::log::{replay, Commitment, Kind, Log, Op};
use id_core::{PublicKey, Signer};
use id_stream::{verify_checkpoint, Expected, KeyHistory, SignedCheckpoint, Standing};

#[test]
fn a_checkpoint_from_a_removed_key_is_reported_and_not_verified() {
    let mut a = author();
    let rows = rows(3);
    let head = head_of(&STREAM, &rows);
    let old = a.checkpoint(&a.first, head, 150);
    a.replace();
    let dir = a.directory();
    let history = KeyHistory::from_log(a.log.entries(), &[]).expect("history");
    let check = |cp: &SignedCheckpoint, h: Option<&KeyHistory>| {
        verify_checkpoint(
            cp,
            Expected {
                stream: &STREAM,
                author: a.log.id(),
                from: None,
            },
            digests(&rows),
            &dir,
            NOW,
            h,
        )
        .expect("rows")
    };

    let seen = check(&old, Some(&history));
    assert_eq!(
        seen.standing,
        Standing::Earlier {
            added: (0, 100),
            removed: (1, 200)
        }
    );
    assert!(!seen.is_verified());
    assert_eq!(check(&old, None).standing, Standing::NotTheAuthors);

    // Stated after the removal, or before the key was added.
    let late = a.checkpoint(&a.first, head, 200);
    assert_eq!(
        check(&late, Some(&history)).standing,
        Standing::OutsidePeriod
    );
    let early = a.checkpoint(&a.first, head, 99);
    assert_eq!(
        check(&early, Some(&history)).standing,
        Standing::OutsidePeriod
    );

    // A holder of the removed key can backdate: reported, never accepted.
    let backdated = a.checkpoint(&a.first, head, 120);
    let seen = check(&backdated, Some(&history));
    assert!(matches!(seen.standing, Standing::Earlier { .. }));
    assert!(!seen.is_verified());

    // A stranger's key, and someone else's history.
    let stranger = a.checkpoint(&Ed::new(9), head, 150);
    assert_eq!(
        check(&stranger, Some(&history)).standing,
        Standing::NotTheAuthors
    );
    let other = author_with_seed(7);
    let theirs = KeyHistory::from_log(other.log.entries(), &[]).expect("history");
    assert_eq!(check(&old, Some(&theirs)).standing, Standing::NotTheAuthors);

    // An old history that still holds the key, given to a resolver that
    // knows better, is not taken as proof either way.
    let stale = KeyHistory::from_log(&a.log.entries()[..1], &[]).expect("history");
    assert_eq!(check(&old, Some(&stale)).standing, Standing::NotTheAuthors);

    // The fix: the author signs the same head again with a current key.
    let again = a.checkpoint(&a.second, head, 300);
    assert!(check(&again, Some(&history)).is_verified());
}

#[test]
fn the_history_ends_with_the_keys_replay_ends_with() {
    for run in 0..20u64 {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ run);
        let first = Ed::new(10_000 + run);
        let mut rotation = Ed::new(20_000 + run * 100);
        let mut log = Log::create(
            Kind::Person,
            None,
            vec![Op::add(first.public_key())],
            vec![Commitment::device(&rotation.public_key())],
            100,
            &first,
        )
        .expect("create");
        let pool: Vec<Ed> = (0..6).map(|i| Ed::new(30_000 + run * 10 + i)).collect();
        for step in 1..30u64 {
            let mut ops = Vec::new();
            for _ in 0..(rng.next() % 3) {
                let key = pool[(rng.next() % pool.len() as u64) as usize].public_key();
                ops.push(if rng.next() % 2 == 0 {
                    Op::add(key)
                } else {
                    Op::RemoveKey(key)
                });
            }
            let next = Ed::new(20_000 + run * 100 + step);
            log.append(
                ops,
                vec![Commitment::device(&next.public_key())],
                100 + step,
                &rotation,
                &[],
            )
            .expect("append");
            rotation = next;
        }
        // After every entry, not only the last.
        for end in 1..=log.entries().len() {
            let entries = &log.entries()[..end];
            let state = replay(entries, &[]).expect("replay");
            let history = KeyHistory::from_log(entries, &[]).expect("history");
            let held: Vec<&PublicKey> = history.current_keys().collect();
            let want: Vec<&PublicKey> = state.keys.keys().collect();
            assert_eq!(held, want, "run {run}, {end} entries");
            assert_eq!(history.head(), state.head);
        }
    }
}

#[test]
fn a_key_removed_added_and_removed_again_has_two_periods() {
    let a = author();
    let key = Ed::new(5);
    let r: Vec<Ed> = (0..4).map(|i| Ed::new(500 + i)).collect();
    let mut log = a.log.clone();
    let mut rotation = &a.rotation[0];
    let steps = [
        (vec![Op::add(key.public_key())], 110),
        (vec![Op::RemoveKey(key.public_key())], 120),
        (vec![Op::add(key.public_key())], 130),
        (vec![Op::RemoveKey(key.public_key())], 140),
    ];
    for (i, (ops, at)) in steps.into_iter().enumerate() {
        let next = vec![Commitment::device(&r[i].public_key())];
        log.append(ops, next, at, rotation, &[]).expect("append");
        rotation = &r[i];
    }
    let history = KeyHistory::from_log(log.entries(), &[]).expect("history");
    let periods = history.periods(&key.public_key());
    assert_eq!(periods.len(), 2);
    assert_eq!(
        (periods[0].added, periods[0].removed),
        ((1, 110), Some((2, 120)))
    );
    assert_eq!(
        (periods[1].added, periods[1].removed),
        ((3, 130), Some((4, 140)))
    );
    assert!(!periods[0].contains(125) && periods[1].contains(135));
}
