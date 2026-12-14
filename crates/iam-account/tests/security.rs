// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the email login's key, a computer's key or an old entry can and
//! cannot do to an account and its recovery kit, and what a computer shows
//! when it reads entries written elsewhere.

use iam_account::managed::{
    admission_next, admit_entry, commit_managed_entry, managed, remove_managed_entry, Handover,
    Joining,
};
use iam_account::{
    devices, new_computers, review, sign_out_entry, AccountError, Concern, CLOCK_SLACK,
    ROOM_WARNING,
};
use id_core::log::{Commitment, Directory, Kind, Log, LogError, Op, MAX_ENTRIES};
use id_core::{Digest, KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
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

/// An email account with two computers: `d1` signed in with email, then
/// the email login let `d2` in.
struct Two {
    store: Arc<dyn KeyStore>,
    log: Log,
    d1: StoredKey,
    d2: StoredKey,
    r1: StoredKey,
    r2: StoredKey,
    m: StoredKey,
    kit: StoredKey,
}

impl Two {
    fn rec(&self) -> Commitment {
        Commitment::recovery(&self.kit.public_key())
    }
}

fn two() -> Two {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r0, kit) = (key(&store, "d1"), key(&store, "r0"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = Op::add(d1.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], vec![dev(&r0), rec], 100, &d1).expect("new");
    let (r1, m1) = (key(&store, "r1"), key(&store, "m1"));
    let next = vec![dev(&r1), managed(fp(&m1)), rec];
    commit_managed_entry(&mut log, fp(&m1), next, 110, &r0, &[]).expect("commit");
    let (d2, r2, m2) = (key(&store, "d2"), key(&store, "r2"), key(&store, "m2"));
    let keys = Handover {
        now: fp(&m1),
        then: fp(&m2),
    };
    let joining = Joining {
        key: d2.public_key(),
        rotation: fp(&r2),
    };
    let next = admission_next(log.state(), keys, fp(&r2));
    admit_entry(&mut log, joining, keys, next, 120, &m1, &[]).expect("admit");
    Two {
        store,
        log,
        d1,
        d2,
        r1,
        r2,
        m: m2,
        kit,
    }
}

#[test]
fn signing_out_leaves_every_other_commitment_as_it_was() {
    let mut t = two();
    let before = t.log.state().clone();
    let own = t.d2.public_key();
    let (rec, spare) = (t.rec(), key(&t.store, "spare"));
    let tries = [
        // Drops the email login's key.
        vec![dev(&t.r1), rec],
        // Drops the other computer.
        vec![managed(fp(&t.m)), rec],
        // Drops the recovery commitment.
        vec![dev(&t.r1), managed(fp(&t.m))],
        // Adds a key of its own.
        vec![dev(&t.r1), managed(fp(&t.m)), dev(&spare), rec],
        // Keeps its own commitment.
        vec![dev(&t.r1), managed(fp(&t.m)), dev(&t.r2), rec],
    ];
    for next in tries {
        let r = sign_out_entry(&mut t.log, &own, next, 130, &t.r2, &[]);
        assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));
    }
    // A recovery key does not sign a computer out.
    let next = vec![dev(&t.r1), managed(fp(&t.m)), dev(&t.r2)];
    let r = sign_out_entry(&mut t.log, &own, next, 130, &t.kit, &[]);
    assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));
    assert_eq!(t.log.state(), &before, "nothing was appended");

    let next = vec![rec, managed(fp(&t.m)), dev(&t.r1)];
    let state = sign_out_entry(&mut t.log, &own, next, 130, &t.r2, &[]).expect("out");
    assert!(!state.keys.contains_key(&own));
    assert!(state.keys.contains_key(&t.d1.public_key()));
}

#[test]
fn the_kit_cannot_remove_the_managed_key_and_leave_itself_out() {
    let mut t = two();
    let before = t.log.state().clone();
    let next = vec![dev(&t.r1), dev(&t.r2)];
    let r = remove_managed_entry(&mut t.log, fp(&t.m), next, 130, &t.kit, &[]);
    assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));
    assert_eq!(t.log.state(), &before);
    let kit2 = key(&t.store, "kit2");
    let next = vec![
        dev(&t.r1),
        dev(&t.r2),
        Commitment::recovery(&kit2.public_key()),
    ];
    remove_managed_entry(&mut t.log, fp(&t.m), next, 130, &t.kit, &[]).expect("kit");
}

#[test]
fn a_removed_computer_does_not_come_back_unnoticed() {
    let mut t = two();
    let seen = devices(&t.log);
    let d2 = t.d2.public_key();
    // The kit takes the second computer out.
    let kit2 = key(&t.store, "kit2");
    let rec2 = Commitment::recovery(&kit2.public_key());
    let next = vec![dev(&t.r1), managed(fp(&t.m)), rec2];
    t.log
        .append(vec![Op::RemoveKey(d2.clone())], next, 130, &t.kit, &[])
        .expect("kit");

    // The email login's writer refuses to let the same key in again.
    let (r9, m9) = (key(&t.store, "r9"), key(&t.store, "m9"));
    let keys = Handover {
        now: fp(&t.m),
        then: fp(&m9),
    };
    let joining = Joining {
        key: d2.clone(),
        rotation: fp(&r9),
    };
    let next = admission_next(t.log.state(), keys, fp(&r9));
    let r = admit_entry(&mut t.log, joining, keys, next.clone(), 140, &t.m, &[]);
    assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));

    // Written by hand, the log takes it; the first computer, which still
    // lists the key from before, shows it as new all the same.
    let from = t.log.entries().len();
    t.log
        .append(vec![Op::add(d2.clone())], next, 140, &t.m, &[])
        .expect("by hand");
    let fresh = new_computers(&seen, &devices(&t.log));
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].key, d2);
    assert_eq!(fresh[0].added_in, 4);
    let own = t.d1.public_key();
    assert_eq!(
        review(&t.log, from, Some(&own), 140),
        vec![Concern::KeyBack { at: 4 }]
    );
}

#[test]
fn the_account_s_own_steps_raise_no_concern() {
    let mut t = two();
    let own = t.d1.public_key();
    assert_eq!(review(&t.log, 0, Some(&own), 120), vec![]);
    let next = vec![t.rec(), managed(fp(&t.m)), dev(&t.r1)];
    sign_out_entry(&mut t.log, &t.d2.public_key(), next, 130, &t.r2, &[]).expect("out");
    assert_eq!(review(&t.log, 0, Some(&own), 130), vec![]);
}

#[test]
fn an_entry_the_email_login_wrote_beyond_admission_is_shown() {
    let mut t = two();
    let from = t.log.entries().len();
    let own = t.d1.public_key();
    let (m3, x1, x2) = (
        key(&t.store, "m3"),
        key(&t.store, "x1"),
        key(&t.store, "x2"),
    );
    let ops = vec![
        Op::RemoveKey(t.d1.public_key()),
        Op::RemoveKey(t.d2.public_key()),
        Op::add(x1.public_key()),
        Op::add(x2.public_key()),
    ];
    let (y1, y2) = (key(&t.store, "y1"), key(&t.store, "y2"));
    let next = vec![managed(fp(&m3)), dev(&y1), dev(&y2), t.rec()];
    t.log
        .append(ops, next, 130, &t.m, &[])
        .expect("log rules allow it");
    let found = review(&t.log, from, Some(&own), 130);
    for concern in [
        Concern::CommitmentDropped { at: 3 },
        Concern::CommitmentsAdded { at: 3 },
        Concern::KeysRemoved { at: 3 },
        Concern::KeysAdded { at: 3 },
        Concern::ThisComputerRemoved { at: 3 },
    ] {
        assert!(found.contains(&concern), "{concern:?} in {found:?}");
    }
    assert_eq!(
        Concern::ThisComputerRemoved { at: 3 }.label(),
        "A computer was taken out of your account"
    );

    // The kit still signs after it, whatever the email login committed,
    // and its use is shown too.
    let kit2 = key(&t.store, "kit2");
    let (d9, r9) = (key(&t.store, "d9"), key(&t.store, "r9"));
    let ops = vec![
        Op::RemoveKey(x1.public_key()),
        Op::RemoveKey(x2.public_key()),
        Op::add(d9.public_key()),
    ];
    let next = vec![dev(&r9), Commitment::recovery(&kit2.public_key())];
    let state = t.log.append(ops, next, 140, &t.kit, &[]).expect("kit");
    assert_eq!(state.keys.len(), 1);
    let found = review(&t.log, from + 1, None, 140);
    assert_eq!(found, vec![Concern::KitUsed { at: 4 }]);
}

#[test]
fn an_entry_dated_far_ahead_is_shown_and_the_kit_can_still_follow_it() {
    let mut t = two();
    let from = t.log.entries().len();
    let far = 120 + 10 * CLOCK_SLACK;
    let (r3, m3, d3) = (
        key(&t.store, "r3"),
        key(&t.store, "m3"),
        key(&t.store, "d3"),
    );
    let keys = Handover {
        now: fp(&t.m),
        then: fp(&m3),
    };
    let joining = Joining {
        key: d3.public_key(),
        rotation: fp(&r3),
    };
    let next = admission_next(t.log.state(), keys, fp(&r3));
    admit_entry(&mut t.log, joining, keys, next, far, &t.m, &[]).expect("admit");
    assert_eq!(
        review(&t.log, from, None, 130),
        vec![Concern::FromTheFuture { at: 3 }]
    );
    assert_eq!(review(&t.log, from, None, far), vec![]);
    // An entry may carry the same time as the one before, so a later one,
    // the kit's included, is never shut out by the date.
    let kit2 = key(&t.store, "kit2");
    let next = vec![
        dev(&t.r1),
        dev(&t.r2),
        dev(&r3),
        Commitment::recovery(&kit2.public_key()),
    ];
    remove_managed_entry(&mut t.log, fp(&m3), next, far, &t.kit, &[]).expect("kit");
}

#[test]
fn a_replayed_or_older_copy_changes_nothing() {
    let t = two();
    let mut dir = Directory::default();
    let full = t.log.entries().to_vec();
    dir.accept(&full, &[]).expect("accept");
    let version = dir.version();
    // An older copy is accepted as already known and changes nothing.
    let state = dir.accept(&full[..2], &[]).expect("older").clone();
    assert_eq!(state.seq, 2);
    assert_eq!(dir.version(), version);
    // An entry taken from its place does not fit anywhere else.
    let mut moved = full.clone();
    moved.push(full[2].clone());
    assert_eq!(
        dir.accept(&moved, &[]).map(|_| ()),
        Err(LogError::Malformed(3))
    );
    // A second entry at the same place, by a key committed there, is a
    // fork, and the copy already accepted stays.
    let mut fork = Log::open(full[..2].to_vec(), &[]).expect("open");
    let x = key(&t.store, "x");
    fork.append(vec![], vec![dev(&x), t.rec()], 120, &t.r1, &[])
        .expect("fork");
    assert_eq!(
        dir.accept(fork.entries(), &[]).map(|_| ()),
        Err(LogError::Fork {
            at: 2,
            by_recovery: false
        })
    );
    assert_eq!(
        dir.state(t.log.id()).map(|s| s.head),
        Some(t.log.state().head)
    );
}

#[test]
fn a_log_close_to_its_longest_length_is_shown() {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let ed = |label: String| StoredKey::generate(store.clone(), KeyAlg::Ed25519, &label);
    let d = ed("d".into()).expect("key");
    let kit = ed("kit".into()).expect("key");
    let rec = Commitment::recovery(&kit.public_key());
    let mut rot = ed("r0".into()).expect("key");
    let add = Op::add(d.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], vec![dev(&rot), rec], 0, &d).expect("new");
    let len = MAX_ENTRIES - ROOM_WARNING;
    for i in 1..len {
        let next_rot = ed(format!("r{i}")).expect("key");
        log.append(vec![], vec![dev(&next_rot), rec], i as u64, &rot, &[])
            .expect("append");
        rot = next_rot;
    }
    assert_eq!(
        review(&log, len, None, len as u64),
        vec![Concern::NearlyFull { left: ROOM_WARNING }]
    );
    // Ordinary entries before it raise nothing else.
    assert_eq!(review(&log, 1, None, len as u64).len(), 1);
}
