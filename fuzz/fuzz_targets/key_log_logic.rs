// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A key log built from the input as a program, every entry signed by a
//! test key, so the rules behind the signature check are reached. Every way
//! of reading the log must give the same answer: replaying it, opening it,
//! its key history and a directory. Each entry survives encoding, every
//! shorter log verifies too, and a directory takes an older copy without
//! going back and refuses a log that parts ways.
#![no_main]

use id_core::log::{replay, Directory, Entry, Log, LogError, Op, DOMAIN};
use id_core::{from_cbor, to_cbor, KeyResolver, PrincipalId, Signed};
use id_fuzz::{build_log, checks, Reader};
use id_stream::KeyHistory;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    let Some(built) = build_log(&mut r, 12) else {
        return;
    };
    let checks = checks();
    let (entries, state) = (&built.entries, &built.state);

    // What the state says about the log it came from.
    let first = entries.first().expect("a built log has entries");
    let last = entries.last().expect("a built log has entries");
    assert_eq!(state.id, PrincipalId::from_genesis(&first.id(DOMAIN)));
    assert_eq!(state.head, last.id(DOMAIN));
    assert_eq!(state.seq + 1, entries.len() as u64);
    assert!(state.keys.contains_key(first.signer()) || entries.len() > 1);
    assert!(state.keys.keys().all(|k| k.has_valid_len()));

    // Each entry survives storage, and its body encodes back to itself.
    let mut times = Vec::new();
    for (n, signed) in (0u64..).zip(entries) {
        let bytes = signed.to_bytes().expect("an entry encodes");
        assert_eq!(&Signed::from_bytes(&bytes).expect("and decodes"), signed);
        let body: Entry = from_cbor(signed.payload()).expect("a verified entry decodes");
        assert_eq!(body.seq, n);
        assert_eq!(to_cbor(&body).expect("encode"), signed.payload());
        times.push(body.at);
    }
    assert!(times.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(times.last(), Some(&state.at));

    // The other readers agree with `replay`.
    let log = Log::open(entries.clone(), &checks).expect("a verified log opens");
    assert_eq!(log.state(), state);
    assert_eq!(log.id(), &state.id);
    let history = KeyHistory::from_log(entries, &checks).expect("and has a history");
    assert_eq!((history.id(), history.head()), (&state.id, state.head));
    let held: BTreeSet<_> = history.current_keys().collect();
    assert_eq!(held, state.keys.keys().collect::<BTreeSet<_>>());
    for key in state.keys.keys() {
        assert!(history.holds(key));
    }

    // Every key ever added has a history; one never added has none.
    for signed in entries {
        let body: Entry = from_cbor(signed.payload()).expect("decode");
        for op in &body.ops {
            if let Op::AddKey { key, .. } = op {
                assert!(!history.periods(key).is_empty());
            }
        }
    }

    // A shorter log verifies, and a directory that has seen the whole log
    // takes the shorter one without going back.
    let cut = 1 + usize::from(r.byte()) % entries.len();
    let shorter = replay(&entries[..cut], &checks).expect("a prefix verifies");
    assert_eq!(shorter.seq + 1, cut as u64);
    let mut directory = Directory::default();
    assert_eq!(directory.accept(&entries[..cut], &checks), Ok(&shorter));
    assert_eq!(directory.accept(entries, &checks), Ok(state));
    let version = directory.version();
    assert_eq!(directory.accept(&entries[..cut], &checks), Ok(state));
    assert_eq!(directory.accept(entries, &checks), Ok(state));
    assert_eq!(directory.version(), version);
    for key in state.keys.keys() {
        assert!(directory.is_current_key(&state.id, key, state.at));
    }

    // A log that leaves an entry out is refused, by itself and by the
    // directory.
    if cut < entries.len() {
        let mut gap = entries.clone();
        gap.remove(cut - 1);
        assert!(replay(&gap, &checks).is_err());
        assert!(directory.accept(&gap, &checks).is_err());
        assert_eq!(directory.state(&state.id), Some(state));
    }
    assert_eq!(replay(&[], &checks), Err(LogError::Empty));
});
