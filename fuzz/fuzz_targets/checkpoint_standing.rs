// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A checkpoint signed by a key that an author's log, built from the input,
//! may hold now, may have held earlier or may never have held. The
//! checkpoint is stored and read back, then checked. Where its key stands
//! must match a plain reading of the log: current only when the resolver
//! says so, earlier only when a closed period of the key holds the stated
//! time, and never the author's without the author's history.
#![no_main]

use id_core::log::{Directory, Entry, Op};
use id_core::{from_cbor, KeyResolver, PrincipalId, PublicKey, Signed, Signer, Timestamp};
use id_fuzz::{build_log, checks, key, name, Reader};
use id_stream::{
    chain_bytes, row_data, verify_checkpoint, Checkpoint, Expected, Head, KeyHistory,
    SignedCheckpoint, Standing, StreamError, StreamId,
};
use libfuzzer_sys::fuzz_target;

const STREAM: StreamId = StreamId([7; 16]);

/// A resolver that knows no key.
struct Nobody;

impl KeyResolver for Nobody {
    fn is_current_key(&self, _: &PrincipalId, _: &PublicKey, _: Timestamp) -> bool {
        false
    }
}

type Mark = (u64, Timestamp);

/// The periods `key` was held for, read straight from the entries.
fn periods(entries: &[Signed], key: &PublicKey) -> Vec<(Mark, Option<Mark>)> {
    let mut out: Vec<(Mark, Option<Mark>)> = Vec::new();
    for signed in entries {
        let entry: Entry = from_cbor(signed.payload()).expect("a verified entry decodes");
        let mark = (entry.seq, entry.at);
        for op in &entry.ops {
            let open = out.last().is_some_and(|p| p.1.is_none());
            match op {
                Op::AddKey { key: k, .. } if k == key && !open => out.push((mark, None)),
                Op::RemoveKey(k) if k == key && open => {
                    out.last_mut().expect("open").1 = Some(mark);
                }
                _ => {}
            }
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    let Some(built) = build_log(&mut r, 10) else {
        return;
    };
    let checks = checks();
    let (entries, state) = (&built.entries, &built.state);
    let history = KeyHistory::from_log(entries, &checks).expect("a verified log has a history");
    let mut directory = Directory::default();
    directory.accept(entries, &checks).expect("and is accepted");

    // The checkpoint: who it names, which key signs, and a stated time at
    // or next to the time of one of the log's entries.
    let flags = r.byte();
    let signer = key(r.byte());
    let near = &entries[usize::from(r.byte()) % entries.len()];
    let near: Entry = from_cbor(near.payload()).expect("decode");
    let at = (near.at + u64::from(r.byte() % 3)).saturating_sub(1);
    let author = if flags & 1 == 0 {
        state.id.clone()
    } else {
        name(flags >> 1)
    };
    let mut rows = Vec::new();
    let mut head: Option<Head> = None;
    for _ in 0..1 + (flags >> 3) % 3 {
        let row = [r.byte()];
        head = Some(chain_bytes(&STREAM, head.as_ref(), &row).expect("chain"));
        rows.push(row_data(&row));
    }
    let signed = Checkpoint::new(author.clone(), STREAM, head.expect("rows"), at)
        .sign(signer)
        .expect("sign");
    let stored = signed.to_bytes().expect("encode");
    let read = SignedCheckpoint::from_bytes(&stored).expect("decode");
    assert_eq!(read, signed);

    let knows_keys = flags & 0x40 == 0;
    let resolver: &dyn KeyResolver = if knows_keys { &directory } else { &Nobody };
    let with_history = flags & 0x80 == 0;
    let expected = Expected {
        stream: &STREAM,
        author: &state.id,
        from: None,
    };
    let result = verify_checkpoint(
        &read,
        expected,
        rows,
        resolver,
        at,
        with_history.then_some(&history),
    );
    if author != state.id {
        assert_eq!(result.err(), Some(StreamError::WrongAuthor));
        return;
    }
    let checked = result.expect("the rows and the signature verify");
    let public = signer.public_key();
    assert_eq!(checked.id, signed.id());
    assert_eq!(&checked.checkpoint, signed.checkpoint());
    assert_eq!(checked.signer, public);

    let current = knows_keys && state.keys.contains_key(&public);
    let held = periods(entries, &public);
    let closed = held.last().is_some_and(|p| p.1.is_some());
    let standing = if current {
        Standing::Current
    } else if !with_history || !closed {
        Standing::NotTheAuthors
    } else {
        held.iter()
            .find_map(|&(added, removed)| {
                let removed = removed?;
                (added.1 <= at && at < removed.1).then_some(Standing::Earlier { added, removed })
            })
            .unwrap_or(Standing::OutsidePeriod)
    };
    assert_eq!(checked.standing, standing);
    assert_eq!(checked.is_verified(), current);
});
