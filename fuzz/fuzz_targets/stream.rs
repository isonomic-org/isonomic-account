// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Rows from the input, chained into a stream and covered by a checkpoint.
//! The rows verify from row 0 and from every earlier head; changing one byte
//! of one row, dropping a row or adding one never verifies.
#![no_main]

use id_stream::{
    chain_bytes, row_data, verify_checkpoint, Checkpoint, Expected, Head, StreamError, StreamId,
};
use id_testkit::{TestPrincipal, TestWorld};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const STREAM: StreamId = StreamId([7; 16]);

fn scene() -> &'static (TestWorld, TestPrincipal) {
    static SCENE: OnceLock<(TestWorld, TestPrincipal)> = OnceLock::new();
    SCENE.get_or_init(|| {
        let mut world = TestWorld::new();
        let author = world.principal("author");
        (world, author)
    })
}

fuzz_target!(|data: &[u8]| {
    let (world, author) = scene();
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let rows = parts(rest, 32);
    if rows.is_empty() {
        return;
    }
    let mut heads: Vec<Head> = Vec::new();
    for row in &rows {
        heads.push(chain_bytes(&STREAM, heads.last(), row).expect("chain"));
    }
    let last = *heads.last().expect("rows");
    let cp = Checkpoint::new(author.id.clone(), STREAM, last, 1)
        .sign(&author.key)
        .expect("sign");
    let digests: Vec<_> = rows.iter().map(|r| row_data(r)).collect();
    let check = |from: Option<&Head>, d: Vec<_>| {
        let expected = Expected {
            stream: &STREAM,
            author: &author.id,
            from,
        };
        verify_checkpoint(&cp, expected, d, world, 1, None)
    };

    let whole = check(None, digests.clone()).expect("the rows verify");
    assert!(whole.is_verified());
    for (k, head) in heads.iter().enumerate() {
        let tail = check(Some(head), digests[k + 1..].to_vec()).expect("a suffix verifies");
        assert_eq!(tail.id, whole.id);
    }

    // One byte of one row changed.
    let i = usize::from(pick) % rows.len();
    let mut changed = rows[i].to_vec();
    if changed.is_empty() {
        changed.push(pick);
    } else {
        let j = usize::from(pick) % changed.len();
        changed[j] ^= 1 | (pick >> 1);
    }
    let mut d = digests.clone();
    d[i] = row_data(&changed);
    assert_eq!(check(None, d).err(), Some(StreamError::Broken));

    // A row dropped or added.
    let mut fewer = digests.clone();
    fewer.remove(i);
    assert!(check(None, fewer).is_err());
    let mut more = digests.clone();
    more.insert(i, row_data(&changed));
    assert!(check(None, more).is_err());
});

/// Splits input into parts, each preceded by a two-byte big-endian length.
fn parts(mut data: &[u8], max: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while out.len() < max && data.len() >= 2 {
        let n = usize::from(u16::from_be_bytes([data[0], data[1]]));
        let end = (2 + n).min(data.len());
        out.push(&data[2..end]);
        data = &data[end..];
    }
    out
}
