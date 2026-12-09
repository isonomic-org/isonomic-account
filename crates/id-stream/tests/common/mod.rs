// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys, authors and rows shared by the stream tests.

#![allow(dead_code)]

use id_core::log::{Commitment, Directory, Kind, Log, Op};
use id_core::{Digest, Error, KeyAlg, PublicKey, Signer};
use id_stream::{chain_bytes, row_data, Checkpoint, Head, SignedCheckpoint, StreamId};
use ring::signature::{Ed25519KeyPair, KeyPair};

/// An Ed25519 key made from a number, so every run is the same.
pub struct Ed(pub Ed25519KeyPair);

impl Ed {
    pub fn new(n: u64) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&n.to_be_bytes());
        seed[31] = 0x57;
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

pub const STREAM: StreamId = StreamId([0x51; 16]);
pub const NOW: u64 = 1_000;

pub fn rows(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("row {i}").into_bytes()).collect()
}

pub fn head_of(stream: &StreamId, rows: &[Vec<u8>]) -> Head {
    let mut at = None;
    for row in rows {
        at = Some(chain_bytes(stream, at.as_ref(), row).expect("chain"));
    }
    at.expect("at least one row")
}

pub fn digests(rows: &[Vec<u8>]) -> Vec<Digest> {
    rows.iter().map(|r| row_data(r)).collect()
}

/// An author whose log adds `first`, then replaces it with `second`.
pub struct Author {
    pub log: Log,
    pub first: Ed,
    pub second: Ed,
    pub rotation: [Ed; 2],
}

pub fn author() -> Author {
    let first = Ed::new(1);
    let rotation = [Ed::new(100), Ed::new(101)];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(first.public_key())],
        vec![Commitment::device(&rotation[0].public_key())],
        100,
        &first,
    )
    .expect("create");
    Author {
        log,
        first,
        second: Ed::new(2),
        rotation,
    }
}

impl Author {
    /// Replaces the first key with the second at stated time 200.
    pub fn replace(&mut self) {
        let ops = vec![
            Op::RemoveKey(self.first.public_key()),
            Op::add(self.second.public_key()),
        ];
        let next = vec![Commitment::device(&self.rotation[1].public_key())];
        self.log
            .append(ops, next, 200, &self.rotation[0], &[])
            .expect("replace");
    }

    pub fn directory(&self) -> Directory {
        let mut dir = Directory::default();
        dir.accept(self.log.entries(), &[]).expect("accept");
        dir
    }

    pub fn checkpoint(&self, by: &Ed, head: Head, at: u64) -> SignedCheckpoint {
        Checkpoint::new(self.log.id().clone(), STREAM, head, at)
            .sign(by)
            .expect("sign")
    }
}

pub fn author_with_seed(n: u64) -> Author {
    let first = Ed::new(n * 10);
    let rotation = [Ed::new(n * 10 + 1), Ed::new(n * 10 + 2)];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(first.public_key())],
        vec![Commitment::device(&rotation[0].public_key())],
        100,
        &first,
    )
    .expect("create");
    Author {
        log,
        first,
        second: Ed::new(n * 10 + 3),
        rotation,
    }
}

/// A small, fixed pseudo-random sequence (xorshift64*).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}
