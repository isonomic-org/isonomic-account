// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared by the edge-case tests: seeds that are the same on every run, and
//! a second, plain implementation of the word encoding to hold the real one
//! against.
#![allow(dead_code)]

use id_core::Digest;
use id_recovery::{word_list, RecoveryKit, PHRASE_WORDS};
use ring::digest::{digest, SHA256};

/// Seed number `n`: 256 bits that look random and never change.
pub fn seed(n: u32) -> [u8; 32] {
    *Digest::of("kit-edge-test", &n.to_be_bytes()).as_bytes()
}

/// The 24 list positions that stand for `seed`: its 256 bits, then the
/// first 8 bits of its SHA-256, in groups of 11.
pub fn indices_of(seed: &[u8; 32]) -> [usize; PHRASE_WORDS] {
    let sum = digest(&SHA256, seed).as_ref()[0];
    let bits: Vec<usize> = seed
        .iter()
        .chain(std::iter::once(&sum))
        .flat_map(|byte| (0..8).rev().map(move |i| usize::from(byte >> i & 1)))
        .collect();
    let mut out = [0; PHRASE_WORDS];
    for (slot, group) in out.iter_mut().zip(bits.chunks(11)) {
        *slot = group.iter().fold(0, |n, bit| n << 1 | bit);
    }
    out
}

/// The first 256 bits that 24 list positions carry; the last 8 bits, the
/// checksum, are dropped without being checked.
pub fn seed_from(indices: &[usize; PHRASE_WORDS]) -> [u8; 32] {
    let bits: Vec<u8> = indices
        .iter()
        .flat_map(|index| (0..11).rev().map(move |i| (index >> i & 1) as u8))
        .collect();
    let mut out = [0u8; 32];
    for (byte, group) in out.iter_mut().zip(bits.chunks(8)) {
        *byte = group.iter().fold(0, |n, bit| n << 1 | bit);
    }
    out
}

/// The words at these list positions, one space apart.
pub fn join(indices: &[usize]) -> String {
    let list = word_list();
    let words: Vec<&str> = indices.iter().map(|&i| list[i]).collect();
    words.join(" ")
}

/// The phrase that stands for `seed`.
pub fn words_of(seed: &[u8; 32]) -> String {
    join(&indices_of(seed))
}

/// The kit of seed number `n`.
pub fn kit(n: u32) -> RecoveryKit {
    RecoveryKit::restore(&words_of(&seed(n))).expect("a valid phrase")
}
