// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The 24 words a person writes down.
//!
//! The words are the standard 2048-word English list and checksum, so paper
//! and steel backups made for that standard hold a kit as it is: 256 random
//! bits, then the first 8 bits of their SHA-256, cut into 24 groups of 11
//! bits, one word each.
//!
//! Nothing here prints a word. An error names a position, never the word at
//! it, and a phrase's `Debug` shows nothing.

use ring::digest::{digest, SHA256};
use std::fmt;
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

/// The list itself, one word per line, in order.
const LIST: &str = include_str!("english.txt");

/// The published SHA-256 of the list file. A test holds the bundled file to
/// it.
pub const LIST_SHA256: &str = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

/// How many words a recovery phrase has.
pub const PHRASE_WORDS: usize = 24;

/// Bits one word carries.
const WORD_BITS: usize = 11;

/// The seed's bytes followed by the one checksum byte.
const PACKED: usize = 33;

/// The 2048 words, in list order, which is alphabetical.
pub fn word_list() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| LIST.lines().collect())
}

/// What is wrong with a typed phrase. Names a position (from 0), never a
/// word, so an error is safe to show and to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhraseError {
    /// Not [`PHRASE_WORDS`] words; this many were given.
    Count(usize),
    /// The word at this position is not on the list.
    NotAWord {
        /// Which word, counting from 0.
        position: usize,
    },
    /// Every word is on the list, but they do not add up: one is wrong or
    /// out of place.
    Checksum,
}

impl fmt::Display for PhraseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PhraseError::Count(n) => write!(f, "a recovery phrase has 24 words, not {n}"),
            PhraseError::NotAWord { position } => {
                write!(f, "word {} is not on the word list", position + 1)
            }
            PhraseError::Checksum => write!(f, "the words do not add up: one is wrong"),
        }
    }
}

impl std::error::Error for PhraseError {}

/// A valid recovery phrase: 24 list words whose checksum holds, lowercase,
/// one space apart. Wiped from memory when dropped.
#[derive(Clone)]
pub struct Phrase(Zeroizing<String>);

impl Phrase {
    /// Reads what a person typed. Case and spacing do not matter; everything
    /// else does. Only the letters a to z, in either case, are letters: a
    /// look-alike character from elsewhere in Unicode is not on the list.
    pub fn parse(text: &str) -> Result<Self, PhraseError> {
        seed_of(text).map(|seed| Self::from_seed(&seed))
    }

    /// The phrase that stands for `seed`.
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        let mut packed = Zeroizing::new([0u8; PACKED]);
        packed[..32].copy_from_slice(seed);
        packed[32] = checksum(seed);
        let list = word_list();
        let mut text = Zeroizing::new(String::with_capacity(PHRASE_WORDS * 9));
        let (mut acc, mut bits) = (0u32, 0usize);
        for &byte in packed.iter() {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            while bits >= WORD_BITS {
                bits -= WORD_BITS;
                if !text.is_empty() {
                    text.push(' ');
                }
                text.push_str(list[((acc >> bits) & 0x7ff) as usize]);
            }
            acc &= (1 << bits) - 1;
        }
        acc.zeroize();
        Phrase(text)
    }

    /// The seed the words stand for.
    pub(crate) fn seed(&self) -> Zeroizing<[u8; 32]> {
        // A `Phrase` only ever holds text that parsed.
        seed_of(&self.0).expect("a phrase is valid by construction")
    }

    /// The words, one space apart. Call this only to show them to the
    /// person; never log the result.
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Phrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Phrase(24 words)")
    }
}

fn checksum(seed: &[u8; 32]) -> u8 {
    digest(&SHA256, seed).as_ref()[0]
}

/// Checks typed words and returns the 256 bits they carry.
fn seed_of(text: &str) -> Result<Zeroizing<[u8; 32]>, PhraseError> {
    let count = text.split_whitespace().count();
    if count != PHRASE_WORDS {
        return Err(PhraseError::Count(count));
    }
    let list = word_list();
    let mut packed = Zeroizing::new([0u8; PACKED]);
    let (mut acc, mut bits, mut filled) = (0u32, 0usize, 0usize);
    for (position, typed) in text.split_whitespace().enumerate() {
        // Only A to Z fold to list letters. Unicode case folding would also
        // read the kelvin sign as a `k`.
        let word = Zeroizing::new(typed.to_ascii_lowercase());
        let index = list
            .binary_search(&word.as_str())
            .map_err(|_| PhraseError::NotAWord { position })?;
        acc = (acc << WORD_BITS) | index as u32;
        bits += WORD_BITS;
        while bits >= 8 {
            bits -= 8;
            packed[filled] = (acc >> bits) as u8;
            filled += 1;
        }
        acc &= (1 << bits) - 1;
    }
    acc.zeroize();
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&packed[..32]);
    if packed[32] != checksum(&seed) {
        return Err(PhraseError::Checksum);
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundled_list_is_the_published_one() {
        let hash = digest(&SHA256, LIST.as_bytes());
        assert_eq!(id_core::hex(hash.as_ref()), LIST_SHA256);
        let list = word_list();
        assert_eq!(list.len(), 2048);
        assert!(list.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
    }
}
