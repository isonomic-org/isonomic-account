// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The recovery kit.
//!
//! A kit is 24 words on paper and nothing else. The words stand for a
//! 256-bit seed, and everything the kit can do is derived from that seed:
//!
//! ```text
//! phrase (24 words: 256 random bits and a checksum)
//!   └─ seed
//!        ├─ HKDF(seed, "isonomic-id/v1", "recovery" ‖ u32 i) → Ed25519 recovery key i
//!        └─ HKDF(seed, "isonomic-id/v1", "eth" ‖ counter)    → the Ethereum key
//! ```
//!
//! - **The kit keeps no state.** Recovery key `i` signs one log entry, which
//!   commits to key `i + 1`. To recover, [`RecoveryKit::find`] derives keys
//!   in order until one matches a recovery commitment at the head of the
//!   log.
//! - **A kit is never stored on a device.** It exists in memory while an
//!   identity is set up and while one is recovered, and its seed is wiped
//!   when it is dropped. A host shows the phrase once, asks for it back, and
//!   commits to key 0.
//! - **The words are not a wallet.** They use the standard word list and
//!   checksum, but the keys are not derived the way wallets derive theirs.
//!   Typing the words into a wallet shows an unrelated account, and exposes
//!   the phrase to that wallet; tell people not to.
//!
//! The seed carries 256 bits, so nothing is stretched and there is no
//! passphrase.

mod phrase;

pub use phrase::{word_list, Phrase, PhraseError, LIST_SHA256, PHRASE_WORDS};

use id_core::log::{Commitment, Role, State, MAX_ENTRIES};
use id_core::{Error, KeyAlg, PublicKey, Signer};
use id_eth::EthKey;
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fmt;
use zeroize::Zeroizing;

/// The salt of every derivation from a kit's seed.
const SALT: &[u8] = b"isonomic-id/v1";

/// How many recovery keys [`RecoveryKit::find`] tries. A log has at most
/// this many entries, and each recovery key signs one, so no kit gets
/// further.
pub const MAX_RECOVERY_KEYS: u32 = MAX_ENTRIES as u32;

struct Len32;

impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// A recovery kit, in memory only for as long as it is needed.
pub struct RecoveryKit {
    seed: Zeroizing<[u8; 32]>,
}

impl RecoveryKit {
    /// A new kit from the system's random generator.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        // The system generator failing is not a state this library can run in.
        SystemRandom::new()
            .fill(seed.as_mut_slice())
            .expect("system random generator");
        RecoveryKit { seed }
    }

    /// The kit a person typed in.
    pub fn restore(typed: &str) -> Result<Self, PhraseError> {
        Phrase::parse(typed).map(|phrase| Self::from_phrase(&phrase))
    }

    /// The kit a checked phrase stands for.
    pub fn from_phrase(phrase: &Phrase) -> Self {
        RecoveryKit {
            seed: phrase.seed(),
        }
    }

    /// The words to write down. They are the whole kit.
    pub fn phrase(&self) -> Phrase {
        Phrase::from_seed(&self.seed)
    }

    /// Recovery key `index`. Key 0 is committed to when the identity is
    /// made; key `i + 1` when key `i` signs.
    pub fn recovery_key(&self, index: u32) -> RecoveryKey {
        let mut secret = Zeroizing::new([0u8; 32]);
        let info = [b"recovery".as_slice(), &index.to_be_bytes()];
        // Neither step can fail: 32 bytes is a valid HKDF-SHA256 output
        // length, and every 32 bytes are an Ed25519 seed.
        hkdf::Salt::new(hkdf::HKDF_SHA256, SALT)
            .extract(self.seed.as_slice())
            .expand(&info, Len32)
            .and_then(|okm| okm.fill(secret.as_mut_slice()))
            .expect("32 bytes from HKDF");
        let pair = Ed25519KeyPair::from_seed_unchecked(secret.as_slice()).expect("an Ed25519 seed");
        RecoveryKey { index, pair }
    }

    /// The commitment to recovery key `index`, for an entry's `next`.
    pub fn commitment(&self, index: u32) -> Commitment {
        Commitment::recovery(&self.recovery_key(index).public_key())
    }

    /// The recovery key this kit may sign the next entry of a log with: the
    /// first one whose fingerprint `state` commits to as a recovery key.
    /// `None` means the kit is not this identity's, or is spent: a later
    /// kit replaced it.
    ///
    /// After signing with key `i`, commit to [`RecoveryKit::commitment`]
    /// `(i + 1)` to keep this kit, or to key 0 of a new kit to replace it.
    pub fn find(&self, state: &State) -> Option<RecoveryKey> {
        let committed: Vec<_> = state
            .next
            .iter()
            .filter(|c| c.role == Role::Recovery)
            .map(|c| c.key)
            .collect();
        if committed.is_empty() {
            return None;
        }
        (0..MAX_RECOVERY_KEYS)
            .map(|index| self.recovery_key(index))
            .find(|key| committed.contains(&key.public_key().fingerprint()))
    }

    /// The identity's Ethereum key, the same from the same words every time.
    pub fn eth_key(&self) -> EthKey {
        EthKey::from_seed(&self.seed)
    }
}

impl fmt::Debug for RecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKit")
    }
}

/// One of a kit's recovery keys: a rotation key with the recovery role. It
/// signs one log entry.
pub struct RecoveryKey {
    index: u32,
    pair: Ed25519KeyPair,
}

impl RecoveryKey {
    /// Which of the kit's keys this is.
    pub fn index(&self) -> u32 {
        self.index
    }
}

impl Signer for RecoveryKey {
    fn public_key(&self) -> PublicKey {
        PublicKey {
            alg: KeyAlg::Ed25519,
            bytes: self.pair.public_key().as_ref().to_vec(),
        }
    }

    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.pair.sign(framed).as_ref().to_vec())
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryKey({})", self.index)
    }
}
