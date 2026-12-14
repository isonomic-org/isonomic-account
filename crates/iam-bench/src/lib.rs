// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Fixtures for the benchmarks in `benches/`, kept here so tests can hold
//! them to what the benchmarks claim to measure.
//!
//! Every key is derived from a fixed seed, so two runs build the same logs
//! (apart from the random nonce in each genesis entry). Nothing here is
//! used by the product.
//!
//! Run the benchmarks with `cargo bench -p iam-bench`; the numbers are in
//! `docs/benchmarks.md`.

use iam_account::managed::{commit_managed_entry, managed, Handover, Joining};
use iam_account::{Account, Email};
use id_core::log::{Commitment, Kind, Log, LogError, Op};
use id_core::{Error, KeyAlg, PublicKey, Signer, Timestamp};
use id_eth::{EthBinding, EthKey};
use id_recovery::RecoveryKit;
use ring::signature::{Ed25519KeyPair, KeyPair};

/// The word-list standard's public all-zero test phrase. Only for
/// benchmarks and tests.
pub const KIT_WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

/// The time of every genesis entry here; entry `n` is written at `T0 + n`.
pub const T0: Timestamp = 1_000;

/// The Ethereum binding check, ready to pass to a log.
pub const ETH: &EthBinding = &EthBinding;

/// An Ed25519 key from a fixed seed: `tag` names the fixture, `index` the
/// key within it.
pub struct Ed(Ed25519KeyPair);

impl Ed {
    /// The key for `tag` and `index`. The same arguments give the same key.
    pub fn new(tag: u8, index: u64) -> Self {
        let mut seed = [tag; 32];
        seed[..8].copy_from_slice(&index.to_be_bytes());
        // Every 32 bytes are an Ed25519 seed.
        Ed(Ed25519KeyPair::from_seed_unchecked(&seed).expect("an Ed25519 seed"))
    }
}

impl Signer for Ed {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyAlg::Ed25519, self.0.public_key().as_ref().to_vec()).expect("32 bytes")
    }

    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(framed).as_ref().to_vec())
    }
}

const DEVICE: u8 = 1;
const ROTATION: u8 = 2;
const MANAGED: u8 = 3;
const JOINING: u8 = 4;

/// The rotation key that signs entry `n` (from 1) of a [`person`] log.
pub fn rotation(n: u64) -> Ed {
    Ed::new(ROTATION, n)
}

/// The fixed recovery kit of every fixture.
pub fn kit() -> RecoveryKit {
    RecoveryKit::restore(KIT_WORDS).expect("the public test phrase")
}

fn device_commitment(key: &Ed) -> Commitment {
    Commitment::device(&key.public_key())
}

/// A person's log with `len` entries: a genesis entry that adds the
/// computer's device key, then `len - 1` entries each signed by the
/// committed rotation key and committing the next one. Every entry also
/// commits recovery key 0 of [`kit`]. The next entry is signed by
/// [`rotation`]`(len)`.
pub fn person(len: usize) -> Log {
    person_with(len, kit().commitment(0))
}

/// As [`person`], committing `recovery` instead of [`kit`]'s key 0.
pub fn person_with(len: usize, recovery: Commitment) -> Log {
    let device = Ed::new(DEVICE, 0);
    let first_next = vec![device_commitment(&rotation(1)), recovery];
    let add = Op::add(device.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], first_next, T0, &device).expect("genesis");
    for n in 1..len as u64 {
        append_rotation(&mut log, n, recovery).expect("an entry");
    }
    log
}

/// Appends entry `n` of a [`person`] log: no change but the next rotation
/// key, signed by [`rotation`]`(n)`.
pub fn append_rotation(log: &mut Log, n: u64, recovery: Commitment) -> Result<(), LogError> {
    let next = vec![device_commitment(&rotation(n + 1)), recovery];
    log.append(Vec::new(), next, T0 + n, &rotation(n), &[])?;
    Ok(())
}

/// A one-entry log whose head commits recovery key `index` of [`kit`]: what
/// a person who has already recovered `index` times holds. Built by
/// committing that key directly, which a host never does, so building it
/// costs one key however large `index` is.
pub fn recovered(index: u32) -> Log {
    person_with(1, kit().commitment(index))
}

/// A person who has signed in with email on one computer: [`person`]
/// `(1)`, then the entry that commits the email login's first managed key.
/// The account is the email account it became.
pub struct EmailAccount {
    pub account: Account,
    pub log: Log,
}

/// The managed key number `n` of an email account.
pub fn managed_key(n: u64) -> Ed {
    Ed::new(MANAGED, n)
}

/// The managed key's commitment and this computer's next rotation key after
/// email sign-in on [`person`]`(1)`.
pub fn sign_in_next() -> Vec<Commitment> {
    let recovery = kit().commitment(0);
    vec![
        device_commitment(&rotation(2)),
        managed(managed_key(1).public_key().fingerprint()),
        recovery,
    ]
}

/// Signs [`person`]`(1)` in with email and returns the account and its log.
pub fn email_account() -> EmailAccount {
    let mut log = person(1);
    let next = sign_in_next();
    let key = managed_key(1).public_key().fingerprint();
    commit_managed_entry(&mut log, key, next, T0 + 1, &rotation(1), &[]).expect("sign in");
    let local = Account::local(log.id().clone());
    let account = local
        .sign_in_with_email(Email::parse("ana@example.com").expect("an address"))
        .expect("email sign-in");
    EmailAccount { account, log }
}

/// A new computer joining an email account: its device key and its first
/// rotation key, and the handover from managed key 1 to managed key 2.
pub fn joining() -> (Joining, Handover) {
    let joining = Joining {
        key: Ed::new(JOINING, 0).public_key(),
        rotation: Ed::new(JOINING, 1).public_key().fingerprint(),
    };
    let keys = Handover {
        now: managed_key(1).public_key().fingerprint(),
        then: managed_key(2).public_key().fingerprint(),
    };
    (joining, keys)
}

/// A person whose log binds the Ethereum key of [`kit`]: [`person`]`(1)`
/// and one entry with the binding.
pub fn wallet_log() -> Log {
    let mut log = person(1);
    let binding = kit_eth().bind(log.id());
    let next = vec![device_commitment(&rotation(2)), kit().commitment(0)];
    log.append(vec![Op::Bind(binding)], next, T0 + 1, &rotation(1), &[ETH])
        .expect("bind");
    log
}

/// The Ethereum key of [`kit`].
pub fn kit_eth() -> EthKey {
    kit().eth_key()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iam_account::managed::{admission_next, admit_entry, has_managed};
    use iam_account::{AccountKind, JoinWay};
    use id_core::log::replay;

    #[test]
    fn person_logs_have_the_asked_length_and_verify() {
        for len in [1, 2, 17] {
            let log = person(len);
            assert_eq!(log.entries().len(), len);
            let state = replay(log.entries(), &[]).expect("verifies");
            assert_eq!(state.seq, len as u64 - 1);
            let mut longer = log.clone();
            append_rotation(&mut longer, len as u64, kit().commitment(0)).expect("next entry");
        }
    }

    #[test]
    fn the_kit_finds_its_key_in_a_recovered_log() {
        for index in [0, 3] {
            let log = recovered(index);
            let key = kit().find(log.state()).expect("this kit's");
            assert_eq!(key.index(), index);
        }
        assert!(RecoveryKit::generate().find(person(1).state()).is_none());
        let stranger = person_with(1, RecoveryKit::generate().commitment(0));
        assert!(kit().find(stranger.state()).is_none());
    }

    #[test]
    fn email_sign_in_and_admission_work_on_the_fixtures() {
        let EmailAccount { account, mut log } = email_account();
        assert_eq!(account.kind(), AccountKind::Email);
        let m1 = managed_key(1).public_key().fingerprint();
        assert!(has_managed(log.state(), &m1));
        account.admit(JoinWay::EmailCode).expect("code alone");
        let (joining, keys) = joining();
        let next = admission_next(log.state(), keys, joining.rotation);
        let state = admit_entry(&mut log, joining, keys, next, T0 + 2, &managed_key(1), &[])
            .expect("admitted");
        assert_eq!(state.keys.len(), 2);
    }

    #[test]
    fn the_wallet_log_binds_the_kit_wallet() {
        let log = wallet_log();
        Log::open(log.entries().to_vec(), &[ETH]).expect("binding checks");
        let account = Account::local(log.id().clone())
            .connect_wallet(log.state())
            .expect("connect");
        assert_eq!(account.wallet_address(), Some(kit_eth().address()));
    }
}
