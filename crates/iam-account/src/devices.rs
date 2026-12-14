// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The computers in an account, read from its key log, and signing out.

use crate::AccountError;
use id_core::log::{BindingCheck, Commitment, Entry, Log, Op, Role, State};
use id_core::{from_cbor, PublicKey, Signer, Timestamp};
use std::collections::BTreeMap;

/// A device key of the account: one computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub key: PublicKey,
    /// The position of the entry that added the key.
    pub added_in: u64,
    /// When that entry says it was written.
    pub added_at: Timestamp,
}

/// The account's current device keys, oldest first, with the entry that
/// added each. Names are the engine's; the log carries none.
pub fn devices(log: &Log) -> Vec<Device> {
    let mut added: BTreeMap<PublicKey, (u64, Timestamp)> = BTreeMap::new();
    for signed in log.entries() {
        // The log was verified when it was opened, so every entry decodes.
        let Ok(entry) = from_cbor::<Entry>(signed.payload()) else {
            continue;
        };
        for op in &entry.ops {
            match op {
                Op::AddKey { key, .. } => {
                    added.insert(key.clone(), (entry.seq, entry.at));
                }
                Op::RemoveKey(key) => {
                    added.remove(key);
                }
                _ => {}
            }
        }
    }
    let current = &log.state().keys;
    let mut out: Vec<Device> = added
        .into_iter()
        .filter(|(key, _)| current.contains_key(key))
        .map(|(key, (added_in, added_at))| Device {
            key,
            added_in,
            added_at,
        })
        .collect();
    out.sort_by(|a, b| (a.added_in, &a.key).cmp(&(b.added_in, &b.key)));
    out
}

/// What every computer already in the account shows when a new one joins.
pub const NEW_COMPUTER_NOTICE: &str = "A new computer signed in to your account";

/// The computers in `now` that were not in `seen`: the ones to show
/// [`NEW_COMPUTER_NOTICE`] for, oldest first. `seen` is the list this
/// computer last showed; `now` is [`devices`] of the log just read.
pub fn new_computers(seen: &[Device], now: &[Device]) -> Vec<Device> {
    now.iter()
        .filter(|d| !seen.iter().any(|s| s.key == d.key))
        .cloned()
        .collect()
}

/// Signs this computer out of the account: one entry that removes its own
/// device key, signed by its committed rotation key. It needs no network;
/// the change reaches the chain when the computer is next online. The
/// person's sign-out still waits while "Only this device" is on
/// ([`crate::Step::SignOut`]), since it also tells the email login and the
/// account's other computers.
///
/// `next` is the account's commitments after the entry: exactly the current
/// ones without the signing rotation key's. Every other computer's
/// commitment, the email login's managed key and the recovery commitments
/// stay as they were, so signing out cannot lock anyone else out. A
/// recovery key is not this computer's and is refused here. The computer
/// then goes back to a local identity of its own. Nothing changes if the
/// entry is refused.
pub fn sign_out_entry<'a>(
    log: &'a mut Log,
    own_key: &PublicKey,
    next: Vec<Commitment>,
    at: Timestamp,
    rotation_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let state = log.state();
    if !state.keys.contains_key(own_key) {
        return Err(AccountError::NotADevice);
    }
    // A rotation key the log does not commit is the log's to refuse.
    let signer = rotation_key.public_key().fingerprint();
    let mut signer_roles = state.next.iter().filter(|c| c.key == signer);
    if let Some(first) = signer_roles.next() {
        if first.role != Role::Device || signer_roles.any(|c| c.role != Role::Device) {
            return Err(AccountError::BadEntry);
        }
        let mut expected: Vec<Commitment> = state
            .next
            .iter()
            .filter(|c| c.key != signer)
            .copied()
            .collect();
        expected.sort();
        let mut given = next.clone();
        given.sort();
        if given != expected {
            return Err(AccountError::BadEntry);
        }
    }
    let ops = vec![Op::RemoveKey(own_key.clone())];
    log.append(ops, next, at, rotation_key, checks)
        .map_err(AccountError::Log)
}
