// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The computers in an account, read from its key log, and signing out.

use crate::AccountError;
use id_core::log::{BindingCheck, Commitment, Entry, Log, Op, State};
use id_core::{from_cbor, Digest, PublicKey, Signer, Timestamp};
use std::collections::BTreeMap;

/// A device key of the account: one computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// The computer's device key.
    pub key: PublicKey,
    /// The position of the entry that added the key.
    pub added_in: u64,
    /// When that entry says it was written.
    pub added_at: Timestamp,
}

/// The account's current device keys, oldest first, with the entry that
/// added each. Names are the engine's; the log carries none.
#[must_use]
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
#[must_use]
pub fn new_computers(seen: &[Device], now: &[Device]) -> Vec<Device> {
    now.iter()
        .filter(|d| !seen.iter().any(|s| s.key == d.key))
        .cloned()
        .collect()
}

/// The commitments after this computer signs out: the current ones without
/// its own rotation key `rotation`, which signs the entry and commits no
/// successor. Every other commitment stays as it was. This is the `next`
/// [`sign_out_entry`] takes.
///
/// It checks nothing: a fingerprint the log does not commit leaves the
/// commitments as they are, and the log then refuses the entry.
#[must_use]
pub fn sign_out_next(state: &State, rotation: &Digest) -> Vec<Commitment> {
    state
        .next
        .iter()
        .filter(|c| c.key != *rotation)
        .copied()
        .collect()
}

/// Signs this computer out of the account: one entry that removes its own
/// device key, signed by its committed rotation key. It needs no network;
/// the change reaches the chain when the computer is next online. The
/// person's sign-out still waits while "Only this device" is on
/// ([`crate::Step::SignOut`]), since it also tells the email login and the
/// account's other computers.
///
/// `next` is the account's commitments after the entry, without this
/// computer's: [`sign_out_next`] gives them. The computer then goes back to
/// a local identity of its own.
/// Nothing changes if the entry is refused.
pub fn sign_out_entry<'a>(
    log: &'a mut Log,
    own_key: &PublicKey,
    next: Vec<Commitment>,
    at: Timestamp,
    rotation_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    if !log.state().keys.contains_key(own_key) {
        return Err(AccountError::NotADevice);
    }
    let ops = vec![Op::RemoveKey(own_key.clone())];
    log.append(ops, next, at, rotation_key, checks)
        .map_err(AccountError::Log)
}
