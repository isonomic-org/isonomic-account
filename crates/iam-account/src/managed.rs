// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The email login's managed key in the account's key log.
//!
//! The managed key is a rotation key committed under the role `device`,
//! like any computer's. So it can add a computer and move the log on by
//! one entry, and it cannot touch the recovery commitments: the recovery
//! kit outranks it and can remove it. Each managed key signs once and the
//! entry it signs commits the next one. This version of the log does not
//! name which commitment is the managed one; the computer keeps its
//! fingerprint, as the email login reports it.

use crate::AccountError;
use id_core::log::{BindingCheck, Commitment, Log, Op, Role, State};
use id_core::{Digest, PublicKey, Signer, Timestamp};

/// The managed key's commitment, by the fingerprint of its rotation key.
pub fn managed(key: Digest) -> Commitment {
    Commitment {
        key,
        role: Role::Device,
    }
}

fn role_of(state: &State, key: &Digest) -> Option<Role> {
    let mut roles = state.next.iter().filter(|c| c.key == *key).map(|c| c.role);
    let first = roles.next()?;
    Some(if roles.any(|r| r == Role::Recovery) {
        Role::Recovery
    } else {
        first
    })
}

/// True when `next` commits `key` once, as a managed key, and not under
/// any other role.
fn commits_once(next: &[Commitment], key: Digest) -> bool {
    let mut found = next.iter().filter(|c| c.key == key);
    found.next() == Some(&managed(key)) && found.next().is_none()
}

/// True when the log's current commitments include `key` as a managed key.
/// The log cannot tell a managed key from a computer's rotation key, so
/// `key` is the fingerprint the email login reported.
pub fn has_managed(state: &State, key: &Digest) -> bool {
    role_of(state, key) == Some(Role::Device)
}

/// Email sign-in on this computer: one entry, signed by the computer's own
/// rotation key, that commits the email login's first managed key. It adds
/// and removes no key, so the identity and its address stay as they were.
///
/// `next` is every commitment after the entry; it must commit `key` under
/// the role `device` and nowhere else.
pub fn commit_managed_entry<'a>(
    log: &'a mut Log,
    key: Digest,
    next: Vec<Commitment>,
    at: Timestamp,
    rotation_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    if has_managed(log.state(), &key) || !commits_once(&next, key) {
        return Err(AccountError::BadEntry);
    }
    log.append(Vec::new(), next, at, rotation_key, checks)
        .map_err(AccountError::Log)
}

/// The managed key that signs an admission and the one it commits next, by
/// their fingerprints. `now` is as recorded when it was committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handover {
    pub now: Digest,
    pub then: Digest,
}

/// The email login lets a new computer in: one entry, signed by the current
/// managed key, that adds the computer's device key and commits the next
/// managed key `keys.then`. It does nothing else, and the recovery
/// commitments stay as they were. `managed_key` must be `keys.now`.
///
/// Whether the email code alone is enough is [`crate::Account::admit`]'s
/// answer, checked before this is called.
pub fn admit_entry<'a>(
    log: &'a mut Log,
    device: PublicKey,
    keys: Handover,
    next: Vec<Commitment>,
    at: Timestamp,
    managed_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let Handover { now, then } = keys;
    if managed_key.public_key().fingerprint() != now || !has_managed(log.state(), &now) {
        return Err(AccountError::NotManaged);
    }
    if log.state().keys.contains_key(&device) {
        return Err(AccountError::BadEntry);
    }
    if !commits_once(&next, then) || next.iter().any(|c| c.key == now) {
        return Err(AccountError::BadEntry);
    }
    let recovery = |n: &[Commitment]| {
        let mut r: Vec<Digest> = n
            .iter()
            .filter(|c| c.role == Role::Recovery)
            .map(|c| c.key)
            .collect();
        r.sort();
        r
    };
    if recovery(&next) != recovery(&log.state().next) {
        return Err(AccountError::BadEntry);
    }
    log.append(vec![Op::add(device)], next, at, managed_key, checks)
        .map_err(AccountError::Log)
}

/// The recovery kit takes the email login's key out of the account: one
/// entry, signed by a recovery key, whose commitments leave out the managed
/// key. Only the kit can; a computer's rotation key is refused here, and
/// the email login cannot stop it.
pub fn remove_managed_entry<'a>(
    log: &'a mut Log,
    key: Digest,
    next: Vec<Commitment>,
    at: Timestamp,
    recovery_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    if !has_managed(log.state(), &key) {
        return Err(AccountError::NotManaged);
    }
    let signer = recovery_key.public_key().fingerprint();
    if role_of(log.state(), &signer) != Some(Role::Recovery) {
        return Err(AccountError::NotRecovery);
    }
    if next.iter().any(|c| c.key == key) {
        return Err(AccountError::BadEntry);
    }
    log.append(Vec::new(), next, at, recovery_key, checks)
        .map_err(AccountError::Log)
}
