// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a verifier has accepted, one log per identity.

use super::{
    committed_role, replay, Binding, BindingCheck, Entry, LogError, Op, Role, State, DOMAIN,
    MAX_ENTRIES,
};
use crate::{from_cbor, Digest, KeyResolver, PrincipalId, PublicKey, Signed, Timestamp};
use std::collections::BTreeMap;

/// The logs a verifier has accepted, one per identity.
#[derive(Clone, Debug, Default)]
pub struct Directory {
    known: BTreeMap<PrincipalId, Known>,
    version: u64,
}

/// An accepted log: its entries' IDs, the digests of the whole envelopes
/// (signatures included), its bindings with the entry that made each, and
/// the state it verified to.
#[derive(Clone, Debug)]
struct Known {
    ids: Vec<Digest>,
    seals: Vec<Digest>,
    binds: Vec<(u64, Binding)>,
    state: State,
}

/// The digest of a whole envelope, so an entry already verified is known
/// again only when every byte of it is the same.
fn seal_of(n: usize, signed: &Signed) -> Result<Digest, LogError> {
    let bytes = signed
        .to_bytes()
        .map_err(|_| LogError::Malformed(n as u64))?;
    Ok(Digest::of("log-seal", &bytes))
}

/// The bindings the verified entries `log` make, with each entry's position.
fn binds_of(log: &[Signed]) -> Vec<(u64, Binding)> {
    let entries = log
        .iter()
        .filter_map(|e| from_cbor::<Entry>(e.payload()).ok());
    let ops = entries.flat_map(|e| e.ops.into_iter().map(move |op| (e.seq, op)));
    let binds = ops.filter_map(|(seq, op)| match op {
        Op::Bind(binding) => Some((seq, binding)),
        _ => None,
    });
    binds.collect()
}

/// Checks bindings already accepted again with `checks`, as [`replay`]
/// would, so a known log is answered the same whatever was passed before.
fn recheck(
    id: &PrincipalId,
    binds: &[(u64, Binding)],
    checks: &[&dyn BindingCheck],
) -> Result<(), LogError> {
    for (seq, binding) in binds {
        let check = checks.iter().find(|c| c.scheme() == binding.scheme);
        if !check.is_some_and(|c| c.verify(id, binding)) {
            return Err(LogError::Binding(*seq));
        }
    }
    Ok(())
}

impl Directory {
    /// Verifies a log and remembers it. A longer continuation of a known log
    /// replaces it; an older copy changes nothing; a log that parts ways
    /// with the known one is refused as a [`LogError::Fork`].
    ///
    /// The answer is always the one [`replay`] gives, but entries identical,
    /// signature included, to ones this directory already accepted have
    /// only their bindings checked again: a continuation costs its new
    /// entries.
    pub fn accept(
        &mut self,
        log: &[Signed],
        checks: &[&dyn BindingCheck],
    ) -> Result<&State, LogError> {
        let first = log.first().ok_or(LogError::Empty)?;
        if log.len() > MAX_ENTRIES {
            return Err(LogError::TooLong);
        }
        let seals = log.iter().enumerate().map(|(n, e)| seal_of(n, e));
        let seals = seals.collect::<Result<Vec<_>, _>>()?;
        let id = PrincipalId::from_genesis(&first.id(DOMAIN));
        // A copy no longer than what is known, and identical to it.
        if let Some(k) = self.known.get(&id).filter(|k| k.seals.starts_with(&seals)) {
            let shown = k.binds.iter().filter(|(seq, _)| *seq < log.len() as u64);
            recheck(&id, &shown.cloned().collect::<Vec<_>>(), checks)?;
            return Ok(&self.known[&id].state);
        }
        let (state, binds) = match self.known.get(&id) {
            Some(k) if seals.starts_with(&k.seals) => {
                recheck(&id, &k.binds, checks)?;
                let mut state = k.state.clone();
                let new = &log[k.seals.len()..];
                for signed in new {
                    state.step(signed, checks)?;
                }
                let mut binds = k.binds.clone();
                binds.extend(binds_of(new));
                (state, binds)
            }
            _ => (replay(log, checks)?, binds_of(log)),
        };
        let shown: Vec<Digest> = log.iter().map(|e| e.id(DOMAIN)).collect();
        let newer = match self.known.get(&id) {
            None => true,
            Some(Known { ids: seen, .. }) => {
                let same = seen.iter().zip(&shown).take_while(|(a, b)| a == b).count();
                if same < seen.len() && same < shown.len() {
                    let by_recovery = signer_role(log, same) == Some(Role::Recovery);
                    return Err(LogError::Fork {
                        at: same as u64,
                        by_recovery,
                    });
                }
                shown.len() > seen.len()
            }
        };
        if newer {
            let ids = shown;
            let known = Known {
                ids,
                seals,
                binds,
                state,
            };
            self.known.insert(id.clone(), known);
            self.version += 1;
        }
        Ok(&self.known[&id].state)
    }

    /// Goes up by one every time an accepted log changes what the directory
    /// knows. Caches of verified grants compare it to notice key changes.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The last accepted state of an identity.
    pub fn state(&self, id: &PrincipalId) -> Option<&State> {
        self.known.get(id).map(|k| &k.state)
    }
}

impl KeyResolver for Directory {
    fn is_current_key(&self, principal: &PrincipalId, key: &PublicKey, _at: Timestamp) -> bool {
        self.state(principal)
            .is_some_and(|state| state.keys.contains_key(key))
    }
}

/// The role under which entry `i` of a verified log was signed.
fn signer_role(log: &[Signed], i: usize) -> Option<Role> {
    let before: Entry = from_cbor(log.get(i.checked_sub(1)?)?.payload()).ok()?;
    let signer = log.get(i)?.signer().fingerprint();
    committed_role(&before.next, &signer)
}
