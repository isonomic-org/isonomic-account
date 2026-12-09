// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! When each key was an identity's key, read from its log.

use crate::Standing;
use id_core::log::{replay, BindingCheck, Entry, LogError, Op};
use id_core::{from_cbor, Digest, PrincipalId, PublicKey, Signed, Timestamp};
use std::collections::BTreeMap;

/// One stretch of time during which a key was an identity's key: from the
/// entry that added it to the entry that removed it, each as position and
/// stated time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Period {
    /// The entry that added the key.
    pub added: (u64, Timestamp),
    /// The entry that removed it, if one has.
    pub removed: Option<(u64, Timestamp)>,
}

impl Period {
    /// True when the stated time `at` falls in this period. The period is
    /// half-open, so a time equal to the removal's belongs to the removal.
    pub fn contains(&self, at: Timestamp) -> bool {
        self.added.1 <= at && self.removed.is_none_or(|(_, end)| at < end)
    }
}

/// Every signing key a verified log has held, with when.
///
/// It answers what a checkpoint's standing needs and nothing else. It is
/// not a key resolver: grants and checks still ask whether a key is current
/// now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyHistory {
    id: PrincipalId,
    head: Digest,
    keys: BTreeMap<PublicKey, Vec<Period>>,
}

impl KeyHistory {
    /// Verifies a log exactly as [`replay`] does, then records when each
    /// signing key was added and removed. Pass the log the host's directory
    /// accepted.
    pub fn from_log(entries: &[Signed], checks: &[&dyn BindingCheck]) -> Result<Self, LogError> {
        let state = replay(entries, checks)?;
        let mut keys: BTreeMap<PublicKey, Vec<Period>> = BTreeMap::new();
        for (n, signed) in (0u64..).zip(entries) {
            // `replay` has checked every entry, so each decodes.
            let entry: Entry = from_cbor(signed.payload()).map_err(|_| LogError::Malformed(n))?;
            for op in &entry.ops {
                match op {
                    Op::AddKey { key, .. } => {
                        let periods = keys.entry(key.clone()).or_default();
                        if periods.last().is_none_or(|p| p.removed.is_some()) {
                            periods.push(Period {
                                added: (entry.seq, entry.at),
                                removed: None,
                            });
                        }
                    }
                    Op::RemoveKey(key) => {
                        if let Some(open) = keys
                            .get_mut(key)
                            .and_then(|p| p.last_mut())
                            .filter(|p| p.removed.is_none())
                        {
                            open.removed = Some((entry.seq, entry.at));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(KeyHistory {
            id: state.id,
            head: state.head,
            keys,
        })
    }

    /// The identity whose log this is.
    pub fn id(&self) -> &PrincipalId {
        &self.id
    }

    /// The digest of the log's latest entry.
    pub fn head(&self) -> Digest {
        self.head
    }

    /// The periods during which `key` was a signing key, oldest first.
    pub fn periods(&self, key: &PublicKey) -> &[Period] {
        self.keys.get(key).map_or(&[], Vec::as_slice)
    }

    /// True when `key` is a signing key at the log's latest entry.
    pub fn holds(&self, key: &PublicKey) -> bool {
        self.periods(key)
            .last()
            .is_some_and(|p| p.removed.is_none())
    }

    /// The keys the log holds at its latest entry.
    pub fn current_keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.keys.keys().filter(|k| self.holds(k))
    }

    /// Where `key` stands for a checkpoint by `author` stated at `at`, given
    /// that the resolver does not count it as current.
    pub(crate) fn standing(
        &self,
        author: &PrincipalId,
        key: &PublicKey,
        at: Timestamp,
    ) -> Standing {
        if self.id != *author || self.holds(key) {
            return Standing::NotTheAuthors;
        }
        let periods = self.periods(key);
        if periods.is_empty() {
            return Standing::NotTheAuthors;
        }
        periods
            .iter()
            .find(|p| p.contains(at))
            .and_then(|p| {
                Some(Standing::Earlier {
                    added: p.added,
                    removed: p.removed?,
                })
            })
            // An open period cannot match here: `holds` returned above.
            .unwrap_or(Standing::OutsidePeriod)
    }
}
