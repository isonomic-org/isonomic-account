// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The email login's managed key over generated accounts: whatever an entry
//! changes beyond its one step is refused, and nothing is appended when it
//! is. Accounts have one to four computers and a recovery kit; the seeds
//! are fixed, so a failure repeats.

use iam_account::managed::{
    admission_next, admit_entry, commit_managed_entry, has_managed, managed, remove_managed_entry,
    Handover, Joining,
};
use iam_account::{devices, new_computers, AccountError};
use id_core::log::{Commitment, Kind, Log, Op, Role};
use id_core::{Digest, KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::collections::BTreeSet;
use std::sync::Arc;

mod common;

use common::Rng;

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

/// An account whose log has `n` computers, each with its rotation key
/// committed, and a recovery kit. The managed key is not committed yet.
struct World {
    store: Arc<dyn KeyStore>,
    log: Log,
    rotations: Vec<StoredKey>,
    kit: StoredKey,
    made: usize,
}

impl World {
    fn new(n: usize) -> Self {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
        let mk = |label: String| StoredKey::generate(store.clone(), KeyAlg::P256, &label);
        let devices: Vec<StoredKey> = (0..n).map(|i| mk(format!("d{i}")).expect("d")).collect();
        let rotations: Vec<StoredKey> = (0..n).map(|i| mk(format!("r{i}")).expect("r")).collect();
        let kit = mk("kit".into()).expect("kit");
        let ops = devices.iter().map(|d| Op::add(d.public_key())).collect();
        let mut next: Vec<Commitment> = rotations.iter().map(dev).collect();
        next.push(Commitment::recovery(&kit.public_key()));
        let log = Log::create(Kind::Person, None, ops, next, 100, &devices[0]).expect("create");
        World {
            store,
            log,
            rotations,
            kit,
            made: 0,
        }
    }

    fn fresh(&mut self) -> StoredKey {
        self.made += 1;
        let label = format!("fresh{}", self.made);
        StoredKey::generate(self.store.clone(), KeyAlg::P256, &label).expect("key")
    }

    fn at(&self) -> u64 {
        self.log.state().at + 1
    }

    fn seq(&self) -> u64 {
        self.log.state().seq
    }

    fn recovery(&self) -> BTreeSet<Digest> {
        let next = &self.log.state().next;
        next.iter()
            .filter(|c| c.role == Role::Recovery)
            .map(|c| c.key)
            .collect()
    }

    /// Computer `i` commits the managed key `m` and its own next rotation key.
    fn commit(&mut self, i: usize, m: &StoredKey) {
        let own = self.fresh();
        let signer = fp(&self.rotations[i]);
        let mut next: Vec<Commitment> = self.log.state().next.clone();
        next.retain(|c| c.key != signer);
        next.extend([dev(&own), managed(fp(m))]);
        let (at, r) = (self.at(), &self.rotations[i]);
        commit_managed_entry(&mut self.log, fp(m), next, at, r, &[]).expect("commit");
        self.rotations[i] = own;
    }
}

/// One change to a list of commitments that makes it a different
/// multiset: drop, add, duplicate, change the role of, or change the key
/// of one commitment. `free` is a commitment whose key may be any new key,
/// so its key is never the one changed.
fn mutate(
    rng: &mut Rng,
    good: &[Commitment],
    new: Digest,
    free: Option<Commitment>,
) -> Vec<Commitment> {
    let mut v = good.to_vec();
    let i = rng.below(v.len());
    match rng.below(6) {
        0 => {
            v.remove(i);
        }
        1 => v.push(Commitment {
            key: new,
            role: Role::Device,
        }),
        2 => v.push(Commitment {
            key: new,
            role: Role::Recovery,
        }),
        3 => v.push(v[i]),
        4 => {
            v[i].role = match v[i].role {
                Role::Device => Role::Recovery,
                Role::Recovery => Role::Device,
            }
        }
        _ => {
            let open: Vec<usize> = (0..v.len()).filter(|&k| Some(v[k]) != free).collect();
            let at = open[rng.below(open.len())];
            v[at].key = new;
        }
    }
    rng.shuffle(&mut v);
    v
}

fn sorted(mut v: Vec<Commitment>) -> Vec<Commitment> {
    v.sort();
    v
}

#[test]
fn committing_the_managed_key_changes_only_its_own_two_commitments() {
    let mut rng = Rng(0xc0aa_17ed_0000_0001);
    for case in 0..24 {
        let n = 1 + case % 4;
        let mut w = World::new(n);
        let i = rng.below(n);
        let (m, own, new) = (w.fresh(), w.fresh(), w.fresh());
        let signer = fp(&w.rotations[i]);
        let mut good: Vec<Commitment> = w.log.state().next.clone();
        good.retain(|c| c.key != signer);
        good.extend([dev(&own), managed(fp(&m))]);
        for _ in 0..6 {
            let bad = mutate(&mut rng, &good, fp(&new), Some(dev(&own)));
            assert_ne!(sorted(bad.clone()), sorted(good.clone()));
            let (at, r) = (w.at(), &w.rotations[i]);
            let got = commit_managed_entry(&mut w.log, fp(&m), bad.clone(), at, r, &[]);
            assert_eq!(got.map(|_| ()), Err(AccountError::BadEntry), "{bad:?}");
        }
        // Signed by the kit, or by a key the log does not commit.
        for wrong in [&w.kit, &m] {
            let got = commit_managed_entry(&mut w.log, fp(&m), good.clone(), 101, wrong, &[]);
            assert_eq!(got.map(|_| ()), Err(AccountError::NotADevice));
        }
        // A key the log already commits is not a new managed key.
        let taken = w.log.state().next[rng.below(n + 1)].key;
        let mut again = good.clone();
        again.retain(|c| c.key != fp(&m));
        again.push(managed(taken));
        let r = &w.rotations[i];
        let got = commit_managed_entry(&mut w.log, taken, again, 101, r, &[]);
        assert_eq!(got.map(|_| ()), Err(AccountError::BadEntry));
        assert_eq!(w.seq(), 0, "nothing was appended");

        let before = (w.recovery(), w.log.state().keys.clone());
        let mut shuffled = good.clone();
        rng.shuffle(&mut shuffled);
        let r = &w.rotations[i];
        let state = commit_managed_entry(&mut w.log, fp(&m), shuffled, 101, r, &[]).expect("ok");
        assert!(has_managed(state, &fp(&m)));
        assert_eq!(state.keys, before.1, "no key added or removed");
        assert_eq!(sorted(state.next.clone()), sorted(good));
        assert_eq!(w.recovery(), before.0);
    }
}

#[test]
fn each_admission_does_exactly_its_step_and_the_used_key_signs_no_more() {
    let mut rng = Rng(0xad31_7000_0000_0002);
    for case in 0..12 {
        let n = 1 + case % 4;
        let mut w = World::new(n);
        let mut now = w.fresh();
        w.commit(rng.below(n), &now);
        let recovery = w.recovery();
        let mut computers = devices(&w.log);
        for _ in 0..3 {
            let (d, r, then, new) = (w.fresh(), w.fresh(), w.fresh(), w.fresh());
            let keys = Handover {
                now: fp(&now),
                then: fp(&then),
            };
            let joining = Joining {
                key: d.public_key(),
                rotation: fp(&r),
            };
            let state = w.log.state().clone();
            let good = admission_next(&state, keys, fp(&r));
            let seq = w.seq();

            for _ in 0..6 {
                let bad = mutate(&mut rng, &good, fp(&new), None);
                let at = w.at();
                let got = admit_entry(&mut w.log, joining.clone(), keys, bad, at, &now, &[]);
                assert_eq!(got.map(|_| ()), Err(AccountError::BadEntry));
            }
            // Only the managed key named as `now` signs an admission.
            let mut wrong: Vec<&StoredKey> = w.rotations.iter().collect();
            wrong.extend([&w.kit, &then, &r]);
            for signer in wrong {
                let (j, at) = (joining.clone(), w.at());
                let got = admit_entry(&mut w.log, j, keys, good.clone(), at, signer, &[]);
                assert_eq!(got.map(|_| ()), Err(AccountError::NotManaged));
            }
            // The new keys must be new: a rotation key or managed key the
            // log already commits, or a device key already in, is refused.
            let taken = state.next[rng.below(state.next.len())].key;
            let reuse_rotation = Joining {
                key: d.public_key(),
                rotation: taken,
            };
            let next = admission_next(&state, keys, taken);
            let got = admit_entry(&mut w.log, reuse_rotation, keys, next, 200, &now, &[]);
            assert_eq!(got.map(|_| ()), Err(AccountError::BadEntry));
            let reuse_then = Handover {
                now: fp(&now),
                then: taken,
            };
            let next = admission_next(&state, reuse_then, fp(&r));
            let got = admit_entry(
                &mut w.log,
                joining.clone(),
                reuse_then,
                next,
                200,
                &now,
                &[],
            );
            assert_eq!(got.map(|_| ()), Err(AccountError::BadEntry));
            let present = computers[rng.below(computers.len())].key.clone();
            let again = Joining {
                key: present,
                rotation: fp(&r),
            };
            let got = admit_entry(&mut w.log, again, keys, good.clone(), 200, &now, &[]);
            assert_eq!(got.map(|_| ()), Err(AccountError::BadEntry));
            assert_eq!(w.seq(), seq, "nothing was appended");

            let mut shuffled = good.clone();
            rng.shuffle(&mut shuffled);
            let at = w.at();
            let after = admit_entry(&mut w.log, joining.clone(), keys, shuffled, at, &now, &[])
                .expect("admit")
                .clone();
            assert_eq!(w.recovery(), recovery, "the recovery commitments stay");
            for c in state.next.iter().filter(|c| c.key != fp(&now)) {
                assert!(after.next.contains(c), "every other commitment stays");
            }
            assert_eq!(after.next.len(), state.next.len() + 1);
            assert!(has_managed(&after, &fp(&then)) && !has_managed(&after, &fp(&now)));
            assert_eq!(after.keys.len(), state.keys.len() + 1);
            let listed = devices(&w.log);
            let told = new_computers(&computers, &listed);
            assert_eq!(told.len(), 1, "the others are told of one computer");
            assert_eq!(told[0].key, d.public_key());
            computers = listed;

            // The used key signs nothing more.
            let (d2, r2, m2) = (w.fresh(), w.fresh(), w.fresh());
            let used = Handover {
                now: fp(&now),
                then: fp(&m2),
            };
            let j2 = Joining {
                key: d2.public_key(),
                rotation: fp(&r2),
            };
            let next = admission_next(&after, used, fp(&r2));
            let got = admit_entry(&mut w.log, j2, used, next, 300, &now, &[]);
            assert_eq!(got.map(|_| ()), Err(AccountError::NotManaged));
            now = then;
        }
    }
}

#[test]
fn only_the_kit_removes_the_managed_key_and_every_computer_stays() {
    let mut rng = Rng(0x0e30_7e00_0000_0003);
    for case in 0..16 {
        let n = 1 + case % 4;
        let mut w = World::new(n);
        let m = w.fresh();
        w.commit(rng.below(n), &m);
        let state = w.log.state().clone();
        let computers: Vec<Commitment> = state
            .next
            .iter()
            .filter(|c| c.role == Role::Device && c.key != fp(&m))
            .copied()
            .collect();
        let kits: Vec<StoredKey> = (0..1 + rng.below(2)).map(|_| w.fresh()).collect();
        let mut good = computers.clone();
        good.extend(kits.iter().map(|k| Commitment::recovery(&k.public_key())));
        let new = w.fresh();

        for _ in 0..6 {
            // Change the device commitments only: the kit may replace its own.
            let mut bad = mutate(&mut rng, &computers, fp(&new), None);
            if sorted(
                bad.iter()
                    .filter(|c| c.role == Role::Device)
                    .copied()
                    .collect(),
            ) == sorted(computers.clone())
            {
                bad.push(managed(fp(&m)));
            }
            bad.extend(kits.iter().map(|k| Commitment::recovery(&k.public_key())));
            let got = remove_managed_entry(&mut w.log, fp(&m), bad.clone(), 200, &w.kit, &[]);
            assert_eq!(got.map(|_| ()), Err(AccountError::BadEntry), "{bad:?}");
        }
        // Keeping the managed key, under either role, is refused.
        for role in [Role::Device, Role::Recovery] {
            let mut keeps = good.clone();
            keeps.push(Commitment { key: fp(&m), role });
            let got = remove_managed_entry(&mut w.log, fp(&m), keeps, 200, &w.kit, &[]);
            assert_eq!(got.map(|_| ()), Err(AccountError::BadEntry));
        }
        // No computer and not the email login can take it out.
        let mut wrong: Vec<&StoredKey> = w.rotations.iter().collect();
        wrong.extend([&m, &new]);
        for signer in wrong {
            let got = remove_managed_entry(&mut w.log, fp(&m), good.clone(), 200, signer, &[]);
            assert_eq!(got.map(|_| ()), Err(AccountError::NotRecovery));
        }
        assert_eq!(w.seq(), state.seq, "nothing was appended");

        let mut shuffled = good.clone();
        rng.shuffle(&mut shuffled);
        let after = remove_managed_entry(&mut w.log, fp(&m), shuffled, 200, &w.kit, &[])
            .expect("removed")
            .clone();
        assert!(!has_managed(&after, &fp(&m)));
        assert_eq!(after.keys, state.keys, "every computer stays in");
        assert_eq!(sorted(after.next.clone()), sorted(good));
        // The removed key lets no one in.
        let (d, r, then) = (w.fresh(), w.fresh(), w.fresh());
        let keys = Handover {
            now: fp(&m),
            then: fp(&then),
        };
        let joining = Joining {
            key: d.public_key(),
            rotation: fp(&r),
        };
        let next = admission_next(&after, keys, fp(&r));
        let got = admit_entry(&mut w.log, joining, keys, next, 300, &m, &[]);
        assert_eq!(got.map(|_| ()), Err(AccountError::NotManaged));
    }
}
