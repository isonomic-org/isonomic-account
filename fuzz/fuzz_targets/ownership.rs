// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An agent's log and a set of owners' consents, both built from the input.
//! `verify_ownership` must agree with a plain model: the answer is verified
//! exactly when the log names an owner and every change of owner, the first
//! naming included, carries the new owner's consent and the previous
//! owner's. And a subset of the consents never verifies where the whole set
//! does not.
#![no_main]

use id_core::log::{Commitment, Kind, Log, Op, DOMAIN};
use id_core::transfer::{verify_ownership, Consent, SignedConsent};
use id_core::{Digest, PrincipalId, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use id_testkit::{TestPrincipal, TestWorld};
use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};

const NOW: u64 = 1_000;
const ENTRIES: usize = 10;

struct Scene {
    world: TestWorld,
    owners: Vec<TestPrincipal>,
    agent_key: StoredKey,
    rotations: Vec<StoredKey>,
}

fn scene() -> &'static Scene {
    static SCENE: OnceLock<Scene> = OnceLock::new();
    SCENE.get_or_init(|| {
        let mut world = TestWorld::new();
        let owners = ["a", "b", "c", "d"]
            .iter()
            .map(|n| world.principal(n))
            .collect();
        let memory = MemoryKeyStore::new();
        let handles: Vec<_> = (0..=ENTRIES as u8 + 1)
            .map(|n| {
                memory
                    .insert_ed25519_seed(&format!("k{n}"), &[n; 32])
                    .expect("seed")
            })
            .collect();
        let memory: Arc<dyn KeyStore> = Arc::new(memory);
        let mut keys: Vec<StoredKey> = handles
            .into_iter()
            .map(|h| StoredKey::open(memory.clone(), h).expect("key"))
            .collect();
        let agent_key = keys.remove(0);
        Scene {
            world,
            owners,
            agent_key,
            rotations: keys,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let s = scene();
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let half = rest.len().min(ENTRIES);
    let (steps, wishes) = rest.split_at(half);

    // The log. The first byte names the first owner, or none.
    let owner_of = |b: u8| s.owners[usize::from(b % 4)].id.clone();
    let genesis = (first % 5 < 4).then(|| owner_of(first));
    let Ok(mut log) = Log::create(
        Kind::Agent,
        genesis,
        vec![Op::add(s.agent_key.public_key())],
        vec![Commitment::device(&s.rotations[0].public_key())],
        100,
        &s.agent_key,
    ) else {
        return;
    };
    let me = log.id().clone();
    for (i, &b) in steps.iter().enumerate() {
        let ops = match (b >> 4) % 4 {
            0 => vec![Op::SetController(owner_of(b))],
            1 => vec![
                Op::SetController(owner_of(b)),
                Op::SetController(owner_of(b >> 2)),
            ],
            2 => vec![],
            _ => vec![Op::SetController(me.clone())],
        };
        let next = vec![Commitment::device(&s.rotations[i + 1].public_key())];
        log.append(ops, next, 101 + i as u64, &s.rotations[i], &[])
            .expect("append");
    }
    let entries = log.entries();
    let ids: Vec<Digest> = entries.iter().map(|e| e.id(DOMAIN)).collect();

    // The consents. For each change of owner the log makes, one byte says
    // whether the new owner and the previous owner sign for it, and whether
    // a stray consent with fields from the next bytes is added.
    let who = |b: u8| -> Option<PrincipalId> {
        match b % 6 {
            n @ 0..=3 => Some(s.owners[usize::from(n)].id.clone()),
            4 => Some(me.clone()),
            _ => None,
        }
    };
    // The agent's own key counts as current too, so it can sign consents;
    // the rule that no agent owns itself must then do the refusing.
    let keys = WithAgent {
        world: &s.world,
        agent: me.clone(),
        key: s.agent_key.public_key(),
    };
    let key_of = |who: &PrincipalId| -> &dyn Signer {
        match s.owners.iter().find(|o| o.id == *who) {
            Some(o) => &o.key,
            None => &s.agent_key,
        }
    };
    let seal = |by: &PrincipalId, key: &dyn Signer, subject: &PrincipalId, from, to, entry| {
        Consent::new(by.clone(), subject.clone(), from, to, entry)
            .sign(key)
            .ok()
    };
    let sign = |by: &PrincipalId, from, to, entry| seal(by, key_of(by), &me, from, to, entry);
    let mut wishes = wishes.iter().copied();
    let mut consents: Vec<SignedConsent> = Vec::new();
    let mut claimed: Option<PrincipalId> = None;
    for (signed, id) in entries.iter().zip(&ids) {
        let (after, names) = named(signed, &claimed);
        if names && after != claimed {
            let to = after.clone().expect("named");
            let w = wishes.next().unwrap_or(0xff);
            if w & 1 != 0 {
                consents.extend(sign(&to, claimed.clone(), to.clone(), *id));
            }
            if w & 2 != 0 {
                if let Some(f) = &claimed {
                    consents.extend(sign(f, claimed.clone(), to.clone(), *id));
                }
            }
            if w & 4 != 0 {
                let (x, y, z) = (
                    wishes.next().unwrap_or(0),
                    wishes.next().unwrap_or(0),
                    wishes.next().unwrap_or(0),
                );
                let by = who(x).unwrap_or_else(|| me.clone());
                let entry = ids[usize::from(z) % ids.len()];
                let to = who(y >> 3).unwrap_or_else(|| by.clone());
                // Signed with someone else's key, or naming another principal, at times.
                let signer = who(x >> 3)
                    .filter(|_| x & 0x80 != 0)
                    .unwrap_or_else(|| by.clone());
                let subject = who(z >> 4)
                    .filter(|_| z & 0x80 != 0)
                    .unwrap_or_else(|| me.clone());
                consents.extend(seal(&by, key_of(&signer), &subject, who(y), to, entry));
            }
        }
        claimed = after;
    }

    let full = verify_ownership(entries, &consents, &keys, NOW, &[]).expect("log verifies");

    // The model.
    let has = |by: &PrincipalId, from: &Option<PrincipalId>, to: &PrincipalId, entry: &Digest| {
        consents.iter().any(|c| {
            let b = c.consent();
            b.issuer == *by
                && b.subject == me
                && b.from == *from
                && b.to == *to
                && b.entry == *entry
                && *c.envelope().signer() == key_of(by).public_key()
        })
    };
    let mut owner: Option<PrincipalId> = None;
    let mut agreed = true;
    for (signed, id) in entries.iter().zip(&ids) {
        let (after, names) = named(signed, &owner);
        if names && after != owner {
            let to = after.clone().expect("named");
            let ok = to != me
                && has(&to, &owner, &to, id)
                && owner.as_ref().is_none_or(|f| has(f, &owner, &to, id));
            agreed &= ok;
        }
        owner = after;
    }
    let model = agreed && owner.is_some();
    assert_eq!(
        full.is_verified(),
        model,
        "model and verify_ownership disagree"
    );
    if full.is_verified() {
        assert_eq!(full.verified, owner);
    }

    // Leaving consents out never produces verification.
    for skip in 0..consents.len().min(6) {
        let mut fewer = consents.clone();
        fewer.remove(skip);
        let part = verify_ownership(entries, &fewer, &keys, NOW, &[]).expect("log verifies");
        if part.is_verified() {
            assert!(full.is_verified());
            assert_eq!(part.verified, full.verified);
        }
    }
});

/// The owner a log entry leaves the log naming, starting from `before`, and
/// whether the entry names one at all.
fn named(signed: &id_core::Signed, before: &Option<PrincipalId>) -> (Option<PrincipalId>, bool) {
    let entry: id_core::log::Entry = id_core::from_cbor(signed.payload()).expect("decodes");
    let mut after = before.clone();
    let mut names = false;
    if let Some(g) = &entry.genesis {
        after = g.controller.clone();
        names = after.is_some();
    }
    for op in &entry.ops {
        if let Op::SetController(o) = op {
            after = Some(o.clone());
            names = true;
        }
    }
    (after, names)
}

/// The world's keys, and the agent's own key as current.
struct WithAgent<'a> {
    world: &'a TestWorld,
    agent: PrincipalId,
    key: id_core::PublicKey,
}

impl id_core::KeyResolver for WithAgent<'_> {
    fn is_current_key(&self, who: &PrincipalId, key: &id_core::PublicKey, at: u64) -> bool {
        (*who == self.agent && *key == self.key) || self.world.is_current_key(who, key, at)
    }
}
