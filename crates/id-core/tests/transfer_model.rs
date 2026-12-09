// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Ownership over random histories, held to a plain model: the answer is
//! verified exactly when the log names an owner and every change of owner
//! carries the new owner's consent and the previous owner's. Leaving any one
//! consent out never produces verification.

use id_core::log::{Commitment, Directory, Entry, Kind, Log, Op, DOMAIN};
use id_core::transfer::{verify_ownership, Consent, SignedConsent};
use id_core::{from_cbor, Digest, Error, KeyAlg, PrincipalId, PublicKey, Signed, Signer};
use ring::signature::{Ed25519KeyPair, KeyPair};

/// An Ed25519 key made from a number, so every run is the same.
struct Ed(Ed25519KeyPair);

impl Ed {
    fn new(n: u64) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&n.to_be_bytes());
        seed[31] = 0x0c;
        Ed(Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed"))
    }
}

impl Signer for Ed {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyAlg::Ed25519, self.0.public_key().as_ref().to_vec()).expect("key")
    }
    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(framed).as_ref().to_vec())
    }
}

/// A small, fixed pseudo-random sequence (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct Owner {
    id: PrincipalId,
    key: Ed,
}

/// The owner an entry leaves the log naming, from `before`, and whether it
/// names one at all.
fn named(signed: &Signed, before: &Option<PrincipalId>) -> (Option<PrincipalId>, bool) {
    let entry: Entry = from_cbor(signed.payload()).expect("decodes");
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

#[test]
fn ownership_matches_the_model_over_random_histories() {
    let mut dir = Directory::default();
    let owners: Vec<Owner> = (0..4)
        .map(|i| {
            let key = Ed::new(100 + i);
            let next = vec![Commitment::device(&Ed::new(200 + i).public_key())];
            let log = Log::create(
                Kind::Person,
                None,
                vec![Op::add(key.public_key())],
                next,
                1,
                &key,
            )
            .expect("person");
            dir.accept(log.entries(), &[]).expect("accept");
            Owner {
                id: log.id().clone(),
                key,
            }
        })
        .collect();
    let mut verified_runs = 0;
    for run in 0..100u64 {
        let mut rng = Rng(0x2545_f491 ^ (run << 7) ^ 0x9e37);
        let agent_key = Ed::new(1_000 + run);
        let rotations: Vec<Ed> = (0..10).map(|i| Ed::new(10_000 + run * 16 + i)).collect();
        let first = rng.below(5);
        let genesis = (first < 4).then(|| owners[first as usize].id.clone());
        let mut log = Log::create(
            Kind::Agent,
            genesis,
            vec![Op::add(agent_key.public_key())],
            vec![Commitment::device(&rotations[0].public_key())],
            100,
            &agent_key,
        )
        .expect("agent");
        let me = log.id().clone();
        let pick = |rng: &mut Rng| owners[rng.below(4) as usize].id.clone();
        for i in 0..rng.below(8) as usize {
            // Mostly one change of owner; sometimes two, none, or the agent
            // naming itself.
            let ops = match rng.below(40) {
                0..=27 => vec![Op::SetController(pick(&mut rng))],
                28..=33 => vec![
                    Op::SetController(pick(&mut rng)),
                    Op::SetController(pick(&mut rng)),
                ],
                34..=38 => vec![],
                _ => vec![Op::SetController(me.clone())],
            };
            let next = vec![Commitment::device(&rotations[i + 1].public_key())];
            log.append(ops, next, 101 + i as u64, &rotations[i], &[])
                .expect("append");
        }
        let entries = log.entries();
        let ids: Vec<Digest> = entries.iter().map(|e| e.id(DOMAIN)).collect();
        // The agent's own key is current too, so it can sign consents; the
        // rule that no agent owns itself must then do the refusing.
        dir.accept(entries, &[]).expect("agent log");
        let key_of = |who: &PrincipalId| -> &Ed {
            if *who == me {
                &agent_key
            } else {
                &owners.iter().find(|o| o.id == *who).expect("owner").key
            }
        };
        let seal = |by: &PrincipalId, key: &Ed, subject: &PrincipalId, from, to, entry| {
            Consent::new(by.clone(), subject.clone(), from, to, entry)
                .sign(key)
                .expect("sign")
        };
        let sign = |by: &PrincipalId, from, to, entry| seal(by, key_of(by), &me, from, to, entry);

        // Consents for most real changes, some missing, some stray: for
        // another entry, signed with someone else's key, or naming another principal.
        let mut consents: Vec<SignedConsent> = Vec::new();
        let mut claimed = None;
        for (signed, id) in entries.iter().zip(&ids) {
            let (after, names) = named(signed, &claimed);
            if names && after != claimed {
                let to = after.clone().expect("named");
                if rng.below(20) != 0 {
                    consents.push(sign(&to, claimed.clone(), to.clone(), *id));
                }
                if let Some(f) = &claimed {
                    if rng.below(20) != 0 {
                        consents.push(sign(f, claimed.clone(), to.clone(), *id));
                    }
                }
                match rng.below(8) {
                    0 => {
                        let entry = ids[rng.below(ids.len() as u64) as usize];
                        let by = pick(&mut rng);
                        consents.push(sign(&by, Some(pick(&mut rng)), pick(&mut rng), entry));
                    }
                    1 => {
                        // In the right name, under another owner's key.
                        let other = pick(&mut rng);
                        if other != to {
                            let key = key_of(&other);
                            consents.push(seal(&to, key, &me, claimed.clone(), to.clone(), *id));
                        }
                    }
                    2 => {
                        // The right move, naming another principal as the agent.
                        let other = pick(&mut rng);
                        consents.push(seal(
                            &to,
                            key_of(&to),
                            &other,
                            claimed.clone(),
                            to.clone(),
                            *id,
                        ));
                    }
                    _ => {}
                }
            }
            claimed = after;
        }

        let full = verify_ownership(entries, &consents, &dir, 1_000, &[]).expect("log");
        // A consent counts when it names this agent and this move, and is
        // signed with the issuer's own key.
        let has = |by: &PrincipalId, from: &Option<PrincipalId>, to: &PrincipalId, e: &Digest| {
            consents.iter().any(|c| {
                let b = c.consent();
                b.issuer == *by
                    && b.subject == me
                    && b.from == *from
                    && b.to == *to
                    && b.entry == *e
                    && *c.envelope().signer() == key_of(by).public_key()
            })
        };
        let mut owner: Option<PrincipalId> = None;
        let mut agreed = true;
        for (signed, id) in entries.iter().zip(&ids) {
            let (after, names) = named(signed, &owner);
            if names && after != owner {
                let to = after.clone().expect("named");
                agreed &= to != me
                    && has(&to, &owner, &to, id)
                    && owner.as_ref().is_none_or(|f| has(f, &owner, &to, id));
            }
            owner = after;
        }
        let model = agreed && owner.is_some();
        assert_eq!(full.is_verified(), model, "run {run}");
        if model {
            verified_runs += 1;
            assert_eq!(full.verified, owner, "run {run}");
        }
        for skip in 0..consents.len() {
            let mut fewer = consents.clone();
            fewer.remove(skip);
            let part = verify_ownership(entries, &fewer, &dir, 1_000, &[]).expect("log");
            if part.is_verified() {
                assert!(full.is_verified(), "run {run}");
                assert_eq!(part.verified, full.verified, "run {run}");
            }
        }
    }
    // The histories reach verified answers often enough to mean something.
    assert!(verified_runs >= 30, "only {verified_runs} verified runs");
}
