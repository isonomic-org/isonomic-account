// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log through random lives, held to a plain model.
//!
//! Every life is a sequence of attempted entries: everyday appends (signing
//! keys, an owner, a wallet), rotations, revocations and recoveries from the
//! kit, with faults mixed in. The model knows no keys and no bytes. It keeps
//! numbers, and judges each attempt by the rules the specification lists.
//! The real log must accept and refuse exactly what the model does, for the
//! same reason, and say the same about the identity afterwards.

use id_core::log::{
    replay, BindingCheck, Commitment, Directory, Kind, Log, LogError, Op, Role, State, DOMAIN,
};
use id_core::{Digest, Error, KeyAlg, PrincipalId, PublicKey, Signed, Signer};
use id_eth::{bound_address, Address, EthBinding, EthKey};
use id_recovery::RecoveryKit;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::{BTreeMap, BTreeSet};

const LIVES: u64 = 32;
/// Attempts per life before the log is closed for good.
const STEPS: usize = 40;
/// Attempts on the closed log.
const AFTER: usize = 3;
const KITS: usize = 4;

// ---------------------------------------------------------------- the model

/// A rotation key, by name only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rot {
    /// A device's rotation key, by number.
    Device(u64),
    /// Key `1` of recovery kit `0`.
    Kit(usize, u32),
}

type Next = Vec<(Rot, Role)>;

/// One change an entry asks for. Signing keys, wallets and owners are
/// numbers.
#[derive(Clone, Debug, PartialEq)]
enum Change {
    /// Adds a signing key, with an encryption key or without.
    Add(u64, Option<u8>),
    /// Adds a signing key that is one byte short.
    AddBroken(u64),
    Remove(u64),
    /// Binds a wallet; `proved` says whether the wallet signed this ID.
    Bind {
        wallet: u64,
        proved: bool,
    },
    Unbind,
    Owner(u64),
}

/// One attempted entry.
#[derive(Clone, Debug)]
struct Step {
    signer: Rot,
    changes: Vec<Change>,
    next: Next,
    at: u64,
}

/// Why the model refuses a step: the first rule it breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Refused {
    Backwards,
    NotCommitted,
    Reused,
    RecoveryChanged,
    BrokenKey,
    Binding,
}

impl Refused {
    fn as_error(self, entry: u64) -> LogError {
        match self {
            Refused::Backwards => LogError::BrokenChain(entry),
            Refused::NotCommitted => LogError::NotCommitted(entry),
            Refused::Reused => LogError::Reused(entry),
            Refused::RecoveryChanged => LogError::RecoveryChanged(entry),
            Refused::BrokenKey => LogError::Malformed(entry),
            Refused::Binding => LogError::Binding(entry),
        }
    }
}

/// What the model says about an identity.
#[derive(Clone, Debug, PartialEq)]
struct Model {
    signing: BTreeMap<u64, Option<u8>>,
    next: Next,
    wallet: Option<u64>,
    owner: Option<u64>,
    seq: u64,
    at: u64,
}

/// The keys a list commits to as recovery keys.
fn kit_side(next: &[(Rot, Role)]) -> BTreeSet<Rot> {
    let recovery = next.iter().filter(|(_, role)| *role == Role::Recovery);
    recovery.map(|(key, _)| *key).collect()
}

impl Model {
    /// The role `key` would sign the next entry under. Recovery wins when a
    /// key is committed under both.
    fn role(&self, key: Rot) -> Option<Role> {
        let roles: Vec<Role> = self
            .next
            .iter()
            .filter(|c| c.0 == key)
            .map(|c| c.1)
            .collect();
        if roles.is_empty() {
            None
        } else if roles.contains(&Role::Recovery) {
            Some(Role::Recovery)
        } else {
            Some(Role::Device)
        }
    }

    /// The keys that would sign under `role`, each once.
    fn acting(&self, role: Role) -> Vec<Rot> {
        let keys: BTreeSet<Rot> = self.next.iter().map(|c| c.0).collect();
        let acting = keys.into_iter().filter(|k| self.role(*k) == Some(role));
        acting.collect()
    }

    /// Which of a kit's keys is due: the lowest one committed as a recovery
    /// key.
    fn kit_turn(&self, kit: usize) -> Option<u32> {
        let due = kit_side(&self.next)
            .into_iter()
            .filter_map(|key| match key {
                Rot::Kit(k, index) if k == kit => Some(index),
                _ => None,
            });
        due.min()
    }

    /// Judges a step. A refused step changes nothing.
    fn apply(&mut self, step: &Step) -> Result<Role, Refused> {
        if step.at < self.at {
            return Err(Refused::Backwards);
        }
        let role = self.role(step.signer).ok_or(Refused::NotCommitted)?;
        if step.next.iter().any(|c| c.0 == step.signer) {
            return Err(Refused::Reused);
        }
        if role == Role::Device && kit_side(&step.next) != kit_side(&self.next) {
            return Err(Refused::RecoveryChanged);
        }
        let mut after = self.clone();
        for change in &step.changes {
            match change {
                Change::Add(key, enc) => {
                    after.signing.insert(*key, *enc);
                }
                Change::AddBroken(_) => return Err(Refused::BrokenKey),
                Change::Remove(key) => {
                    after.signing.remove(key);
                }
                Change::Bind { proved: false, .. } => return Err(Refused::Binding),
                Change::Bind { wallet, .. } => after.wallet = Some(*wallet),
                Change::Unbind => after.wallet = None,
                Change::Owner(owner) => after.owner = Some(*owner),
            }
        }
        after.next = step.next.clone();
        after.seq += 1;
        after.at = step.at;
        *self = after;
        Ok(role)
    }
}

// ------------------------------------------------- numbers into real things

/// An Ed25519 key made from a number, so every run is the same.
struct Ed(Ed25519KeyPair);

impl Ed {
    fn new(tag: u8, n: u64) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&n.to_be_bytes());
        seed[31] = tag;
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

fn signing_key(n: u64) -> Ed {
    Ed::new(0x51, n)
}

fn enc_key(marker: u8) -> Vec<u8> {
    vec![marker; 32]
}

/// The kits, owners and wallets every life draws on.
struct World {
    kits: Vec<RecoveryKit>,
    owners: Vec<PrincipalId>,
    wallets: Vec<(EthKey, Address)>,
}

impl World {
    fn new() -> Self {
        let vectors = include_str!("../../../vectors/kit/vectors.txt");
        let phrases = vectors.lines().filter_map(|line| {
            let (name, words) = line.split_once(' ')?;
            name.ends_with(".phrase").then_some(words)
        });
        let kits: Vec<RecoveryKit> = phrases
            .map(|words| RecoveryKit::restore(words).expect("a vector phrase"))
            .collect();
        assert_eq!(kits.len(), KITS);
        let owners = (0..3u8)
            .map(|n| PrincipalId::from_genesis(&Digest::of("test", &[n])))
            .collect();
        let wallet = |n: u8| EthKey::from_seed(&[0x30 + n; 32]);
        let wallets = (0..3).map(|n| (wallet(n), wallet(n).address())).collect();
        World {
            kits,
            owners,
            wallets,
        }
    }

    fn rotation(&self, key: Rot) -> Box<dyn Signer> {
        match key {
            Rot::Device(n) => Box::new(Ed::new(0x52, n)),
            Rot::Kit(kit, index) => Box::new(self.kits[kit].recovery_key(index)),
        }
    }

    fn commitments(&self, next: &[(Rot, Role)]) -> Vec<Commitment> {
        let commit = |(key, role): &(Rot, Role)| Commitment {
            key: self.rotation(*key).public_key().fingerprint(),
            role: *role,
        };
        next.iter().map(commit).collect()
    }

    fn ops(&self, changes: &[Change], id: &PrincipalId) -> Vec<Op> {
        let op = |change: &Change| match change {
            Change::Add(key, enc) => Op::AddKey {
                key: signing_key(*key).public_key(),
                enc: enc.map(|marker| enc_key(marker).into()),
            },
            Change::AddBroken(key) => Op::add(PublicKey {
                alg: KeyAlg::Ed25519,
                bytes: vec![*key as u8; 31],
            }),
            Change::Remove(key) => Op::RemoveKey(signing_key(*key).public_key()),
            Change::Bind { wallet: n, proved } => {
                // An unproved binding carries the wallet's signature over
                // somebody else's ID.
                let signed = if *proved { id } else { &self.owners[0] };
                Op::Bind(self.wallets[*n as usize].0.bind(signed))
            }
            Change::Unbind => Op::Unbind(id_eth::SCHEME.to_string()),
            Change::Owner(owner) => Op::SetController(self.owners[*owner as usize].clone()),
        };
        changes.iter().map(op).collect()
    }

    /// Holds a verified state to the model, field by field.
    fn assert_same(&self, state: &State, model: &Model, id: &PrincipalId, note: &str) {
        let keys: BTreeMap<PublicKey, Option<Vec<u8>>> = model
            .signing
            .iter()
            .map(|(key, enc)| (signing_key(*key).public_key(), enc.map(enc_key)))
            .collect();
        assert_eq!(state.keys, keys, "{note}: signing keys");
        assert_eq!(
            state.next,
            self.commitments(&model.next),
            "{note}: commitments"
        );
        let owner = model.owner.map(|n| self.owners[n as usize].clone());
        assert_eq!(state.controller, owner, "{note}: owner");
        let address = model.wallet.map(|n| self.wallets[n as usize].1);
        assert_eq!(bound_address(state), address, "{note}: wallet");
        let bound = usize::from(model.wallet.is_some());
        assert_eq!(state.bindings.len(), bound, "{note}: bindings");
        assert_eq!((state.seq, state.at), (model.seq, model.at), "{note}");
        assert_eq!(state.id, *id, "{note}: the ID never changes");
    }
}

// ------------------------------------------------------- choosing the steps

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
    fn pick<T: Copy>(&mut self, from: &[T]) -> Option<T> {
        if from.is_empty() {
            None
        } else {
            Some(from[self.below(from.len() as u64) as usize])
        }
    }
}

/// Chooses what to try next. It reads the model to aim, mostly at steps
/// that should pass; the model alone decides whether they do.
struct Planner {
    rng: Rng,
    fresh: u64,
    /// Rotation keys that were committed once and no longer are.
    retired: Vec<Rot>,
    /// For each kit, the first key no accepted entry has committed to.
    unused: [u32; KITS],
}

impl Planner {
    fn fresh(&mut self) -> u64 {
        self.fresh += 1;
        self.fresh
    }

    fn new_device(&mut self) -> (Rot, Role) {
        (Rot::Device(self.fresh()), Role::Device)
    }

    fn some_kit(&mut self) -> Rot {
        let kit = self.rng.below(KITS as u64) as usize;
        Rot::Kit(kit, self.unused[kit])
    }

    /// Takes note of an accepted entry.
    fn accepted(&mut self, before: &[(Rot, Role)], after: &[(Rot, Role)]) {
        for (key, _) in before {
            if !after.iter().any(|c| c.0 == *key) && !self.retired.contains(key) {
                self.retired.push(*key);
            }
        }
        for (key, _) in after {
            if let Rot::Kit(kit, index) = key {
                self.unused[*kit] = self.unused[*kit].max(index + 1);
            }
        }
    }

    fn plan(&mut self, model: &Model) -> Step {
        let devices = model.acting(Role::Device);
        let recoveries = model.acting(Role::Recovery);
        let recovering = devices.is_empty() || self.rng.below(5) == 0;
        let device = self.rng.pick(&devices);
        let recovery = self.rng.pick(&recoveries);
        let mut step = match (recovering, recovery, device) {
            (true, Some(key), _) | (_, Some(key), None) => self.recover(model, key),
            (_, _, Some(key)) => self.everyday(model, key),
            // Nothing is committed: the log is closed, whoever signs.
            (_, None, None) => Step {
                signer: Rot::Device(self.fresh()),
                changes: vec![Change::Add(self.fresh(), None)],
                next: vec![self.new_device()],
                at: model.at,
            },
        };
        step.at = model.at + self.rng.below(3);
        if self.rng.below(100) < 35 {
            self.spoil(model, &mut step);
            if self.rng.below(4) == 0 {
                self.spoil(model, &mut step);
            }
        }
        step
    }

    /// An entry from a device: an append, a rotation or a revocation. The
    /// device's rotation key is replaced where it stood.
    fn everyday(&mut self, model: &Model, signer: Rot) -> Step {
        let stood = model.next.iter().position(|c| c.0 == signer).unwrap_or(0);
        let mut next: Next = model.next.clone();
        next.retain(|c| c.0 != signer);
        let replacement = self.new_device();
        next.insert(stood.min(next.len()), replacement);
        let held: Vec<u64> = model.signing.keys().copied().collect();
        let mut changes = Vec::new();
        match self.rng.below(13) {
            // Append: one to three changes.
            0..=5 => {
                for _ in 0..=self.rng.below(3) {
                    changes.push(self.change(&held));
                }
            }
            // Rotate: nothing but new commitments, sometimes for one more
            // device.
            6..=9 => {
                let devices = next.iter().filter(|c| c.1 == Role::Device).count();
                if devices < 3 && self.rng.below(3) == 0 {
                    let another = self.new_device();
                    next.push(another);
                }
            }
            // Revoke: a signing key goes, and with it another device's say
            // over the log.
            _ => {
                let unknown = self.fresh();
                let key = match self.rng.below(6) {
                    0 => unknown,
                    _ => self.rng.pick(&held).unwrap_or(unknown),
                };
                changes.push(Change::Remove(key));
                let others: Vec<usize> = (0..next.len())
                    .filter(|i| next[*i].1 == Role::Device && next[*i] != replacement)
                    .collect();
                if let Some(other) = self.rng.pick(&others) {
                    next.remove(other);
                }
            }
        }
        Step {
            signer,
            changes,
            next,
            at: model.at,
        }
    }

    fn change(&mut self, held: &[u64]) -> Change {
        let new = self.fresh();
        let old = self.rng.pick(held).unwrap_or(new);
        let marker = self.rng.below(250) as u8;
        match self.rng.below(10) {
            0..=1 => Change::Add(new, None),
            2..=3 => Change::Add(new, Some(marker)),
            // A key already there gets another encryption key.
            4 => Change::Add(old, Some(marker)),
            5 => Change::Remove(old),
            6 => Change::Bind {
                wallet: self.rng.below(3),
                proved: true,
            },
            7 => Change::Unbind,
            _ => Change::Owner(self.rng.below(3)),
        }
    }

    /// A recovery: every signing key and every device's rotation key is
    /// replaced, and the kit moves to its next key, or a new kit takes over,
    /// or both are kept.
    fn recover(&mut self, model: &Model, signer: Rot) -> Step {
        let mut changes: Vec<Change> = model.signing.keys().map(|k| Change::Remove(*k)).collect();
        changes.push(Change::Add(self.fresh(), None));
        let mut next = vec![self.new_device()];
        let other = (self.some_kit(), Role::Recovery);
        let same = match signer {
            Rot::Kit(kit, index) => Some((Rot::Kit(kit, index + 1), Role::Recovery)),
            Rot::Device(_) => None,
        };
        match (same, self.rng.below(20)) {
            (Some(same), 0..=11) => next.push(same),
            (Some(same), 12..=14) => {
                next.push(same);
                if other != same {
                    next.push(other);
                }
            }
            _ => next.push(other),
        }
        Step {
            signer,
            changes,
            next,
            at: model.at,
        }
    }

    /// The entry that closes a log: it commits to nothing.
    fn close(&mut self, model: &Model) -> Step {
        let committed = [model.acting(Role::Recovery), model.acting(Role::Device)].concat();
        Step {
            signer: committed.first().copied().unwrap_or(Rot::Device(0)),
            changes: Vec::new(),
            next: Vec::new(),
            at: model.at,
        }
    }

    /// Bends a step. Most bends break a rule; a few only look as if they do.
    fn spoil(&mut self, model: &Model, step: &mut Step) {
        let first = |next: &Next, role: Role| next.iter().find(|c| c.1 == role).copied();
        let place = self.rng.below(step.changes.len() as u64 + 1) as usize;
        match self.rng.below(13) {
            0 => step.at = model.at.saturating_sub(1),
            // A key nobody committed to, or one whose time has passed.
            1 => step.signer = Rot::Device(self.fresh()),
            2 => step.signer = self.rng.pick(&self.retired).unwrap_or(step.signer),
            // The signer commits to itself again, under either role.
            3 => step.next.push((step.signer, Role::Device)),
            4 => step.next.insert(0, (step.signer, Role::Recovery)),
            // The recovery side loses a key.
            5 => {
                if let Some(at) = step.next.iter().position(|c| c.1 == Role::Recovery) {
                    step.next.remove(at);
                }
            }
            // It gains a key of another kit, or a later key of a kit that
            // is already there.
            6 => {
                let later = match first(&step.next, Role::Recovery) {
                    Some((Rot::Kit(kit, index), _)) if self.rng.below(2) == 0 => {
                        Rot::Kit(kit, index + 1 + self.rng.below(3) as u32)
                    }
                    _ => self.some_kit(),
                };
                step.next.push((later, Role::Recovery));
            }
            // The same recovery keys, written twice and in another order.
            7 => {
                step.next.extend(first(&step.next, Role::Recovery));
                step.next.reverse();
            }
            // A key committed under both roles: a recovery key also as a
            // device key, or a device key also as a recovery key.
            8 => {
                let both = first(&step.next, Role::Recovery).map(|c| (c.0, Role::Device));
                step.next.extend(both);
            }
            9 => {
                let both = first(&step.next, Role::Device).map(|c| (c.0, Role::Recovery));
                step.next.extend(both);
            }
            10 => step.changes.insert(place, Change::AddBroken(self.fresh())),
            11 => {
                let wallet = self.rng.below(3);
                let proved = false;
                step.changes.insert(place, Change::Bind { wallet, proved });
            }
            // A rotation key from the past is committed to once more. The
            // rules only stop an entry committing to its own signer.
            _ => {
                let old = self.rng.pick(&self.retired);
                step.next.extend(old.map(|key| (key, Role::Device)));
            }
        }
    }
}

// ----------------------------------------------------------------- the test

/// What the lives ran into, so the test can tell it met every rule.
#[derive(Default)]
struct Seen {
    accepted: BTreeMap<Role, u32>,
    refused: BTreeMap<Refused, u32>,
    both_roles: u32,
    kits_replaced: u32,
    spent_kits: u32,
    wallets: u32,
    forks: u32,
}

fn through_bytes(entries: &[Signed]) -> Vec<Signed> {
    let bytes = entries.iter().map(|e| e.to_bytes().expect("encode"));
    bytes
        .map(|b| Signed::from_bytes(&b).expect("decode"))
        .collect()
}

#[test]
fn random_lives_of_a_key_log_match_the_model() {
    let world = World::new();
    let checks: [&dyn BindingCheck; 1] = [&EthBinding];
    let mut seen = Seen::default();
    for life in 0..LIVES {
        let mut planner = Planner {
            rng: Rng((life + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            fresh: 0,
            retired: Vec::new(),
            unused: [0; KITS],
        };
        let first_kit = (life % KITS as u64) as usize;
        let mut next = vec![
            planner.new_device(),
            (Rot::Kit(first_kit, 0), Role::Recovery),
        ];
        if life % 5 == 0 {
            next.push(planner.new_device());
        }
        // One life in three is an agent's, which starts with an owner.
        let agent = life % 3 == 0;
        let mut model = Model {
            signing: BTreeMap::from([(0, None)]),
            next,
            wallet: None,
            owner: agent.then_some(0),
            seq: 0,
            at: 1_000,
        };
        planner.accepted(&[], &model.next);
        let first = signing_key(0);
        let mut log = Log::create(
            if agent { Kind::Agent } else { Kind::Person },
            model.owner.map(|n| world.owners[n as usize].clone()),
            vec![Op::add(first.public_key())],
            world.commitments(&model.next),
            model.at,
            &first,
        )
        .expect("create");
        let id = log.id().clone();
        world.assert_same(
            log.state(),
            &model,
            &id,
            &format!("life {life}, first entry"),
        );

        // The model after each entry, and the role each entry was signed
        // under.
        let mut history = vec![model.clone()];
        let mut roles = vec![None];
        let mut directory = Directory::default();
        directory.accept(log.entries(), &checks).expect("first");
        let mut unseen = false;

        for turn in 0..STEPS + 1 + AFTER {
            let note = format!("life {life}, turn {turn}");
            let step = if turn == STEPS {
                planner.close(&model)
            } else {
                planner.plan(&model)
            };

            // Each kit knows its turn from the head of the log alone. A kit
            // with no turn has to try every key to learn that, so only one
            // is asked, in a few of the lives.
            let mut asked = life % 8 != 0 || turn != STEPS / 2;
            for (kit, words) in world.kits.iter().enumerate() {
                let due = model.kit_turn(kit);
                let quick = due.is_some() || kit_side(&model.next).is_empty();
                if quick || !std::mem::replace(&mut asked, true) {
                    let found = words.find(log.state()).map(|key| key.index());
                    assert_eq!(found, due, "{note}: kit {kit}");
                    seen.spent_kits += u32::from(!quick);
                }
            }

            let entry = model.seq + 1;
            let before = (log.state().clone(), model.clone());
            let judged = model.apply(&step);
            let signer = world.rotation(step.signer);
            let got = log
                .append(
                    world.ops(&step.changes, &id),
                    world.commitments(&step.next),
                    step.at,
                    &*signer,
                    &checks,
                )
                .cloned();
            match judged {
                Ok(role) => {
                    let state = got.unwrap_or_else(|e| panic!("{note}: {step:?} refused: {e}"));
                    world.assert_same(&state, &model, &id, &note);
                    let last = log.entries().last().expect("an entry");
                    assert_eq!(state.head, last.id(DOMAIN), "{note}: head");
                    assert_eq!(log.entries().len() as u64, entry + 1, "{note}");
                    planner.accepted(&before.1.next, &model.next);
                    history.push(model.clone());
                    roles.push(Some(role));
                    *seen.accepted.entry(role).or_default() += 1;
                    let as_device = (step.signer, Role::Device);
                    if role == Role::Recovery && before.1.next.contains(&as_device) {
                        seen.both_roles += 1;
                    }
                    let kits = |m: &Model| -> Vec<bool> {
                        (0..KITS).map(|k| m.kit_turn(k).is_some()).collect()
                    };
                    if !model.next.is_empty() && kits(&model) != kits(&before.1) {
                        seen.kits_replaced += 1;
                    }
                    if model.wallet.is_some() && model.wallet != before.1.wallet {
                        seen.wallets += 1;
                    }
                }
                Err(refused) => {
                    let error = Some(refused.as_error(entry));
                    assert_eq!(got.err(), error, "{note}: {step:?}");
                    assert_eq!(model, before.1, "{note}: the model stays");
                    assert_eq!(*log.state(), before.0, "{note}: the log stays");
                    assert_eq!(log.entries().len() as u64, entry, "{note}");
                    *seen.refused.entry(refused).or_default() += 1;
                }
            }

            // A verifier that looks in now and then learns something exactly
            // when an entry was accepted since it last looked.
            unseen |= judged.is_ok();
            if planner.rng.below(5) == 0 || turn == STEPS + AFTER {
                let version = directory.version();
                let known = directory.accept(log.entries(), &checks).expect("follows");
                assert_eq!(known, log.state(), "{note}: the verifier's view");
                assert_eq!(directory.version() > version, unseen, "{note}");
                unseen = false;
            }
        }

        // A closed log has nothing committed, and the attempts after the
        // close were all refused.
        let closed = history
            .iter()
            .position(|m| m.next.is_empty())
            .expect("closed");
        assert_eq!(closed + 1, history.len(), "life {life}: closed for good");

        // Anyone handed the bytes reads the same history: every prefix
        // replays to what the model said at that point.
        let shown = through_bytes(log.entries());
        assert_eq!(shown.len(), history.len());
        assert_eq!(
            replay(&shown, &checks).expect("replays"),
            *log.state(),
            "life {life}"
        );
        for (len, model) in history.iter().enumerate().map(|(i, m)| (i + 1, m)) {
            if len % 10 == 0 || len == history.len() {
                let state = replay(&shown[..len], &checks).expect("a prefix replays");
                world.assert_same(&state, model, &id, &format!("life {life}, first {len}"));
                assert_eq!(state.head, shown[len - 1].id(DOMAIN));
            }
        }
        let reopened = Log::open(shown.clone(), &checks).expect("opens");
        assert_eq!(reopened.state(), log.state(), "life {life}: reopened");

        // A second branch grows from a random point, signed by any key
        // committed there. The verifier that followed the real log refuses
        // it; one that saw the branch first refuses the real log. Each names
        // the entry where they part and the role that signed it.
        let kept = planner.rng.below(shown.len() as u64 - 1) as usize + 1;
        let mut then = history[kept - 1].clone();
        let committed: Vec<Rot> = then.next.iter().map(|c| c.0).collect();
        let signer = planner.rng.pick(&committed).expect("a committed key");
        let mut next = vec![planner.new_device()];
        next.extend(
            then.next
                .iter()
                .filter(|c| c.1 == Role::Recovery && c.0 != signer),
        );
        let step = Step {
            signer,
            changes: vec![Change::Add(planner.fresh(), None)],
            next,
            at: then.at,
        };
        let role = then.apply(&step).expect("the model accepts the branch");
        let mut branch = Log::open(shown[..kept].to_vec(), &checks).expect("opens");
        let key = world.rotation(signer);
        let state = branch
            .append(
                world.ops(&step.changes, &id),
                world.commitments(&step.next),
                step.at,
                &*key,
                &checks,
            )
            .expect("the branch is a valid log");
        world.assert_same(state, &then, &id, &format!("life {life}, branch"));
        let fork = |by: Role| LogError::Fork {
            at: kept as u64,
            by_recovery: by == Role::Recovery,
        };
        let refused = directory.accept(branch.entries(), &checks).err();
        assert_eq!(refused, Some(fork(role)), "life {life}: the branch");
        assert_eq!(directory.state(&id), Some(log.state()));
        let mut newcomer = Directory::default();
        newcomer.accept(branch.entries(), &checks).expect("first");
        let real = roles[kept].expect("a later entry has a signer role");
        let refused = newcomer.accept(&shown, &checks).err();
        assert_eq!(refused, Some(fork(real)), "life {life}: the real log");
        let older = newcomer.accept(&shown[..kept], &checks).expect("older");
        assert_eq!(older, branch.state(), "life {life}: an older copy");
        assert_eq!(newcomer.version(), 1);
        seen.forks += u32::from(role != real);
    }

    // The lives met every rule often enough to mean something.
    for role in [Role::Device, Role::Recovery] {
        let count = seen.accepted.get(&role).copied().unwrap_or(0);
        assert!(count >= 150, "only {count} entries accepted from {role:?}");
    }
    for refused in [
        Refused::Backwards,
        Refused::NotCommitted,
        Refused::Reused,
        Refused::RecoveryChanged,
        Refused::BrokenKey,
        Refused::Binding,
    ] {
        let count = seen.refused.get(&refused).copied().unwrap_or(0);
        assert!(count >= 15, "only {count} entries refused as {refused:?}");
    }
    assert!(
        seen.both_roles >= 5,
        "{} both-role signers",
        seen.both_roles
    );
    assert!(seen.kits_replaced >= 20, "{} new kits", seen.kits_replaced);
    assert!(
        seen.spent_kits >= 3,
        "{} kits with no turn",
        seen.spent_kits
    );
    assert!(seen.wallets >= 20, "{} wallets bound", seen.wallets);
    assert!(seen.forks >= 5, "{} forks across roles", seen.forks);
}
