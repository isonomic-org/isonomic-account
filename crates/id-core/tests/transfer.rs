// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Ownership of an agent, checked against its owners' consents.

use id_core::log::{Commitment, Directory, Kind, Log, LogError, Op};
use id_core::transfer::{verify_ownership, Consent, Ownership, SignedConsent, MAX_CONSENTS};
use id_core::{Digest, KeyAlg, PrincipalId, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

const NOW: u64 = 1_000;

struct Keys(Arc<dyn KeyStore>);

impl Keys {
    fn new() -> Self {
        Keys(Arc::new(MemoryKeyStore::new()))
    }
    fn make(&self, label: &str) -> StoredKey {
        StoredKey::generate(self.0.clone(), KeyAlg::P256, label).expect("key")
    }
}

struct Owner {
    log: Log,
    key: StoredKey,
    rotation: StoredKey,
}

impl Owner {
    fn id(&self) -> PrincipalId {
        self.log.id().clone()
    }
}

fn owner(keys: &Keys, name: &str) -> Owner {
    let key = keys.make(name);
    let rotation = keys.make(&format!("{name}-r"));
    let next = vec![Commitment::device(&rotation.public_key())];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(key.public_key())],
        next,
        100,
        &key,
    )
    .expect("person");
    Owner { log, key, rotation }
}

struct Scene {
    keys: Keys,
    dir: Directory,
    a: Owner,
    b: Owner,
    c: Owner,
    agent: Log,
    /// The agent's next rotation keys, one per entry to come.
    rotations: Vec<StoredKey>,
}

fn scene() -> Scene {
    let keys = Keys::new();
    let (a, b, c) = (owner(&keys, "a"), owner(&keys, "b"), owner(&keys, "c"));
    let mut dir = Directory::default();
    for o in [&a, &b, &c] {
        dir.accept(o.log.entries(), &[]).expect("owner log");
    }
    let signing = keys.make("agent");
    let rotations: Vec<StoredKey> = (0..6).map(|i| keys.make(&format!("agent-r{i}"))).collect();
    let agent = Log::create(
        Kind::Agent,
        Some(a.id()),
        vec![Op::add(signing.public_key())],
        vec![Commitment::device(&rotations[0].public_key())],
        100,
        &signing,
    )
    .expect("agent");
    Scene {
        keys,
        dir,
        a,
        b,
        c,
        agent,
        rotations,
    }
}

impl Scene {
    /// Appends an entry with `ops`, signed by the next rotation key.
    fn append(&mut self, ops: Vec<Op>) -> Digest {
        let n = self.agent.state().seq as usize;
        let next = vec![Commitment::device(&self.rotations[n + 1].public_key())];
        self.agent
            .append(ops, next, 110 + n as u64, &self.rotations[n], &[])
            .expect("append");
        self.agent.state().head
    }

    fn genesis(&self) -> Digest {
        self.agent.entries()[0].id(id_core::log::DOMAIN)
    }

    fn consent(
        &self,
        by: &Owner,
        from: Option<&Owner>,
        to: &Owner,
        entry: Digest,
    ) -> SignedConsent {
        Consent::new(
            by.id(),
            self.agent.id().clone(),
            from.map(Owner::id),
            to.id(),
            entry,
        )
        .sign(&by.key)
        .expect("sign")
    }

    fn ownership(&self, consents: &[SignedConsent]) -> Ownership {
        verify_ownership(self.agent.entries(), consents, &self.dir, NOW, &[]).expect("log")
    }
}

#[test]
fn an_owner_named_at_creation_is_verified_only_with_its_consent() {
    let s = scene();
    let none = s.ownership(&[]);
    assert_eq!(none.claimed, Some(s.a.id()));
    assert_eq!(none.verified, None);
    assert!(!none.is_verified());
    assert_eq!(none.moves.len(), 1);
    assert_eq!(none.moves[0].seq, 0);
    assert!(none.moves[0].from_agreed && !none.moves[0].to_agreed);

    let yes = s.ownership(&[s.consent(&s.a, None, &s.a, s.genesis())]);
    assert_eq!(yes.verified, Some(s.a.id()));
    assert!(yes.is_verified());
}

#[test]
fn a_move_is_verified_only_when_both_owners_agree() {
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let entry = s.append(vec![Op::SetController(s.b.id())]);
    let from_a = s.consent(&s.a, Some(&s.a), &s.b, entry);
    let to_b = s.consent(&s.b, Some(&s.a), &s.b, entry);

    let both = s.ownership(&[made.clone(), from_a.clone(), to_b.clone()]);
    assert_eq!(both.claimed, Some(s.b.id()));
    assert_eq!(both.verified, Some(s.b.id()));
    assert_eq!(both.moves.len(), 2);
    assert!(both.moves[1].agreed());
    assert_eq!(both.moves[1].entry, entry);

    let only_a = s.ownership(&[made.clone(), from_a]);
    assert_eq!(only_a.verified, Some(s.a.id()));
    assert!(!only_a.is_verified());
    assert!(only_a.moves[1].from_agreed && !only_a.moves[1].to_agreed);

    let only_b = s.ownership(&[made, to_b]);
    assert_eq!(only_b.verified, Some(s.a.id()));
    assert!(!only_b.moves[1].from_agreed && only_b.moves[1].to_agreed);
}

#[test]
fn a_consent_counts_for_its_own_entry_only() {
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    // A draft of the move that was never published, with other commitments.
    let mut draft = s.agent.clone();
    let other = s.keys.make("other-r");
    draft
        .append(
            vec![Op::SetController(s.b.id())],
            vec![Commitment::device(&other.public_key())],
            110,
            &s.rotations[0],
            &[],
        )
        .expect("draft");
    let drafted = draft.state().head;
    let entry = s.append(vec![Op::SetController(s.b.id())]);
    assert_ne!(drafted, entry);

    let stale = [
        made,
        s.consent(&s.a, Some(&s.a), &s.b, drafted),
        s.consent(&s.b, Some(&s.a), &s.b, drafted),
    ];
    let seen = s.ownership(&stale);
    assert_eq!(seen.verified, Some(s.a.id()));
    assert!(!seen.moves[1].from_agreed && !seen.moves[1].to_agreed);
}

#[test]
fn a_move_nobody_agreed_to_does_not_move_verified_ownership() {
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    // The agent's rotation key hands it to C on its own.
    s.append(vec![Op::SetController(s.c.id())]);
    let seen = s.ownership(std::slice::from_ref(&made));
    assert_eq!(seen.claimed, Some(s.c.id()));
    assert_eq!(seen.verified, Some(s.a.id()));

    // Entries that change no owner are not moves.
    s.append(vec![]);
    assert_eq!(s.ownership(std::slice::from_ref(&made)).moves.len(), 2);

    // A, still the verified owner, can still move it to B.
    let entry = s.append(vec![Op::SetController(s.b.id())]);
    let seen = s.ownership(&[
        made,
        s.consent(&s.a, Some(&s.a), &s.b, entry),
        s.consent(&s.b, Some(&s.a), &s.b, entry),
    ]);
    assert_eq!(seen.verified, Some(s.b.id()));
    assert!(seen.is_verified());
    assert_eq!(seen.moves.len(), 3);
}

#[test]
fn several_changes_in_one_entry_count_as_their_result() {
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let entry = s.append(vec![
        Op::SetController(s.c.id()),
        Op::SetController(s.b.id()),
    ]);
    let seen = s.ownership(&[
        made.clone(),
        s.consent(&s.a, Some(&s.a), &s.b, entry),
        s.consent(&s.b, Some(&s.a), &s.b, entry),
    ]);
    assert_eq!(seen.verified, Some(s.b.id()));

    // Changing away and back within one entry is no move at all.
    s.append(vec![
        Op::SetController(s.c.id()),
        Op::SetController(s.b.id()),
    ]);
    let again = s.ownership(&[
        made,
        s.consent(&s.a, Some(&s.a), &s.b, entry),
        s.consent(&s.b, Some(&s.a), &s.b, entry),
    ]);
    assert_eq!(again.moves.len(), 2);
    assert_eq!(again.verified, Some(s.b.id()));
}

#[test]
fn consents_that_do_not_count_are_ignored() {
    let mut s = scene();
    let entry = s.append(vec![Op::SetController(s.b.id())]);
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let good = [
        s.consent(&s.a, Some(&s.a), &s.b, entry),
        s.consent(&s.b, Some(&s.a), &s.b, entry),
    ];
    // In A's name but signed by C's key.
    let forged = Consent::new(
        s.a.id(),
        s.agent.id().clone(),
        Some(s.a.id()),
        s.b.id(),
        entry,
    )
    .sign(&s.c.key)
    .expect("sign");
    // For another agent.
    let elsewhere = Consent::new(s.a.id(), s.b.id(), Some(s.a.id()), s.b.id(), entry)
        .sign(&s.a.key)
        .expect("sign");
    // From an owner who was not the verified one.
    let wrong_from = s.consent(&s.c, Some(&s.c), &s.b, entry);

    let junk = [forged.clone(), elsewhere.clone(), wrong_from.clone()];
    let alone = s.ownership(&[&[made.clone()][..], &junk].concat());
    assert_eq!(alone.verified, Some(s.a.id()));
    assert!(!alone.moves[1].from_agreed);

    let mixed = s.ownership(&[&junk[..], std::slice::from_ref(&made), &good].concat());
    assert_eq!(mixed.verified, Some(s.b.id()));

    // Only the first MAX_CONSENTS are read.
    let mut many = vec![forged; MAX_CONSENTS];
    many.push(made);
    many.extend(good);
    assert_eq!(s.ownership(&many).verified, None);
}

#[test]
fn a_consent_needs_a_key_that_is_current_when_checked() {
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    // A replaces its key, so consents signed with the old one stop counting.
    let fresh = s.keys.make("a-fresh");
    let next = vec![Commitment::device(&s.keys.make("a-r2").public_key())];
    let ops = vec![
        Op::RemoveKey(s.a.key.public_key()),
        Op::add(fresh.public_key()),
    ];
    s.a.log
        .append(ops, next, 120, &s.a.rotation, &[])
        .expect("replace");
    s.dir.accept(s.a.log.entries(), &[]).expect("newer");
    let seen = s.ownership(&[made]);
    assert_eq!(seen.verified, None);

    let again = Consent::new(s.a.id(), s.agent.id().clone(), None, s.a.id(), s.genesis())
        .sign(&fresh)
        .expect("sign");
    assert_eq!(s.ownership(&[again]).verified, Some(s.a.id()));
}

#[test]
fn a_log_that_does_not_verify_is_refused_and_a_person_has_no_owner() {
    let s = scene();
    let entries = s.agent.entries();
    assert_eq!(
        verify_ownership(&entries[1..], &[], &s.dir, NOW, &[]),
        Err(LogError::Empty)
    );
    let person = verify_ownership(s.a.log.entries(), &[], &s.dir, NOW, &[]).expect("person");
    assert_eq!(person.claimed, None);
    assert_eq!(person.verified, None);
    assert!(person.moves.is_empty());
}

#[test]
fn consents_round_trip_and_refuse_other_versions() {
    let s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let back = SignedConsent::from_bytes(&made.to_bytes().expect("encode")).expect("decode");
    assert_eq!(back, made);
    assert_eq!(back.id(), made.id());

    let mut body = made.consent().clone();
    body.version = 2;
    let later = body.sign(&s.a.key).expect("sign");
    assert!(SignedConsent::from_bytes(&later.to_bytes().expect("encode")).is_err());
    assert_eq!(s.ownership(&[later]).verified, None);
}
