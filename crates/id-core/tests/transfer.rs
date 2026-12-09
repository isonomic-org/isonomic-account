// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Ownership of an agent, checked against its owners' consents.

use id_core::log::{Commitment, Directory, Kind, Log, LogError, Op};
use id_core::transfer::{verify_ownership, Agreement, Consent, Ownership, SignedConsent};
use id_core::{Digest, KeyAlg, PrincipalId, Signed, Signer};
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
    assert_eq!(none.moves[0].from_agreed, Agreement::NotNeeded);
    assert_eq!(none.moves[0].to_agreed, Agreement::Missing);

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
    assert_eq!(only_a.moves[1].from_agreed, Agreement::Agreed);
    assert_eq!(only_a.moves[1].to_agreed, Agreement::Missing);

    let only_b = s.ownership(&[made, to_b]);
    assert_eq!(only_b.verified, Some(s.a.id()));
    assert_eq!(only_b.moves[1].from_agreed, Agreement::Missing);
    assert_eq!(only_b.moves[1].to_agreed, Agreement::Agreed);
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
    assert_eq!(seen.moves[1].from_agreed, Agreement::Missing);
    assert_eq!(seen.moves[1].to_agreed, Agreement::Missing);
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

    // A, still the owner the moves reach, can still move it to B, but the
    // log stays unverified: the move to C may be one whose consents were
    // left out.
    let entry = s.append(vec![Op::SetController(s.b.id())]);
    let seen = s.ownership(&[
        made,
        s.consent(&s.a, Some(&s.a), &s.b, entry),
        s.consent(&s.b, Some(&s.a), &s.b, entry),
    ]);
    assert_eq!(seen.verified, Some(s.b.id()));
    assert!(seen.moves[2].agreed());
    assert!(seen.complete);
    assert!(!seen.is_verified());
    assert_eq!(seen.moves.len(), 3);
}

/// A → B, agreed by both, and the consents for it.
fn sold_to_b(s: &mut Scene) -> (SignedConsent, [SignedConsent; 2]) {
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let e1 = s.append(vec![Op::SetController(s.b.id())]);
    let agreed = [
        s.consent(&s.a, Some(&s.a), &s.b, e1),
        s.consent(&s.b, Some(&s.a), &s.b, e1),
    ];
    (made, agreed)
}

#[test]
fn hiding_an_agreed_move_and_handing_the_agent_back_is_not_verified() {
    let mut s = scene();
    let (made, agreed) = sold_to_b(&mut s);
    // The rotation key holder names A again; nobody signs anything.
    s.append(vec![Op::SetController(s.a.id())]);

    let hidden = s.ownership(std::slice::from_ref(&made));
    assert_eq!(hidden.claimed, Some(s.a.id()));
    assert_eq!(hidden.verified, Some(s.a.id()));
    assert!(hidden.complete);
    assert!(!hidden.is_verified());

    let all = s.ownership(&[&[made][..], &agreed].concat());
    assert_eq!(all.verified, Some(s.b.id()));
    assert!(!all.is_verified());
}

#[test]
fn hiding_an_agreed_move_and_selling_again_is_not_verified() {
    let mut s = scene();
    let (made, agreed) = sold_to_b(&mut s);
    // A, no longer the owner, agrees with C to a second sale.
    let e2 = s.append(vec![Op::SetController(s.c.id())]);
    let resold = [
        s.consent(&s.a, Some(&s.a), &s.c, e2),
        s.consent(&s.c, Some(&s.a), &s.c, e2),
    ];

    let hidden = s.ownership(&[&[made.clone()][..], &resold].concat());
    assert_eq!(hidden.claimed, Some(s.c.id()));
    assert_eq!(hidden.verified, Some(s.c.id()));
    assert!(hidden.moves[2].agreed());
    assert!(!hidden.is_verified());

    let all = s.ownership(&[&[made][..], &agreed, &resold].concat());
    assert_eq!(all.verified, Some(s.b.id()));
    assert!(!all.is_verified());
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
    // The forged one is well signed by a key that is not A's: that cannot
    // be told from a key A has replaced since, so it is unknown, not missing.
    assert_eq!(alone.moves[1].from_agreed, Agreement::Unknown);
    assert!(!alone.is_verified());

    let mixed = s.ownership(&[&junk[..], std::slice::from_ref(&made), &good].concat());
    assert_eq!(mixed.verified, Some(s.b.id()));

    // However many come first.
    let mut many = vec![forged; 200];
    many.push(made);
    many.extend(good);
    assert_eq!(s.ownership(&many).verified, Some(s.b.id()));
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
    assert_eq!(seen.moves[0].to_agreed, Agreement::Unknown);
    assert!(!seen.complete);

    let again = Consent::new(s.a.id(), s.agent.id().clone(), None, s.a.id(), s.genesis())
        .sign(&fresh)
        .expect("sign");
    assert_eq!(s.ownership(&[again]).verified, Some(s.a.id()));
}

#[test]
fn a_log_that_does_not_verify_is_refused() {
    let s = scene();
    let entries = s.agent.entries();
    assert_eq!(
        verify_ownership(&entries[1..], &[], &s.dir, NOW, &[]),
        Err(LogError::Empty)
    );
}

#[test]
fn a_person_has_no_owner_even_when_its_log_names_one() {
    let s = scene();
    let plain = verify_ownership(s.a.log.entries(), &[], &s.dir, NOW, &[]).expect("person");
    assert_eq!(plain.claimed, None);
    assert_eq!(plain.verified, None);
    assert!(plain.moves.is_empty());

    let key = s.keys.make("owned");
    let owned = Log::create(
        Kind::Person,
        Some(s.b.id()),
        vec![Op::add(key.public_key())],
        vec![],
        100,
        &key,
    )
    .expect("person");
    let genesis = owned.entries()[0].id(id_core::log::DOMAIN);
    let yes = Consent::new(s.b.id(), owned.id().clone(), None, s.b.id(), genesis)
        .sign(&s.b.key)
        .expect("sign");
    let seen = verify_ownership(owned.entries(), &[yes], &s.dir, NOW, &[]).expect("person");
    assert_eq!(seen.claimed, Some(s.b.id()));
    assert_eq!(seen.verified, None);
    assert!(!seen.is_verified());
}

#[test]
fn consents_left_out_never_give_an_owner_who_did_not_agree() {
    // Created owned by A, who agreed; the rotation key holder then names M,
    // and shows only M's consent, written as if there were no owner before.
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let e1 = s.append(vec![Op::SetController(s.c.id())]);
    let m_alone = s.consent(&s.c, None, &s.c, e1);
    let seen = s.ownership(std::slice::from_ref(&m_alone));
    assert_eq!(seen.claimed, Some(s.c.id()));
    assert_eq!(seen.verified, None);
    assert_eq!(seen.moves[1].from, Some(s.a.id()));
    assert!(!seen.is_verified());
    // With every consent shown, A is still the verified owner.
    let all = s.ownership(&[made.clone(), m_alone.clone()]);
    assert_eq!(all.verified, Some(s.a.id()));
    assert!(!all.is_verified());

    // An agent created with no owner, given to A, then to C. Leaving out
    // A's consent does not let C in without A.
    let t = scene();
    let signing = t.keys.make("ownerless");
    let r: Vec<StoredKey> = (0..3)
        .map(|i| t.keys.make(&format!("ownerless-r{i}")))
        .collect();
    let mut agent = Log::create(
        Kind::Agent,
        None,
        vec![Op::add(signing.public_key())],
        vec![Commitment::device(&r[0].public_key())],
        100,
        &signing,
    )
    .expect("agent");
    let mut step = |owner: PrincipalId, n: usize| {
        let next = vec![Commitment::device(&r[n + 1].public_key())];
        agent
            .append(vec![Op::SetController(owner)], next, 110, &r[n], &[])
            .expect("append");
        agent.state().head
    };
    let to_a = step(t.a.id(), 0);
    let to_c = step(t.c.id(), 1);
    let sign = |by: &Owner, from: Option<&Owner>, to: &Owner, entry| {
        Consent::new(
            by.id(),
            agent.id().clone(),
            from.map(Owner::id),
            to.id(),
            entry,
        )
        .sign(&by.key)
        .expect("sign")
    };
    let a_takes = sign(&t.a, None, &t.a, to_a);
    let c_as_first = sign(&t.c, None, &t.c, to_c);
    let c_from_a = sign(&t.c, Some(&t.a), &t.c, to_c);
    let check = |consents: &[SignedConsent]| {
        verify_ownership(agent.entries(), consents, &t.dir, NOW, &[]).expect("log")
    };
    assert_eq!(check(std::slice::from_ref(&c_as_first)).verified, None);
    assert_eq!(check(std::slice::from_ref(&c_from_a)).verified, None);
    assert_eq!(check(&[a_takes.clone(), c_from_a]).verified, Some(t.a.id()));
    let a_gives = sign(&t.a, Some(&t.a), &t.c, to_c);
    let both = check(&[a_takes, a_gives, sign(&t.c, Some(&t.a), &t.c, to_c)]);
    assert_eq!(both.verified, Some(t.c.id()));
    assert!(both.is_verified());
}

#[test]
fn a_consent_with_a_key_replaced_since_makes_the_answer_incomplete_not_wrong() {
    // A → B agreed; B then replaces its key; the agent is handed back to A
    // with no consent at all.
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let e1 = s.append(vec![Op::SetController(s.b.id())]);
    let consents = [
        made,
        s.consent(&s.a, Some(&s.a), &s.b, e1),
        s.consent(&s.b, Some(&s.a), &s.b, e1),
    ];
    assert!(s.ownership(&consents).is_verified());

    let fresh = s.keys.make("b-fresh");
    let next = vec![Commitment::device(&s.keys.make("b-r2").public_key())];
    let ops = vec![
        Op::RemoveKey(s.b.key.public_key()),
        Op::add(fresh.public_key()),
    ];
    s.b.log
        .append(ops, next, 120, &s.b.rotation, &[])
        .expect("replace");
    s.dir.accept(s.b.log.entries(), &[]).expect("newer");
    s.append(vec![Op::SetController(s.a.id())]);

    let seen = s.ownership(&consents);
    assert_eq!(seen.moves[1].to_agreed, Agreement::Unknown);
    assert!(!seen.complete);
    assert_eq!(seen.claimed, Some(s.a.id()));
    assert!(!seen.is_verified());
}

#[test]
fn a_consent_must_name_this_move_exactly() {
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let entry = s.append(vec![Op::SetController(s.b.id())]);
    let to_b = s.consent(&s.b, Some(&s.a), &s.b, entry);
    // A agrees to a move to C, or from no one, for the entry that moves to B.
    for wrong in [
        s.consent(&s.a, Some(&s.a), &s.c, entry),
        s.consent(&s.a, None, &s.b, entry),
    ] {
        let seen = s.ownership(&[made.clone(), wrong, to_b.clone()]);
        assert_eq!(seen.moves[1].from_agreed, Agreement::Missing);
        assert_eq!(seen.verified, Some(s.a.id()));
    }

    // A's signature over the right consent, but made for key log entries,
    // is not a consent: the domains differ.
    let body = Consent::new(
        s.a.id(),
        s.agent.id().clone(),
        Some(s.a.id()),
        s.b.id(),
        entry,
    );
    let payload = id_core::to_cbor(&body).expect("encode");
    let other_domain = Signed::seal(id_core::log::DOMAIN, payload, &s.a.key).expect("seal");
    let spliced =
        SignedConsent::from_bytes(&other_domain.to_bytes().expect("encode")).expect("decode");
    let seen = s.ownership(&[made, spliced, to_b]);
    assert_eq!(seen.moves[1].from_agreed, Agreement::Missing);
}

#[test]
fn an_agent_never_owns_itself() {
    let mut s = scene();
    let made = s.consent(&s.a, None, &s.a, s.genesis());
    let me = s.agent.id().clone();
    let entry = s.append(vec![Op::SetController(me.clone())]);
    let from_a = Consent::new(s.a.id(), me.clone(), Some(s.a.id()), me.clone(), entry)
        .sign(&s.a.key)
        .expect("sign");
    let seen = s.ownership(&[made, from_a]);
    assert_eq!(seen.moves[1].to_agreed, Agreement::Missing);
    assert_eq!(seen.verified, Some(s.a.id()));
}

#[test]
fn a_long_history_verifies() {
    let mut s = scene();
    let more: Vec<StoredKey> = (0..40)
        .map(|i| s.keys.make(&format!("long-r{i}")))
        .collect();
    s.rotations.extend(more);
    let mut consents = vec![s.consent(&s.a, None, &s.a, s.genesis())];
    for i in 0..40 {
        let to = if i % 2 == 0 { s.b.id() } else { s.a.id() };
        let entry = s.append(vec![Op::SetController(to)]);
        let (from, to) = if i % 2 == 0 {
            (&s.a, &s.b)
        } else {
            (&s.b, &s.a)
        };
        for by in [from, to] {
            consents.push(s.consent(by, Some(from), to, entry));
        }
    }
    let seen = s.ownership(&consents);
    assert_eq!(seen.moves.len(), 41);
    assert!(seen.is_verified());
    assert_eq!(seen.verified, Some(s.a.id()));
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
