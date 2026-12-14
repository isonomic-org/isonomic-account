// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The anchor compared with the held log, the account page's chain line,
//! the computers in an account and signing out.

use iam_account::{
    anchor_status, confirmed_len, devices, sign_out_entry, Account, AccountError, Anchor,
    AnchorStatus, ChainStatus, Email, Network,
};
use id_core::log::{Commitment, Kind, Log, LogError, Op, DOMAIN};
use id_core::{Digest, KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

/// A person with one computer, then a second one added, then the first
/// replacing its key: three entries.
struct World {
    store: Arc<dyn KeyStore>,
    log: Log,
    d1: StoredKey,
    d1b: StoredKey,
    d2: StoredKey,
    r1: StoredKey,
    r2: StoredKey,
    kit: StoredKey,
}

fn world() -> World {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let dev = |k: &StoredKey| Commitment::device(&k.public_key());
    let rec = Commitment::recovery(&kit.public_key());
    let next = vec![dev(&r1), rec];
    let add = |k: &StoredKey| Op::add(k.public_key());
    let mut log = Log::create(Kind::Person, None, vec![add(&d1)], next, 100, &d1).expect("new");

    let (d2, r1b, r2) = (key(&store, "d2"), key(&store, "r1b"), key(&store, "r2"));
    let next = vec![dev(&r1b), dev(&r2), rec];
    log.append(vec![add(&d2)], next, 110, &r1, &[]).expect("d2");

    let (d1b, r1c) = (key(&store, "d1b"), key(&store, "r1c"));
    let next = vec![dev(&r1c), dev(&r2), rec];
    let ops = vec![Op::RemoveKey(d1.public_key()), add(&d1b)];
    log.append(ops, next, 120, &r1b, &[]).expect("replace");
    World {
        store,
        log,
        d1,
        d1b,
        d2,
        r1: r1c,
        r2,
        kit,
    }
}

fn head(log: &Log, position: usize) -> Digest {
    log.entries()[position].id(DOMAIN)
}

fn at(position: u64, head: Digest) -> Option<Anchor> {
    Some(Anchor { position, head })
}

#[test]
fn an_account_not_deployed_is_not_anchored() {
    let w = world();
    assert_eq!(anchor_status(&w.log, None), AnchorStatus::NotAnchored);
    assert_eq!(confirmed_len(&w.log, None), 0);
}

#[test]
fn the_anchor_equal_to_the_held_head_needs_nothing() {
    let w = world();
    let anchor = at(2, w.log.state().head);
    assert_eq!(anchor_status(&w.log, anchor), AnchorStatus::Anchored);
    assert_eq!(confirmed_len(&w.log, anchor), 3);
}

#[test]
fn entries_made_offline_wait_for_their_statements() {
    let w = world();
    for position in 0..2 {
        let anchor = at(position, head(&w.log, position as usize));
        assert_eq!(
            anchor_status(&w.log, anchor),
            AnchorStatus::Pending { anchored: position }
        );
        // A computer with no head of its own accepts only what is anchored.
        assert_eq!(confirmed_len(&w.log, anchor), position as usize + 1);
    }
}

#[test]
fn an_anchor_further_on_means_fetching_newer_entries() {
    let w = world();
    let anchor = at(3, Digest::of("test", b"newer"));
    assert_eq!(
        anchor_status(&w.log, anchor),
        AnchorStatus::Behind { anchored: 3 }
    );
    assert_eq!(confirmed_len(&w.log, anchor), 0);
    let far = at(u64::MAX, Digest::of("test", b"far"));
    assert_eq!(
        anchor_status(&w.log, far),
        AnchorStatus::Behind { anchored: u64::MAX }
    );
}

#[test]
fn an_anchor_the_held_log_does_not_lead_to_is_a_fork() {
    let w = world();
    for position in 0..3 {
        let anchor = at(position, Digest::of("test", b"other"));
        assert_eq!(
            anchor_status(&w.log, anchor),
            AnchorStatus::Fork { at: position }
        );
        assert_eq!(confirmed_len(&w.log, anchor), 0);
    }
    // The right digest at the wrong position is a fork too.
    let anchor = at(1, w.log.state().head);
    assert_eq!(anchor_status(&w.log, anchor), AnchorStatus::Fork { at: 1 });
}

#[test]
fn until_the_network_is_live_every_account_is_not_on_the_chain_yet() {
    assert_eq!(Network::default(), Network::NotLive);
    let answers = [
        None,
        Some(AnchorStatus::NotAnchored),
        Some(AnchorStatus::Anchored),
        Some(AnchorStatus::Pending { anchored: 0 }),
        Some(AnchorStatus::Behind { anchored: 9 }),
        Some(AnchorStatus::Fork { at: 0 }),
    ];
    for answer in answers {
        let status = ChainStatus::of(Network::NotLive, answer);
        assert_eq!(status, ChainStatus::NotOnChainYet);
        assert_eq!(status.label(), "Not on the chain yet");
        assert!(!status.is_alarming());
    }
    let w = world();
    let account = Account::local(w.log.id().clone())
        .sign_in_with_email(Email::parse("a@example.com").expect("email"))
        .expect("in");
    assert_eq!(
        account.chain_status(Network::NotLive, Some(AnchorStatus::Anchored)),
        Some(ChainStatus::NotOnChainYet)
    );
}

#[test]
fn once_the_network_is_live_the_line_follows_the_anchor() {
    let live = |a| ChainStatus::of(Network::Live, a);
    assert_eq!(live(None), ChainStatus::Checking);
    assert_eq!(
        live(Some(AnchorStatus::NotAnchored)),
        ChainStatus::NotOnChainYet
    );
    assert_eq!(live(Some(AnchorStatus::Anchored)), ChainStatus::OnChain);
    assert_eq!(
        live(Some(AnchorStatus::Pending { anchored: 1 })),
        ChainStatus::OnChain
    );
    assert_eq!(
        live(Some(AnchorStatus::Behind { anchored: 4 })),
        ChainStatus::Checking
    );
    let fork = live(Some(AnchorStatus::Fork { at: 2 }));
    assert_eq!(fork, ChainStatus::ForkFound);
    assert_eq!(fork.label(), "Fork found");
    assert!(fork.is_alarming());
    assert_eq!(ChainStatus::OnChain.label(), "On the chain");
    assert_eq!(ChainStatus::Checking.label(), "Checking");
}

#[test]
fn devices_are_the_current_keys_with_the_entry_that_added_each() {
    let w = world();
    let list = devices(&w.log);
    let keys: Vec<_> = list.iter().map(|d| d.key.clone()).collect();
    assert_eq!(keys, vec![w.d2.public_key(), w.d1b.public_key()]);
    assert_eq!((list[0].added_in, list[0].added_at), (1, 110));
    assert_eq!((list[1].added_in, list[1].added_at), (2, 120));
    assert!(!keys.contains(&w.d1.public_key()));
    assert_eq!(list.len(), w.log.state().keys.len());
}

#[test]
fn a_computer_signs_out_offline_by_removing_its_own_key() {
    let mut w = world();
    let rec = Commitment::recovery(&w.kit.public_key());
    let next = vec![Commitment::device(&w.r1.public_key()), rec];
    let own = w.d2.public_key();
    let state = sign_out_entry(&mut w.log, &own, next, 130, &w.r2, &[]).expect("out");
    assert!(!state.keys.contains_key(&own));
    assert_eq!(state.seq, 3);
    assert_eq!(devices(&w.log).len(), 1);

    // The key is gone, so signing out again is refused and changes nothing.
    let spare = key(&w.store, "spare");
    let next = vec![Commitment::device(&spare.public_key()), rec];
    let before = w.log.state().clone();
    assert_eq!(
        sign_out_entry(&mut w.log, &own, next.clone(), 140, &w.r1, &[]),
        Err(AccountError::NotADevice)
    );
    // A rotation key that is not committed is refused by the log.
    let own = w.d1b.public_key();
    assert_eq!(
        sign_out_entry(&mut w.log, &own, next, 140, &spare, &[]),
        Err(AccountError::Log(LogError::NotCommitted(4)))
    );
    assert_eq!(w.log.state(), &before);
}
