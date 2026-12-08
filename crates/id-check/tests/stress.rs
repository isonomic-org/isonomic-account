// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The check function and its cache under load: many threads sharing one
//! cache, a cache that fills up, and the longest chain.

use id_check::{check, ChainCache, Context, Decision, Reason, Request};
use id_grants::{Action, Grant, GrantError, SignedGrant, MAX_CHAIN};
use id_resource::{ResourceId, Selector};
use id_testkit::{TestPrincipal, TestWorld};
use std::sync::Arc;
use std::thread;

const NOW: u64 = 1_800_000_000;
/// `cache::MAX_CACHED`, which is public but not exported from the crate.
const CACHE_LIMIT: usize = 4096;

fn read() -> Action {
    Action::new("read").expect("action")
}

/// `people[0]` owns `doc`; each grant passes it one person further, so
/// `chain[..n]` is held by `people[n]`.
struct Scene {
    world: TestWorld,
    people: Vec<TestPrincipal>,
    doc: ResourceId,
    chain: Vec<SignedGrant>,
}

fn scene(links: usize) -> Scene {
    let mut world = TestWorld::new();
    let people: Vec<TestPrincipal> = (0..=links)
        .map(|i| world.principal(&format!("p{i}")))
        .collect();
    let doc = world.resource(&people[0], None, &[]).id;
    let first = Grant::from_owner(
        people[0].id.clone(),
        people[1].id.clone(),
        Selector::Any,
        [read()],
    )
    .until(NOW + 3600)
    .delegable(u8::try_from(links).expect("few links"))
    .sign(&people[0].key)
    .expect("sign");
    let mut chain = vec![first];
    for i in 1..links {
        let next = Grant::passing_on(&chain[i - 1], people[i + 1].id.clone())
            .sign(&people[i].key)
            .expect("sign");
        chain.push(next);
    }
    Scene {
        world,
        people,
        doc,
        chain,
    }
}

fn request<'a>(s: &'a Scene, action: &'a Action, links: usize) -> Request<'a> {
    Request {
        principal: &s.people[links].id,
        action,
        resource: &s.doc,
        proof: &s.chain[..links],
        context: Context::at(NOW),
    }
}

#[test]
fn the_longest_chain_is_allowed_and_one_more_link_is_not() {
    let s = scene(MAX_CHAIN + 1);
    let action = read();
    let allowed = check(&request(&s, &action, MAX_CHAIN), &s.world);
    assert!(allowed.is_allowed(), "{allowed:?}");
    assert_eq!(
        check(&request(&s, &action, MAX_CHAIN + 1), &s.world),
        Decision::Deny(Reason::Proof(GrantError::TooLong))
    );
}

#[test]
fn threads_sharing_one_cache_always_get_the_plain_answer() {
    let s = Arc::new(scene(4));
    let cache = Arc::new(ChainCache::new());
    let workers: Vec<_> = (0..8)
        .map(|t| {
            let (s, cache) = (s.clone(), cache.clone());
            thread::spawn(move || {
                let action = read();
                let write = Action::new("write").expect("action");
                for i in 0..400usize {
                    let links = 1 + (i + t) % 4;
                    // Every third request names the wrong holder or action.
                    let mut req = request(&s, if i % 5 == 0 { &write } else { &action }, links);
                    if i % 3 == 0 {
                        req.principal = &s.people[(links + 1) % 5].id;
                    }
                    req.context.now = NOW + (i as u64 * 13) % 4000;
                    assert_eq!(cache.check(&req, &s.world), check(&req, &s.world));
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().expect("no thread panicked");
    }
    assert!(cache.len() <= 4, "one entry per distinct chain");
}

#[test]
fn a_full_cache_starts_again_and_still_answers_right() {
    let mut world = TestWorld::new();
    let owner = world.principal("owner");
    let agent = world.principal("agent");
    let doc = world.resource(&owner, None, &[]).id;
    let cache = ChainCache::new();
    let action = read();
    for i in 0..(CACHE_LIMIT + 10) {
        let grant = Grant::from_owner(owner.id.clone(), agent.id.clone(), Selector::Any, [read()])
            .until(NOW + 1 + i as u64)
            .sign(&owner.key)
            .expect("sign");
        let proof = [grant];
        let req = Request {
            principal: &agent.id,
            action: &action,
            resource: &doc,
            proof: &proof,
            context: Context::at(NOW),
        };
        assert!(cache.check(&req, &world).is_allowed());
        assert!(cache.len() <= CACHE_LIMIT);
    }
    assert!(cache.len() < 100, "the cache was emptied when full");
}
