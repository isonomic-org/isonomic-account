// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Signed approvals of "ask first" uses.

use id_check::{
    approvers, check, verify_approval, ApprovalError, Context, Cost, Decision, Reason, Request,
};
use id_grants::{Action, Approval, Grant, GrantError, SignedApproval, SignedGrant};
use id_resource::{ResourceMeta, Selector};
use id_testkit::{TestPrincipal, TestWorld};

const NOW: u64 = 1_800_000_000;

struct Scene {
    world: TestWorld,
    user: TestPrincipal,
    agent: TestPrincipal,
    sub: TestPrincipal,
    stranger: TestPrincipal,
    doc: ResourceMeta,
    other: ResourceMeta,
    /// user → agent: read and network on `doc`, asking first, 1000 tokens.
    g1: SignedGrant,
    /// agent → subagent: the same, passed on.
    g2: SignedGrant,
}

fn act(name: &str) -> Action {
    Action::new(name).expect("action")
}

fn scene() -> Scene {
    let mut world = TestWorld::new();
    let user = world.principal("user");
    let agent = world.principal("agent");
    let sub = world.principal("subagent");
    let stranger = world.principal("stranger");
    let folder = world.resource(&user, None, &[]);
    let doc = world.resource(&user, Some(folder.id), &[]);
    let other = world.resource(&user, Some(folder.id), &[]);
    let g1 = Grant::from_owner(
        user.id.clone(),
        agent.id.clone(),
        Selector::Tree(folder.id),
        [act("read"), act("network")],
    )
    .until(NOW + 3600)
    .with_budget("tokens", 1000)
    .asking_first()
    .delegable(1)
    .sign(&user.key)
    .expect("sign");
    let g2 = Grant::passing_on(&g1, sub.id.clone())
        .sign(&agent.key)
        .expect("sign");
    Scene {
        world,
        user,
        agent,
        sub,
        stranger,
        doc,
        other,
        g1,
        g2,
    }
}

fn request<'a>(
    who: &'a TestPrincipal,
    action: &'a Action,
    doc: &'a ResourceMeta,
    proof: &'a [SignedGrant],
    context: Context,
) -> Request<'a> {
    Request {
        principal: &who.id,
        action,
        resource: &doc.id,
        proof,
        context,
    }
}

fn approve(
    by: &TestPrincipal,
    holder: &TestPrincipal,
    action: &str,
    doc: &ResourceMeta,
    leaf: &SignedGrant,
) -> Approval {
    Approval::new(
        by.id.clone(),
        holder.id.clone(),
        act(action),
        doc.id,
        leaf.id(),
        NOW + 60,
    )
}

fn sign(approval: Approval, by: &TestPrincipal) -> SignedApproval {
    approval.sign(&by.key).expect("sign")
}

fn costing(amount: u64) -> Context {
    Context {
        cost: Some(Cost {
            unit: "tokens".into(),
            amount,
        }),
        ..Context::at(NOW)
    }
}

#[test]
fn the_host_flow_asks_verifies_records_and_allows_once() {
    let mut s = scene();
    let network = act("network");
    let chain = [s.g1.clone()];
    let req = request(&s.agent, &network, &s.doc, &chain, Context::at(NOW));
    assert_eq!(
        check(&req, &s.world),
        Decision::Ask(Reason::AskFirst { leaf: s.g1.id() })
    );

    let yes = sign(
        approve(&s.user, &s.agent, "network", &s.doc, &s.g1),
        &s.user,
    );
    let id = verify_approval(&req, &yes, &s.world, &s.world).expect("approves");
    assert_eq!(id, yes.id());
    assert!(s.world.use_approval(id));

    let approved = Request {
        context: Context {
            approved: true,
            ..Context::at(NOW)
        },
        ..req.clone()
    };
    assert_eq!(
        check(&approved, &s.world),
        Decision::Allow(Reason::Granted { leaf: s.g1.id() })
    );
    // One use only.
    assert_eq!(
        verify_approval(&req, &yes, &s.world, &s.world),
        Err(ApprovalError::Used)
    );
}

#[test]
fn the_approval_binds_holder_action_resource_and_chain() {
    let s = scene();
    let network = act("network");
    let read = act("read");
    let one = [s.g1.clone()];
    let two = [s.g1.clone(), s.g2.clone()];
    let yes = sign(
        approve(&s.user, &s.agent, "network", &s.doc, &s.g1),
        &s.user,
    );
    let verify = |req: &Request<'_>| verify_approval(req, &yes, &s.world, &s.world);

    assert!(verify(&request(&s.agent, &network, &s.doc, &one, Context::at(NOW))).is_ok());
    assert_eq!(
        verify(&request(&s.agent, &read, &s.doc, &one, Context::at(NOW))),
        Err(ApprovalError::WrongAction)
    );
    assert_eq!(
        verify(&request(
            &s.agent,
            &network,
            &s.other,
            &one,
            Context::at(NOW)
        )),
        Err(ApprovalError::WrongResource)
    );
    assert_eq!(
        verify(&request(&s.sub, &network, &s.doc, &two, Context::at(NOW))),
        Err(ApprovalError::WrongHolder)
    );

    // The same holder, action and resource under another chain.
    let again = Grant::passing_on(&s.g1, s.agent.id.clone())
        .sign(&s.agent.key)
        .expect("sign");
    let looped = [s.g1.clone(), again];
    assert_eq!(
        verify(&request(
            &s.agent,
            &network,
            &s.doc,
            &looped,
            Context::at(NOW)
        )),
        Err(ApprovalError::WrongChain)
    );
}

#[test]
fn only_principals_upstream_of_the_restriction_may_approve() {
    let mut s = scene();
    // user → agent with no ask; agent → subagent adds the ask.
    let open = Grant::from_owner(
        s.user.id.clone(),
        s.agent.id.clone(),
        Selector::One(s.doc.id),
        [act("network")],
    )
    .delegable(1)
    .sign(&s.user.key)
    .expect("sign");
    let careful = Grant::passing_on(&open, s.sub.id.clone())
        .asking_first()
        .sign(&s.agent.key)
        .expect("sign");
    let chain = [open.clone(), careful.clone()];
    assert_eq!(
        approvers(&chain),
        vec![s.user.id.clone(), s.agent.id.clone()]
    );
    // Everyone above the first ask in `g1 → g2` is the user alone.
    assert_eq!(
        approvers(&[s.g1.clone(), s.g2.clone()]),
        vec![s.user.id.clone()]
    );
    assert!(approvers(std::slice::from_ref(&open)).is_empty());

    let network = act("network");
    let req = request(&s.sub, &network, &s.doc, &chain, Context::at(NOW));
    for by in [&s.user, &s.agent] {
        let yes = sign(approve(by, &s.sub, "network", &s.doc, &careful), by);
        assert!(verify_approval(&req, &yes, &s.world, &s.world).is_ok());
    }
    // The holder cannot approve its own use, nor can a stranger, nor a team
    // the approver belongs to.
    for by in [&s.sub, &s.stranger] {
        let yes = sign(approve(by, &s.sub, "network", &s.doc, &careful), by);
        assert_eq!(
            verify_approval(&req, &yes, &s.world, &s.world),
            Err(ApprovalError::NotAnApprover)
        );
    }
    s.world.add_member(&s.stranger.id, &s.user.id);
    let yes = sign(
        approve(&s.stranger, &s.sub, "network", &s.doc, &careful),
        &s.stranger,
    );
    assert_eq!(
        verify_approval(&req, &yes, &s.world, &s.world),
        Err(ApprovalError::NotAnApprover)
    );
}

#[test]
fn a_forged_or_stale_approval_does_not_approve() {
    let mut s = scene();
    let network = act("network");
    let chain = [s.g1.clone()];
    let req = request(&s.agent, &network, &s.doc, &chain, Context::at(NOW));

    // Signed by someone else's key in the user's name.
    let forged = sign(
        approve(&s.user, &s.agent, "network", &s.doc, &s.g1),
        &s.stranger,
    );
    assert_eq!(
        verify_approval(&req, &forged, &s.world, &s.world),
        Err(ApprovalError::UnknownKey)
    );

    // Expired: valid until NOW + 60, checked at NOW + 60.
    let yes = sign(
        approve(&s.user, &s.agent, "network", &s.doc, &s.g1),
        &s.user,
    );
    let late = request(&s.agent, &network, &s.doc, &chain, Context::at(NOW + 60));
    assert_eq!(
        verify_approval(&late, &yes, &s.world, &s.world),
        Err(ApprovalError::Expired)
    );

    // Tampered bytes: the decoded approval names another resource.
    let mut bytes = yes.to_bytes().expect("encode");
    let at = bytes
        .windows(16)
        .position(|w| w == s.doc.id.as_bytes())
        .expect("resource in payload");
    bytes[at..at + 16].copy_from_slice(s.other.id.as_bytes());
    let tampered = SignedApproval::from_bytes(&bytes).expect("decode");
    let elsewhere = request(&s.agent, &network, &s.other, &chain, Context::at(NOW));
    assert_eq!(
        verify_approval(&elsewhere, &tampered, &s.world, &s.world),
        Err(ApprovalError::BadSignature)
    );

    // The approver's key was removed.
    s.world.drop_keys(&s.user.id);
    assert!(matches!(
        verify_approval(&req, &yes, &s.world, &s.world),
        Err(ApprovalError::Proof(GrantError::UnknownKey { link: 0 }))
    ));
}

#[test]
fn a_costly_use_needs_a_ceiling_in_the_same_unit() {
    let s = scene();
    let network = act("network");
    let chain = [s.g1.clone()];
    let verify = |approval: Approval, context: Context| {
        let req = request(&s.agent, &network, &s.doc, &chain, context);
        verify_approval(&req, &sign(approval, &s.user), &s.world, &s.world)
    };
    let base = || approve(&s.user, &s.agent, "network", &s.doc, &s.g1);

    assert_eq!(verify(base(), costing(1)), Err(ApprovalError::Cost));
    assert_eq!(
        verify(base().costing_at_most("seconds", 100), costing(1)),
        Err(ApprovalError::Cost)
    );
    assert_eq!(
        verify(base().costing_at_most("tokens", 100), costing(101)),
        Err(ApprovalError::Cost)
    );
    assert!(verify(base().costing_at_most("tokens", 100), costing(100)).is_ok());
    // No cost, no ceiling needed.
    assert!(verify(base(), Context::at(NOW)).is_ok());
}

#[test]
fn a_chain_that_does_not_ask_or_does_not_verify_needs_no_approval() {
    let s = scene();
    let network = act("network");
    let open = Grant::from_owner(
        s.user.id.clone(),
        s.agent.id.clone(),
        Selector::One(s.doc.id),
        [act("network")],
    )
    .sign(&s.user.key)
    .expect("sign");
    let chain = [open.clone()];
    let yes = sign(
        approve(&s.user, &s.agent, "network", &s.doc, &open),
        &s.user,
    );
    let req = request(&s.agent, &network, &s.doc, &chain, Context::at(NOW));
    assert_eq!(
        verify_approval(&req, &yes, &s.world, &s.world),
        Err(ApprovalError::NotAsked)
    );

    let none: [SignedGrant; 0] = [];
    let req = request(&s.agent, &network, &s.doc, &none, Context::at(NOW));
    assert_eq!(
        verify_approval(&req, &yes, &s.world, &s.world),
        Err(ApprovalError::Proof(GrantError::Empty))
    );
}

#[test]
fn approvals_round_trip_and_have_distinct_ids() {
    let s = scene();
    let a = sign(
        approve(&s.user, &s.agent, "network", &s.doc, &s.g1),
        &s.user,
    );
    let b = sign(
        approve(&s.user, &s.agent, "network", &s.doc, &s.g1),
        &s.user,
    );
    assert_ne!(a.id(), b.id());
    let back = SignedApproval::from_bytes(&a.to_bytes().expect("encode")).expect("decode");
    assert_eq!(back, a);
    assert_eq!(back.id(), a.id());
}
