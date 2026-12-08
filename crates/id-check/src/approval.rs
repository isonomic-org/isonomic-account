// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Checking a person's approval of one "ask first" use.
//!
//! [`check`](crate::check) answers ask when a chain says "ask first" and the
//! request's [`Context::approved`](crate::Context::approved) flag is not
//! set. A host sets that flag only for a signed approval that passes
//! [`verify_approval`], and only after recording the approval as used:
//!
//! 1. `check` with the flag unset answers ask.
//! 2. The host gets a [`SignedApproval`] and calls [`verify_approval`].
//! 3. The host records the approval's ID as used before it acts, as one
//!    insert-if-absent step. If the ID was already there, another request
//!    used it first: the host treats the approval as used and stops. It
//!    keeps the record until the approval or the chain expires, whichever
//!    is first.
//! 4. `check` with the flag set. Approval never rescues a request that
//!    would be denied.

use crate::{Request, World};
use id_core::PrincipalId;
use id_grants::{
    verify_chain, ApprovalId, GrantError, SignedApproval, SignedGrant, APPROVAL_DOMAIN,
    APPROVAL_VERSION,
};
use std::fmt;

/// Knows which approvals have been used. Each approval is good for one use.
///
/// This only reads the record. Recording a use is the host's own step, and
/// it must be an insert-if-absent whose answer the host obeys, so that two
/// requests racing with one approval cannot both act.
pub trait Approvals {
    /// True when the approval with this ID has already been used.
    fn is_used(&self, id: &ApprovalId) -> bool;
}

/// Why an approval does not approve a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    /// The request's chain does not verify, so there is nothing to approve.
    Proof(GrantError),
    /// No link in the chain says "ask first", so no approval is needed. The
    /// approval was not checked and must not be recorded as used.
    NotAsked,
    /// The signature does not verify.
    BadSignature,
    /// The signing key does not currently speak for the approval's issuer.
    UnknownKey,
    /// The approval has expired.
    Expired,
    /// The issuer may not approve uses of this chain, or is the caller.
    NotAnApprover,
    /// The approval is in a version this crate does not read.
    UnsupportedVersion,
    /// The approval is for someone other than the caller.
    WrongHolder,
    /// The approval is for another action.
    WrongAction,
    /// The approval is for another resource.
    WrongResource,
    /// The approval is for another chain.
    WrongChain,
    /// The request costs something and the approval does not allow that
    /// cost: no ceiling, another unit, or too low a ceiling.
    Cost,
    /// The approval has already been used.
    Used,
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ApprovalError {}

/// Who may approve uses of a chain: the issuer of every link up to and
/// including the first that says "ask first". Each already holds the
/// authority being used without that restriction, so approving gives no one
/// more than they had. Empty when no link asks.
///
/// A chain may loop back to an earlier principal, so the caller can appear
/// here; [`verify_approval`] refuses an approval from the caller anyway.
///
/// Trust the answer only for a chain that verifies.
pub fn approvers(chain: &[SignedGrant]) -> Vec<PrincipalId> {
    let Some(first_ask) = chain.iter().position(|g| g.grant().ask_first) else {
        return Vec::new();
    };
    chain[..=first_ask]
        .iter()
        .map(|g| g.grant().issuer.clone())
        .collect()
}

/// Checks that `approval` approves exactly this request: a valid signature
/// by a current key of an approver of the request's chain, not expired, not
/// used, for this caller, action, resource and chain, and covering the
/// request's cost. Returns the approval's ID, for the host to record as
/// used.
///
/// The issuer must be an approver itself and not the caller; membership of
/// a team does not count.
pub fn verify_approval(
    request: &Request<'_>,
    approval: &SignedApproval,
    world: &dyn World,
    used: &dyn Approvals,
) -> Result<ApprovalId, ApprovalError> {
    let now = request.context.now;
    let authority = verify_chain(request.proof, world, world, now).map_err(ApprovalError::Proof)?;
    if !authority.ask_first {
        return Err(ApprovalError::NotAsked);
    }
    let body = approval.approval();
    if body.version != APPROVAL_VERSION {
        return Err(ApprovalError::UnsupportedVersion);
    }
    approval
        .envelope()
        .verify(APPROVAL_DOMAIN)
        .map_err(|_| ApprovalError::BadSignature)?;
    if !world.is_current_key(&body.issuer, approval.envelope().signer(), now) {
        return Err(ApprovalError::UnknownKey);
    }
    if now >= body.expires {
        return Err(ApprovalError::Expired);
    }
    if body.issuer == *request.principal || !approvers(request.proof).contains(&body.issuer) {
        return Err(ApprovalError::NotAnApprover);
    }
    if body.holder != *request.principal {
        return Err(ApprovalError::WrongHolder);
    }
    if body.action != *request.action {
        return Err(ApprovalError::WrongAction);
    }
    if body.resource != *request.resource {
        return Err(ApprovalError::WrongResource);
    }
    if body.leaf != authority.leaf {
        return Err(ApprovalError::WrongChain);
    }
    if let Some(cost) = &request.context.cost {
        let covered = body
            .max_cost
            .as_ref()
            .is_some_and(|max| max.unit == cost.unit && cost.amount <= max.limit);
        if !covered {
            return Err(ApprovalError::Cost);
        }
    }
    let id = approval.id();
    if used.is_used(&id) {
        return Err(ApprovalError::Used);
    }
    Ok(id)
}
