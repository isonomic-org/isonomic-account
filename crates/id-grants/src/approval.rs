// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The approval: a signed "yes" to one use of an "ask first" grant.
//!
//! When a chain says "ask first", a principal upstream of that restriction
//! signs an approval for exactly one use: this caller, this action, this
//! resource, under this chain, before this time and within this cost. The
//! host checks it (`id_check::verify_approval`), records it as used, and
//! only then sets the request's `approved` flag.

use crate::{Action, Budget, GrantId};
use id_core::{from_cbor, to_cbor, Digest, Error, PrincipalId, Signed, Signer, Timestamp};
use id_resource::ResourceId;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

/// The signing and hashing domain of approvals.
pub const APPROVAL_DOMAIN: &str = "approval";
/// The only approval version this crate reads and writes.
pub const APPROVAL_VERSION: u8 = 1;

/// An approval's ID: the digest of its signed payload. A host records it
/// once the approval is used.
pub type ApprovalId = Digest;

/// The body of an approval, before signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Format version. Always [`APPROVAL_VERSION`].
    #[serde(rename = "v")]
    pub version: u8,
    /// Who approves.
    #[serde(rename = "iss")]
    pub issuer: PrincipalId,
    /// Who may make the approved request: the caller. For a chain issued to
    /// a team, the member who calls, not the team.
    #[serde(rename = "aud")]
    pub caller: PrincipalId,
    /// The action approved.
    #[serde(rename = "act")]
    pub action: Action,
    /// The resource it may be performed on.
    #[serde(rename = "res")]
    pub resource: ResourceId,
    /// The ID of the last link of the chain the request presents. It pins
    /// the whole chain, since every link names its parent.
    #[serde(rename = "leaf")]
    pub leaf: GrantId,
    /// The most the use may cost. A request with a cost needs this, in the
    /// same unit.
    #[serde(rename = "max", default, skip_serializing_if = "Option::is_none")]
    pub max_cost: Option<Budget>,
    /// Not valid from this time on.
    #[serde(rename = "exp")]
    pub expires: Timestamp,
    /// Random bytes that make every approval, and so every approval ID,
    /// unique.
    #[serde(rename = "n", with = "serde_bytes")]
    pub nonce: [u8; 16],
}

impl Approval {
    /// An approval of one use, valid until `expires`, with no cost allowed.
    pub fn new(
        issuer: PrincipalId,
        caller: PrincipalId,
        action: Action,
        resource: ResourceId,
        leaf: GrantId,
        expires: Timestamp,
    ) -> Self {
        let mut nonce = [0u8; 16];
        // The system generator failing is not a state this library can run in.
        SystemRandom::new()
            .fill(&mut nonce)
            .expect("system random generator");
        Approval {
            version: APPROVAL_VERSION,
            issuer,
            caller,
            action,
            resource,
            leaf,
            max_cost: None,
            expires,
            nonce,
        }
    }

    /// Allows the use to cost up to `limit` in `unit`.
    pub fn costing_at_most(mut self, unit: &str, limit: u64) -> Self {
        self.max_cost = Some(Budget {
            unit: unit.to_string(),
            limit,
        });
        self
    }

    /// Signs the approval.
    pub fn sign(self, signer: &dyn Signer) -> Result<SignedApproval, Error> {
        let envelope = Signed::seal(APPROVAL_DOMAIN, to_cbor(&self)?, signer)?;
        let id = envelope.id(APPROVAL_DOMAIN);
        Ok(SignedApproval {
            envelope,
            approval: self,
            id,
        })
    }
}

/// An approval with its signature. This is what is stored and sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedApproval {
    envelope: Signed,
    approval: Approval,
    id: ApprovalId,
}

impl SignedApproval {
    /// The approval's body. Trust it only after it has been verified.
    pub fn approval(&self) -> &Approval {
        &self.approval
    }

    /// The approval's ID.
    pub fn id(&self) -> ApprovalId {
        self.id
    }

    /// The signed envelope.
    pub fn envelope(&self) -> &Signed {
        &self.envelope
    }

    /// Encodes the approval for storage or transport.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.envelope.to_bytes()
    }

    /// Decodes an approval. This checks the shape and version, not the
    /// signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let envelope = Signed::from_bytes(bytes)?;
        let approval: Approval = from_cbor(envelope.payload())?;
        if approval.version != APPROVAL_VERSION {
            return Err(Error::Malformed("approval: unsupported version"));
        }
        let id = envelope.id(APPROVAL_DOMAIN);
        Ok(SignedApproval {
            envelope,
            approval,
            id,
        })
    }
}
