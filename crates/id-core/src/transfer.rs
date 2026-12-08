// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Checking that an agent's or app's owners agreed to who owns it.
//!
//! An agent's log records its owner (`ctl`) and every move to a new one.
//! The log is signed by the agent's own keys, so the log alone shows what
//! the agent claims, not that the owners agreed. A [`Consent`] is an
//! owner's signed agreement to one move: from this owner, to that one, made
//! by exactly this log entry. [`verify_ownership`] reads a log together
//! with consents and reports which owner is verified.
//!
//! The key log and its rules are unchanged: a log that verifies still
//! verifies. Ownership is a separate answer beside it.
//!
//! A consent's key must speak for its issuer when the consent is checked,
//! as for grants. A host checks each move when it first sees it and keeps
//! the answer, since an owner's keys may later change.

use crate::log::{self, BindingCheck, Entry, Op};
use crate::{
    from_cbor, to_cbor, Digest, Error, KeyResolver, PrincipalId, Signed, Signer, Timestamp,
};
use serde::{Deserialize, Serialize};

/// The signing and hashing domain of consents.
pub const DOMAIN: &str = "transfer";
/// The only consent version this crate reads and writes.
pub const VERSION: u8 = 1;
/// The most consents [`verify_ownership`] reads. Any after these are
/// ignored.
pub const MAX_CONSENTS: usize = 64;

/// A consent's ID: the digest of its signed payload.
pub type ConsentId = Digest;

/// An owner's agreement to one change of owner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consent {
    /// Format version. Always [`VERSION`].
    #[serde(rename = "v")]
    pub version: u8,
    /// Who agrees: the owner before or the owner after.
    #[serde(rename = "iss")]
    pub issuer: PrincipalId,
    /// The agent or app that changes owner.
    #[serde(rename = "sub")]
    pub subject: PrincipalId,
    /// The verified owner before. `None` when there was none: the first
    /// entry, or an agent whose owner was never verified.
    #[serde(rename = "from", default, skip_serializing_if = "Option::is_none")]
    pub from: Option<PrincipalId>,
    /// The owner after.
    #[serde(rename = "to")]
    pub to: PrincipalId,
    /// The ID of the log entry that makes the change. It pins everything
    /// else that entry does, and makes the consent good for that entry only.
    #[serde(rename = "entry")]
    pub entry: Digest,
}

impl Consent {
    /// A consent by `issuer` to `entry` of `subject`'s log moving it from
    /// `from` to `to`.
    pub fn new(
        issuer: PrincipalId,
        subject: PrincipalId,
        from: Option<PrincipalId>,
        to: PrincipalId,
        entry: Digest,
    ) -> Self {
        Consent {
            version: VERSION,
            issuer,
            subject,
            from,
            to,
            entry,
        }
    }

    /// Signs the consent.
    pub fn sign(self, signer: &dyn Signer) -> Result<SignedConsent, Error> {
        let envelope = Signed::seal(DOMAIN, to_cbor(&self)?, signer)?;
        let id = envelope.id(DOMAIN);
        Ok(SignedConsent {
            envelope,
            consent: self,
            id,
        })
    }
}

/// A consent with its signature. This is what is stored and sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConsent {
    envelope: Signed,
    consent: Consent,
    id: ConsentId,
}

impl SignedConsent {
    /// The consent's body. Trust it only after it has been verified.
    pub fn consent(&self) -> &Consent {
        &self.consent
    }

    /// The consent's ID.
    pub fn id(&self) -> ConsentId {
        self.id
    }

    /// The signed envelope.
    pub fn envelope(&self) -> &Signed {
        &self.envelope
    }

    /// Encodes the consent for storage or transport.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.envelope.to_bytes()
    }

    /// Decodes a consent. This checks the shape and version, not the
    /// signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let envelope = Signed::from_bytes(bytes)?;
        let consent: Consent = from_cbor(envelope.payload())?;
        if consent.version != VERSION {
            return Err(Error::Malformed("consent: unsupported version"));
        }
        let id = envelope.id(DOMAIN);
        Ok(SignedConsent {
            envelope,
            consent,
            id,
        })
    }
}

/// One change of owner in a log, and who agreed to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    /// The position of the entry that makes it.
    pub seq: u64,
    /// That entry's ID: what a consent names.
    pub entry: Digest,
    /// The verified owner before, if there was one.
    pub from: Option<PrincipalId>,
    /// The owner the entry names.
    pub to: PrincipalId,
    /// True when `from` agreed, or there was no `from`.
    pub from_agreed: bool,
    /// True when `to` agreed.
    pub to_agreed: bool,
}

impl Move {
    /// True when everyone who had to agree did.
    pub fn agreed(&self) -> bool {
        self.from_agreed && self.to_agreed
    }
}

/// Who owns an agent or app, as its log claims and as its owners agreed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ownership {
    /// The owner the log names now.
    pub claimed: Option<PrincipalId>,
    /// The owner reached through moves both sides agreed to. A move without
    /// agreement leaves it where it was.
    pub verified: Option<PrincipalId>,
    /// Every change of owner, oldest first, with who agreed.
    pub moves: Vec<Move>,
}

impl Ownership {
    /// True when the owner the log names is the verified one.
    pub fn is_verified(&self) -> bool {
        self.claimed.is_some() && self.claimed == self.verified
    }
}

/// Reads a log and the consents shown with it, and reports who owns it.
///
/// The log must verify, exactly as [`log::replay`] decides; its error is
/// returned otherwise. Then each entry with a `ctl` change that leaves the
/// log naming an owner other than the verified one is a move. The first entry is a move when it
/// names an owner. A move from a verified owner needs that owner's consent
/// and the new owner's; a move with no verified owner before needs the new
/// owner's only. Several `ctl` changes in one entry count as their net
/// result.
///
/// A consent counts when it is version 1, its signature verifies, its key
/// speaks for its issuer at `now`, and it names this log, this entry and
/// this move. Consents that do not count are ignored, so a stray one never
/// blocks a good one. One consent serves both sides when `from` and `to`
/// are the same principal.
pub fn verify_ownership(
    entries: &[Signed],
    consents: &[SignedConsent],
    keys: &dyn KeyResolver,
    now: Timestamp,
    checks: &[&dyn BindingCheck],
) -> Result<Ownership, log::LogError> {
    let state = log::replay(entries, checks)?;
    let consents = &consents[..consents.len().min(MAX_CONSENTS)];
    let agreed = |by: &PrincipalId, from: &Option<PrincipalId>, to: &PrincipalId, entry| {
        consents.iter().any(|c| {
            let body = c.consent();
            body.version == VERSION
                && body.issuer == *by
                && body.subject == state.id
                && body.from == *from
                && body.to == *to
                && body.entry == entry
                && c.envelope().verify(DOMAIN).is_ok()
                && keys.is_current_key(by, c.envelope().signer(), now)
        })
    };

    let mut claimed: Option<PrincipalId> = None;
    let mut verified: Option<PrincipalId> = None;
    let mut moves = Vec::new();
    for signed in entries {
        // `replay` has checked every entry, so each decodes.
        let entry: Entry = from_cbor(signed.payload()).map_err(|_| log::LogError::Malformed(0))?;
        let mut names_owner = false;
        if let Some(genesis) = &entry.genesis {
            claimed = genesis.controller.clone();
            names_owner = claimed.is_some();
        }
        for op in &entry.ops {
            if let Op::SetController(owner) = op {
                claimed = Some(owner.clone());
                names_owner = true;
            }
        }
        // Only an entry that names an owner can move it.
        let (true, Some(to)) = (names_owner, claimed.clone()) else {
            continue;
        };
        if verified.as_ref() == Some(&to) {
            continue;
        }
        let id = signed.id(log::DOMAIN);
        let from = verified.clone();
        let from_agreed = from.as_ref().is_none_or(|f| agreed(f, &from, &to, id));
        let to_agreed = agreed(&to, &from, &to, id);
        let change = Move {
            seq: entry.seq,
            entry: id,
            from,
            to: to.clone(),
            from_agreed,
            to_agreed,
        };
        if change.agreed() {
            verified = Some(to);
        }
        moves.push(change);
    }
    Ok(Ownership {
        claimed: state.controller,
        verified,
        moves,
    })
}
