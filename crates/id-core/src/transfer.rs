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
//! the answer, since an owner's keys may later change: a consent whose key
//! is no longer current makes the answer incomplete, never different.
//!
//! The answer is about the log shown. A host passes the latest log it has
//! accepted ([`log::Directory`]); an older copy gives an older answer.

use crate::log::{self, BindingCheck, Entry, Kind, Op};
use crate::{
    from_cbor, to_cbor, Digest, Error, KeyResolver, PrincipalId, Signed, Signer, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The signing and hashing domain of consents.
pub const DOMAIN: &str = "transfer";
/// The only consent version this crate reads and writes.
pub const VERSION: u8 = 1;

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
    /// The owner before: the last owner reached by an agreed move, or, if
    /// none, the first owner the log named. `None` only when the log named
    /// no owner before this entry.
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

/// Whether one side of a move agreed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agreement {
    /// A consent counts.
    Agreed,
    /// This side's agreement is not needed: there was no owner before.
    NotNeeded,
    /// No consent counts.
    Missing,
    /// No consent counts, but one names this move and is well signed by a
    /// key that does not speak for its issuer now: one replaced since, or
    /// one that never did. The two cannot be told apart from the keys
    /// alone; only an answer kept from when the move was made can tell.
    Unknown,
}

impl Agreement {
    fn holds(self) -> bool {
        matches!(self, Agreement::Agreed | Agreement::NotNeeded)
    }
}

/// One change of owner in a log, and who agreed to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    /// The position of the entry that makes it.
    pub seq: u64,
    /// That entry's ID: what a consent names.
    pub entry: Digest,
    /// The owner before, as a consent names it.
    pub from: Option<PrincipalId>,
    /// The owner the entry names.
    pub to: PrincipalId,
    /// Whether `from` agreed.
    pub from_agreed: Agreement,
    /// Whether `to` agreed.
    pub to_agreed: Agreement,
}

impl Move {
    /// True when everyone who had to agree did.
    pub fn agreed(&self) -> bool {
        self.from_agreed.holds() && self.to_agreed.holds()
    }
}

/// Who owns an agent or app, as its log claims and as its owners agreed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ownership {
    /// The owner the log names now.
    pub claimed: Option<PrincipalId>,
    /// The owner reached through moves both sides agreed to. A move without
    /// agreement leaves it where it was. This is for information: rely on
    /// [`Ownership::is_verified`], which also needs every move agreed.
    pub verified: Option<PrincipalId>,
    /// Every change of owner, oldest first, with who agreed.
    pub moves: Vec<Move>,
    /// False when some agreement is [`Agreement::Unknown`]: the answer
    /// cannot be relied on without what the host kept.
    pub complete: bool,
}

impl Ownership {
    /// True when every move was agreed, nothing is unknown, and the owner
    /// the log names is the one they reach.
    ///
    /// One move without agreement makes this false for good, whatever comes
    /// after: it may be a move whose consents were left out, and later
    /// entries would then be judged against the wrong owner. So consents
    /// left out can only lose verification, never produce it.
    pub fn is_verified(&self) -> bool {
        self.complete
            && self.moves.iter().all(Move::agreed)
            && self.claimed.is_some()
            && self.claimed == self.verified
    }
}

/// Reads a log and the consents shown with it, and reports who owns it.
///
/// The log must verify, exactly as [`log::replay`] decides; its error is
/// returned otherwise. A person has no owner, so a person's log reports no
/// moves and no verified owner.
///
/// Each entry that names an owner (the first entry's `ctl`, or a `ctl`
/// change), and leaves the log naming someone other than the owner before,
/// is a move. Several changes in one entry count as their result. The owner
/// before is the last owner reached by an agreed move, or, if none, the
/// first owner the log named. A move needs the consent of the owner before
/// and of the new owner; the first owner the log names needs only its own.
/// No agent or app owns itself.
///
/// A consent counts when it is version 1, its signature verifies, its key
/// speaks for its issuer at `now`, and it names this agent, this entry, and
/// this `from` and `to`. Consents that do not count are ignored, so a stray
/// one never blocks a good one. Consents are grouped by entry first, so each
/// is looked at for one move only.
///
/// Whoever supplies the consents can leave some out, which makes the answer
/// not verified, or add well-signed ones under keys that are not current,
/// which makes it incomplete. A host takes consents only from the party it
/// is checking and treats either answer as "not verified", never as a
/// refusal of a move that may have been agreed.
pub fn verify_ownership(
    entries: &[Signed],
    consents: &[SignedConsent],
    keys: &dyn KeyResolver,
    now: Timestamp,
    checks: &[&dyn BindingCheck],
) -> Result<Ownership, log::LogError> {
    let state = log::replay(entries, checks)?;
    if state.kind == Kind::Person {
        return Ok(Ownership {
            claimed: state.controller,
            verified: None,
            moves: Vec::new(),
            complete: true,
        });
    }
    let mut by_entry: BTreeMap<Digest, Vec<&SignedConsent>> = BTreeMap::new();
    for c in consents {
        let body = c.consent();
        if body.version == VERSION && body.subject == state.id {
            by_entry.entry(body.entry).or_default().push(c);
        }
    }
    let agreement = |by: &PrincipalId, from: &Option<PrincipalId>, to: &PrincipalId, entry| {
        let mut found = Agreement::Missing;
        let named = by_entry.get(&entry).into_iter().flatten().filter(|c| {
            let body = c.consent();
            body.issuer == *by && body.from == *from && body.to == *to
        });
        for c in named {
            if c.envelope().verify(DOMAIN).is_err() {
                continue;
            }
            if keys.is_current_key(by, c.envelope().signer(), now) {
                return Agreement::Agreed;
            }
            found = Agreement::Unknown;
        }
        found
    };

    let mut claimed: Option<PrincipalId> = None;
    let mut verified: Option<PrincipalId> = None;
    let mut first_named: Option<PrincipalId> = None;
    let mut moves = Vec::new();
    for (n, signed) in (0u64..).zip(entries) {
        // `replay` has checked every entry, so each decodes.
        let entry: Entry = from_cbor(signed.payload()).map_err(|_| log::LogError::Malformed(n))?;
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
        let (true, Some(to)) = (names_owner, claimed.clone()) else {
            continue;
        };
        let from = verified.clone().or_else(|| first_named.clone());
        if first_named.is_none() {
            first_named = Some(to.clone());
        }
        if from.as_ref() == Some(&to) {
            continue;
        }
        let id = signed.id(log::DOMAIN);
        let from_agreed = match &from {
            None => Agreement::NotNeeded,
            Some(f) => agreement(f, &from, &to, id),
        };
        let to_agreed = if to == state.id {
            Agreement::Missing
        } else {
            agreement(&to, &from, &to, id)
        };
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
    let complete = moves
        .iter()
        .all(|m| m.from_agreed != Agreement::Unknown && m.to_agreed != Agreement::Unknown);
    Ok(Ownership {
        claimed: state.controller,
        verified,
        moves,
        complete,
    })
}
