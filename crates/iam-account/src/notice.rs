// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The notice a computer gets when a new computer joins its account.
//!
//! A computer learns of a new one in two ways. It reads the account's key
//! log and finds an entry that adds a device key ([`joins`]), or it is sent
//! a [`SignedNotice`] first, by the new computer or by one already in the
//! account, so that it can show [`crate::NEW_COMPUTER_NOTICE`] without
//! waiting for its next read.
//!
//! A notice is never taken at its word. It names the account, the entry
//! that let the computer in and the computer's device key, and
//! [`verify_notice`] checks each against the verified log this computer
//! holds: the entry is there with that digest, it adds that key, and the
//! notice is signed by a device key the account had once the entry was
//! written. A notice about an entry this computer has not read yet is
//! [`NoticeError::AheadOfLog`]: read the log, then check again.
//!
//! Both ways lead to the same [`Join`], so a join is shown once however
//! often and by whichever way it is told: [`Shown`] keeps what was shown,
//! by entry and key, and never shows a computer its own arrival.
//!
//! The log does not name which commitment is the email login's, so a
//! notice's [`JoinWay`] is checked only as far as the log can tell: the
//! recovery kit signs with a recovery key, the email login and an approving
//! computer with a device-role key.

use crate::JoinWay;
use id_core::log::{self, Commitment, Entry, Log, Op, Role};
use id_core::{from_cbor, to_cbor, Digest, PrincipalId, PublicKey, Signed, Signer, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// The signing and hashing domain of notices.
pub const DOMAIN: &str = "sign-in-notice";
/// The notice format version.
pub const VERSION: u8 = 1;

/// Why a notice was refused. Nothing is shown when one is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoticeError {
    /// The bytes are not a notice of this version.
    Malformed,
    /// The signature does not match the notice.
    BadSignature,
    /// The notice could not be signed.
    Signer(String),
    /// The notice is about another account.
    OtherAccount,
    /// The notice names an entry past the end of the log held here, which
    /// ends at `have`. Read the log and check the notice again.
    AheadOfLog { have: u64, want: u64 },
    /// The log's entry at that position is a different one.
    OtherEntry,
    /// The entry does not bring that key into the account.
    NotAJoin,
    /// The entry was not signed the way the notice says.
    WrongWay,
    /// The notice is signed by a key that was not a device key of the
    /// account once the entry was written.
    NotADevice,
}

impl fmt::Display for NoticeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoticeError::Malformed => write!(f, "not a sign-in notice"),
            NoticeError::BadSignature => write!(f, "the notice's signature does not verify"),
            NoticeError::Signer(why) => write!(f, "signing failed: {why}"),
            NoticeError::OtherAccount => write!(f, "the notice is about another account"),
            NoticeError::AheadOfLog { have, want } => {
                write!(f, "the notice names entry {want}; the log ends at {have}")
            }
            NoticeError::OtherEntry => write!(f, "the log holds another entry there"),
            NoticeError::NotAJoin => write!(f, "the entry does not add that computer"),
            NoticeError::WrongWay => write!(f, "the entry was not signed that way"),
            NoticeError::NotADevice => write!(f, "not signed by a device key of the account"),
        }
    }
}

impl std::error::Error for NoticeError {}

impl From<id_core::Error> for NoticeError {
    fn from(e: id_core::Error) -> Self {
        match e {
            id_core::Error::BadSignature => NoticeError::BadSignature,
            id_core::Error::Signer(why) => NoticeError::Signer(why),
            _ => NoticeError::Malformed,
        }
    }
}

/// What names one join: the entry that added the key, and the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JoinId {
    /// The digest of the entry.
    pub entry: Digest,
    /// The fingerprint of the device key it added.
    pub key: Digest,
}

/// A computer brought into an account by one entry of its key log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Join {
    /// The new computer's device key.
    pub computer: PublicKey,
    /// The position of the entry that added it.
    pub seq: u64,
    /// That entry's digest.
    pub entry: Digest,
    /// When that entry says it was written.
    pub at: Timestamp,
    /// The role of the key that signed the entry: `Recovery` for the
    /// recovery kit, `Device` for the email login or an approving computer.
    pub signed_by: Role,
}

impl Join {
    /// The name this join is remembered by.
    pub fn id(&self) -> JoinId {
        JoinId {
            entry: self.entry,
            key: self.computer.fingerprint(),
        }
    }

    /// True when the log can have been signed this way: the recovery kit
    /// signs with a recovery key, the email login and an approving computer
    /// with a device-role key.
    pub fn fits(&self, way: JoinWay) -> bool {
        match way {
            JoinWay::RecoveryKit => self.signed_by == Role::Recovery,
            JoinWay::EmailCode | JoinWay::Approval => self.signed_by == Role::Device,
        }
    }
}

/// The log replayed up to one entry: what that entry is, whom it brought
/// in, and the account's device keys once it was written.
struct Scene {
    joins: Vec<Join>,
    keys: BTreeSet<PublicKey>,
}

/// The role `signer` was committed under in `next`. A key committed under
/// both roles acts as a recovery key, as the log itself reads it.
fn role_in(next: &[Commitment], signer: &Digest) -> Option<Role> {
    let mut roles = next.iter().filter(|c| c.key == *signer).map(|c| c.role);
    let first = roles.next()?;
    Some(if roles.any(|r| r == Role::Recovery) {
        Role::Recovery
    } else {
        first
    })
}

/// Replays `log` up to and including `upto`. With `only_last`, the joins
/// kept are those of the entry at `upto`; otherwise those of every entry.
fn replay(log: &Log, upto: u64, only_last: bool) -> Scene {
    let mut keys: BTreeSet<PublicKey> = BTreeSet::new();
    let mut next: Vec<Commitment> = Vec::new();
    let mut joins = Vec::new();
    for signed in log.entries() {
        // The log was verified when it was opened, so every entry decodes.
        let Ok(entry) = from_cbor::<Entry>(signed.payload()) else {
            break;
        };
        if entry.seq > upto {
            break;
        }
        let before = keys.clone();
        for op in &entry.ops {
            match op {
                Op::AddKey { key, .. } => {
                    keys.insert(key.clone());
                }
                Op::RemoveKey(key) => {
                    keys.remove(key);
                }
                _ => {}
            }
        }
        // The first entry makes the identity; nobody joins there.
        if entry.seq > 0 && (!only_last || entry.seq == upto) {
            let signer = signed.signer().fingerprint();
            let signed_by = role_in(&next, &signer).unwrap_or(Role::Device);
            let digest = signed.id(log::DOMAIN);
            joins.extend(keys.difference(&before).map(|key| Join {
                computer: key.clone(),
                seq: entry.seq,
                entry: digest,
                at: entry.at,
                signed_by,
            }));
        }
        next = entry.next;
    }
    Scene { joins, keys }
}

/// Every join in the log, oldest first: each entry after the first that
/// leaves the account with a device key it did not have before. A key that
/// left and came back joined twice.
pub fn joins(log: &Log) -> Vec<Join> {
    replay(log, log.state().seq, false).joins
}

mod way_code {
    //! A [`JoinWay`] as one small number in the notice.

    use crate::JoinWay;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(way: &JoinWay, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(match way {
            JoinWay::EmailCode => 1,
            JoinWay::RecoveryKit => 2,
            JoinWay::Approval => 3,
        })
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<JoinWay, D::Error> {
        match u8::deserialize(d)? {
            1 => Ok(JoinWay::EmailCode),
            2 => Ok(JoinWay::RecoveryKit),
            3 => Ok(JoinWay::Approval),
            _ => Err(D::Error::custom("unknown way")),
        }
    }
}

/// A notice's ID: the digest of its signed payload. Two notices of the
/// same join by the same way have the same ID, whoever signed them.
pub type NoticeId = Digest;

/// The statement that a new computer joined an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// Format version. Always [`VERSION`].
    #[serde(rename = "v")]
    pub version: u8,
    /// The account.
    #[serde(rename = "acct")]
    pub account: PrincipalId,
    /// The position of the entry that added the computer.
    #[serde(rename = "seq")]
    pub seq: u64,
    /// That entry's digest.
    #[serde(rename = "entry")]
    pub entry: Digest,
    /// The new computer's device key.
    #[serde(rename = "key")]
    pub computer: PublicKey,
    /// What the new computer brought to get in.
    #[serde(rename = "way", with = "way_code")]
    pub way: JoinWay,
}

impl Notice {
    /// The notice of `computer`'s latest join in `log`, by `way`. Refused
    /// when the log holds no such join, or when its entry cannot have been
    /// signed that way.
    pub fn of(log: &Log, computer: &PublicKey, way: JoinWay) -> Result<Self, NoticeError> {
        let all = joins(log);
        let join = all
            .iter()
            .rev()
            .find(|j| j.computer == *computer)
            .ok_or(NoticeError::NotAJoin)?;
        if !join.fits(way) {
            return Err(NoticeError::WrongWay);
        }
        Ok(Notice {
            version: VERSION,
            account: log.id().clone(),
            seq: join.seq,
            entry: join.entry,
            computer: computer.clone(),
            way,
        })
    }

    /// The name of the join it tells of.
    pub fn join_id(&self) -> JoinId {
        JoinId {
            entry: self.entry,
            key: self.computer.fingerprint(),
        }
    }

    /// Signs the notice. The signer is the new computer or a computer
    /// already in the account, with its device key.
    pub fn sign(self, signer: &dyn Signer) -> Result<SignedNotice, NoticeError> {
        let envelope = Signed::seal(DOMAIN, to_cbor(&self)?, signer)?;
        let id = envelope.id(DOMAIN);
        Ok(SignedNotice {
            envelope,
            notice: self,
            id,
        })
    }
}

/// A notice with its signature. This is what is stored and sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedNotice {
    envelope: Signed,
    notice: Notice,
    id: NoticeId,
}

impl SignedNotice {
    /// The notice's body. Trust it only after [`verify_notice`].
    pub fn notice(&self) -> &Notice {
        &self.notice
    }

    /// The notice's ID.
    pub fn id(&self) -> NoticeId {
        self.id
    }

    /// The key that signed it.
    pub fn signer(&self) -> &PublicKey {
        self.envelope.signer()
    }

    /// The signed envelope.
    pub fn envelope(&self) -> &Signed {
        &self.envelope
    }

    /// Encodes the notice for storage or transport.
    pub fn to_bytes(&self) -> Result<Vec<u8>, NoticeError> {
        Ok(self.envelope.to_bytes()?)
    }

    /// Decodes a notice. This checks the shape and version, not the
    /// signature and not the log.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NoticeError> {
        let envelope = Signed::from_bytes(bytes).map_err(|_| NoticeError::Malformed)?;
        Self::from_envelope(envelope)
    }

    /// Reads a notice out of an envelope, as [`SignedNotice::from_bytes`].
    pub fn from_envelope(envelope: Signed) -> Result<Self, NoticeError> {
        let notice: Notice = from_cbor(envelope.payload()).map_err(|_| NoticeError::Malformed)?;
        if notice.version != VERSION
            || !notice.computer.has_valid_len()
            || !envelope.signer().has_valid_len()
        {
            return Err(NoticeError::Malformed);
        }
        let id = envelope.id(DOMAIN);
        Ok(SignedNotice {
            envelope,
            notice,
            id,
        })
    }
}

/// A notice that verified against the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    /// The join, as the log has it.
    pub join: Join,
    /// What the new computer brought, as the notice says and as far as the
    /// log can tell ([`Join::fits`]).
    pub way: JoinWay,
    /// The device key that signed the notice.
    pub teller: PublicKey,
    /// True when the new computer told of itself.
    pub by_itself: bool,
    /// True when the computer's key is in the account at the log's end,
    /// whether it stayed or left and came back.
    pub still_in: bool,
}

/// Checks a notice against `log`, this computer's verified copy of the
/// account's key log. In order: the signature; the account; that the log
/// reaches the entry named and holds that very entry there; that the entry
/// brings the named key into the account; that it can have been signed the
/// way the notice says; and that the notice's signer was a device key of
/// the account once the entry was written, the new computer included.
///
/// A computer removed since is still told of: `still_in` says whether it
/// is in the account now.
pub fn verify_notice(log: &Log, signed: &SignedNotice) -> Result<Told, NoticeError> {
    signed
        .envelope
        .verify(DOMAIN)
        .map_err(|_| NoticeError::BadSignature)?;
    let notice = &signed.notice;
    if notice.version != VERSION {
        return Err(NoticeError::Malformed);
    }
    let state = log.state();
    if notice.account != state.id {
        return Err(NoticeError::OtherAccount);
    }
    if notice.seq > state.seq {
        return Err(NoticeError::AheadOfLog {
            have: state.seq,
            want: notice.seq,
        });
    }
    let held = usize::try_from(notice.seq)
        .ok()
        .and_then(|i| log.entries().get(i))
        .ok_or(NoticeError::OtherEntry)?;
    if held.id(log::DOMAIN) != notice.entry {
        return Err(NoticeError::OtherEntry);
    }
    let scene = replay(log, notice.seq, true);
    let join = scene
        .joins
        .into_iter()
        .find(|j| j.computer == notice.computer)
        .ok_or(NoticeError::NotAJoin)?;
    if !join.fits(notice.way) {
        return Err(NoticeError::WrongWay);
    }
    let teller = signed.signer();
    if !scene.keys.contains(teller) {
        return Err(NoticeError::NotADevice);
    }
    Ok(Told {
        way: notice.way,
        by_itself: *teller == join.computer,
        still_in: state.keys.contains_key(&join.computer),
        teller: teller.clone(),
        join,
    })
}

/// The joins this computer has already dealt with, so that each is shown
/// once: whether it came as a signed notice, as several, or from reading
/// the log, and in whatever order.
///
/// It only ever holds joins of a verified log, so it grows no further than
/// the log does. It is kept across restarts ([`Shown::ids`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    seen: BTreeSet<JoinId>,
}

impl Shown {
    /// Nothing shown yet.
    pub fn new() -> Self {
        Shown::default()
    }

    /// Everything in `log` counted as shown: where a computer starts when
    /// it joins an account itself, since the computers before it are not
    /// news to it.
    pub fn caught_up(log: &Log) -> Self {
        joins(log).iter().map(Join::id).collect()
    }

    /// True when the join was already dealt with.
    pub fn has(&self, id: &JoinId) -> bool {
        self.seen.contains(id)
    }

    /// Takes one join, from [`verify_notice`] or from [`joins`], and says
    /// whether to show the notice for it now. True once per join, and
    /// never for `own`, this computer's device key. The join is remembered
    /// either way.
    pub fn show(&mut self, join: &Join, own: &PublicKey) -> bool {
        self.seen.insert(join.id()) && join.computer != *own
    }

    /// The joins in `log` to show now, oldest first: every one not dealt
    /// with before and not this computer's own. All are remembered.
    pub fn news(&mut self, log: &Log, own: &PublicKey) -> Vec<Join> {
        let mut all = joins(log);
        all.retain(|join| self.show(join, own));
        all
    }

    /// What is remembered, in order, for storage.
    pub fn ids(&self) -> impl Iterator<Item = JoinId> + '_ {
        self.seen.iter().copied()
    }

    /// How many joins are remembered.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

impl FromIterator<JoinId> for Shown {
    fn from_iter<I: IntoIterator<Item = JoinId>>(ids: I) -> Self {
        Shown {
            seen: ids.into_iter().collect(),
        }
    }
}
