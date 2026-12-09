// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Append-only data, chained row by row, with signed checkpoints.
//!
//! Session logs and document changes are stored as streams of rows. Each
//! row's digest covers the one before it, so the latest digest commits to
//! the whole stream. An author signs a [`Checkpoint`] over that digest now
//! and then, rather than signing every row. Stored rows can later be synced
//! and verified without being rewritten.
//!
//! A checkpoint says: the author holds this stream, up to this row, with
//! this digest. It does not say who wrote each row; who may write is a
//! question for grants.

mod keys;

pub use keys::{KeyHistory, Period};

use id_core::{
    from_cbor, to_cbor, Digest, Error, KeyResolver, PrincipalId, PublicKey, Signed, Signer,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The domain of a row's data digest.
pub const DATA_DOMAIN: &str = "row-data";
/// The domain of a row's chained digest.
pub const ROW_DOMAIN: &str = "row";
/// The signing and hashing domain of checkpoints.
pub const CHECKPOINT_DOMAIN: &str = "checkpoint";
/// The only checkpoint version this crate reads and writes.
pub const VERSION: u8 = 1;

/// A stream's ID: 16 opaque bytes, typically a resource ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StreamId(#[serde(with = "serde_bytes")] pub [u8; 16]);

/// Where a stream has got to: the position of its latest row, from zero,
/// and that row's digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The latest row's position.
    pub seq: u64,
    /// The latest row's digest.
    pub digest: Digest,
}

/// Why rows or a checkpoint were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// The stream is at the largest position there is.
    Full,
    /// The checkpoint is in a version this crate does not read.
    UnsupportedVersion,
    /// The checkpoint is for another stream.
    WrongStream,
    /// The checkpoint is by someone other than the expected author.
    WrongAuthor,
    /// The checkpoint's signature does not verify.
    BadSignature,
    /// The trusted starting point is past the checkpoint.
    BeyondCheckpoint,
    /// The rows end before the checkpoint's position.
    Short,
    /// There are more rows than the checkpoint covers.
    Extra,
    /// The rows reach the checkpoint's position with another digest.
    Broken,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for StreamError {}

/// The digest of a row's stored bytes. Where a collection is encrypted,
/// these are the encrypted bytes: the digest of a short, guessable row can
/// be confirmed by guessing.
pub fn row_data(bytes: &[u8]) -> Digest {
    Digest::of(DATA_DOMAIN, bytes)
}

/// Chains a row whose data digest is `data` onto `prev`, or starts the
/// stream when `prev` is `None`. The row digest is
/// `Digest::of("row", stream ‖ seq ‖ prev ‖ data)`: 16 bytes, 8 bytes big
/// endian, 32 bytes (zeros for the first row) and 32 bytes.
pub fn chain(stream: &StreamId, prev: Option<&Head>, data: &Digest) -> Result<Head, StreamError> {
    let (seq, prev_digest) = match prev {
        None => (0, [0u8; 32]),
        Some(head) => (
            head.seq.checked_add(1).ok_or(StreamError::Full)?,
            *head.digest.as_bytes(),
        ),
    };
    let mut framed = [0u8; 88];
    framed[..16].copy_from_slice(&stream.0);
    framed[16..24].copy_from_slice(&seq.to_be_bytes());
    framed[24..56].copy_from_slice(&prev_digest);
    framed[56..].copy_from_slice(data.as_bytes());
    Ok(Head {
        seq,
        digest: Digest::of(ROW_DOMAIN, &framed),
    })
}

/// [`chain`] for a row given as its stored bytes.
pub fn chain_bytes(
    stream: &StreamId,
    prev: Option<&Head>,
    bytes: &[u8],
) -> Result<Head, StreamError> {
    chain(stream, prev, &row_data(bytes))
}

/// A checkpoint's ID: the digest of its signed payload.
pub type CheckpointId = Digest;

/// An author's statement of where a stream has got to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Format version. Always [`VERSION`].
    #[serde(rename = "v")]
    pub version: u8,
    /// The author.
    #[serde(rename = "iss")]
    pub author: PrincipalId,
    /// The stream.
    #[serde(rename = "str")]
    pub stream: StreamId,
    /// The position of the last row covered.
    #[serde(rename = "seq")]
    pub seq: u64,
    /// That row's digest.
    #[serde(rename = "head")]
    pub head: Digest,
    /// When the author says it was signed. It decides nothing while the
    /// author's key is current.
    #[serde(rename = "at")]
    pub at: Timestamp,
}

impl Checkpoint {
    /// A checkpoint by `author` of `stream` at `head`.
    pub fn new(author: PrincipalId, stream: StreamId, head: Head, at: Timestamp) -> Self {
        Checkpoint {
            version: VERSION,
            author,
            stream,
            seq: head.seq,
            head: head.digest,
            at,
        }
    }

    /// The head it covers.
    pub fn covers(&self) -> Head {
        Head {
            seq: self.seq,
            digest: self.head,
        }
    }

    /// Signs the checkpoint.
    pub fn sign(self, signer: &dyn Signer) -> Result<SignedCheckpoint, Error> {
        let envelope = Signed::seal(CHECKPOINT_DOMAIN, to_cbor(&self)?, signer)?;
        let id = envelope.id(CHECKPOINT_DOMAIN);
        Ok(SignedCheckpoint {
            envelope,
            checkpoint: self,
            id,
        })
    }
}

/// A checkpoint with its signature. This is what is stored and sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheckpoint {
    envelope: Signed,
    checkpoint: Checkpoint,
    id: CheckpointId,
}

impl SignedCheckpoint {
    /// The checkpoint's body. Trust it only after [`verify_checkpoint`].
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// The checkpoint's ID.
    pub fn id(&self) -> CheckpointId {
        self.id
    }

    /// The signed envelope.
    pub fn envelope(&self) -> &Signed {
        &self.envelope
    }

    /// Encodes the checkpoint for storage or transport.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.envelope.to_bytes()
    }

    /// Decodes a checkpoint. This checks the shape and version, not the
    /// signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let envelope = Signed::from_bytes(bytes)?;
        let checkpoint: Checkpoint = from_cbor(envelope.payload())?;
        if checkpoint.version != VERSION {
            return Err(Error::Malformed("checkpoint: unsupported version"));
        }
        let id = envelope.id(CHECKPOINT_DOMAIN);
        Ok(SignedCheckpoint {
            envelope,
            checkpoint,
            id,
        })
    }
}

/// Where the key that signed a checkpoint stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// It speaks for the author now. The checkpoint is verified.
    Current,
    /// It was the author's key over a period that includes the stated time,
    /// and has since been removed. Information only: a holder of a removed
    /// key can state any time, so this is never an acceptance.
    Earlier {
        /// The position and stated time of the entry that added it.
        added: (u64, Timestamp),
        /// The position and stated time of the entry that removed it.
        removed: (u64, Timestamp),
    },
    /// It was the author's key, but not at the stated time.
    OutsidePeriod,
    /// It is not shown to be the author's: no history was given, the
    /// history is someone else's, the key never appears in it, or the
    /// history still shows it as current although the resolver does not.
    NotTheAuthors,
}

/// A checkpoint whose rows and signature verified, and where its key stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// The checkpoint's ID, by which a host keeps its answer.
    pub id: CheckpointId,
    /// The checkpoint.
    pub checkpoint: Checkpoint,
    /// The key that signed it.
    pub signer: PublicKey,
    /// Where that key stands.
    pub standing: Standing,
}

impl Checked {
    /// True when the signing key speaks for the expected author now.
    pub fn is_verified(&self) -> bool {
        self.standing == Standing::Current
    }
}

/// What a host expects of a checkpoint before it looks at one.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    /// The stream it must be for.
    pub stream: &'a StreamId,
    /// Who must have signed it.
    pub author: &'a PrincipalId,
    /// A trusted earlier point the rows follow, or `None` for row 0.
    pub from: Option<&'a Head>,
}

/// Checks a checkpoint against the rows it covers.
///
/// `expected.author` is whoever the host expects to vouch for this stream, such as
/// its owner: a checkpoint is only as good as its author, and anyone can
/// sign one for any stream. `expected.from` is a trusted earlier point, or `None` to
/// start from the first row; `rows` are the data digests of the rows after
/// it, in order, and must end exactly at the checkpoint. In order: the
/// version, the stream, the author, the signature, the rows. Any failure
/// there is an error.
///
/// Then the signing key's standing: [`Standing::Current`] when it speaks
/// for the author at `now`. Otherwise `history`, the author's key log as
/// the host accepted it, tells whether it ever did.
pub fn verify_checkpoint(
    checkpoint: &SignedCheckpoint,
    expected: Expected<'_>,
    rows: impl IntoIterator<Item = Digest>,
    keys: &dyn KeyResolver,
    now: Timestamp,
    history: Option<&KeyHistory>,
) -> Result<Checked, StreamError> {
    let Expected {
        stream,
        author,
        from,
    } = expected;
    let body = checkpoint.checkpoint();
    if body.version != VERSION {
        return Err(StreamError::UnsupportedVersion);
    }
    if body.stream != *stream {
        return Err(StreamError::WrongStream);
    }
    if body.author != *author {
        return Err(StreamError::WrongAuthor);
    }
    checkpoint
        .envelope()
        .verify(CHECKPOINT_DOMAIN)
        .map_err(|_| StreamError::BadSignature)?;
    if from.is_some_and(|f| f.seq > body.seq) {
        return Err(StreamError::BeyondCheckpoint);
    }
    let mut at = from.copied();
    for data in rows {
        if at.is_some_and(|h| h.seq >= body.seq) {
            return Err(StreamError::Extra);
        }
        at = Some(chain(stream, at.as_ref(), &data)?);
    }
    match at {
        Some(head) if head.seq == body.seq => {
            if head.digest != body.head {
                return Err(StreamError::Broken);
            }
        }
        _ => return Err(StreamError::Short),
    }

    let signer = checkpoint.envelope().signer().clone();
    let standing = if keys.is_current_key(&body.author, &signer, now) {
        Standing::Current
    } else {
        history.map_or(Standing::NotTheAuthors, |h| {
            h.standing(&body.author, &signer, body.at)
        })
    };
    Ok(Checked {
        id: checkpoint.id(),
        checkpoint: body.clone(),
        signer,
        standing,
    })
}
