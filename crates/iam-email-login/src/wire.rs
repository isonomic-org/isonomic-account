// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a computer sends the email login and what it answers.
//!
//! A request is a [`Request`] in a signed envelope under [`DOMAIN`], signed
//! by the device key of the computer that asks. The email login ties a
//! one-time code to that key, so a code typed on another computer lets
//! nothing in. An answer is a [`Reply`], not signed: everything in it that
//! matters is a signed key log or log entry, which the computer verifies
//! itself.

use id_core::log::Entry;
use id_core::{from_cbor, to_cbor, Digest, Error, PrincipalId, PublicKey, Signed, Signer};
use id_core::{Timestamp, MAX_ENCODED_BYTES};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The signing domain of requests.
pub const DOMAIN: &str = "email-login";
/// The signing domain of an approval one computer gives another.
pub const APPROVAL_DOMAIN: &str = "email-login-approval";
/// The only version of requests and answers this crate reads and writes.
pub const VERSION: u8 = 1;

/// Names one request for a code. Random; it is not a secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChallengeId(#[serde(with = "serde_bytes")] pub [u8; 16]);

impl fmt::Debug for ChallengeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChallengeId({})", id_core::hex(&self.0))
    }
}

/// What a computer asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Call {
    /// Send a code to this address. Asking again for the same address from
    /// the same computer sends a fresh code, once the wait is over.
    #[serde(rename = "begin")]
    Begin {
        #[serde(rename = "email")]
        email: String,
    },
    /// Check the code the person typed.
    #[serde(rename = "verify")]
    Verify {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "code")]
        code: String,
    },
    /// First sign-in with this address: make the first managed key for the
    /// identity `id` and say its fingerprint.
    #[serde(rename = "new")]
    NewAccount {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "id")]
        id: PrincipalId,
    },
    /// First sign-in, last step: the identity's key log, whose latest entry
    /// commits the managed key.
    #[serde(rename = "register")]
    Register {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "log")]
        log: Vec<Signed>,
    },
    /// Let this computer into the account the address signs in to.
    /// `head` is the digest of the latest log entry the computer verified:
    /// if the log moved on since, nothing is signed and the computer checks
    /// its code again to read the newer log. `rotation` is the fingerprint
    /// of the computer's first rotation key. `approval` is needed when the
    /// account has strict sign-in on.
    #[serde(rename = "join")]
    Join {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "head")]
        head: Digest,
        #[serde(rename = "rot")]
        rotation: Digest,
        #[serde(rename = "ok", default, skip_serializing_if = "Option::is_none")]
        approval: Option<Signed>,
    },
    /// The account's key log as the email login holds it, and the
    /// computers it let in. Asked by a computer in the account.
    #[serde(rename = "fetch")]
    Fetch {
        #[serde(rename = "id")]
        id: PrincipalId,
    },
    /// The account's key log after a computer in the account added to it:
    /// signing out, a new rotation key, a wallet linked. It must continue
    /// the log the email login holds.
    #[serde(rename = "update")]
    Update {
        #[serde(rename = "log")]
        log: Vec<Signed>,
    },
    /// Turn strict sign-in on or off. Asked by a computer in the account,
    /// so holding the mailbox alone cannot turn it off.
    #[serde(rename = "strict")]
    SetStrict {
        #[serde(rename = "id")]
        id: PrincipalId,
        #[serde(rename = "on")]
        on: bool,
    },
}

/// A call, with its version and the time the computer made it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    #[serde(rename = "v")]
    pub version: u8,
    #[serde(rename = "at")]
    pub at: Timestamp,
    #[serde(rename = "call")]
    pub call: Call,
}

impl Request {
    /// Signs the request with the computer's device key and encodes it.
    pub fn seal(call: Call, at: Timestamp, device: &dyn Signer) -> Result<Vec<u8>, Error> {
        let request = Request {
            version: VERSION,
            at,
            call,
        };
        Signed::seal(DOMAIN, to_cbor(&request)?, device)?.to_bytes()
    }

    /// Decodes a request and checks its signature and version. Returns it
    /// with the device key that signed it.
    pub fn open(bytes: &[u8]) -> Result<(Request, PublicKey), Error> {
        let signed = Signed::from_bytes(bytes)?;
        signed.verify(DOMAIN)?;
        let request: Request = from_cbor(signed.payload())?;
        if request.version != VERSION {
            return Err(Error::Malformed("request version"));
        }
        Ok((request, signed.signer().clone()))
    }
}

/// One computer in an account approves another that asks to join. Signed
/// under [`APPROVAL_DOMAIN`] by a device key of the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The account.
    #[serde(rename = "id")]
    pub account: PrincipalId,
    /// The device key of the computer let in.
    #[serde(rename = "k")]
    pub device: PublicKey,
    /// When it was given. It is good for [`crate::APPROVAL_SECS`].
    #[serde(rename = "at")]
    pub at: Timestamp,
}

impl Approval {
    /// Signs an approval with the device key of a computer in the account.
    pub fn seal(&self, device: &dyn Signer) -> Result<Signed, Error> {
        Signed::seal(APPROVAL_DOMAIN, to_cbor(self)?, device)
    }

    /// Checks the signature and decodes. Whether the signer is a computer
    /// of the account is for the caller to check against the key log.
    pub fn open(signed: &Signed) -> Result<Approval, Error> {
        signed.verify(APPROVAL_DOMAIN)?;
        from_cbor(signed.payload())
    }
}

/// What the email login knows about an address once its code is checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Found {
    /// No account signs in with this address yet.
    #[serde(rename = "none")]
    NoAccount,
    /// The address signs in to this account.
    #[serde(rename = "account")]
    Account(AccountCopy),
}

/// The email login's copy of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCopy {
    /// The key log, oldest entry first. Signed, so it is verified here.
    #[serde(rename = "log")]
    pub log: Vec<Signed>,
    /// The fingerprint of the managed key the log commits now.
    #[serde(rename = "m")]
    pub managed: Digest,
    /// Whether strict sign-in is on.
    #[serde(rename = "strict")]
    pub strict: bool,
    /// The computers the email login let in and that are still in.
    #[serde(rename = "adm", default)]
    pub admissions: Vec<AdmissionRecord>,
}

/// One computer the email login let in on the email code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionRecord {
    /// The device key let in.
    #[serde(rename = "k")]
    pub device: PublicKey,
    /// The position of the log entry that added it.
    #[serde(rename = "seq")]
    pub seq: u64,
    /// When.
    #[serde(rename = "at")]
    pub at: Timestamp,
}

/// Why the email login said no. Nothing changed, except that a wrong code
/// uses up a try.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// The request does not decode, is not signed by the key it names, or
    /// is of another version.
    #[serde(rename = "bad-request")]
    BadRequest,
    /// The request's time is too far from the email login's clock.
    #[serde(rename = "clock")]
    Clock,
    /// The text is not an email address.
    #[serde(rename = "bad-email")]
    BadEmail,
    /// A code was sent a moment ago; another can be sent at this time.
    #[serde(rename = "too-soon")]
    TooSoon(Timestamp),
    /// Too many codes were sent to this address. Try again later.
    #[serde(rename = "too-many-codes")]
    TooManyCodes,
    /// No such request for a code, or it is used up or too old.
    #[serde(rename = "no-challenge")]
    NoChallenge,
    /// The code was asked for from another computer.
    #[serde(rename = "other-computer")]
    OtherComputer,
    /// The code is wrong. This many tries are left.
    #[serde(rename = "wrong-code")]
    WrongCode(u8),
    /// Too many wrong codes; a new code is needed.
    #[serde(rename = "no-tries-left")]
    NoTriesLeft,
    /// The code has not been checked yet.
    #[serde(rename = "not-verified")]
    NotVerified,
    /// The address already signs in to an account, or the identity already
    /// has one.
    #[serde(rename = "has-account")]
    HasAccount,
    /// No account for this address or identity.
    #[serde(rename = "no-account")]
    NoAccount,
    /// The key log does not verify, is another identity's, or does not
    /// commit the managed key.
    #[serde(rename = "bad-log")]
    BadLog,
    /// The key log shown does not continue the one held, or the log moved
    /// on since the computer read it. Read it again first.
    #[serde(rename = "not-a-continuation")]
    NotAContinuation,
    /// The account has strict sign-in on: an approval from a computer in
    /// the account is needed, or the recovery kit.
    #[serde(rename = "needs-approval")]
    NeedsApproval,
    /// The approval does not verify, is too old, or is for another
    /// computer or account.
    #[serde(rename = "bad-approval")]
    BadApproval,
    /// Too many computers signed in to this account today. An approval
    /// from a computer in the account lets one more in.
    #[serde(rename = "too-many-computers")]
    TooManyComputers,
    /// The request is not signed by a computer in the account.
    #[serde(rename = "not-a-computer")]
    NotAComputer,
    /// The computer is already in the account, or its keys are.
    #[serde(rename = "already-in")]
    AlreadyIn,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::BadRequest => write!(f, "the request was not understood"),
            Refusal::Clock => write!(f, "this computer's clock is off"),
            Refusal::BadEmail => write!(f, "not an email address"),
            Refusal::TooSoon(at) => write!(f, "a code was just sent; ask again at {at}"),
            Refusal::TooManyCodes => write!(f, "too many codes sent to this address"),
            Refusal::NoChallenge => write!(f, "the code is used up or too old"),
            Refusal::OtherComputer => write!(f, "the code was asked for on another computer"),
            Refusal::WrongCode(left) => write!(f, "wrong code; {left} tries left"),
            Refusal::NoTriesLeft => write!(f, "too many wrong codes; ask for a new one"),
            Refusal::NotVerified => write!(f, "the code has not been checked"),
            Refusal::HasAccount => write!(f, "there is already an account"),
            Refusal::NoAccount => write!(f, "there is no such account"),
            Refusal::BadLog => write!(f, "the key log was refused"),
            Refusal::NotAContinuation => write!(f, "the key log moved on; read it again first"),
            Refusal::NeedsApproval => {
                write!(f, "this account asks for more than the email code")
            }
            Refusal::BadApproval => write!(f, "the approval was refused"),
            Refusal::TooManyComputers => write!(f, "too many computers signed in today"),
            Refusal::NotAComputer => write!(f, "not a computer of the account"),
            Refusal::AlreadyIn => write!(f, "this computer is already in the account"),
        }
    }
}

/// What the email login answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Answer {
    /// A code is on its way.
    #[serde(rename = "sent")]
    CodeSent {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        /// The code is good until this time.
        #[serde(rename = "exp")]
        expires_at: Timestamp,
        /// Another code can be asked for from this time.
        #[serde(rename = "again")]
        resend_at: Timestamp,
    },
    /// The code was right.
    #[serde(rename = "verified")]
    Verified(Found),
    /// The fingerprint of the first managed key, to commit in the log.
    #[serde(rename = "key")]
    ManagedKey(Digest),
    /// The account is recorded: the address now signs in to it.
    #[serde(rename = "registered")]
    Registered,
    /// The computer is let in. `entry` is the log entry the managed key
    /// signed; `managed` is the fingerprint of the next managed key, which
    /// that entry commits.
    #[serde(rename = "admitted")]
    Admitted {
        #[serde(rename = "e")]
        entry: Signed,
        #[serde(rename = "m")]
        managed: Digest,
    },
    /// The account as the email login holds it.
    #[serde(rename = "account")]
    Account(AccountCopy),
    /// The longer log is kept. `managed` is false when the log no longer
    /// commits the managed key: the email login then forgot the account
    /// and its address, and email no longer signs in to it.
    #[serde(rename = "updated")]
    Updated {
        #[serde(rename = "m")]
        managed: bool,
    },
    /// Strict sign-in is now as said.
    #[serde(rename = "strict")]
    Strict(bool),
    /// No.
    #[serde(rename = "refused")]
    Refused(Refusal),
}

/// An answer with its version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    #[serde(rename = "v")]
    pub version: u8,
    #[serde(rename = "a")]
    pub answer: Answer,
}

impl Reply {
    /// Encodes an answer.
    pub fn encode(answer: Answer) -> Result<Vec<u8>, Error> {
        to_cbor(&Reply {
            version: VERSION,
            answer,
        })
    }

    /// Decodes an answer and checks its version.
    pub fn decode(bytes: &[u8]) -> Result<Answer, Error> {
        let reply: Reply = from_cbor(bytes)?;
        if reply.version != VERSION {
            return Err(Error::Malformed("reply version"));
        }
        Ok(reply.answer)
    }
}

/// The longest request or answer, in bytes. A key log too long to fit is
/// refused before it is sent.
pub const MAX_BYTES: usize = MAX_ENCODED_BYTES;

/// Reads a signed log entry's body. The signature is not checked here.
pub(crate) fn entry_of(signed: &Signed) -> Result<Entry, Error> {
    from_cbor(signed.payload())
}
