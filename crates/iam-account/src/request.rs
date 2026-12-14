// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a new computer sends to be approved: the code it was shown and a
//! request signed by its own device key.

use crate::AccountError;
use id_core::{
    from_cbor, to_cbor, Digest, Error, PrincipalId, PublicKey, Signed, Signer, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The signing and hashing domain of join requests.
pub const JOIN_REQUEST_DOMAIN: &str = "join-request";
/// The only request version this crate reads and writes.
pub const JOIN_REQUEST_VERSION: u8 = 1;
/// How long a code, and a request made with it, stays good: ten minutes.
pub const CODE_SECONDS: u64 = 600;
/// How many digits a code has.
pub const CODE_DIGITS: usize = 6;

const CODE_RANGE: u32 = 1_000_000;

/// The code a computer already in the account shows, and the person types
/// on the new computer. It matches a request to the offer on screen; it
/// is not a key and signs nothing.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct JoinCode(u32);

impl JoinCode {
    /// A code from eight bytes of the system's random generator. This crate
    /// draws no randomness itself; the engine hands the bytes in.
    pub fn from_random(bytes: [u8; 8]) -> Self {
        JoinCode((u64::from_be_bytes(bytes) % u64::from(CODE_RANGE)) as u32)
    }

    /// Reads a code as typed: six digits, with spaces or dashes anywhere.
    pub fn parse(text: &str) -> Result<Self, AccountError> {
        let digits: Vec<u32> = text
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_digit(10))
            .collect::<Option<_>>()
            .ok_or(AccountError::BadCode)?;
        if digits.len() != CODE_DIGITS {
            return Err(AccountError::BadCode);
        }
        Ok(JoinCode(digits.iter().fold(0, |n, d| n * 10 + d)))
    }

    fn from_number(n: u32) -> Option<Self> {
        (n < CODE_RANGE).then_some(JoinCode(n))
    }
}

/// The code as shown: two groups of three digits.
impl fmt::Display for JoinCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

/// Never prints the digits, so a code does not end up in a log by mistake.
impl fmt::Debug for JoinCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinCode(..)")
    }
}

/// The body of a join request, before signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRequest {
    /// The account the computer asks to join.
    pub account: PrincipalId,
    /// The new computer's device key. It signs the request.
    pub key: PublicKey,
    /// The fingerprint of the new computer's first rotation key, which the
    /// approval commits so the computer can sign itself out or approve
    /// another one later.
    pub rotation: Digest,
    /// The code typed on the new computer.
    pub code: JoinCode,
    /// Not valid from this time on, by the new computer's clock.
    pub expires: Timestamp,
}

/// The request as it is encoded.
#[derive(Serialize, Deserialize)]
struct Wire {
    #[serde(rename = "v")]
    version: u8,
    #[serde(rename = "acct")]
    account: PrincipalId,
    #[serde(rename = "k")]
    key: PublicKey,
    #[serde(rename = "r")]
    rotation: Digest,
    #[serde(rename = "c")]
    code: u32,
    #[serde(rename = "exp")]
    expires: Timestamp,
}

impl JoinRequest {
    /// A request made at `now`, good for [`CODE_SECONDS`].
    pub fn new(
        account: PrincipalId,
        key: PublicKey,
        rotation: Digest,
        code: JoinCode,
        now: Timestamp,
    ) -> Self {
        JoinRequest {
            account,
            key,
            rotation,
            code,
            expires: now.saturating_add(CODE_SECONDS),
        }
    }

    /// True once the request is no longer good: the new computer stops
    /// waiting and says the code has expired.
    pub fn expired(&self, now: Timestamp) -> bool {
        now >= self.expires
    }

    /// Signs the request with the new computer's device key, which must be
    /// the key the request names.
    pub fn sign(self, device_key: &dyn Signer) -> Result<SignedJoinRequest, Error> {
        if device_key.public_key() != self.key {
            return Err(Error::Malformed("join request: signed by another key"));
        }
        let wire = Wire {
            version: JOIN_REQUEST_VERSION,
            account: self.account.clone(),
            key: self.key.clone(),
            rotation: self.rotation,
            code: self.code.0,
            expires: self.expires,
        };
        let envelope = Signed::seal(JOIN_REQUEST_DOMAIN, to_cbor(&wire)?, device_key)?;
        Ok(SignedJoinRequest {
            envelope,
            request: self,
        })
    }
}

/// A join request with its signature. This is what the new computer sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedJoinRequest {
    envelope: Signed,
    request: JoinRequest,
}

impl SignedJoinRequest {
    /// The request's body. Trust it only after [`SignedJoinRequest::verify`].
    pub fn request(&self) -> &JoinRequest {
        &self.request
    }

    /// The signed envelope.
    pub fn envelope(&self) -> &Signed {
        &self.envelope
    }

    /// The request's ID: the digest of its signed payload.
    pub fn id(&self) -> Digest {
        self.envelope.id(JOIN_REQUEST_DOMAIN)
    }

    /// Checks that the device key the request names signed it, so nobody
    /// can ask for a key they do not hold.
    pub fn verify(&self) -> Result<(), Error> {
        if *self.envelope.signer() != self.request.key {
            return Err(Error::BadSignature);
        }
        self.envelope.verify(JOIN_REQUEST_DOMAIN)
    }

    /// Encodes the request for transport.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.envelope.to_bytes()
    }

    /// Decodes a request. This checks the shape, the version, the code's
    /// range and the key's length, not the signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let envelope = Signed::from_bytes(bytes)?;
        let wire: Wire = from_cbor(envelope.payload())?;
        if wire.version != JOIN_REQUEST_VERSION {
            return Err(Error::Malformed("join request: unsupported version"));
        }
        let code = JoinCode::from_number(wire.code)
            .ok_or(Error::Malformed("join request: code out of range"))?;
        if !wire.key.has_valid_len() {
            return Err(Error::BadKey);
        }
        let request = JoinRequest {
            account: wire.account,
            key: wire.key,
            rotation: wire.rotation,
            code,
            expires: wire.expires,
        };
        Ok(SignedJoinRequest { envelope, request })
    }
}
