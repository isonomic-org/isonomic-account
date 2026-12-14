// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The computer's side of the managed email login.
//!
//! A person signs in to an email account by typing an email address and
//! the six-digit code sent to it. This crate holds what the computer does
//! around that:
//!
//! - the requests and answers ([`Call`], [`Answer`], [`Refusal`]), each
//!   request signed by the computer's device key ([`Request`]);
//! - asking for a code and checking it ([`Client::begin`],
//!   [`Client::verify`], [`Code`], [`Challenge`]);
//! - the first sign-in, which keeps the local identity and commits the
//!   email login's first managed key ([`Client::new_account`],
//!   [`Client::register`]);
//! - signing in on another computer, where the entry the email login
//!   signed is checked to add this computer and nothing else
//!   ([`Client::join`]);
//! - the notice the other computers show ([`Client::fetch`], [`notices`]);
//! - strict sign-in and the approval one computer gives another
//!   ([`Client::set_strict`], [`Client::approve`]);
//! - a stand-in email login that runs in memory, for tests ([`mock`]).
//!
//! It opens no connection. A [`Service`] carries the bytes; the only one
//! here is the mock. "Only this device" stops every call before anything
//! is signed.
//!
//! The computer verifies every key log and log entry it is handed. What it
//! cannot verify yet is that the log is the newest one: until the account's
//! head can be read from the chain, a new computer takes the email login's
//! word for that.
//!
//! Not here yet: changing or removing the email address, closing the
//! account, the key-change statement that goes with an admission, and
//! sending a key log in parts (a log is sent whole, and one whose encoding
//! passes [`MAX_BYTES`] is refused before it is sent).

mod client;
mod code;
pub mod mock;
mod notice;
mod wire;

pub use client::{Client, Held, Joined, Verified};
pub use code::{
    Challenge, Code, ADMISSIONS_PER_DAY, APPROVAL_SECS, CLOCK_SKEW_SECS, CODES_PER_DAY,
    CODES_PER_HOUR, CODE_DIGITS, CODE_SECS, CODE_TRIES, RESEND_SECS,
};
pub use notice::{notices, NewComputer, Way};
pub use wire::{
    AccountCopy, AdmissionRecord, Answer, Approval, Call, ChallengeId, Found, Refusal, Reply,
    Request, APPROVAL_DOMAIN, DOMAIN, MAX_BYTES, VERSION,
};

use std::fmt;

/// The email login could not be reached. Computers already in an account
/// keep working; signing in with email waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreachable;

/// Carries one request to the email login and brings its answer back.
///
/// This crate has no implementation that leaves the computer: the engine
/// supplies one, and tests use [`mock::MockService`].
pub trait Service {
    /// Sends the bytes of a signed request and returns the bytes of the
    /// answer.
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable>;
}

/// Why a step of the email login did not go through on this computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginError {
    /// "Only this device" is on; it is to be turned off first. Nothing
    /// was signed or sent.
    OnlyThisDevice,
    /// The text is not a six-digit code. Nothing was sent.
    BadCode,
    /// The email login could not be reached.
    Unreachable,
    /// The email login said no.
    Refused(Refusal),
    /// The answer does not decode or answers another question.
    BadAnswer,
    /// A key log the email login sent does not verify.
    Log(id_core::log::LogError),
    /// The key log does not commit the managed key it is said to.
    NotManaged,
    /// The entry the email login signed is not exactly this computer's
    /// admission: it must add this computer's device key, commit its
    /// rotation key, hand the managed key on, and leave the rest alone.
    BadAdmission,
    /// The key log is not this account's, or this computer is not in it.
    NotThisAccount,
    /// The key log the email login holds parts ways with the one held
    /// here. A person decides what to do.
    Fork,
    /// The email login holds an older key log than this computer. Send it
    /// the newer one first.
    Behind,
    /// The request could not be encoded or signed, or is too large.
    Request(id_core::Error),
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoginError::OnlyThisDevice => write!(f, "turn off Only this device first"),
            LoginError::BadCode => write!(f, "the code is six digits"),
            LoginError::Unreachable => write!(f, "the email login cannot be reached"),
            LoginError::Refused(why) => write!(f, "{why}"),
            LoginError::BadAnswer => write!(f, "the email login's answer was not understood"),
            LoginError::Log(e) => write!(f, "key log: {e}"),
            LoginError::NotManaged => write!(f, "the key log does not commit the managed key"),
            LoginError::BadAdmission => {
                write!(f, "the entry does more or less than let this computer in")
            }
            LoginError::NotThisAccount => write!(f, "not this account's key log"),
            LoginError::Fork => write!(f, "the key log parts ways with the one held here"),
            LoginError::Behind => write!(f, "the email login holds an older key log"),
            LoginError::Request(e) => write!(f, "request: {e}"),
        }
    }
}

impl std::error::Error for LoginError {}
