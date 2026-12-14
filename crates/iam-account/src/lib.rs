// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Isonomic Account, as a computer holds it.
//!
//! A person is either **local**, with no account at all, or has an
//! **Isonomic Account** on the chain, signed in one of two ways: with an
//! email address, through the managed email login, or by connecting a
//! wallet they hold. Nothing else creates an account. In particular no
//! passkey creates one or signs in to one, and there is no password.
//!
//! This crate is pure. It holds the account's kind and sign-in methods
//! ([`Account`]), what the account page says about the chain
//! ([`ChainStatus`]), how the log a computer holds compares with the head
//! stored on the chain ([`anchor_status`]), the computers in the account
//! ([`devices`]) and signing out ([`sign_out_entry`], [`Account::sign_out_guard`]).
//!
//! A new computer gets into an email account with the email code alone,
//! and every other computer of the account is told ([`Account::admit`],
//! [`new_computers`]). With strict sign-in on, and always for a wallet
//! account, it needs the recovery kit or an approval from a computer
//! already in the account: that computer shows a code, the new one sends a
//! signed request with it, and the person approves or refuses ([`Offer`],
//! [`JoinRequest`], [`approval_entry`]). The email login's key is one of the account's
//! device keys, held in a secure enclave, so the recovery kit outranks it
//! ([`KeyHolder`], [`managed`]). "Only this device" pauses the chain checks
//! and every call to the email login ([`Reach`]).
//!
//! It opens no connection: the engine reads the chain and talks to the
//! email login, and hands the answers in.
//!
//! Not here yet: the account's address on the chain, the operations that
//! create it and the key-change statements, which are computed from the
//! contracts' own bindings.

mod account;
mod approve;
mod devices;
mod join;
pub mod managed;
mod reach;
mod request;
mod status;

pub use account::{Account, AccountKind, Email, Method, SignInMethods, SignOutGuard};
pub use approve::{approval_entry, approval_next, JoinRefused, Offer, Pending, CODE_TRIES};
pub use devices::{devices, new_computers, sign_out_entry, Device, NEW_COMPUTER_NOTICE};
pub use join::{Admission, JoinRule, JoinWay, KeyHolder};
pub use reach::{Gate, Reach, Step};
pub use request::{
    JoinCode, JoinRequest, SignedJoinRequest, CODE_DIGITS, CODE_SECONDS, JOIN_REQUEST_DOMAIN,
    JOIN_REQUEST_VERSION,
};
pub use status::{anchor_status, confirmed_len, Anchor, AnchorStatus, ChainStatus, Network};

use std::fmt;

/// Why an account change was refused. Nothing changes when one is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    /// The change needs a local identity, and this one is already an account.
    NotLocal,
    /// The change needs an account, and this computer is local.
    NotSignedIn,
    /// The change is not open to this kind of account.
    WrongKind(AccountKind),
    /// The text is not an email address.
    BadEmail,
    /// The account has no email address to change or remove.
    NoEmail,
    /// The key log binds no wallet, so no wallet is proved.
    NoWallet,
    /// The key log still binds the wallet being unlinked.
    StillBound,
    /// A wallet account's wallet is its address and cannot be unlinked.
    WalletIsAccount,
    /// The key log belongs to another identity.
    OtherIdentity,
    /// The key is not one of the account's current device keys.
    NotADevice,
    /// The account asks for the recovery kit or an approval from one of its
    /// computers, not only the email code.
    NeedsKitOrApproval,
    /// The key is not the email login's managed key.
    NotManaged,
    /// The change needs a recovery key.
    NotRecovery,
    /// The entry does not do what the step says, and only that.
    BadEntry,
    /// The text is not a six-digit code.
    BadCode,
    /// A new computer was not let in by another computer's approval.
    Join(JoinRefused),
    /// "Only this device" is on; it is to be turned off first.
    OnlyThisDevice,
    /// The key log refused the entry.
    Log(id_core::log::LogError),
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccountError::NotLocal => write!(f, "already signed in to an account"),
            AccountError::NotSignedIn => write!(f, "not signed in to an account"),
            AccountError::WrongKind(kind) => write!(f, "not open to {}", kind.label()),
            AccountError::BadEmail => write!(f, "not an email address"),
            AccountError::NoEmail => write!(f, "the account has no email address"),
            AccountError::NoWallet => write!(f, "the key log binds no wallet"),
            AccountError::StillBound => write!(f, "the key log still binds the wallet"),
            AccountError::WalletIsAccount => {
                write!(f, "a wallet account cannot unlink its own wallet")
            }
            AccountError::OtherIdentity => write!(f, "the key log is another identity's"),
            AccountError::NotADevice => write!(f, "not a device key of the account"),
            AccountError::NeedsKitOrApproval => {
                write!(
                    f,
                    "the recovery kit or another computer's approval is needed"
                )
            }
            AccountError::NotManaged => write!(f, "not the email login's key"),
            AccountError::NotRecovery => write!(f, "needs a recovery key"),
            AccountError::BadEntry => write!(f, "the entry does more or less than the step"),
            AccountError::BadCode => write!(f, "not a six-digit code"),
            AccountError::Join(why) => f.write_str(why.words()),
            AccountError::OnlyThisDevice => write!(f, "turn off Only this device first"),
            AccountError::Log(e) => write!(f, "key log: {e}"),
        }
    }
}

impl std::error::Error for AccountError {}
