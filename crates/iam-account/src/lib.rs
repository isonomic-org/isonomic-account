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
//! It opens no connection: the engine reads the chain and talks to the
//! email login, and hands the answers in.
//!
//! Not here yet: the account's address on the chain, the operations that
//! create it and the key-change statements, which are computed from the
//! contracts' own bindings.

mod account;
mod devices;
mod status;

pub use account::{Account, AccountKind, Email, Method, SignInMethods, SignOutGuard};
pub use devices::{devices, sign_out_entry, Device};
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
            AccountError::Log(e) => write!(f, "key log: {e}"),
        }
    }
}

impl std::error::Error for AccountError {}
