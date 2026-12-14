// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What an account is and how it is signed in to.

use crate::{AccountError, AnchorStatus, ChainStatus, Network, Reach};
use id_core::log::State;
use id_core::{Digest, PrincipalId};
use id_eth::Address;
use std::fmt;

/// The three things a person can have on a computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccountKind {
    /// No account. Keys made on the computer, nothing on the chain and
    /// nothing registered anywhere. It can stay that way for good.
    Local,
    /// An Isonomic Account signed in to with an email address and a
    /// one-time code. The email login manages a key that can let the
    /// person's computers in.
    Email,
    /// An Isonomic Account at the address of a wallet the person connected.
    /// Isonomic holds nothing for it.
    Wallet,
}

impl AccountKind {
    /// The kind in plain words, as the account page shows it.
    pub fn label(self) -> &'static str {
        match self {
            AccountKind::Local => "Local",
            AccountKind::Email => "Email account",
            AccountKind::Wallet => "Wallet account",
        }
    }

    /// True for the two kinds that are Isonomic Accounts.
    pub fn is_account(self) -> bool {
        self != AccountKind::Local
    }
}

/// An email address, checked as typed. The domain is kept in lower case.
///
/// The address is never written into a key log or onto the chain: the
/// email login keeps it, and this computer shows it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Email(String);

impl Email {
    /// The longest address accepted, in bytes.
    pub const MAX_LEN: usize = 254;

    /// Reads an address: one `@`, a name before it, a domain with a dot
    /// after it, no spaces or control characters.
    pub fn parse(text: &str) -> Result<Self, AccountError> {
        let text = text.trim();
        if text.len() > Self::MAX_LEN || text.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(AccountError::BadEmail);
        }
        let (name, domain) = text.split_once('@').ok_or(AccountError::BadEmail)?;
        let labels_ok = domain
            .split('.')
            .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'));
        if name.is_empty() || name.len() > 64 || !domain.contains('.') || !labels_ok {
            return Err(AccountError::BadEmail);
        }
        if domain.contains('@') {
            return Err(AccountError::BadEmail);
        }
        Ok(Email(format!("{name}@{}", domain.to_lowercase())))
    }

    /// The address as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Email({})", self.0)
    }
}

impl fmt::Display for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One way into an account. There are exactly two.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    /// An email address and a one-time code.
    Email(Email),
    /// A wallet the person holds, by its address.
    Wallet(Address),
}

/// The sign-in methods of an account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInMethods {
    /// The email address, if any.
    pub email: Option<Email>,
    /// The linked wallet, if any. For a wallet account it is the account's
    /// own wallet.
    pub wallet: Option<Address>,
    /// Whether the email login holds a key committed in the account's log.
    /// Only an email account has one, until the person manages the account
    /// themselves ([`Account::leave_managed`]).
    pub managed_key: bool,
}

impl SignInMethods {
    /// The methods, email first.
    pub fn list(&self) -> Vec<Method> {
        let email = self.email.clone().map(Method::Email);
        email
            .into_iter()
            .chain(self.wallet.map(Method::Wallet))
            .collect()
    }
}

/// What signing out on this computer would need, decided before the
/// dialog's button is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignOutGuard {
    /// Another computer stays in the account, or the kit is saved.
    Proceed,
    /// The last computer leaves with no kit saved, and the wallet brings
    /// the account back.
    WarnWalletBringsBack,
    /// The last computer leaves with no kit saved, and signing in by email
    /// brings the account back.
    WarnEmailBringsBack,
    /// The last computer would leave with no kit saved and no way back:
    /// the kit is to be saved first.
    SaveKitFirst,
}

/// The account this computer is in, or its local identity.
///
/// Every change returns a new value and leaves this one as it was, so a
/// refused change changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    id: PrincipalId,
    kind: AccountKind,
    methods: SignInMethods,
    strict: bool,
}

impl Account {
    /// The local identity a computer makes on its first run, from its own
    /// key log. No sign-up, no network.
    pub fn local(id: PrincipalId) -> Self {
        Account {
            id,
            kind: AccountKind::Local,
            methods: SignInMethods::default(),
            strict: false,
        }
    }

    /// The identity whose key log this account is.
    pub fn id(&self) -> &PrincipalId {
        &self.id
    }

    /// Local, email account or wallet account.
    pub fn kind(&self) -> AccountKind {
        self.kind
    }

    /// How the account is signed in to. A local identity has none.
    pub fn methods(&self) -> &SignInMethods {
        &self.methods
    }

    /// Whether an email account asks for more than the email code when a
    /// new computer signs in. Off by default; kept by the email login.
    pub fn strict(&self) -> bool {
        self.strict
    }

    /// For a wallet account, the wallet's address, which is the account's.
    pub fn wallet_address(&self) -> Option<Address> {
        match self.kind {
            AccountKind::Wallet => self.methods.wallet,
            _ => None,
        }
    }

    /// What the account page says about the chain. A local identity has no
    /// such line, so this is `None` for it.
    pub fn chain_status(
        &self,
        network: Network,
        anchor: Option<AnchorStatus>,
    ) -> Option<ChainStatus> {
        self.kind
            .is_account()
            .then(|| ChainStatus::of(network, anchor))
    }

    /// As [`Account::chain_status`], showing "Checking paused" while "Only
    /// this device" is on and the network is live.
    pub fn chain_status_with(
        &self,
        network: Network,
        anchor: Option<AnchorStatus>,
        reach: Reach,
    ) -> Option<ChainStatus> {
        self.kind
            .is_account()
            .then(|| ChainStatus::with_reach(network, anchor, reach))
    }

    /// A local identity becomes an email account after the email login
    /// checked a code and committed its managed key in this identity's log.
    /// The identity is the same; nothing is reissued.
    pub fn sign_in_with_email(&self, email: Email) -> Result<Self, AccountError> {
        if self.kind != AccountKind::Local {
            return Err(AccountError::NotLocal);
        }
        let mut next = self.clone();
        next.kind = AccountKind::Email;
        next.methods.email = Some(email);
        next.methods.managed_key = true;
        Ok(next)
    }

    /// A local identity connects a wallet and becomes a wallet account at
    /// the wallet's address. `log` is this identity's verified key log; the
    /// wallet is the one it binds, so the proof that the address is the
    /// person's was checked offline when the log was read.
    pub fn connect_wallet(&self, log: &State) -> Result<Self, AccountError> {
        if self.kind != AccountKind::Local {
            return Err(AccountError::NotLocal);
        }
        let wallet = self.bound_wallet(log)?;
        let mut next = self.clone();
        next.kind = AccountKind::Wallet;
        next.methods.wallet = Some(wallet);
        Ok(next)
    }

    /// An email account links a wallet as one more key. The address of the
    /// account does not change. The wallet is the one `log` binds.
    pub fn link_wallet(&self, log: &State) -> Result<Self, AccountError> {
        self.need(AccountKind::Email)?;
        let wallet = self.bound_wallet(log)?;
        let mut next = self.clone();
        next.methods.wallet = Some(wallet);
        Ok(next)
    }

    /// An email account unlinks its wallet, once `log` no longer binds it.
    /// A wallet account cannot: the wallet is its address.
    pub fn unlink_wallet(&self, log: &State) -> Result<Self, AccountError> {
        if self.kind == AccountKind::Wallet {
            return Err(AccountError::WalletIsAccount);
        }
        self.need(AccountKind::Email)?;
        self.same_identity(log)?;
        if self.methods.wallet.is_none() {
            return Err(AccountError::NoWallet);
        }
        if id_eth::bound_address(log).is_some() {
            return Err(AccountError::StillBound);
        }
        let mut next = self.clone();
        next.methods.wallet = None;
        Ok(next)
    }

    /// A wallet account adds an email address, so the account can be found
    /// from a new computer. It stays a wallet account, with no managed key.
    pub fn add_email(&self, email: Email) -> Result<Self, AccountError> {
        self.need(AccountKind::Wallet)?;
        let mut next = self.clone();
        next.methods.email = Some(email);
        Ok(next)
    }

    /// Changes the address the email login keeps, after a code to each.
    pub fn change_email(&self, email: Email) -> Result<Self, AccountError> {
        if !self.kind.is_account() {
            return Err(AccountError::NotSignedIn);
        }
        if self.methods.email.is_none() {
            return Err(AccountError::NoEmail);
        }
        let mut next = self.clone();
        next.methods.email = Some(email);
        Ok(next)
    }

    /// A wallet account removes its email address.
    pub fn remove_email(&self) -> Result<Self, AccountError> {
        self.need(AccountKind::Wallet)?;
        if self.methods.email.is_none() {
            return Err(AccountError::NoEmail);
        }
        let mut next = self.clone();
        next.methods.email = None;
        Ok(next)
    }

    /// Turns an email account's strict sign-in on or off. The email login
    /// keeps and enforces it, so an account it holds no key for has none.
    pub fn set_strict(&self, on: bool) -> Result<Self, AccountError> {
        self.need(AccountKind::Email)?;
        if !self.methods.managed_key {
            return Err(AccountError::NotManaged);
        }
        let mut next = self.clone();
        next.strict = on;
        Ok(next)
    }

    /// "Manage it myself": an email account takes the email login out of
    /// the account. `log` is the account's verified key log after the
    /// recovery kit's entry that removed the managed key `key`
    /// ([`crate::managed::remove_managed_entry`]); the change is refused
    /// while the log still commits it. The email login then deletes its key
    /// and the email address, so the account keeps its address, its
    /// computers and the kit, and has no email, no managed key and no
    /// strict sign-in. The email code no longer lets a computer in.
    pub fn leave_managed(&self, log: &State, key: &Digest) -> Result<Self, AccountError> {
        self.need(AccountKind::Email)?;
        if !self.methods.managed_key {
            return Err(AccountError::NotManaged);
        }
        self.same_identity(log)?;
        if log.next.iter().any(|c| c.key == *key) {
            return Err(AccountError::StillManaged);
        }
        let mut next = self.clone();
        next.methods.managed_key = false;
        next.methods.email = None;
        next.strict = false;
        Ok(next)
    }

    /// What signing out on this computer needs. `computers` counts the
    /// computers in the account, this one included.
    pub fn sign_out_guard(
        &self,
        computers: usize,
        kit_saved: bool,
    ) -> Result<SignOutGuard, AccountError> {
        if !self.kind.is_account() {
            return Err(AccountError::NotSignedIn);
        }
        if computers > 1 || kit_saved {
            return Ok(SignOutGuard::Proceed);
        }
        Ok(match self.kind {
            AccountKind::Wallet => SignOutGuard::WarnWalletBringsBack,
            AccountKind::Email if self.methods.managed_key && !self.strict => {
                SignOutGuard::WarnEmailBringsBack
            }
            _ => SignOutGuard::SaveKitFirst,
        })
    }

    fn need(&self, kind: AccountKind) -> Result<(), AccountError> {
        match self.kind {
            k if k == kind => Ok(()),
            AccountKind::Local => Err(AccountError::NotSignedIn),
            other => Err(AccountError::WrongKind(other)),
        }
    }

    fn same_identity(&self, log: &State) -> Result<(), AccountError> {
        if log.id == self.id {
            Ok(())
        } else {
            Err(AccountError::OtherIdentity)
        }
    }

    fn bound_wallet(&self, log: &State) -> Result<Address, AccountError> {
        self.same_identity(log)?;
        id_eth::bound_address(log).ok_or(AccountError::NoWallet)
    }
}
