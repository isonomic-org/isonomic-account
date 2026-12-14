// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! How a new computer gets into an account, and who outranks whom.

use crate::{Account, AccountError, AccountKind};
use id_core::log::Role;

/// Who holds a rotation key of the account.
///
/// The recovery kit comes first: it outranks the computers and the email
/// login, and nothing outranks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyHolder {
    /// One of the person's computers, in its own secure chip.
    Computer,
    /// The managed email login, inside a secure enclave. Its key is one of
    /// the account's device keys, no more.
    EmailLogin,
    /// The recovery kit the person saved.
    RecoveryKit,
}

impl KeyHolder {
    /// The role its rotation keys are committed under.
    pub fn role(self) -> Role {
        match self {
            KeyHolder::Computer | KeyHolder::EmailLogin => Role::Device,
            KeyHolder::RecoveryKit => Role::Recovery,
        }
    }

    /// True when this holder can undo what `other` does: only the recovery
    /// kit outranks anyone, and it outranks both the computers and the email
    /// login. A computer and the email login are equals.
    pub fn outranks(self, other: KeyHolder) -> bool {
        self.role() == Role::Recovery && other.role() == Role::Device
    }

    /// True for the one holder that may replace the recovery commitments or
    /// remove the email login's key.
    pub fn can_replace_recovery(self) -> bool {
        self.role() == Role::Recovery
    }
}

/// What a new computer brings to get into an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JoinWay {
    /// The one-time code sent to the account's email address.
    EmailCode,
    /// The recovery kit.
    RecoveryKit,
    /// An approval signed by a computer already in the account.
    Approval,
}

/// What the account asks of a new computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JoinRule {
    /// An email account with strict sign-in off: the email code alone is
    /// enough. The kit and an approval also work.
    EmailCodeAlone,
    /// A wallet account, or an email account with strict sign-in on: the
    /// recovery kit or an approval from a computer already in the account.
    KitOrApproval,
}

impl JoinRule {
    /// The rule for an account of this kind. A local identity has no other
    /// computers to join.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for [`AccountKind::Local`].
    pub fn of(kind: AccountKind, strict: bool) -> Result<Self, AccountError> {
        match kind {
            AccountKind::Local => Err(AccountError::NotSignedIn),
            AccountKind::Email if !strict => Ok(JoinRule::EmailCodeAlone),
            AccountKind::Email | AccountKind::Wallet => Ok(JoinRule::KitOrApproval),
        }
    }

    /// True when `way` gets a new computer in under this rule.
    pub fn admits(self, way: JoinWay) -> bool {
        match way {
            JoinWay::RecoveryKit | JoinWay::Approval => true,
            JoinWay::EmailCode => self == JoinRule::EmailCodeAlone,
        }
    }

    /// The words the sign-in step shows when the email code is not enough,
    /// `None` under the rule where it is.
    pub fn refusal(self) -> Option<&'static str> {
        match self {
            JoinRule::EmailCodeAlone => None,
            JoinRule::KitOrApproval => Some("This account asks for more than the email code"),
        }
    }
}

/// A new computer let in: who signs the entry that adds it, and who is told.
/// [`Account::admit`] gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Admission {
    /// The holder whose rotation key signs the entry that adds the computer.
    pub signer: KeyHolder,
    /// Every computer already in the account shows "A new computer signed
    /// in to your account" once it reads the entry. Always true.
    pub notify_computers: bool,
    /// The email login also sends an email saying a computer signed in.
    pub send_email: bool,
}

impl Account {
    /// What this account asks of a new computer.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity.
    pub fn join_rule(&self) -> Result<JoinRule, AccountError> {
        JoinRule::of(self.kind(), self.strict())
    }

    /// Whether `way` lets a new computer into this account, and if so who
    /// signs it in. The email login acts on the code alone only for an
    /// email account with strict sign-in off; a wallet account never uses
    /// the email code, even when it has an email address.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity. For the email
    /// code where it is not enough: [`AccountError::NeedsKitOrApproval`]
    /// from an email account with strict sign-in on, and
    /// [`AccountError::WrongKind`] from a wallet account.
    pub fn admit(&self, way: JoinWay) -> Result<Admission, AccountError> {
        let rule = self.join_rule()?;
        if !rule.admits(way) {
            return Err(match self.kind() {
                AccountKind::Wallet => AccountError::WrongKind(AccountKind::Wallet),
                _ => AccountError::NeedsKitOrApproval,
            });
        }
        let signer = match way {
            JoinWay::EmailCode => KeyHolder::EmailLogin,
            JoinWay::RecoveryKit => KeyHolder::RecoveryKit,
            JoinWay::Approval => KeyHolder::Computer,
        };
        Ok(Admission {
            signer,
            notify_computers: true,
            send_email: signer == KeyHolder::EmailLogin,
        })
    }
}
