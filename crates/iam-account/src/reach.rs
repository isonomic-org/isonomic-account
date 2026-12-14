// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! "Only this device": what the account may reach while it is on.

use crate::AccountError;

/// Whether "Only this device" is on for this computer. While it is, the
/// account reads nothing from the chain and does not contact the email
/// login; everything already on the computer keeps working.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Reach {
    /// The switch. Off by default.
    pub only_this_device: bool,
}

/// An account step that may need the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    /// A background read of the account's head on the chain, and the fetch
    /// of newer entries that follows it when this computer is behind.
    ChainCheck,
    /// Signing in with email or connecting a wallet, on a first computer
    /// or on a new one joining the account with the email code or the
    /// recovery kit.
    SignIn,
    /// Signing this computer out of the account. The entry is written on
    /// this computer and needs no network ([`crate::sign_out_entry`]), yet
    /// the step waits while "Only this device" is on: signing out also tells
    /// the email login and the account's other computers, and nothing is
    /// sent until the person turns the switch off.
    SignOut,
    /// Linking or unlinking a wallet.
    LinkWallet,
    /// Adding, changing or removing the email address.
    ChangeEmail,
    /// Turning strict sign-in on or off.
    SetStrict,
    /// Approving a new computer from this one. The approval is signed on
    /// this computer, yet it is of use only once it is sent: to the new
    /// computer, and through the entry that adds it to the account's other
    /// computers and the chain. So it waits like signing out does.
    Approve,
    /// Closing the account.
    Close,
}

/// What to do with a step under the current [`Reach`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Gate {
    /// Go ahead.
    Go,
    /// Skip it quietly; the account shows "Checking paused".
    Paused,
    /// Ask the person to turn "Only this device" off first. Nothing is sent
    /// until they do.
    TurnOffFirst,
}

impl Step {
    /// Every step, so that none is left without a gate.
    pub const ALL: [Step; 8] = [
        Step::ChainCheck,
        Step::SignIn,
        Step::SignOut,
        Step::LinkWallet,
        Step::ChangeEmail,
        Step::SetStrict,
        Step::Approve,
        Step::Close,
    ];

    /// True for the one step nobody asks for: it pauses quietly. Every
    /// other step is a person's, and waits for the switch to be off.
    pub fn is_background(self) -> bool {
        self == Step::ChainCheck
    }
}

impl Reach {
    /// True when the account may read the chain.
    pub fn chain(self) -> bool {
        !self.only_this_device
    }

    /// True when the account may contact the email login.
    pub fn email_login(self) -> bool {
        !self.only_this_device
    }

    /// What to do with `step`. Background chain checks pause; every step a
    /// person asks for waits until the switch is off, signing out included.
    pub fn gate(self, step: Step) -> Gate {
        match (self.only_this_device, step.is_background()) {
            (false, _) => Gate::Go,
            (true, true) => Gate::Paused,
            (true, false) => Gate::TurnOffFirst,
        }
    }

    /// [`Reach::gate`] as a result, for a step a person asked for.
    ///
    /// # Errors
    ///
    /// [`AccountError::OnlyThisDevice`] while the switch is on, whatever
    /// the step.
    pub fn allow(self, step: Step) -> Result<(), AccountError> {
        match self.gate(step) {
            Gate::Go => Ok(()),
            Gate::Paused | Gate::TurnOffFirst => Err(AccountError::OnlyThisDevice),
        }
    }
}
