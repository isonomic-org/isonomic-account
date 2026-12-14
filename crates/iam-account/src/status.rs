// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The account and the chain: the head stored on the chain compared with
//! the log a computer holds, and the line the account page shows.

use crate::Reach;
use id_core::log::{Log, DOMAIN};
use id_core::Digest;

/// Whether the Isonomic network is live. Until it is, every account reads
/// "Not on the chain yet", and that is an ordinary state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Network {
    /// No network carries accounts yet.
    #[default]
    NotLive,
    /// Accounts go on the chain at their first online operation.
    Live,
}

/// The head an account stores on the chain: the position of a log entry
/// and its digest, written by the account on its own keys' authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// The position of the anchored entry in the account's key log, the
    /// first entry being 0.
    pub position: u64,
    /// The digest of that entry.
    pub head: Digest,
}

/// How the log this computer holds compares with the anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorStatus {
    /// The account is not on the chain, so nothing is anchored. An ordinary
    /// answer, not an error.
    NotAnchored,
    /// The anchor is the head this computer holds. Nothing to do.
    Anchored,
    /// The held log leads to the anchor and goes on past it: entries made
    /// offline whose statements are not on the chain yet.
    Pending {
        /// The position of the entry the chain holds.
        anchored: u64,
    },
    /// The anchor is further on than the held log. Fetch the newer entries
    /// from another computer and verify them before accepting them.
    Behind {
        /// The position of the entry the chain holds.
        anchored: u64,
    },
    /// The anchor names an entry the held log does not lead to. Shown to
    /// the person; nothing switches on its own.
    Fork {
        /// The anchored position, where the held log has another entry.
        at: u64,
    },
}

/// Compares the held log with the anchor read from the chain, `None` when
/// the account is not deployed. The answer goes to [`ChainStatus::of`] for
/// the line the account page shows.
pub fn anchor_status(held: &Log, anchored: Option<Anchor>) -> AnchorStatus {
    let Some(anchor) = anchored else {
        return AnchorStatus::NotAnchored;
    };
    let entries = held.entries();
    let Some(entry) = usize::try_from(anchor.position)
        .ok()
        .and_then(|i| entries.get(i))
    else {
        return AnchorStatus::Behind {
            anchored: anchor.position,
        };
    };
    if entry.id(DOMAIN) != anchor.head {
        return AnchorStatus::Fork {
            at: anchor.position,
        };
    }
    if anchor.position == held.state().seq {
        AnchorStatus::Anchored
    } else {
        AnchorStatus::Pending {
            anchored: anchor.position,
        }
    }
}

/// How many of the held log's entries, from the first, the anchor confirms.
/// A computer with no head of its own to trust accepts a log only this far;
/// later entries are unconfirmed.
pub fn confirmed_len(held: &Log, anchored: Option<Anchor>) -> usize {
    match (anchor_status(held, anchored), anchored) {
        (AnchorStatus::Anchored | AnchorStatus::Pending { .. }, Some(a)) => {
            usize::try_from(a.position).map_or(0, |p| p + 1)
        }
        _ => 0,
    }
}

/// The account's status in plain words, as the account page shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainStatus {
    /// The account works on its computers and goes on the chain at its
    /// first online operation. Shown in grey, not as a warning.
    NotOnChainYet,
    /// The chain holds the account's keys as this computer does.
    OnChain,
    /// The chain is being read, or newer entries are being fetched.
    Checking,
    /// The chain names a key history this computer's does not lead to.
    ForkFound,
    /// "Only this device" is on, so the chain is not read. The last answer
    /// stays as it was.
    CheckingPaused,
}

impl ChainStatus {
    /// The status for the network's state and the latest anchor answer,
    /// `None` while none has been read.
    pub fn of(network: Network, anchor: Option<AnchorStatus>) -> Self {
        if network == Network::NotLive {
            return ChainStatus::NotOnChainYet;
        }
        Self::read(network, anchor)
    }

    /// As [`ChainStatus::of`], with "Only this device" taken into account.
    /// Before the network is live there is nothing to check, so the line
    /// still reads "Not on the chain yet".
    pub fn with_reach(network: Network, anchor: Option<AnchorStatus>, reach: Reach) -> Self {
        match Self::of(network, anchor) {
            ChainStatus::NotOnChainYet if network == Network::NotLive => ChainStatus::NotOnChainYet,
            _ if !reach.chain() => ChainStatus::CheckingPaused,
            status => status,
        }
    }

    fn read(network: Network, anchor: Option<AnchorStatus>) -> Self {
        debug_assert_eq!(network, Network::Live);
        match anchor {
            None | Some(AnchorStatus::Behind { .. }) => ChainStatus::Checking,
            Some(AnchorStatus::NotAnchored) => ChainStatus::NotOnChainYet,
            Some(AnchorStatus::Anchored | AnchorStatus::Pending { .. }) => ChainStatus::OnChain,
            Some(AnchorStatus::Fork { .. }) => ChainStatus::ForkFound,
        }
    }

    /// The words shown.
    pub fn label(self) -> &'static str {
        match self {
            ChainStatus::NotOnChainYet => "Not on the chain yet",
            ChainStatus::OnChain => "On the chain",
            ChainStatus::Checking => "Checking",
            ChainStatus::ForkFound => "Fork found",
            ChainStatus::CheckingPaused => "Checking paused",
        }
    }

    /// True only for a fork, the one state that needs a banner.
    pub fn is_alarming(self) -> bool {
        self == ChainStatus::ForkFound
    }
}
