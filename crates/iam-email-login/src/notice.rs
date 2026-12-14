// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The notice every computer of an account shows when a new one signs in.

use crate::AdmissionRecord;
use iam_account::{new_computers, Device, NEW_COMPUTER_NOTICE};

/// How a new computer got into the account, as far as this computer can
/// tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Way {
    /// The email login let it in on the email code. This is the email
    /// login's word: the key log shows the computer and not who let it in.
    EmailCode,
    /// The recovery kit or another computer of the account let it in.
    KitOrComputer,
}

/// One new computer to tell the person about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewComputer {
    /// The computer, from the verified key log.
    pub device: Device,
    /// How it got in.
    pub way: Way,
}

impl NewComputer {
    /// The words to show.
    pub fn text(&self) -> &'static str {
        NEW_COMPUTER_NOTICE
    }
}

/// The notices to show: the computers in `now` that were not in `seen`,
/// oldest first, without this computer's own key `own`.
///
/// `seen` is the list this computer last showed, `now` is the list read
/// from the key log just fetched and verified, and `admissions` is what
/// the email login said about the computers it let in. A computer is only
/// ever listed because the verified log holds it; an admission the log
/// does not show adds no notice.
pub fn notices(
    seen: &[Device],
    now: &[Device],
    admissions: &[AdmissionRecord],
    own: &id_core::PublicKey,
) -> Vec<NewComputer> {
    new_computers(seen, now)
        .into_iter()
        .filter(|device| device.key != *own)
        .map(|device| {
            let by_code = admissions
                .iter()
                .any(|a| a.device == device.key && a.seq == device.added_in);
            NewComputer {
                device,
                way: if by_code {
                    Way::EmailCode
                } else {
                    Way::KitOrComputer
                },
            }
        })
        .collect()
}
