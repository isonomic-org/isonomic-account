// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The email login's steps against the mock: the first sign-in, a second
//! computer, the notice, signing out, the recovery kit, strict sign-in and
//! "Only this device".

mod common;

use common::*;
use iam_account::managed::{has_managed, remove_managed_entry};
use iam_account::{devices, sign_out_entry, Account, AccountKind, Reach};
use iam_email_login::mock::{MailKind, MockService};
use iam_email_login::{
    notices, AdmissionRecord, Answer, Approval, Call, Client, LoginError, Refusal, Reply, Request,
    Service, Verified, Way, APPROVAL_SECS,
};
use id_core::log::Role;
use id_core::Signer;

#[test]
fn a_first_sign_in_keeps_the_local_identity() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    assert_eq!(first.log.id(), &first.local, "the identity did not change");
    assert_eq!(mock.account_of(&first.email), Some(&first.local));
    assert_eq!(mock.log_of(&first.local), Some(first.log.entries()));
    assert!(has_managed(first.log.state(), &first.managed));
    assert_eq!(first.log.state().keys.len(), 1, "no key added or removed");
    assert_eq!(mock.managed_keys(), 1);

    let account = Account::local(first.local.clone())
        .sign_in_with_email(first.email.clone())
        .expect("email account");
    assert_eq!(account.kind(), AccountKind::Email);
    assert_eq!(account.id(), &first.local);
}

#[test]
fn a_second_computer_joins_on_the_code_alone() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    mock.advance(60);
    let second = computer(&first.store, "second");
    let (challenge, found) = sign_in(&mut mock, &second.device, &first.email);
    let held = account(found);
    assert_eq!(held.log.entries(), first.log.entries());
    assert_eq!(held.managed, first.managed);
    assert!(!held.strict);
    assert!(held.admissions.is_empty());

    let now = mock.now();
    let rotation = fp(&second.rotation);
    let joined = client(&second.device)
        .join(&mut mock, &challenge, &held, rotation, None, now)
        .expect("join");
    let state = joined.log.state();
    assert_eq!(state.keys.len(), 2);
    assert!(state.keys.contains_key(&first.device.public_key()));
    assert!(state.keys.contains_key(&second.device.public_key()));
    assert!(state.next.contains(&dev(&second.rotation)));
    assert!(state.next.contains(&dev(&first.rotation)));
    assert!(has_managed(state, &joined.managed));
    assert_ne!(joined.managed, first.managed);
    assert!(!state.next.iter().any(|c| c.key == first.managed));
    let recovery: Vec<_> = state
        .next
        .iter()
        .filter(|c| c.role == Role::Recovery)
        .collect();
    assert_eq!(recovery, vec![&first.recovery()], "recovery unchanged");
    assert_eq!(mock.log_of(&first.local), Some(joined.log.entries()));

    let mail = mock.outbox().last().expect("mail");
    assert_eq!(mail.kind, MailKind::NewComputer);
    assert_eq!(mail.to, first.email.as_str());
}

#[test]
fn the_other_computers_are_told_of_the_new_one() {
    let (mut mock, first, second, joined) = two_computers();
    let now = mock.now();
    let held = client(&first.device)
        .fetch(&mut mock, &first.log, now)
        .expect("fetch");
    let own = first.device.public_key();
    let shown = notices(
        &devices(&first.log),
        &devices(&held.log),
        &held.admissions,
        &own,
    );
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].device.key, second.device.public_key());
    assert_eq!(shown[0].way, Way::EmailCode);
    assert_eq!(shown[0].text(), "A new computer signed in to your account");

    // Read once, it is not shown again.
    let now_seen = devices(&held.log);
    assert!(notices(&now_seen, &now_seen, &held.admissions, &own).is_empty());

    // The new computer is told of the first one, not of itself.
    let theirs = second.device.public_key();
    let shown = notices(&[], &devices(&joined.log), &held.admissions, &theirs);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].device.key, own);
    assert_eq!(shown[0].way, Way::KitOrComputer);
}

#[test]
fn an_admission_the_log_does_not_show_adds_no_notice() {
    let (mut mock, first, _, _) = two_computers();
    let now = mock.now();
    let held = client(&first.device)
        .fetch(&mut mock, &first.log, now)
        .expect("fetch");
    let ghost = key(&first.store, "ghost");
    let mut admissions = held.admissions.clone();
    admissions.push(AdmissionRecord {
        device: ghost.public_key(),
        seq: 9,
        at: now,
    });
    let own = first.device.public_key();
    let shown = notices(&devices(&first.log), &devices(&held.log), &admissions, &own);
    assert_eq!(shown.len(), 1);
    assert_ne!(shown[0].device.key, ghost.public_key());
}

#[test]
fn a_computer_signs_out_and_the_email_login_keeps_up() {
    let (mut mock, first, second, joined) = two_computers();
    let now = mock.now();
    let mut after = joined.log.clone();
    let mut next = joined.log.state().next.clone();
    next.retain(|c| *c != dev(&second.rotation));
    let own = second.device.public_key();
    sign_out_entry(&mut after, &own, next, now, &second.rotation, &[]).expect("out");
    let leaving = client(&second.device);
    assert_eq!(
        leaving.update(&mut mock, &joined.log, &after, now),
        Ok(true)
    );

    let held = client(&first.device)
        .fetch(&mut mock, &first.log, now)
        .expect("fetch");
    assert_eq!(devices(&held.log).len(), 1);
    assert!(held.admissions.is_empty(), "no admission record left");
    assert_eq!(held.log.entries(), after.entries());

    let refused = leaving.fetch(&mut mock, &after, now).err();
    assert_eq!(refused, Some(LoginError::Refused(Refusal::NotAComputer)));
}

#[test]
fn the_recovery_kit_takes_the_managed_key_out() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let now = mock.now();
    let kit2 = key(&first.store, "kit-2");
    let mut after = first.log.clone();
    let next = vec![
        dev(&first.rotation),
        id_core::log::Commitment::recovery(&kit2.public_key()),
    ];
    remove_managed_entry(&mut after, first.managed, next, now, &first.kit, &[]).expect("out");
    let c = client(&first.device);
    assert_eq!(c.update(&mut mock, &first.log, &after, now), Ok(false));
    assert_eq!(mock.account_of(&first.email), None);
    assert_eq!(mock.managed_keys(), 0);

    let other = computer(&first.store, "other");
    let (_, found) = sign_in(&mut mock, &other.device, &first.email);
    assert!(matches!(found, Verified::NoAccount));
    let refused = c.fetch(&mut mock, &after, now).err();
    assert_eq!(refused, Some(LoginError::Refused(Refusal::NoAccount)));
}

#[test]
fn strict_sign_in_needs_an_approval_from_a_computer_in_the_account() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let now = mock.now();
    let c1 = client(&first.device);
    assert_eq!(c1.set_strict(&mut mock, &first.log, true, now), Ok(true));

    mock.advance(60);
    let now = mock.now();
    let third = computer(&first.store, "third");
    let (challenge, found) = sign_in(&mut mock, &third.device, &first.email);
    let held = account(found);
    assert!(held.strict);
    let c3 = client(&third.device);
    let rotation = fp(&third.rotation);
    let mut try_join = |approval| {
        c3.join(&mut mock, &challenge, &held, rotation, approval, now)
            .map(|joined| joined.log)
    };
    let refused = try_join(None).err();
    assert_eq!(refused, Some(LoginError::Refused(Refusal::NeedsApproval)));

    let theirs = third.device.public_key();
    let other = computer(&first.store, "other");
    let stranger = key(&first.store, "stranger");
    let for_another = c1
        .approve(&first.log, other.device.public_key(), now)
        .expect("approve");
    let by_stranger = Approval {
        account: first.local.clone(),
        device: theirs.clone(),
        at: now,
    }
    .seal(&stranger)
    .expect("seal");
    let too_old = c1
        .approve(&first.log, theirs.clone(), now - APPROVAL_SECS - 1)
        .expect("approve");
    let another_account = Approval {
        account: other_identity(&first.store, "elsewhere"),
        device: theirs.clone(),
        at: now,
    }
    .seal(&first.device)
    .expect("seal");
    for bad in [for_another, by_stranger, too_old, another_account] {
        let refused = try_join(Some(bad)).err();
        assert_eq!(refused, Some(LoginError::Refused(Refusal::BadApproval)));
    }

    let ok = c1
        .approve(&first.log, theirs.clone(), now)
        .expect("approve");
    let log = try_join(Some(ok)).expect("joins with the approval");
    assert!(log.state().keys.contains_key(&theirs));
}

#[test]
fn only_a_computer_in_the_account_turns_strict_sign_in_on_or_off() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let now = mock.now();
    let outsider = computer(&first.store, "outsider");
    let c = client(&outsider.device);
    let refused = c.set_strict(&mut mock, &first.log, false, now);
    assert_eq!(refused, Err(LoginError::NotThisAccount));
    let refused = c.approve(&first.log, outsider.device.public_key(), now);
    assert_eq!(refused.err(), Some(LoginError::NotThisAccount));

    // Sent anyway, the email login says no too.
    let call = Call::SetStrict {
        id: first.local.clone(),
        on: false,
    };
    let request = Request::seal(call, now, &outsider.device).expect("seal");
    let reply = mock.call(&request).expect("reply");
    let answer = Reply::decode(&reply).expect("decode");
    assert_eq!(answer, Answer::Refused(Refusal::NotAComputer));
}

#[test]
fn only_this_device_stops_every_call_before_it_is_sent() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let c = Client::new(
        &d,
        Reach {
            only_this_device: true,
        },
    );
    let refused = c.begin(&mut mock, &email(ADDRESS), T0);
    assert_eq!(refused, Err(LoginError::OnlyThisDevice));
    assert!(mock.outbox().is_empty());
}

#[test]
fn an_email_login_out_of_reach_is_said_so() {
    let mut mock = MockService::new(T0);
    mock.set_offline(true);
    let store = store();
    let d = key(&store, "d");
    let refused = client(&d).begin(&mut mock, &email(ADDRESS), T0);
    assert_eq!(refused, Err(LoginError::Unreachable));
    assert!(mock.outbox().is_empty());
    mock.set_offline(false);
    assert!(client(&d).begin(&mut mock, &email(ADDRESS), T0).is_ok());
}
