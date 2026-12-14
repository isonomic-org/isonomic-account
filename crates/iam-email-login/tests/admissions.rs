// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Steps in the wrong order, computers let in per day, and the managed
//! key that signs once.

mod common;

use common::*;
use iam_account::managed::managed;
use iam_email_login::mock::MockService;
use iam_email_login::{
    Held, LoginError, Refusal, Verified, ADMISSIONS_PER_DAY, CODE_SECS, RESEND_SECS,
};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::Signer;

fn refused(why: Refusal) -> Option<LoginError> {
    Some(LoginError::Refused(why))
}

#[test]
fn three_computers_a_day_get_in_on_the_code_alone() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    for n in 0..ADMISSIONS_PER_DAY {
        mock.advance(900);
        let c = computer(&first.store, &format!("computer-{n}"));
        join(&mut mock, &c, &first.email, None).expect("joins on the code");
    }

    mock.advance(900);
    let now = mock.now();
    let fourth = computer(&first.store, "fourth");
    let (challenge, found) = sign_in(&mut mock, &fourth.device, &first.email);
    let held = account(found);
    let c4 = client(&fourth.device);
    let rotation = fp(&fourth.rotation);
    let r = c4.join(&mut mock, &challenge, &held, rotation, None, now);
    assert_eq!(r.err(), refused(Refusal::TooManyComputers));
    let ok = client(&first.device)
        .approve(&held.log, fourth.device.public_key(), now)
        .expect("approve");
    c4.join(&mut mock, &challenge, &held, rotation, Some(ok), now)
        .expect("joins with an approval");

    mock.advance(86_400);
    let fifth = computer(&first.store, "fifth");
    join(&mut mock, &fifth, &first.email, None).expect("a day later");
}

#[test]
fn each_managed_key_signs_once() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    assert_eq!(mock.managed_keys(), 1);
    let mut seen = vec![first.managed];
    for n in 0..ADMISSIONS_PER_DAY {
        mock.advance(900);
        let c = computer(&first.store, &format!("computer-{n}"));
        let joined = join(&mut mock, &c, &first.email, None).expect("join");
        assert_eq!(mock.managed_keys(), 1, "the used key is gone");
        assert!(!seen.contains(&joined.managed), "a new key each time");
        seen.push(joined.managed);
    }
}

#[test]
fn a_managed_key_asked_for_twice_is_made_once() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let local = other_identity(&store, "local");
    let mail = email(ADDRESS);
    let c = client(&d);
    let challenge = c.begin(&mut mock, &mail, T0).expect("begin");
    let code = mock.last_code(&mail).expect("code");
    c.verify(&mut mock, &challenge, &code, T0).expect("verify");
    let one = c
        .new_account(&mut mock, &challenge, &local, T0)
        .expect("one");
    let two = c
        .new_account(&mut mock, &challenge, &local, T0)
        .expect("two");
    assert_ne!(one, two);
    assert_eq!(mock.managed_keys(), 1);
}

/// A first sign-in left after the managed key was made.
fn abandoned(mock: &mut MockService) -> id_keys::StoredKey {
    let store = store();
    let d = key(&store, "d");
    let local = other_identity(&store, "local");
    let mail = email(ADDRESS);
    let c = client(&d);
    let challenge = c.begin(mock, &mail, T0).expect("begin");
    let code = mock.last_code(&mail).expect("code");
    c.verify(mock, &challenge, &code, T0).expect("verify");
    c.new_account(mock, &challenge, &local, T0).expect("new");
    assert_eq!(mock.managed_keys(), 1);
    d
}

#[test]
fn the_managed_key_of_a_first_sign_in_that_ran_out_is_destroyed() {
    let mut mock = MockService::new(T0);
    abandoned(&mut mock);
    mock.advance(CODE_SECS);
    let store = store();
    let other = key(&store, "other");
    let now = mock.now();
    client(&other)
        .begin(&mut mock, &email("bea@example.com"), now)
        .expect("begin");
    assert_eq!(mock.managed_keys(), 0);
}

#[test]
fn the_managed_key_of_a_first_sign_in_asked_again_is_destroyed() {
    let mut mock = MockService::new(T0);
    let d = abandoned(&mut mock);
    mock.advance(RESEND_SECS);
    let now = mock.now();
    client(&d)
        .begin(&mut mock, &email(ADDRESS), now)
        .expect("begin");
    assert_eq!(mock.managed_keys(), 0);
}

#[test]
fn steps_out_of_order_are_refused() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    mock.advance(60);
    let now = mock.now();

    // Asking for a managed key before the code is checked.
    let new = computer(&first.store, "new");
    let local = other_identity(&first.store, "local");
    let c = client(&new.device);
    let challenge = c.begin(&mut mock, &first.email, now).expect("begin");
    let r = c.new_account(&mut mock, &challenge, &local, now);
    assert_eq!(r.err(), refused(Refusal::NotVerified));

    // A new account for an address that has one.
    let code = mock.last_code(&first.email).expect("code");
    let held = account(c.verify(&mut mock, &challenge, &code, now).expect("verify"));
    let r = c.new_account(&mut mock, &challenge, &local, now);
    assert_eq!(r.err(), refused(Refusal::HasAccount));

    // A computer already in the account.
    let c1 = client(&first.device);
    let mut retry = |held: &Held| {
        mock.advance(RESEND_SECS);
        let now = mock.now();
        let challenge = c1.begin(&mut mock, &first.email, now).expect("begin");
        let code = mock.last_code(&first.email).expect("code");
        c1.verify(&mut mock, &challenge, &code, now)
            .expect("verify");
        let r3 = key(&first.store, "r-again");
        let r = c1.join(&mut mock, &challenge, held, fp(&r3), None, now);
        r.err()
    };
    assert_eq!(retry(&held), refused(Refusal::AlreadyIn));

    // A join uses the code up.
    let rotation = fp(&new.rotation);
    c.join(&mut mock, &challenge, &held, rotation, None, now)
        .expect("join");
    let r = c.join(&mut mock, &challenge, &held, rotation, None, now);
    assert_eq!(r.err(), refused(Refusal::NoChallenge));
}

#[test]
fn a_log_without_the_managed_key_is_not_sent() {
    let mut mock = MockService::new(T0);
    let store = store();
    let (d, r1) = (key(&store, "d"), key(&store, "r1"));
    let add = Op::add(d.public_key());
    let mut log = Log::create(Kind::Person, None, vec![add], vec![dev(&r1)], T0, &d).expect("log");
    let mail = email(ADDRESS);
    let c = client(&d);
    let challenge = c.begin(&mut mock, &mail, T0).expect("begin");
    let code = mock.last_code(&mail).expect("code");
    c.verify(&mut mock, &challenge, &code, T0).expect("verify");
    let m = c
        .new_account(&mut mock, &challenge, log.id(), T0)
        .expect("new");
    let r = c.register(&mut mock, &challenge, &log, m, T0);
    assert_eq!(r, Err(LoginError::NotManaged));

    // A log that commits some other key is stopped the same way.
    let (r2, stray) = (key(&store, "r2"), key(&store, "stray"));
    let next = vec![dev(&r2), managed(fp(&stray))];
    log.append(Vec::new(), next, T0, &r1, &[]).expect("append");
    let r = c.register(&mut mock, &challenge, &log, m, T0);
    assert_eq!(r, Err(LoginError::NotManaged));
    assert_eq!(mock.account_of(&mail), None);
}

#[test]
fn joining_an_address_with_no_account_is_refused() {
    let mut mock = MockService::new(T0);
    let store = store();
    let new = computer(&store, "new");
    let mail = email(ADDRESS);
    let (challenge, found) = sign_in(&mut mock, &new.device, &mail);
    assert!(matches!(found, Verified::NoAccount));
    // Whatever account the computer thinks it joins, there is none.
    let other = computer(&store, "other");
    let rec = Commitment::recovery(&other.rotation.public_key());
    let add = Op::add(other.device.public_key());
    let log =
        Log::create(Kind::Person, None, vec![add], vec![rec], T0, &other.device).expect("log");
    let held = Held {
        log,
        managed: fp(&other.rotation),
        strict: false,
        admissions: Vec::new(),
    };
    let rotation = fp(&new.rotation);
    let r = client(&new.device).join(&mut mock, &challenge, &held, rotation, None, T0);
    assert_eq!(r.err(), refused(Refusal::NoAccount));
}

/// A second computer read the account, then the first moved the log on
/// before the second joined: nothing is signed, and checking the same code
/// again reads the newer log, on which the join goes through.
#[test]
fn a_join_on_a_log_that_moved_on_is_asked_again() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    mock.advance(60);
    let second = computer(&first.store, "second");
    let (challenge, found) = sign_in(&mut mock, &second.device, &first.email);
    let held = account(found);
    let now = mock.now();
    let mut after = first.log.clone();
    let r3 = key(&first.store, "r1-third");
    let next = vec![dev(&r3), managed(first.managed), first.recovery()];
    after
        .append(Vec::new(), next, now, &first.rotation, &[])
        .expect("append");
    let c1 = client(&first.device);
    assert_eq!(c1.update(&mut mock, &first.log, &after, now), Ok(true));

    let rotation = fp(&second.rotation);
    let c2 = client(&second.device);
    let mail = mock.outbox().len();
    let r = c2.join(&mut mock, &challenge, &held, rotation, None, now);
    assert_eq!(r.err(), refused(Refusal::NotAContinuation));
    assert_eq!(mock.outbox().len(), mail, "nobody is told of a computer");
    assert_eq!(mock.log_of(after.id()).map(<[_]>::len), Some(3));

    let code = mock.last_code(&first.email).expect("code");
    let held = account(
        c2.verify(&mut mock, &challenge, &code, now)
            .expect("verify"),
    );
    assert_eq!(held.log.entries(), after.entries());
    let joined = c2
        .join(&mut mock, &challenge, &held, rotation, None, now)
        .expect("join");
    assert!(joined
        .log
        .state()
        .keys
        .contains_key(&second.device.public_key()));
}
