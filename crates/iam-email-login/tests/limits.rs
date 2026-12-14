// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The one-time code and its limits: tries, expiry, resending, codes per
//! hour and per day, and the request's clock.

mod common;

use common::*;
use iam_email_login::mock::MockService;
use iam_email_login::{
    Answer, Call, Code, LoginError, Refusal, Reply, Request, Service, Verified, CLOCK_SKEW_SECS,
    CODES_PER_DAY, CODES_PER_HOUR, CODE_SECS, CODE_TRIES, RESEND_SECS,
};

fn refused(why: Refusal) -> Option<LoginError> {
    Some(LoginError::Refused(why))
}

#[test]
fn a_code_is_six_digits_and_never_printed() {
    for text in ["123456", "123 456", "123-456", " 123456 "] {
        let code = Code::parse(text).expect("code");
        assert_eq!(code.digits(), "123456");
        let shown = format!("{code:?}");
        assert!(!shown.chars().any(|c| c.is_ascii_digit()), "{shown}");
    }
    for text in ["12345", "1234567", "12345a", "abcdef", "", "12 34 5"] {
        assert_eq!(Code::parse(text), Err(LoginError::BadCode), "{text}");
    }
}

#[test]
fn a_code_typed_on_another_computer_uses_up_no_try() {
    let mut mock = MockService::new(T0);
    let store = store();
    let (asked, other) = (key(&store, "asked"), key(&store, "other"));
    let mail = email(ADDRESS);
    let challenge = client(&asked).begin(&mut mock, &mail, T0).expect("begin");
    let code = mock.last_code(&mail).expect("code");
    for _ in 0..=CODE_TRIES {
        let r = client(&other).verify(&mut mock, &challenge, &code, T0);
        assert_eq!(r.err(), refused(Refusal::OtherComputer));
    }
    let c = client(&asked);
    let r = c.verify(&mut mock, &challenge, &wrong(&code), T0);
    assert_eq!(r.err(), refused(Refusal::WrongCode(CODE_TRIES - 1)));
    let found = c.verify(&mut mock, &challenge, &code, T0).expect("verify");
    assert!(matches!(found, Verified::NoAccount));
}

#[test]
fn wrong_codes_use_up_the_tries_and_then_the_code() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let mail = email(ADDRESS);
    let c = client(&d);
    let challenge = c.begin(&mut mock, &mail, T0).expect("begin");
    let code = mock.last_code(&mail).expect("code");
    let bad = wrong(&code);
    for left in [4, 3, 2, 1] {
        let r = c.verify(&mut mock, &challenge, &bad, T0);
        assert_eq!(r.err(), refused(Refusal::WrongCode(left)));
    }
    let r = c.verify(&mut mock, &challenge, &bad, T0);
    assert_eq!(r.err(), refused(Refusal::NoTriesLeft));
    let r = c.verify(&mut mock, &challenge, &code, T0);
    assert_eq!(
        r.err(),
        refused(Refusal::NoChallenge),
        "even the right code"
    );
}

#[test]
fn a_code_is_good_for_ten_minutes() {
    let mut mock = MockService::new(T0);
    let store = store();
    let (d1, d2) = (key(&store, "d1"), key(&store, "d2"));
    let mail = email(ADDRESS);

    let challenge = client(&d1).begin(&mut mock, &mail, T0).expect("begin");
    assert_eq!(challenge.expires_at, T0 + CODE_SECS);
    let code = mock.last_code(&mail).expect("code");
    mock.advance(CODE_SECS - 1);
    let now = mock.now();
    assert!(!challenge.expired(now));
    let r = client(&d1).verify(&mut mock, &challenge, &code, now);
    assert!(r.is_ok());

    let start = mock.now();
    let challenge = client(&d2).begin(&mut mock, &mail, start).expect("begin");
    let code = mock.last_code(&mail).expect("code");
    mock.advance(CODE_SECS);
    let now = mock.now();
    assert!(challenge.expired(now));
    let r = client(&d2).verify(&mut mock, &challenge, &code, now);
    assert_eq!(r.err(), refused(Refusal::NoChallenge));
}

#[test]
fn a_new_code_waits_thirty_seconds_and_replaces_the_old() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let mail = email(ADDRESS);
    let c = client(&d);
    let old = c.begin(&mut mock, &mail, T0).expect("begin");
    let old_code = mock.last_code(&mail).expect("code");
    assert_eq!(old.resend_at, T0 + RESEND_SECS);

    mock.advance(RESEND_SECS - 1);
    let now = mock.now();
    assert!(!old.can_resend(now));
    assert_eq!(old.resend_in(now), 1);
    let r = c.begin(&mut mock, &mail, now);
    assert_eq!(r.err(), refused(Refusal::TooSoon(old.resend_at)));

    mock.advance(1);
    let now = mock.now();
    assert!(old.can_resend(now));
    assert_eq!(old.resend_in(now), 0);
    let new = c.begin(&mut mock, &mail, now).expect("again");
    assert_ne!(new.id, old.id);
    let r = c.verify(&mut mock, &old, &old_code, now);
    assert_eq!(r.err(), refused(Refusal::NoChallenge));
    let new_code = mock.last_code(&mail).expect("code");
    assert!(c.verify(&mut mock, &new, &new_code, now).is_ok());
}

/// Asks for one code from the next of `devices`, `RESEND_SECS` after the
/// last.
fn ask(mock: &mut MockService, devices: &[id_keys::StoredKey], n: usize) -> Option<LoginError> {
    mock.advance(RESEND_SECS);
    let now = mock.now();
    let d = &devices[n % devices.len()];
    client(d).begin(mock, &email(ADDRESS), now).err()
}

#[test]
fn an_address_gets_five_codes_an_hour_and_ten_a_day() {
    let mut mock = MockService::new(T0);
    let store = store();
    // Different computers asking for the same address count together.
    let devices: Vec<_> = (0..3).map(|n| key(&store, &format!("d{n}"))).collect();
    for n in 0..CODES_PER_HOUR {
        assert_eq!(ask(&mut mock, &devices, n), None, "code {n}");
    }
    let r = ask(&mut mock, &devices, CODES_PER_HOUR);
    assert_eq!(r, refused(Refusal::TooManyCodes), "the sixth in an hour");

    mock.advance(3_600);
    for n in CODES_PER_HOUR..CODES_PER_DAY {
        assert_eq!(ask(&mut mock, &devices, n), None, "code {n}");
    }
    mock.advance(3_600);
    let r = ask(&mut mock, &devices, CODES_PER_DAY);
    assert_eq!(r, refused(Refusal::TooManyCodes), "the eleventh in a day");

    mock.advance(86_400 - 2 * 3_600);
    assert_eq!(ask(&mut mock, &devices, 0), None, "a day later");
}

#[test]
fn a_request_with_a_clock_far_off_is_refused() {
    let mut mock = MockService::new(T0);
    let store = store();
    let mail = email(ADDRESS);
    let (d1, d2, d3) = (key(&store, "d1"), key(&store, "d2"), key(&store, "d3"));
    let r = client(&d1).begin(&mut mock, &mail, T0 + CLOCK_SKEW_SECS + 1);
    assert_eq!(r.err(), refused(Refusal::Clock));
    let r = client(&d2).begin(&mut mock, &mail, T0 - CLOCK_SKEW_SECS - 1);
    assert_eq!(r.err(), refused(Refusal::Clock));
    assert!(mock.outbox().is_empty());
    assert!(client(&d1)
        .begin(&mut mock, &mail, T0 + CLOCK_SKEW_SECS)
        .is_ok());
    assert!(client(&d3)
        .begin(&mut mock, &mail, T0 - CLOCK_SKEW_SECS)
        .is_ok());
}

#[test]
fn a_request_that_is_not_one_is_refused() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let call = Call::Begin {
        email: "not an address".into(),
    };
    let request = Request::seal(call, T0, &d).expect("seal");
    let reply = mock.call(&request).expect("reply");
    let answer = Reply::decode(&reply).expect("decode");
    assert_eq!(answer, Answer::Refused(Refusal::BadEmail));

    for garbage in [&b""[..], b"\x00", b"not a request at all"] {
        let reply = mock.call(garbage).expect("reply");
        let answer = Reply::decode(&reply).expect("decode");
        assert_eq!(answer, Answer::Refused(Refusal::BadRequest));
    }
    assert!(mock.outbox().is_empty());
}
