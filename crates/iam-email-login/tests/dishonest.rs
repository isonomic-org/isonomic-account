// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An email login that changes its answers: the computer checks every key
//! log and entry it is handed and refuses what does not add up.

mod common;

use common::*;
use iam_account::managed::{admission_next, commit_managed_entry, managed, Handover};
use iam_email_login::mock::MockService;
use iam_email_login::{
    AccountCopy, Answer, Call, Found, Held, LoginError, Reply, Request, Service, Unreachable,
};
use id_core::log::{Commitment, Entry, Kind, Log, LogError, Op};
use id_core::{to_cbor, Digest, Signed, Signer};
use id_keys::StoredKey;

/// Passes each request on to the mock and changes its answer on the way
/// back.
struct Dishonest<'a, F: FnMut(&Call, Answer) -> Answer> {
    inner: &'a mut MockService,
    change: F,
}

impl<F: FnMut(&Call, Answer) -> Answer> Service for Dishonest<'_, F> {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        let (asked, _) = Request::open(request).map_err(|_| Unreachable)?;
        let reply = self.inner.call(request)?;
        let answer = Reply::decode(&reply).map_err(|_| Unreachable)?;
        Reply::encode((self.change)(&asked.call, answer)).map_err(|_| Unreachable)
    }
}

/// A second computer joins, and the answer to its join is changed.
fn join_changed(change: impl Fn(Answer, &Computer, &First) -> Answer) -> LoginError {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    mock.advance(60);
    let second = computer(&first.store, "second");
    let (challenge, found) = sign_in(&mut mock, &second.device, &first.email);
    let held = account(found);
    let now = mock.now();
    let mut service = Dishonest {
        inner: &mut mock,
        change: |_: &Call, answer| change(answer, &second, &first),
    };
    let rotation = fp(&second.rotation);
    client(&second.device)
        .join(&mut service, &challenge, &held, rotation, None, now)
        .expect_err("refused")
}

#[test]
fn a_changed_next_managed_key_is_refused() {
    let other = |_: &Computer, _: &First| Digest::of("test", b"another key");
    let own_rotation = |c: &Computer, _: &First| fp(&c.rotation);
    let same_again = |_: &Computer, f: &First| f.managed;
    for swap in [
        &other as &dyn Fn(&Computer, &First) -> Digest,
        &own_rotation,
        &same_again,
    ] {
        let refused = join_changed(|answer, c, f| match answer {
            Answer::Admitted { entry, .. } => Answer::Admitted {
                entry,
                managed: swap(c, f),
            },
            other => other,
        });
        assert_eq!(refused, LoginError::BadAdmission);
    }
}

/// An account whose managed key this test holds, so it can sign entries
/// the email login should not.
struct Forged {
    device: StoredKey,
    rotation: StoredKey,
    kit: StoredKey,
    log: Log,
    managed: StoredKey,
    next: StoredKey,
    other: StoredKey,
}

fn forged() -> Forged {
    let store = store();
    let (device, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = Op::add(device.public_key());
    let mut log = Log::create(
        Kind::Person,
        None,
        vec![add],
        vec![dev(&r1), rec],
        T0,
        &device,
    )
    .expect("log");
    let (rotation, m1) = (key(&store, "r1-next"), key(&store, "m1"));
    let next = vec![dev(&rotation), managed(fp(&m1)), rec];
    commit_managed_entry(&mut log, fp(&m1), next, T0, &r1, &[]).expect("commit");
    Forged {
        device,
        rotation,
        kit,
        log,
        managed: m1,
        next: key(&store, "m2"),
        other: key(&store, "other"),
    }
}

impl Forged {
    fn copy(&self) -> AccountCopy {
        AccountCopy {
            log: self.log.entries().to_vec(),
            managed: fp(&self.managed),
            strict: false,
            admissions: Vec::new(),
        }
    }

    /// The commitments an honest admission of `c` would make.
    fn honest_next(&self, c: &Computer) -> Vec<Commitment> {
        let keys = Handover {
            now: fp(&self.managed),
            then: fp(&self.next),
        };
        admission_next(self.log.state(), keys, fp(&c.rotation))
    }
}

/// A log entry made by hand, after `log`.
fn entry(log: &Log, ops: Vec<Op>, next: Vec<Commitment>, signer: &dyn Signer) -> Signed {
    let state = log.state();
    let body = Entry {
        version: id_core::log::VERSION,
        seq: state.seq + 1,
        prev: Some(state.head),
        genesis: None,
        ops,
        next,
        at: state.at,
    };
    let payload = to_cbor(&body).expect("encode");
    Signed::seal(id_core::log::DOMAIN, payload, signer).expect("seal")
}

/// A new computer signs in to the forged account; the entry that lets it
/// in is `make`'s.
fn join_forged(make: impl Fn(&Forged, &Computer) -> Signed) -> Result<Log, LoginError> {
    let mut mock = MockService::new(T0);
    let store = store();
    let c = computer(&store, "new");
    let f = forged();
    let made = make(&f, &c);
    let (copy, then) = (f.copy(), fp(&f.next));
    let mut service = Dishonest {
        inner: &mut mock,
        change: |call: &Call, answer| match call {
            Call::Verify { .. } => Answer::Verified(Found::Account(copy.clone())),
            Call::Join { .. } => Answer::Admitted {
                entry: made.clone(),
                managed: then,
            },
            _ => answer,
        },
    };
    let mail = email(ADDRESS);
    let cl = client(&c.device);
    let challenge = cl.begin(&mut service, &mail, T0).expect("begin");
    let code = service.inner.last_code(&mail).expect("code");
    let held = match cl.verify(&mut service, &challenge, &code, T0)? {
        iam_email_login::Verified::Account(held) => *held,
        iam_email_login::Verified::NoAccount => panic!("expected an account"),
    };
    let rotation = fp(&c.rotation);
    let joined = cl.join(&mut service, &challenge, &held, rotation, None, T0)?;
    Ok(joined.log)
}

#[test]
fn an_honest_entry_from_the_forged_account_is_taken() {
    // The check on the cases below: built the same way, the right entry
    // is accepted.
    let log = join_forged(|f, c| {
        let add = vec![Op::add(c.device.public_key())];
        entry(&f.log, add, f.honest_next(c), &f.managed)
    })
    .expect("join");
    assert_eq!(log.state().keys.len(), 2);
}

#[test]
fn an_entry_that_does_more_than_let_this_computer_in_is_refused() {
    type Make = fn(&Forged, &Computer) -> Signed;
    let cases: [(&str, Make); 9] = [
        ("drops the recovery commitment", |f, c| {
            let mut next = f.honest_next(c);
            next.retain(|x| *x != Commitment::recovery(&f.kit.public_key()));
            entry(
                &f.log,
                vec![Op::add(c.device.public_key())],
                next,
                &f.managed,
            )
        }),
        ("adds a recovery commitment", |f, c| {
            let mut next = f.honest_next(c);
            next.push(Commitment::recovery(&f.other.public_key()));
            entry(
                &f.log,
                vec![Op::add(c.device.public_key())],
                next,
                &f.managed,
            )
        }),
        ("drops the other computer's commitment", |f, c| {
            let mut next = f.honest_next(c);
            next.retain(|x| *x != dev(&f.rotation));
            entry(
                &f.log,
                vec![Op::add(c.device.public_key())],
                next,
                &f.managed,
            )
        }),
        ("adds a device commitment", |f, c| {
            let mut next = f.honest_next(c);
            next.push(dev(&f.other));
            entry(
                &f.log,
                vec![Op::add(c.device.public_key())],
                next,
                &f.managed,
            )
        }),
        ("leaves out this computer's rotation key", |f, c| {
            let mut next = f.honest_next(c);
            next.retain(|x| *x != dev(&c.rotation));
            entry(
                &f.log,
                vec![Op::add(c.device.public_key())],
                next,
                &f.managed,
            )
        }),
        ("adds another device key instead", |f, c| {
            let add = vec![Op::add(f.other.public_key())];
            entry(&f.log, add, f.honest_next(c), &f.managed)
        }),
        ("adds another device key as well", |f, c| {
            let add = vec![
                Op::add(c.device.public_key()),
                Op::add(f.other.public_key()),
            ];
            entry(&f.log, add, f.honest_next(c), &f.managed)
        }),
        ("removes the first computer", |f, c| {
            let ops = vec![
                Op::add(c.device.public_key()),
                Op::RemoveKey(f.device.public_key()),
            ];
            entry(&f.log, ops, f.honest_next(c), &f.managed)
        }),
        ("is signed by a computer's rotation key", |f, c| {
            // The log would take it: that key is committed.
            let mut next = f.honest_next(c);
            next.retain(|x| *x != dev(&f.rotation));
            next.push(managed(fp(&f.managed)));
            let add = vec![Op::add(c.device.public_key())];
            entry(&f.log, add, next, &f.rotation)
        }),
    ];
    for (what, make) in cases {
        assert_eq!(
            join_forged(make).err(),
            Some(LoginError::BadAdmission),
            "{what}"
        );
    }
}

#[test]
fn an_entry_that_does_not_follow_the_log_is_refused() {
    // Made after the first entry, it names the wrong entry before it.
    let refused = join_forged(|f, c| {
        let first_only = Log::open(f.log.entries()[..1].to_vec(), &[]).expect("first entry");
        let add = vec![Op::add(c.device.public_key())];
        entry(&first_only, add, f.honest_next(c), &f.managed)
    });
    assert!(matches!(refused, Err(LoginError::Log(_))), "{refused:?}");
}

/// A third computer checks its code, and the account copy is changed.
fn verify_changed(change: impl Fn(AccountCopy, &First) -> AccountCopy) -> Result<Held, LoginError> {
    let (mut mock, first, _, _) = two_computers();
    mock.advance(60);
    let third = computer(&first.store, "third");
    let now = mock.now();
    let c = client(&third.device);
    let challenge = c.begin(&mut mock, &first.email, now).expect("begin");
    let code = mock.last_code(&first.email).expect("code");
    let mut service = Dishonest {
        inner: &mut mock,
        change: |_: &Call, answer| match answer {
            Answer::Verified(Found::Account(copy)) => {
                Answer::Verified(Found::Account(change(copy, &first)))
            }
            other => other,
        },
    };
    match c.verify(&mut service, &challenge, &code, now)? {
        iam_email_login::Verified::Account(held) => Ok(*held),
        iam_email_login::Verified::NoAccount => panic!("expected an account"),
    }
}

#[test]
fn an_account_copy_that_does_not_verify_is_refused() {
    let swapped = verify_changed(|mut copy, _| {
        copy.managed = Digest::of("test", b"another key");
        copy
    });
    assert_eq!(swapped.err(), Some(LoginError::NotManaged));
    let gap = verify_changed(|mut copy, _| {
        copy.log.remove(1);
        copy
    });
    assert!(matches!(gap, Err(LoginError::Log(_))), "{gap:?}");
    let empty = verify_changed(|mut copy, _| {
        copy.log.clear();
        copy
    });
    assert_eq!(empty.err(), Some(LoginError::Log(LogError::Empty)));
}

#[test]
fn a_computer_key_reported_as_the_managed_key_lets_no_one_in() {
    // The log cannot tell the two apart, so the copy reads; the entry the
    // real managed key signs then does not match it.
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    mock.advance(60);
    let second = computer(&first.store, "second");
    let now = mock.now();
    let c = client(&second.device);
    let challenge = c.begin(&mut mock, &first.email, now).expect("begin");
    let code = mock.last_code(&first.email).expect("code");
    let wrong_key = fp(&first.rotation);
    let mut service = Dishonest {
        inner: &mut mock,
        change: |_: &Call, answer| match answer {
            Answer::Verified(Found::Account(mut copy)) => {
                copy.managed = wrong_key;
                Answer::Verified(Found::Account(copy))
            }
            other => other,
        },
    };
    let held = account(
        c.verify(&mut service, &challenge, &code, now)
            .expect("verify"),
    );
    assert_eq!(held.managed, wrong_key);
    let rotation = fp(&second.rotation);
    let refused = c.join(&mut service, &challenge, &held, rotation, None, now);
    assert_eq!(refused.err(), Some(LoginError::BadAdmission));
}

#[test]
fn a_fetched_log_of_another_identity_is_a_fork() {
    let mut mock = MockService::new(T0);
    let a = first_sign_in(&mut mock, ADDRESS);
    let b = first_sign_in(&mut mock, "bea@example.com");
    let theirs = AccountCopy {
        log: b.log.entries().to_vec(),
        managed: b.managed,
        strict: false,
        admissions: Vec::new(),
    };
    let mut service = Dishonest {
        inner: &mut mock,
        change: |_: &Call, answer| match answer {
            Answer::Account(_) => Answer::Account(theirs.clone()),
            other => other,
        },
    };
    let refused = client(&a.device).fetch(&mut service, &a.log, T0);
    assert_eq!(refused.err(), Some(LoginError::Fork));
}

#[test]
fn a_fetched_log_that_parts_ways_is_a_fork() {
    let (mut mock, mut first, _, _) = two_computers();
    let now = mock.now();
    // This computer moved its own log on, and the email login let a
    // computer in from the same entry.
    let r3 = key(&first.store, "r1-third");
    let next = vec![dev(&r3), managed(first.managed), first.recovery()];
    let rotation = first.rotation.clone();
    first
        .log
        .append(Vec::new(), next, now, &rotation, &[])
        .expect("append");
    let refused = client(&first.device).fetch(&mut mock, &first.log, now);
    assert_eq!(refused.err(), Some(LoginError::Fork));
}

#[test]
fn an_email_login_holding_an_older_log_is_behind() {
    let mut mock = MockService::new(T0);
    let mut first = first_sign_in(&mut mock, ADDRESS);
    let now = mock.now();
    let r3 = key(&first.store, "r1-third");
    let next = vec![dev(&r3), managed(first.managed), first.recovery()];
    let rotation = first.rotation.clone();
    first
        .log
        .append(Vec::new(), next, now, &rotation, &[])
        .expect("append");
    let refused = client(&first.device).fetch(&mut mock, &first.log, now);
    assert_eq!(refused.err(), Some(LoginError::Behind));
}
