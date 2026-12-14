// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The encoding of requests, answers and approvals.

mod common;

use common::*;
use iam_email_login::{
    AccountCopy, AdmissionRecord, Answer, Approval, Call, ChallengeId, Found, Refusal, Reply,
    Request, DOMAIN, VERSION,
};
use id_core::log::{Kind, Log, Op};
use id_core::{to_cbor, Digest, Signed, Signer};

fn sample_log() -> Log {
    let store = store();
    let c = computer(&store, "sample");
    let add = Op::add(c.device.public_key());
    Log::create(
        Kind::Person,
        None,
        vec![add],
        vec![dev(&c.rotation)],
        T0,
        &c.device,
    )
    .expect("log")
}

/// Every kind of call, so a new one is not left out.
fn calls(log: &Log, approval: &Signed) -> Vec<Call> {
    let c = ChallengeId([7; 16]);
    let all = vec![
        Call::Begin {
            email: ADDRESS.into(),
        },
        Call::Verify {
            challenge: c,
            code: "123456".into(),
        },
        Call::NewAccount {
            challenge: c,
            id: log.id().clone(),
        },
        Call::Register {
            challenge: c,
            log: log.entries().to_vec(),
        },
        Call::Join {
            challenge: c,
            head: Digest::of("test", b"head"),
            rotation: Digest::of("test", b"rotation"),
            approval: None,
        },
        Call::Join {
            challenge: c,
            head: Digest::of("test", b"head"),
            rotation: Digest::of("test", b"rotation"),
            approval: Some(approval.clone()),
        },
        Call::Fetch {
            id: log.id().clone(),
        },
        Call::Update {
            log: log.entries().to_vec(),
        },
        Call::SetStrict {
            id: log.id().clone(),
            on: true,
        },
    ];
    for call in &all {
        match call {
            Call::Begin { .. }
            | Call::Verify { .. }
            | Call::NewAccount { .. }
            | Call::Register { .. }
            | Call::Join { .. }
            | Call::Fetch { .. }
            | Call::Update { .. }
            | Call::SetStrict { .. } => {}
        }
    }
    all
}

fn refusals() -> Vec<Refusal> {
    let all = vec![
        Refusal::BadRequest,
        Refusal::Clock,
        Refusal::BadEmail,
        Refusal::TooSoon(T0),
        Refusal::TooManyCodes,
        Refusal::NoChallenge,
        Refusal::OtherComputer,
        Refusal::WrongCode(3),
        Refusal::NoTriesLeft,
        Refusal::NotVerified,
        Refusal::HasAccount,
        Refusal::NoAccount,
        Refusal::BadLog,
        Refusal::NotAContinuation,
        Refusal::NeedsApproval,
        Refusal::BadApproval,
        Refusal::TooManyComputers,
        Refusal::NotAComputer,
        Refusal::AlreadyIn,
    ];
    for r in &all {
        match r {
            Refusal::BadRequest
            | Refusal::Clock
            | Refusal::BadEmail
            | Refusal::TooSoon(_)
            | Refusal::TooManyCodes
            | Refusal::NoChallenge
            | Refusal::OtherComputer
            | Refusal::WrongCode(_)
            | Refusal::NoTriesLeft
            | Refusal::NotVerified
            | Refusal::HasAccount
            | Refusal::NoAccount
            | Refusal::BadLog
            | Refusal::NotAContinuation
            | Refusal::NeedsApproval
            | Refusal::BadApproval
            | Refusal::TooManyComputers
            | Refusal::NotAComputer
            | Refusal::AlreadyIn => {}
        }
    }
    all
}

fn approval(log: &Log, signer: &dyn Signer) -> Signed {
    let a = Approval {
        account: log.id().clone(),
        device: signer.public_key(),
        at: T0,
    };
    a.seal(signer).expect("seal")
}

#[test]
fn a_sealed_request_opens_to_the_same_call() {
    let store = store();
    let d = key(&store, "d");
    let log = sample_log();
    let ok = approval(&log, &d);
    for call in calls(&log, &ok) {
        let bytes = Request::seal(call.clone(), T0, &d).expect("seal");
        let (request, signer) = Request::open(&bytes).expect("open");
        assert_eq!(request.call, call);
        assert_eq!(request.at, T0);
        assert_eq!(request.version, VERSION);
        assert_eq!(signer, d.public_key());
    }
}

#[test]
fn a_request_changed_in_any_byte_is_refused() {
    let store = store();
    let d = key(&store, "d");
    let call = Call::Begin {
        email: ADDRESS.into(),
    };
    let bytes = Request::seal(call, T0, &d).expect("seal");
    let (original, _) = Request::open(&bytes).expect("open");
    for i in 0..bytes.len() {
        for flip in [0x01, 0x80] {
            let mut changed = bytes.clone();
            changed[i] ^= flip;
            if let Ok((request, signer)) = Request::open(&changed) {
                assert_eq!(request, original, "byte {i} gave another request");
                assert_eq!(signer, d.public_key(), "byte {i} gave another signer");
            }
        }
    }
}

#[test]
fn a_request_of_another_domain_or_version_is_refused() {
    let store = store();
    let d = key(&store, "d");
    let request = Request {
        version: VERSION,
        at: T0,
        call: Call::Begin {
            email: ADDRESS.into(),
        },
    };
    let payload = to_cbor(&request).expect("encode");
    let other = Signed::seal("another-domain", payload.clone(), &d).expect("seal");
    assert!(Request::open(&other.to_bytes().expect("bytes")).is_err());
    let right = Signed::seal(DOMAIN, payload, &d).expect("seal");
    assert!(Request::open(&right.to_bytes().expect("bytes")).is_ok());

    let newer = Request {
        version: 2,
        ..request
    };
    let payload = to_cbor(&newer).expect("encode");
    let sealed = Signed::seal(DOMAIN, payload, &d).expect("seal");
    assert!(Request::open(&sealed.to_bytes().expect("bytes")).is_err());

    let reply = Reply {
        version: 2,
        answer: Answer::Registered,
    };
    assert!(Reply::decode(&to_cbor(&reply).expect("encode")).is_err());
}

#[test]
fn every_answer_and_refusal_round_trips() {
    let store = store();
    let d = key(&store, "d");
    let log = sample_log();
    let copy = AccountCopy {
        log: log.entries().to_vec(),
        managed: Digest::of("test", b"managed"),
        strict: true,
        admissions: vec![AdmissionRecord {
            device: d.public_key(),
            seq: 1,
            at: T0,
        }],
    };
    let mut answers = vec![
        Answer::CodeSent {
            challenge: ChallengeId([1; 16]),
            expires_at: T0 + 600,
            resend_at: T0 + 30,
        },
        Answer::Verified(Found::NoAccount),
        Answer::Verified(Found::Account(copy.clone())),
        Answer::ManagedKey(Digest::of("test", b"key")),
        Answer::Registered,
        Answer::Admitted {
            entry: log.entries()[0].clone(),
            managed: Digest::of("test", b"next"),
        },
        Answer::Account(copy),
        Answer::Updated { managed: true },
        Answer::Updated { managed: false },
        Answer::Strict(true),
        Answer::Strict(false),
    ];
    answers.extend(refusals().into_iter().map(Answer::Refused));
    for answer in answers {
        match &answer {
            Answer::CodeSent { .. }
            | Answer::Verified(_)
            | Answer::ManagedKey(_)
            | Answer::Registered
            | Answer::Admitted { .. }
            | Answer::Account(_)
            | Answer::Updated { .. }
            | Answer::Strict(_)
            | Answer::Refused(_) => {}
        }
        let bytes = Reply::encode(answer.clone()).expect("encode");
        assert_eq!(Reply::decode(&bytes).expect("decode"), answer);
    }
}

#[test]
fn every_refusal_says_why() {
    for r in refusals() {
        assert!(!r.to_string().is_empty(), "{r:?}");
    }
}

#[test]
fn an_approval_is_not_a_request_and_a_request_is_not_an_approval() {
    let store = store();
    let d = key(&store, "d");
    let log = sample_log();
    let signed = approval(&log, &d);
    let opened = Approval::open(&signed).expect("open");
    assert_eq!(opened.account, *log.id());
    assert_eq!(opened.device, d.public_key());
    assert_eq!(opened.at, T0);
    assert_eq!(signed.signer(), &d.public_key());

    assert!(Request::open(&signed.to_bytes().expect("bytes")).is_err());
    let call = Call::Fetch {
        id: log.id().clone(),
    };
    let request = Request::seal(call, T0, &d).expect("seal");
    let as_signed = Signed::from_bytes(&request).expect("envelope");
    assert!(Approval::open(&as_signed).is_err());
}

#[test]
fn the_wire_names_are_fixed() {
    let store = store();
    let d = key(&store, "d");
    let call = Call::Begin {
        email: "a@b.co".into(),
    };
    let bytes = Request::seal(call, T0, &d).expect("seal");
    let signed = Signed::from_bytes(&bytes).expect("envelope");
    let payload = signed.payload();
    let has = |needle: &[u8]| payload.windows(needle.len()).any(|w| w == needle);
    // Each name as a CBOR text string: its length, then its bytes.
    for name in ["v", "at", "call", "begin", "email", "a@b.co"] {
        let mut text = vec![0x60 + name.len() as u8];
        text.extend_from_slice(name.as_bytes());
        assert!(has(&text), "{name}");
    }
}
