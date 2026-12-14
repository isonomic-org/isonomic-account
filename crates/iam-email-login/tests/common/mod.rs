// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys, computers and sign-ins shared by the email login tests.

#![allow(dead_code)]

use iam_account::managed::{commit_managed_entry, managed};
use iam_account::{Email, Reach};
use iam_email_login::mock::MockService;
use iam_email_login::{Challenge, Client, Code, Held, Joined, LoginError, Verified};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{Digest, KeyAlg, PrincipalId, Signed, Signer, Timestamp};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

/// The mock's clock when a test starts.
pub const T0: Timestamp = 1_700_000_000;

/// The address most tests sign in with.
pub const ADDRESS: &str = "ana@example.com";

pub fn store() -> Arc<dyn KeyStore> {
    Arc::new(MemoryKeyStore::new())
}

pub fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

pub fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

pub fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

pub fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

/// A client with "Only this device" off.
pub fn client(device: &StoredKey) -> Client<'_> {
    Client::new(device, Reach::default())
}

/// A code with the same length as `code` and another first digit.
pub fn wrong(code: &Code) -> Code {
    let digits = code.digits();
    let first = (digits.as_bytes()[0] - b'0' + 1) % 10;
    Code::parse(&format!("{first}{}", &digits[1..])).expect("code")
}

/// A computer that is not in the account yet: its device key and its
/// first rotation key.
pub struct Computer {
    pub device: StoredKey,
    pub rotation: StoredKey,
}

pub fn computer(store: &Arc<dyn KeyStore>, name: &str) -> Computer {
    Computer {
        device: key(store, &format!("{name}-device")),
        rotation: key(store, &format!("{name}-rotation")),
    }
}

/// A local identity of its own, for a computer that will not be in the
/// account.
pub fn other_identity(store: &Arc<dyn KeyStore>, name: &str) -> PrincipalId {
    let c = computer(store, name);
    let add = Op::add(c.device.public_key());
    let log = Log::create(
        Kind::Person,
        None,
        vec![add],
        vec![dev(&c.rotation)],
        1,
        &c.device,
    )
    .expect("log");
    log.id().clone()
}

/// The first computer, after its first sign-in with email.
pub struct First {
    pub store: Arc<dyn KeyStore>,
    pub device: StoredKey,
    /// The rotation key the log commits for this computer now.
    pub rotation: StoredKey,
    pub kit: StoredKey,
    pub log: Log,
    /// The identity before the first sign-in.
    pub local: PrincipalId,
    pub managed: Digest,
    pub email: Email,
}

impl First {
    pub fn recovery(&self) -> Commitment {
        Commitment::recovery(&self.kit.public_key())
    }
}

/// A computer with a local identity signs in with `address` for the first
/// time: it asks for a code, types it, gets the first managed key, commits
/// it and registers.
pub fn first_sign_in(mock: &mut MockService, address: &str) -> First {
    let store = store();
    let (device, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let now = mock.now();
    let add = Op::add(device.public_key());
    let mut log = Log::create(
        Kind::Person,
        None,
        vec![add],
        vec![dev(&r1), rec],
        now,
        &device,
    )
    .expect("log");
    let local = log.id().clone();
    let email = email(address);
    let rotation = key(&store, "r1-next");
    let managed_key = {
        let c = client(&device);
        let challenge = c.begin(mock, &email, now).expect("begin");
        let code = mock.last_code(&email).expect("code");
        match c.verify(mock, &challenge, &code, now) {
            Ok(Verified::NoAccount) => {}
            other => panic!("expected no account, got {other:?}"),
        }
        let m = c.new_account(mock, &challenge, log.id(), now).expect("new");
        let next = vec![dev(&rotation), managed(m), rec];
        commit_managed_entry(&mut log, m, next, now, &r1, &[]).expect("commit");
        c.register(mock, &challenge, &log, m, now)
            .expect("register");
        m
    };
    First {
        store,
        device,
        rotation,
        kit,
        log,
        local,
        managed: managed_key,
        email,
    }
}

/// Asks for a code on the computer `device` and types it in.
pub fn sign_in(mock: &mut MockService, device: &StoredKey, email: &Email) -> (Challenge, Verified) {
    let now = mock.now();
    let c = client(device);
    let challenge = c.begin(mock, email, now).expect("begin");
    let code = mock.last_code(email).expect("code");
    let found = c.verify(mock, &challenge, &code, now).expect("verify");
    (challenge, found)
}

/// The account a checked code found.
pub fn account(found: Verified) -> Held {
    match found {
        Verified::Account(held) => *held,
        Verified::NoAccount => panic!("expected an account"),
    }
}

/// A new computer signs in to the account `email` signs in to.
pub fn join(
    mock: &mut MockService,
    c: &Computer,
    email: &Email,
    approval: Option<Signed>,
) -> Result<Joined, LoginError> {
    let (challenge, found) = sign_in(mock, &c.device, email);
    let held = account(found);
    let now = mock.now();
    client(&c.device).join(mock, &challenge, &held, fp(&c.rotation), approval, now)
}

/// An email account with a second computer let in on the code alone.
pub fn two_computers() -> (MockService, First, Computer, Joined) {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    mock.advance(60);
    let second = computer(&first.store, "second");
    let joined = join(&mut mock, &second, &first.email, None).expect("join");
    (mock, first, second, joined)
}
