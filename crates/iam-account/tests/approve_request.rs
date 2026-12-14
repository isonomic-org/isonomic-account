// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a new computer sends to be approved: the code as typed and shown,
//! the signed request, how it is encoded and which requests are refused.

use iam_account::{
    Account, AccountError, JoinCode, JoinRefused, JoinRequest, Offer, SignedJoinRequest,
    CODE_DIGITS, CODE_SECONDS, CODE_TRIES, JOIN_REQUEST_DOMAIN, JOIN_REQUEST_VERSION,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op, State};
use id_core::{to_cbor, Digest, KeyAlg, PrincipalId, PublicKey, Signed, Signer, Timestamp};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

fn code(text: &str) -> JoinCode {
    JoinCode::parse(text).expect("code")
}

/// A wallet account with one computer: its log, device key, current
/// rotation key and the recovery kit.
struct Home {
    store: Arc<dyn KeyStore>,
    log: Log,
    account: Account,
    device: StoredKey,
    rot: StoredKey,
}

fn wallet_home() -> Home {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let next = vec![Commitment::device(&r1.public_key()), rec];
    let add = vec![Op::add(d1.public_key())];
    let mut log = Log::create(Kind::Person, None, add, next, 100, &d1).expect("new");
    let r2 = key(&store, "r2");
    let bind = vec![Op::Bind(EthKey::generate().bind(log.id()))];
    let next = vec![Commitment::device(&r2.public_key()), rec];
    log.append(bind, next, 110, &r1, CHECKS).expect("bind");
    let account = Account::local(log.id().clone())
        .connect_wallet(log.state())
        .expect("wallet");
    Home {
        store,
        log,
        account,
        device: d1,
        rot: r2,
    }
}

impl Home {
    fn id(&self) -> PrincipalId {
        self.log.id().clone()
    }

    fn offer(&self, code: JoinCode, now: Timestamp) -> Offer {
        let own = self.device.public_key();
        Offer::open(&self.account, self.log.state(), &own, code, now).expect("offer")
    }
}

fn snapshot(log: &Log) -> (usize, State) {
    (log.entries().len(), log.state().clone())
}

/// The request as it is encoded, built by hand.
#[derive(serde::Serialize)]
struct Wire {
    v: u8,
    acct: PrincipalId,
    k: PublicKey,
    r: Digest,
    c: u32,
    exp: Timestamp,
}

impl Wire {
    fn seal(&self, domain: &str, signer: &StoredKey) -> Vec<u8> {
        let payload = to_cbor(self).expect("encode");
        let envelope = Signed::seal(domain, payload, signer).expect("seal");
        envelope.to_bytes().expect("bytes")
    }
}

fn wire(account: PrincipalId, device: &StoredKey, rotation: Digest, c: u32) -> Wire {
    Wire {
        v: JOIN_REQUEST_VERSION,
        acct: account,
        k: device.public_key(),
        r: rotation,
        c,
        exp: 2000,
    }
}

#[test]
fn a_code_is_six_digits_with_spaces_or_dashes_anywhere() {
    let want = code("123456");
    for text in ["123 456", "123-456", " 12-34 56 ", "1 2 3 4 5 6"] {
        assert_eq!(JoinCode::parse(text), Ok(want), "{text:?}");
    }
    let refused = [
        "",
        "12345",
        "1234567",
        "12345a",
        "abcdef",
        "123+456",
        "١٢٣٤٥٦",
        "１２３４５６",
    ];
    for text in refused {
        assert_eq!(
            JoinCode::parse(text),
            Err(AccountError::BadCode),
            "{text:?}"
        );
    }
    assert_eq!(CODE_DIGITS, 6);
}

#[test]
fn a_code_shows_as_two_groups_and_reads_back() {
    assert_eq!(code("012345").to_string(), "012 345");
    assert_eq!(code("000000").to_string(), "000 000");
    assert_eq!(code("999999").to_string(), "999 999");
    for text in ["000007", "012345", "500000", "999999"] {
        let c = code(text);
        assert_eq!(JoinCode::parse(&c.to_string()), Ok(c));
        let debug = format!("{c:?}");
        assert!(!debug.contains(text), "{debug}");
        assert!(!debug.contains(&c.to_string()), "{debug}");
    }
}

#[test]
fn a_random_code_always_has_six_digits() {
    let samples = [[0u8; 8], [0xff; 8], [1, 2, 3, 4, 5, 6, 7, 8], [0x80; 8]];
    for bytes in samples.into_iter().chain((0..=255u8).map(|b| [b; 8])) {
        let c = JoinCode::from_random(bytes);
        let shown = c.to_string();
        assert_eq!(shown.len(), CODE_DIGITS + 1);
        assert_eq!(JoinCode::parse(&shown), Ok(c));
    }
    assert_eq!(JoinCode::from_random([0; 8]), code("000000"));
}

#[test]
fn a_request_for_another_account_uses_no_try() {
    let h = wallet_home();
    let other = wallet_home();
    let c = code("123456");
    let mut offer = h.offer(c, 1000);
    let (d, r) = (key(&h.store, "d2"), key(&h.store, "r2b"));
    let request = JoinRequest::new(other.id(), d.public_key(), fp(&r), c, 1000)
        .sign(&d)
        .expect("sign");
    let got = offer.receive(&request, h.log.state(), 1000);
    assert_eq!(got, Err(AccountError::Join(JoinRefused::OtherAccount)));
    assert_eq!(offer.tries_left(), CODE_TRIES);
    assert!(offer.is_open(1000));
}

#[test]
fn a_request_is_signed_by_the_key_it_names() {
    let h = wallet_home();
    let (d, r, x) = (key(&h.store, "d"), key(&h.store, "r"), key(&h.store, "x"));
    let request = JoinRequest::new(h.id(), d.public_key(), fp(&r), code("123456"), 1000);
    assert!(request.clone().sign(&x).is_err());
    assert!(request.sign(&d).is_ok());
}

#[test]
fn a_badly_signed_request_is_refused_without_using_a_try() {
    let h = wallet_home();
    let before = snapshot(&h.log);
    let (d, r, x) = (key(&h.store, "d"), key(&h.store, "r"), key(&h.store, "x"));
    let mut offer = h.offer(code("123456"), 1000);
    let body = wire(h.id(), &d, fp(&r), 123_456);
    // Signed by a key other than the one it names.
    let other_signer = body.seal(JOIN_REQUEST_DOMAIN, &x);
    // Signed by the named key, but not as a join request.
    let other_domain = body.seal("other-domain", &d);
    for bytes in [other_signer, other_domain] {
        let request = SignedJoinRequest::from_bytes(&bytes).expect("decodes");
        assert!(request.verify().is_err());
        let got = offer.receive(&request, h.log.state(), 1000);
        assert_eq!(got, Err(AccountError::Join(JoinRefused::BadRequest)));
    }
    assert_eq!(offer.tries_left(), CODE_TRIES);
    assert!(offer.is_open(1000));
    assert_eq!(snapshot(&h.log), before);
    // The same body properly signed goes through.
    let good = SignedJoinRequest::from_bytes(&body.seal(JOIN_REQUEST_DOMAIN, &d)).expect("ok");
    offer.receive(&good, h.log.state(), 1000).expect("receive");
}

#[test]
fn a_key_already_in_the_account_or_a_committed_rotation_is_refused() {
    let h = wallet_home();
    let c = code("123456");
    let mut offer = h.offer(c, 1000);
    let r = key(&h.store, "r");
    let again = JoinRequest::new(h.id(), h.device.public_key(), fp(&r), c, 1000)
        .sign(&h.device)
        .expect("sign");
    let got = offer.receive(&again, h.log.state(), 1000);
    assert_eq!(got, Err(AccountError::Join(JoinRefused::AlreadyIn)));
    let d = key(&h.store, "d");
    let reused = JoinRequest::new(h.id(), d.public_key(), fp(&h.rot), c, 1000)
        .sign(&d)
        .expect("sign");
    let got = offer.receive(&reused, h.log.state(), 1000);
    assert_eq!(got, Err(AccountError::Join(JoinRefused::BadRequest)));
    assert_eq!(offer.tries_left(), CODE_TRIES);
}

#[test]
fn a_request_reads_back_as_it_was_sent() {
    let h = wallet_home();
    let (d, r) = (key(&h.store, "d"), key(&h.store, "r"));
    let sent = JoinRequest::new(h.id(), d.public_key(), fp(&r), code("012345"), 1000)
        .sign(&d)
        .expect("sign");
    assert_eq!(sent.request().expires, 1000 + CODE_SECONDS);
    assert_eq!(*sent.envelope().signer(), d.public_key());
    let bytes = sent.to_bytes().expect("bytes");
    let read = SignedJoinRequest::from_bytes(&bytes).expect("read");
    assert_eq!(read.request(), sent.request());
    assert_eq!(read.id(), sent.id());
    assert_eq!(read, sent);
    read.verify().expect("verifies");
    assert_eq!(read.id(), sent.envelope().id(JOIN_REQUEST_DOMAIN));
}

#[test]
fn a_request_that_does_not_decode_is_refused() {
    let h = wallet_home();
    let (d, r) = (key(&h.store, "d"), key(&h.store, "r"));
    let garbage: &[&[u8]] = &[b"", b"not a request", &[0xff; 16]];
    for bytes in garbage {
        assert!(SignedJoinRequest::from_bytes(bytes).is_err());
    }
    let body = wire(h.id(), &d, fp(&r), 999_999);
    let mut bytes = body.seal(JOIN_REQUEST_DOMAIN, &d);
    assert!(
        SignedJoinRequest::from_bytes(&bytes).is_ok(),
        "largest code"
    );
    bytes.push(0);
    assert!(SignedJoinRequest::from_bytes(&bytes).is_err(), "trailing");

    let mut later = wire(h.id(), &d, fp(&r), 123_456);
    later.v = JOIN_REQUEST_VERSION + 1;
    let bytes = later.seal(JOIN_REQUEST_DOMAIN, &d);
    assert!(SignedJoinRequest::from_bytes(&bytes).is_err(), "version");
    for c in [1_000_000, u32::MAX] {
        let bytes = wire(h.id(), &d, fp(&r), c).seal(JOIN_REQUEST_DOMAIN, &d);
        assert!(SignedJoinRequest::from_bytes(&bytes).is_err(), "code {c}");
    }
    // A payload that is not a request at all.
    let envelope = Signed::seal(JOIN_REQUEST_DOMAIN, b"hello".to_vec(), &d).expect("seal");
    let bytes = envelope.to_bytes().expect("bytes");
    assert!(SignedJoinRequest::from_bytes(&bytes).is_err(), "payload");
}
