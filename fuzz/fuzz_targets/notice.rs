// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Any bytes: decoding a sign-in notice never panics, whatever decodes
//! encodes back to bytes that decode to the same notice with the same ID,
//! and checking it against a small account's key log never panics.
#![no_main]

use iam_account::notice::{verify_notice, Notice, SignedNotice};
use iam_account::JoinWay;
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};

/// An account of two computers: the first made it, the second was let in
/// by the first one's rotation key in entry 1.
fn log() -> &'static Log {
    static LOG: OnceLock<Log> = OnceLock::new();
    LOG.get_or_init(|| {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
        let key =
            |label: &str| StoredKey::generate(store.clone(), KeyAlg::Ed25519, label).expect("key");
        let (d1, r1, d2, r2) = (key("d1"), key("r1"), key("d2"), key("r2"));
        let next = vec![Commitment::device(&r1.public_key())];
        let mut log = Log::create(
            Kind::Person,
            None,
            vec![Op::add(d1.public_key())],
            next,
            1,
            &d1,
        )
        .expect("new");
        let next = vec![Commitment::device(&r2.public_key())];
        log.append(vec![Op::add(d2.public_key())], next, 2, &r1, &[])
            .expect("join");
        // A notice that does verify, so the log is known to be usable.
        let told = Notice::of(&log, &d2.public_key(), JoinWay::Approval)
            .expect("notice")
            .sign(&d1)
            .expect("sign");
        verify_notice(&log, &told).expect("verifies");
        log
    })
}

fuzz_target!(|data: &[u8]| {
    let log = log();
    if let Ok(n) = SignedNotice::from_bytes(data) {
        let back = SignedNotice::from_bytes(&n.to_bytes().expect("encode")).expect("decode");
        assert_eq!((back.id(), back.notice()), (n.id(), n.notice()));
        assert_eq!(back, n);
        let _ = verify_notice(log, &n);
    }
});
