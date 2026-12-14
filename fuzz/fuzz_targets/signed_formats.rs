// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Any bytes: decoding an approval, a consent, a checkpoint or a join request
//! never panics, and whatever decodes encodes back to bytes that decode to
//! the same thing with the same ID.
#![no_main]

use iam_account::SignedJoinRequest;
use id_core::transfer::SignedConsent;
use id_grants::SignedApproval;
use id_stream::SignedCheckpoint;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(a) = SignedApproval::from_bytes(data) {
        let back = SignedApproval::from_bytes(&a.to_bytes().expect("encode")).expect("decode");
        assert_eq!((back.id(), back.approval()), (a.id(), a.approval()));
        let _ = a.envelope().verify(id_grants::APPROVAL_DOMAIN);
    }
    if let Ok(c) = SignedConsent::from_bytes(data) {
        let back = SignedConsent::from_bytes(&c.to_bytes().expect("encode")).expect("decode");
        assert_eq!((back.id(), back.consent()), (c.id(), c.consent()));
        let _ = c.envelope().verify(id_core::transfer::DOMAIN);
    }
    if let Ok(k) = SignedCheckpoint::from_bytes(data) {
        let back = SignedCheckpoint::from_bytes(&k.to_bytes().expect("encode")).expect("decode");
        assert_eq!((back.id(), back.checkpoint()), (k.id(), k.checkpoint()));
        let _ = k.envelope().verify(id_stream::CHECKPOINT_DOMAIN);
    }
    if let Ok(j) = SignedJoinRequest::from_bytes(data) {
        let back = SignedJoinRequest::from_bytes(&j.to_bytes().expect("encode")).expect("decode");
        assert_eq!((back.id(), back.request()), (j.id(), j.request()));
        let _ = j.verify();
    }
});
