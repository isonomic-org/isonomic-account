// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Any bytes as each record the workspace decodes: a log entry and its
//! parts, a grant, an approval, a consent, a checkpoint, a resource record
//! and a selector. Decoding never panics, and whatever decodes encodes to
//! bytes that decode to the same value and encode the same way again.
//!
//! The same bytes as text: a principal ID, an action name and an email
//! address. What is accepted keeps to its own limits, and reading it again
//! gives the same value.
#![no_main]

use iam_account::Email;
use id_core::log::{Binding, Commitment, Entry, Genesis, Op};
use id_core::transfer::Consent;
use id_core::{from_cbor, to_cbor, Digest, PrincipalId, PublicKey, Signed};
use id_grants::{Action, Approval, Budget, Grant};
use id_resource::{ResourceId, ResourceMeta, Selector};
use id_stream::{Checkpoint, StreamId};
use libfuzzer_sys::fuzz_target;
use serde::{de::DeserializeOwned, Serialize};
use std::fmt::Debug;

fn record<T: Serialize + DeserializeOwned + PartialEq + Debug>(data: &[u8]) {
    let Ok(value) = from_cbor::<T>(data) else {
        return;
    };
    let bytes = to_cbor(&value).expect("what decoded encodes");
    let back: T = from_cbor(&bytes).expect("and decodes again");
    assert_eq!(back, value);
    assert_eq!(to_cbor(&back).expect("encode"), bytes);
}

fuzz_target!(|data: &[u8]| {
    record::<Signed>(data);
    record::<Entry>(data);
    record::<Genesis>(data);
    record::<Op>(data);
    record::<Commitment>(data);
    record::<Binding>(data);
    record::<PublicKey>(data);
    record::<Digest>(data);
    record::<PrincipalId>(data);
    record::<Grant>(data);
    record::<Action>(data);
    record::<Budget>(data);
    record::<Approval>(data);
    record::<Consent>(data);
    record::<Checkpoint>(data);
    record::<StreamId>(data);
    record::<ResourceId>(data);
    record::<ResourceMeta>(data);
    record::<Selector>(data);

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(id) = PrincipalId::new(text) {
        assert_eq!(id.as_str(), text);
        assert!(!text.is_empty() && text.len() <= PrincipalId::MAX_LEN);
        record::<PrincipalId>(&to_cbor(&id).expect("encode"));
    }
    if let Ok(action) = Action::new(text) {
        assert_eq!(action.as_str(), text);
        assert_eq!(Action::new(action.as_str()), Ok(action));
    }
    if let Ok(email) = Email::parse(text) {
        let shown = email.as_str();
        assert!(shown.len() <= Email::MAX_LEN);
        assert_eq!(shown.matches('@').count(), 1);
        assert!(!shown.chars().any(|c| c.is_whitespace() || c.is_control()));
        assert_eq!(email.to_string(), shown);
        // The address shown is itself an address, and the same one.
        assert_eq!(Email::parse(shown).as_ref(), Ok(&email));
    }
});
