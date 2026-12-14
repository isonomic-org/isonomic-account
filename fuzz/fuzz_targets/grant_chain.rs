// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Any bytes, split into length-prefixed grants: decoding and verifying the
//! chain never panics.
#![no_main]

use id_fuzz::parts;
use id_grants::{verify_chain, SignedGrant};
use id_testkit::TestWorld;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let world = TestWorld::new();
    let chain: Vec<SignedGrant> = parts(data, 9)
        .into_iter()
        .filter_map(|part| SignedGrant::from_bytes(part).ok())
        .collect();
    let _ = verify_chain(&chain, &world, &world, 1_800_000_000);
});
