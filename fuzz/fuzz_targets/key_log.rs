// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Any bytes, split into length-prefixed entries: replaying a key log, with Ethereum
//! bindings checked, and offering it to a directory never panic.
#![no_main]

use id_core::log::{replay, BindingCheck, Directory};
use id_core::Signed;
use id_eth::EthBinding;
use id_fuzz::parts;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let entries: Vec<Signed> = parts(data, 64)
        .into_iter()
        .filter_map(|part| Signed::from_bytes(part).ok())
        .collect();
    let checks: [&dyn BindingCheck; 1] = [&EthBinding];
    let _ = replay(&entries, &checks);
    let mut directory = Directory::default();
    let _ = directory.accept(&entries, &checks);
    let _ = directory.accept(&entries, &checks);
});
