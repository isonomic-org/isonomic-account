// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Any text as a recovery phrase: parsing never panics, and a phrase that
//! parses gives a kit whose words parse back to the same phrase.
#![no_main]

use id_recovery::{Phrase, RecoveryKit};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(phrase) = Phrase::parse(text) {
        let kit = RecoveryKit::from_phrase(&phrase);
        assert_eq!(kit.phrase().reveal(), phrase.reveal());
        let again = Phrase::parse(phrase.reveal()).expect("a phrase parses");
        assert_eq!(again.reveal(), phrase.reveal());
    }
});
