// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Any bytes as a wallet signature and as a binding: reading them never
//! panics. And any 32 bytes that are a key sign a message that recovers to
//! the key's address, while a changed message or signature does not.
#![no_main]

use id_core::log::{Binding, BindingCheck};
use id_core::PrincipalId;
use id_eth::{binding_message, recover, EthBinding, EthKey, SCHEME};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let id = PrincipalId::new(format!("iso:test:{}", pick % 4)).expect("test name");

    // Any bytes as a signature, and as a binding's account and proof.
    let (msg, sig) = rest.split_at(usize::from(pick).min(rest.len()));
    let _ = recover(msg, sig);
    let _ = recover(sig, msg);
    for (subject, proof) in [(msg, sig), (sig, msg)] {
        let binding = Binding {
            scheme: SCHEME.to_string(),
            subject: subject.to_vec(),
            proof: proof.to_vec(),
        };
        let _ = EthBinding.verify(&id, &binding);
    }

    // Any bytes as a key.
    let Some((secret, msg)) = rest.split_first_chunk::<32>() else {
        return;
    };
    let Some(key) = EthKey::from_bytes(secret) else {
        return;
    };
    let address = key.address();
    let sig = key.sign_message(msg);
    assert_eq!(sig.len(), 65);
    assert!(sig[64] == 27 || sig[64] == 28);
    assert_eq!(recover(msg, &sig), Some(address));

    // The last byte may also be 0 or 1. The other value, a longer or a
    // shorter signature, or another message never give the address.
    let mut low = sig.clone();
    low[64] -= 27;
    assert_eq!(recover(msg, &low), Some(address));
    let mut other = sig.clone();
    other[64] ^= 7;
    assert_ne!(recover(msg, &other), Some(address));
    assert_eq!(recover(msg, &sig[..64]), None);
    let mut long = sig.clone();
    long.push(pick);
    assert_eq!(recover(msg, &long), None);
    let mut changed = msg.to_vec();
    changed.push(pick);
    assert_ne!(recover(&changed, &sig), Some(address));

    // A binding holds for the ID it was made for and for no other.
    let binding = key.bind(&id);
    assert!(EthBinding.verify(&id, &binding));
    assert_eq!(
        recover(&binding_message(&id), &binding.proof),
        Some(address)
    );
    let stranger = PrincipalId::new("iso:test:stranger").expect("test name");
    assert!(!EthBinding.verify(&stranger, &binding));
    let mut moved = binding.clone();
    moved.subject[0] ^= 1;
    assert!(!EthBinding.verify(&id, &moved));
});
