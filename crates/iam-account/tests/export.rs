// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Account state written to a file and read back: every kind of account
//! comes back as it was, the file holds no secret, and the format is
//! held to `vectors/account/vectors.txt`.
//!
//! To write the vectors again after a deliberate change of the format,
//! run this test with `ISONOMIC_WRITE_ACCOUNT_VECTORS=1`.

mod common;

use ciborium::Value;
use common::{email, email_state, local_state, wallet_state, Person, CHECKS};
use iam_account::{
    AccountKind, AccountState, ExportError, EXPORT_FORMAT, EXPORT_VERSION, MAX_EXPORT_BYTES,
};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{hex, KeyAlg, Signer};
use id_eth::EthKey;
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::fmt::Write as _;
use std::sync::Arc;

/// Exports, imports, and checks that everything came back and that the
/// imported state writes the same bytes again.
fn round_trip(state: &AccountState) -> Vec<u8> {
    let bytes = state.export().expect("export");
    let back = AccountState::import(&bytes, CHECKS).expect("import");
    assert_eq!(back.account, state.account);
    assert_eq!(back.log.entries(), state.log.entries());
    assert_eq!(back.log.state(), state.log.state());
    assert_eq!(back.reach, state.reach);
    assert_eq!(back.managed_key, state.managed_key);
    assert_eq!(back.export().expect("export again"), bytes);
    assert_eq!(state.export().expect("export twice"), bytes);
    bytes
}

#[test]
fn a_local_identity_round_trips() {
    let state = local_state();
    round_trip(&state);
    assert_eq!(state.account.kind(), AccountKind::Local);
    let mut state = state;
    state.reach.only_this_device = true;
    round_trip(&state);
}

#[test]
fn an_email_account_round_trips_with_every_setting() {
    let (_, state) = email_state();
    assert!(state.account.strict() && state.managed_key.is_some());
    assert!(state.account.methods().wallet.is_some());
    round_trip(&state);

    // And with none of them: no wallet, strict sign-in off, no fingerprint.
    let mut p = Person::new();
    p.commit_managed();
    let account = p.local().sign_in_with_email(email("ana@example.com"));
    let mut state = p.state(account.expect("in"));
    round_trip(&state);
    state.managed_key = None;
    round_trip(&state);
}

#[test]
fn a_wallet_account_round_trips() {
    let (p, state) = wallet_state();
    round_trip(&state);
    let account = p.local().connect_wallet(p.log.state()).expect("connect");
    let back = round_trip(&p.state(account));
    let back = AccountState::import(&back, CHECKS).expect("import");
    assert_eq!(
        back.account.wallet_address(),
        state.account.wallet_address()
    );
    assert_eq!(back.account.methods().email, None);
}

#[test]
fn a_log_that_went_on_after_the_account_was_made_round_trips() {
    // The wallet was bound, unbound and another bound: the account is at
    // the one the log binds now.
    let mut p = Person::new();
    p.bind(&EthKey::generate());
    p.unbind();
    let wallet = EthKey::generate();
    p.bind(&wallet);
    let account = p.local().connect_wallet(p.log.state()).expect("connect");
    assert_eq!(account.wallet_address(), Some(wallet.address()));
    round_trip(&p.state(account));
}

#[test]
fn a_long_log_round_trips_well_under_the_size_limit() {
    let (mut p, _) = email_state();
    for _ in 0..200 {
        p.append(vec![]);
    }
    let account = p.local().sign_in_with_email(email("ana@example.com"));
    let account = account.and_then(|a| a.link_wallet(p.log.state()));
    let bytes = round_trip(&p.state(account.expect("account")));
    // About 300 bytes an entry, so the longest log allowed fits many
    // times over.
    let per_entry = bytes.len() / p.log.entries().len();
    assert!(per_entry * id_core::log::MAX_ENTRIES < MAX_EXPORT_BYTES / 4);
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn an_export_holds_the_documented_fields_and_no_secret() {
    // Keys made from known seeds, so the test can look for them.
    let memory = Arc::new(MemoryKeyStore::new());
    let seeds = [[0x11u8; 32], [0x22; 32], [0x33; 32], [0x44; 32]];
    let mut keys = Vec::new();
    for (n, seed) in seeds.iter().enumerate() {
        let handle = memory.insert_ed25519_seed(&format!("k{n}"), seed);
        let store: Arc<dyn KeyStore> = memory.clone();
        keys.push(StoredKey::open(store, handle.expect("seed")).expect("open"));
    }
    let wallet_seed = [0x55u8; 32];
    let wallet = EthKey::from_seed(&wallet_seed);
    let kit = Commitment::recovery(&keys[3].public_key());
    let next = vec![Commitment::device(&keys[1].public_key()), kit];
    let add = Op::add(keys[0].public_key());
    let mut log = Log::create(Kind::Person, None, vec![add], next, 100, &keys[0]).expect("create");
    let bind = vec![Op::Bind(wallet.bind(log.id()))];
    let next = vec![Commitment::device(&keys[2].public_key()), kit];
    log.append(bind, next, 110, &keys[1], CHECKS).expect("bind");
    let account = iam_account::Account::local(log.id().clone());
    let account = account.connect_wallet(log.state()).expect("connect");
    let state = AccountState {
        account: account.add_email(email("ana@example.com")).expect("email"),
        log,
        reach: Default::default(),
        managed_key: None,
    };
    let bytes = round_trip(&state);

    for seed in seeds.iter().chain([&wallet_seed]) {
        assert!(!contains(&bytes, seed), "a seed is in the export");
    }
    // What is public is there: the signing key, the wallet's address.
    assert!(contains(&bytes, &wallet.address()));
    assert!(contains(&bytes, b"ana@example.com"));

    // The fields are the documented ones, in the documented order.
    let Value::Map(map) = ciborium::de::from_reader(bytes.as_slice()).expect("cbor") else {
        panic!("an export is a map")
    };
    let names: Vec<&str> = map.iter().filter_map(|(k, _)| k.as_text()).collect();
    let documented = [
        "f", "v", "id", "kind", "email", "wallet", "managed", "strict", "only", "log",
    ];
    assert_eq!(names, documented);
    assert_eq!(map[0].1, Value::Text(EXPORT_FORMAT.into()));
    assert_eq!(map[1].1, Value::Integer(EXPORT_VERSION.into()));
    assert_eq!(map[3].1, Value::Text("wallet".into()));
    // Each log entry is the signed envelope's own bytes.
    let entries = common::log_of(&bytes);
    let own = state.log.entries().iter();
    let own: Vec<Value> = own
        .map(|e| Value::Bytes(e.to_bytes().expect("bytes")))
        .collect();
    assert_eq!(entries, own);
}

#[test]
fn export_refuses_settings_that_do_not_fit_the_log() {
    // Another identity's log.
    let (_, mut state) = email_state();
    state.log = Person::new().log;
    assert_eq!(state.export(), Err(ExportError::OtherIdentity));

    // A wallet still linked after the log stopped binding it.
    let (mut p, state) = email_state();
    p.unbind();
    let state = p.state(state.account);
    let no_wallet = ExportError::Settings(iam_account::AccountError::NoWallet);
    assert_eq!(state.export(), Err(no_wallet));
    // Once it is unlinked, the account exports.
    let account = state.account.unlink_wallet(p.log.state()).expect("unlink");
    round_trip(&p.state(account));

    // A wallet account whose log binds another wallet now.
    let (mut p, state) = wallet_state();
    p.bind(&EthKey::generate());
    assert_eq!(
        p.state(state.account).export(),
        Err(ExportError::Inconsistent)
    );

    // A managed key the log does not commit, or on an account without one.
    let (p, mut state) = email_state();
    state.managed_key = Some(p.log.state().head);
    assert_eq!(state.export(), Err(ExportError::ManagedKey));
    let (_, mut wallet) = wallet_state();
    wallet.managed_key = state.managed_key;
    assert_eq!(wallet.export(), Err(ExportError::ManagedKey));
}

/// The frozen exports: one of each kind of account. Each still imports,
/// says what it said, and is written again byte for byte.
#[test]
fn exports_match_the_vectors_file() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/account/vectors.txt");
    if std::env::var_os("ISONOMIC_WRITE_ACCOUNT_VECTORS").is_some() {
        let mut text = String::new();
        let states = [local_state(), email_state().1, wallet_state().1];
        for (name, state) in ["local", "email", "wallet"].iter().zip(states) {
            let bytes = state.export().expect("export");
            writeln!(text, "export.{name} {}", hex(&bytes)).expect("write");
        }
        std::fs::write(&path, &text).expect("write vectors");
    }
    let frozen = std::fs::read_to_string(&path).expect("vectors/account/vectors.txt");
    let mut kinds = Vec::new();
    for line in frozen.lines() {
        let (name, encoded) = line.split_once(' ').expect("name and bytes");
        let bytes: Vec<u8> = (0..encoded.len() / 2)
            .map(|i| u8::from_str_radix(&encoded[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        let state = AccountState::import(&bytes, CHECKS).expect(name);
        assert_eq!(state.export().expect("export"), bytes, "{name} changed");
        assert_eq!(format!("export.{}", kind_of(&state)), name);
        kinds.push(state.account.kind());
        if state.account.kind() == AccountKind::Email {
            assert_eq!(
                state.account.methods().email,
                Some(email("Ana@example.com"))
            );
            assert!(state.account.strict() && state.reach.only_this_device);
            assert!(state.account.methods().wallet.is_some());
            assert!(state.managed_key.is_some());
            assert_eq!(state.log.state().seq, 2);
            assert_eq!(state.log.entries()[0].signer().alg, KeyAlg::P256);
        }
    }
    let all = [AccountKind::Local, AccountKind::Email, AccountKind::Wallet];
    assert_eq!(kinds, all);
}

fn kind_of(state: &AccountState) -> &'static str {
    match state.account.kind() {
        AccountKind::Local => "local",
        AccountKind::Email => "email",
        AccountKind::Wallet => "wallet",
    }
}
