// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A person with a real key log, and the account states made from it,
//! for the export tests.
#![allow(dead_code)]

use ciborium::Value;
use iam_account::managed::{commit_managed_entry, managed};
use iam_account::{Account, AccountState, Email, Reach};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op};
use id_core::{Digest, KeyAlg, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

pub const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

pub struct Person {
    pub log: Log,
    store: Arc<dyn KeyStore>,
    rotation: StoredKey,
    kit: StoredKey,
    managed: Option<Digest>,
}

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

pub fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

impl Person {
    pub fn new() -> Self {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
        let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
        let next = vec![
            Commitment::device(&r1.public_key()),
            Commitment::recovery(&kit.public_key()),
        ];
        let add = Op::add(d1.public_key());
        let log = Log::create(Kind::Person, None, vec![add], next, 100, &d1).expect("create");
        Person {
            log,
            store,
            rotation: r1,
            kit,
            managed: None,
        }
    }

    /// The commitments of the next entry: a fresh rotation key, the
    /// managed key if there is one, and the kit.
    fn next(&self, managed_key: Option<Digest>) -> (StoredKey, Vec<Commitment>) {
        let label = format!("rotation-{}", self.log.state().seq + 1);
        let fresh = key(&self.store, &label);
        let mut next = vec![Commitment::device(&fresh.public_key())];
        next.extend(managed_key.map(managed));
        next.push(Commitment::recovery(&self.kit.public_key()));
        (fresh, next)
    }

    /// One entry signed by the computer's rotation key, which is replaced.
    pub fn append(&mut self, ops: Vec<Op>) {
        let (fresh, next) = self.next(self.managed);
        let at = self.log.state().at + 10;
        self.log
            .append(ops, next, at, &self.rotation, CHECKS)
            .expect("append");
        self.rotation = fresh;
    }

    pub fn bind(&mut self, wallet: &EthKey) {
        let binding = wallet.bind(self.log.id());
        self.append(vec![Op::Bind(binding)]);
    }

    pub fn unbind(&mut self) {
        self.append(vec![Op::Unbind(id_eth::SCHEME.to_string())]);
    }

    /// The entry email sign-in adds: the email login's first managed key
    /// is committed. Gives its fingerprint.
    pub fn commit_managed(&mut self) -> Digest {
        let fp = key(&self.store, "managed").public_key().fingerprint();
        let (fresh, next) = self.next(Some(fp));
        let at = self.log.state().at + 10;
        commit_managed_entry(&mut self.log, fp, next, at, &self.rotation, CHECKS).expect("commit");
        self.rotation = fresh;
        self.managed = Some(fp);
        fp
    }

    pub fn local(&self) -> Account {
        Account::local(self.log.id().clone())
    }

    pub fn state(&self, account: Account) -> AccountState {
        AccountState {
            account,
            log: self.log.clone(),
            reach: Reach::default(),
            managed_key: self.managed,
        }
    }
}

/// A local identity with nothing but its first entry.
pub fn local_state() -> AccountState {
    let p = Person::new();
    p.state(p.local())
}

/// An email account with everything set: the managed key, a linked
/// wallet, strict sign-in and "Only this device".
pub fn email_state() -> (Person, AccountState) {
    let mut p = Person::new();
    p.commit_managed();
    p.bind(&EthKey::generate());
    let account = p.local().sign_in_with_email(email("Ana@Example.com"));
    let account = account.and_then(|a| a.link_wallet(p.log.state()));
    let account = account.and_then(|a| a.set_strict(true)).expect("account");
    let mut state = p.state(account);
    state.reach.only_this_device = true;
    (p, state)
}

/// A wallet account that added an email address.
pub fn wallet_state() -> (Person, AccountState) {
    let mut p = Person::new();
    p.bind(&EthKey::generate());
    let account = p.local().connect_wallet(p.log.state());
    let account = account.and_then(|a| a.add_email(email("ana@example.com")));
    let state = p.state(account.expect("account"));
    (p, state)
}

/// The export with its top-level map changed by `change`.
pub fn edited(bytes: &[u8], change: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    let value: Value = ciborium::de::from_reader(bytes).expect("decode");
    let Value::Map(mut map) = value else {
        panic!("an export is a map")
    };
    change(&mut map);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&Value::Map(map), &mut out).expect("encode");
    out
}

/// Sets a field, or takes it out with `None`.
pub fn set(map: &mut Vec<(Value, Value)>, name: &str, value: Option<Value>) {
    map.retain(|(k, _)| k.as_text() != Some(name));
    if let Some(value) = value {
        map.push((Value::Text(name.to_string()), value));
    }
}

/// The export with one field set or taken out.
pub fn with(bytes: &[u8], name: &str, value: Option<Value>) -> Vec<u8> {
    edited(bytes, |map| set(map, name, value))
}

/// The entries of the export's log, each as its bytes.
pub fn log_of(bytes: &[u8]) -> Vec<Value> {
    let mut log = Vec::new();
    edited(bytes, |map| {
        let found = map.iter().find(|(k, _)| k.as_text() == Some("log"));
        log = found.and_then(|(_, v)| v.as_array().cloned()).expect("log");
    });
    log
}
