// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The account's kinds, sign-in methods and signing out.

use iam_account::{Account, AccountError, AccountKind, Email, Method, SignOutGuard};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op};
use id_core::{KeyAlg, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

struct Person {
    log: Log,
    store: Arc<dyn KeyStore>,
    rotation: StoredKey,
    kit: StoredKey,
}

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn person() -> Person {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, k1) = (key(&store, "d1"), key(&store, "r1"), key(&store, "k1"));
    let next = vec![
        Commitment::device(&r1.public_key()),
        Commitment::recovery(&k1.public_key()),
    ];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d1.public_key())],
        next,
        100,
        &d1,
    )
    .expect("create");
    Person {
        log,
        store,
        rotation: r1,
        kit: k1,
    }
}

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

impl Person {
    /// One entry signed by the device's rotation key, which is replaced.
    fn append(&mut self, ops: Vec<Op>) {
        let label = format!("rotation-{}", self.log.state().seq + 1);
        let fresh = key(&self.store, &label);
        let next = vec![
            Commitment::device(&fresh.public_key()),
            Commitment::recovery(&self.kit.public_key()),
        ];
        let at = self.log.state().at + 10;
        self.log
            .append(ops, next, at, &self.rotation, CHECKS)
            .expect("append");
        self.rotation = fresh;
    }

    fn bind(&mut self, wallet: &EthKey) {
        let binding = wallet.bind(self.log.id());
        self.append(vec![Op::Bind(binding)]);
    }
}

fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

#[test]
fn a_computer_starts_local_with_no_method_and_no_chain_line() {
    let p = person();
    let local = Account::local(p.log.id().clone());
    assert_eq!(local.kind(), AccountKind::Local);
    assert!(!local.kind().is_account());
    assert!(local.methods().list().is_empty());
    assert!(!local.methods().managed_key);
    assert_eq!(local.chain_status(Default::default(), None), None);
    assert_eq!(
        local.sign_out_guard(1, false),
        Err(AccountError::NotSignedIn)
    );
}

#[test]
fn email_sign_in_keeps_the_identity_and_commits_a_managed_key() {
    let p = person();
    let local = Account::local(p.log.id().clone());
    let account = local
        .sign_in_with_email(email("Ana@Example.COM"))
        .expect("in");
    assert_eq!(account.id(), local.id());
    assert_eq!(account.kind(), AccountKind::Email);
    assert_eq!(account.kind().label(), "Email account");
    assert!(account.methods().managed_key);
    assert_eq!(
        account.methods().list(),
        vec![Method::Email(email("Ana@example.com"))]
    );
    assert_eq!(account.wallet_address(), None);
    assert!(!account.strict());
    // Signing in again from an account is refused.
    assert_eq!(
        account.sign_in_with_email(email("b@example.com")),
        Err(AccountError::NotLocal)
    );
}

#[test]
fn a_wallet_account_lives_at_the_wallet_the_log_proves() {
    let mut p = person();
    let local = Account::local(p.log.id().clone());
    assert_eq!(
        local.connect_wallet(p.log.state()),
        Err(AccountError::NoWallet)
    );
    let wallet = EthKey::generate();
    p.bind(&wallet);
    let account = local.connect_wallet(p.log.state()).expect("connect");
    assert_eq!(account.kind(), AccountKind::Wallet);
    assert_eq!(account.wallet_address(), Some(wallet.address()));
    assert!(!account.methods().managed_key);
    // A wallet account cannot unlink its own wallet.
    assert_eq!(
        account.unlink_wallet(p.log.state()),
        Err(AccountError::WalletIsAccount)
    );
}

#[test]
fn a_log_of_another_identity_proves_nothing() {
    let mut p = person();
    let other = person();
    p.bind(&EthKey::generate());
    let local = Account::local(other.log.id().clone());
    assert_eq!(
        local.connect_wallet(p.log.state()),
        Err(AccountError::OtherIdentity)
    );
}

#[test]
fn an_email_account_links_and_unlinks_a_wallet_without_changing_identity() {
    let mut p = person();
    let account = Account::local(p.log.id().clone())
        .sign_in_with_email(email("a@example.com"))
        .expect("in");
    let wallet = EthKey::generate();
    p.bind(&wallet);
    let linked = account.link_wallet(p.log.state()).expect("link");
    assert_eq!(linked.kind(), AccountKind::Email);
    assert_eq!(linked.id(), account.id());
    assert_eq!(linked.methods().wallet, Some(wallet.address()));
    assert_eq!(linked.wallet_address(), None);
    assert_eq!(linked.methods().list().len(), 2);

    // Unlinking waits for the log to drop the binding.
    assert_eq!(
        linked.unlink_wallet(p.log.state()),
        Err(AccountError::StillBound)
    );
    p.append(vec![Op::Unbind(id_eth::SCHEME.to_string())]);
    let unlinked = linked.unlink_wallet(p.log.state()).expect("unlink");
    assert_eq!(unlinked.methods().wallet, None);
    assert!(unlinked.methods().managed_key);
    assert_eq!(
        unlinked.unlink_wallet(p.log.state()),
        Err(AccountError::NoWallet)
    );
}

#[test]
fn a_wallet_account_adds_and_removes_an_email_with_no_managed_key() {
    let mut p = person();
    p.bind(&EthKey::generate());
    let account = Account::local(p.log.id().clone())
        .connect_wallet(p.log.state())
        .expect("connect");
    assert_eq!(account.remove_email(), Err(AccountError::NoEmail));
    let with = account.add_email(email("a@example.com")).expect("add");
    assert_eq!(with.kind(), AccountKind::Wallet);
    assert!(!with.methods().managed_key);
    let changed = with.change_email(email("b@example.com")).expect("change");
    assert_eq!(changed.methods().email, Some(email("b@example.com")));
    let without = changed.remove_email().expect("remove");
    assert_eq!(without.methods().email, None);
    // Strict sign-in is for email accounts only.
    assert_eq!(
        account.set_strict(true),
        Err(AccountError::WrongKind(AccountKind::Wallet))
    );
}

#[test]
fn changes_open_to_one_kind_are_refused_to_the_others() {
    let p = person();
    let local = Account::local(p.log.id().clone());
    let account = local
        .sign_in_with_email(email("a@example.com"))
        .expect("in");
    let e = email("b@example.com");
    assert_eq!(local.add_email(e.clone()), Err(AccountError::NotSignedIn));
    assert_eq!(
        local.change_email(e.clone()),
        Err(AccountError::NotSignedIn)
    );
    assert_eq!(local.set_strict(true), Err(AccountError::NotSignedIn));
    assert_eq!(
        local.link_wallet(p.log.state()),
        Err(AccountError::NotSignedIn)
    );
    assert_eq!(
        account.add_email(e),
        Err(AccountError::WrongKind(AccountKind::Email))
    );
    // An email account's email goes only with the managed key, which is
    // not offered here.
    assert_eq!(
        account.remove_email(),
        Err(AccountError::WrongKind(AccountKind::Email))
    );
    assert_eq!(
        account.connect_wallet(p.log.state()),
        Err(AccountError::NotLocal)
    );
}

#[test]
fn signing_out_the_last_computer_needs_a_way_back() {
    let mut p = person();
    let email_account = Account::local(p.log.id().clone())
        .sign_in_with_email(email("a@example.com"))
        .expect("in");
    let strict = email_account.set_strict(true).expect("strict");
    p.bind(&EthKey::generate());
    let wallet_account = Account::local(p.log.id().clone())
        .connect_wallet(p.log.state())
        .expect("connect");

    for account in [&email_account, &strict, &wallet_account] {
        assert_eq!(account.sign_out_guard(2, false), Ok(SignOutGuard::Proceed));
        assert_eq!(account.sign_out_guard(1, true), Ok(SignOutGuard::Proceed));
    }
    assert_eq!(
        email_account.sign_out_guard(1, false),
        Ok(SignOutGuard::WarnEmailBringsBack)
    );
    assert_eq!(
        strict.sign_out_guard(1, false),
        Ok(SignOutGuard::SaveKitFirst)
    );
    assert_eq!(
        wallet_account.sign_out_guard(1, false),
        Ok(SignOutGuard::WarnWalletBringsBack)
    );
    assert!(!strict.set_strict(false).expect("off").strict());
}

#[test]
fn there_are_exactly_two_ways_in() {
    // This match stops compiling if a third way into an account is added.
    fn way(m: &Method) -> &'static str {
        match m {
            Method::Email(_) => "email",
            Method::Wallet(_) => "wallet",
        }
    }
    let mut p = person();
    p.bind(&EthKey::generate());
    let account = Account::local(p.log.id().clone())
        .sign_in_with_email(email("a@example.com"))
        .and_then(|a| a.link_wallet(p.log.state()))
        .expect("both");
    let ways: Vec<_> = account.methods().list().iter().map(way).collect();
    assert_eq!(ways, ["email", "wallet"]);
}

#[test]
fn email_addresses_are_checked_as_typed() {
    assert_eq!(
        email("  ana@Mail.Example.org ").as_str(),
        "ana@mail.example.org"
    );
    assert_eq!(
        email("Ana.B+tag@example.com").as_str(),
        "Ana.B+tag@example.com"
    );
    for bad in [
        "",
        "ana",
        "@example.com",
        "ana@",
        "ana@example",
        "ana@@example.com",
        "ana@ex@ample.com",
        "ana b@example.com",
        "ana@example..com",
        "ana@-example.com",
        "ana@example.com.",
        "ana@exa\u{7}mple.com",
    ] {
        assert_eq!(Email::parse(bad), Err(AccountError::BadEmail), "{bad:?}");
    }
    let long = format!("{}@example.com", "a".repeat(65));
    assert_eq!(Email::parse(&long), Err(AccountError::BadEmail));
    let longest = format!("a@{}.com", "b".repeat(Email::MAX_LEN));
    assert_eq!(Email::parse(&longest), Err(AccountError::BadEmail));
}

#[test]
fn an_address_keeps_to_the_limit_once_in_lower_case() {
    // This capital letter is two bytes as typed and three in lower case, so
    // the address fits the limit as typed and not as kept.
    let typed = format!("ana@{}.org", "\u{130}".repeat(120));
    assert!(typed.len() <= Email::MAX_LEN);
    assert!(typed.to_lowercase().len() > Email::MAX_LEN);
    assert_eq!(Email::parse(&typed), Err(AccountError::BadEmail));

    // A shorter one is kept, and what is kept reads back as itself.
    let typed = format!("ana@{}.org", "\u{130}".repeat(20));
    let kept = email(&typed);
    assert!(kept.as_str().len() > typed.len() && kept.as_str().len() <= Email::MAX_LEN);
    assert_eq!(Email::parse(kept.as_str()), Ok(kept));
}
