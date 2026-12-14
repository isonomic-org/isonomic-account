// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An account read from a key log built from the input: its computers, how
//! it compares with a head stored on the chain, its wallet, and the entries
//! that commit, use and remove the email login's key or sign a computer
//! out. A refused entry changes nothing; an accepted one does what its step
//! says and no more, and the log still verifies from its first entry.
#![no_main]

use iam_account::managed::{self, Handover, Joining};
use iam_account::{
    anchor_status, confirmed_len, devices, new_computers, sign_out_entry, Account, AccountError,
    AccountKind, Anchor, AnchorStatus, Email, JoinWay,
};
use id_core::log::{replay, Commitment, Entry, Log, Op, Role, State, DOMAIN};
use id_core::{from_cbor, Digest, Signer};
use id_fuzz::{build_log, checks, commitments, key, name, Reader};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;

fn of_role(state: &State, role: Role) -> BTreeSet<Digest> {
    let of = state.next.iter().filter(|c| c.role == role);
    of.map(|c| c.key).collect()
}

fn committed(state: &State, key: &Digest) -> bool {
    state.next.iter().any(|c| c.key == *key)
}

/// The account's computers and its standing against a stored head.
fn read(log: &Log, r: &mut Reader<'_>) {
    let (entries, state) = (log.entries(), log.state());
    let computers = devices(log);
    let keys: BTreeSet<_> = computers.iter().map(|d| &d.key).collect();
    assert_eq!(keys.len(), computers.len());
    assert_eq!(keys, state.keys.keys().collect::<BTreeSet<_>>());
    assert!(computers.windows(2).all(|w| w[0].added_in <= w[1].added_in));
    for computer in &computers {
        let entry = &entries[usize::try_from(computer.added_in).expect("a position")];
        let entry: Entry = from_cbor(entry.payload()).expect("a verified entry decodes");
        assert_eq!(entry.at, computer.added_at);
        let adds = |op: &Op| matches!(op, Op::AddKey { key, .. } if *key == computer.key);
        assert!(entry.ops.iter().any(adds));
    }
    assert!(new_computers(&computers, &computers).is_empty());
    assert_eq!(new_computers(&[], &computers), computers);

    assert_eq!(anchor_status(log, None), AnchorStatus::NotAnchored);
    assert_eq!(confirmed_len(log, None), 0);
    let at = usize::from(r.byte()) % entries.len();
    let position = at as u64;
    let head = entries[at].id(DOMAIN);
    let anchor = Some(Anchor { position, head });
    let status = if at + 1 == entries.len() {
        AnchorStatus::Anchored
    } else {
        AnchorStatus::Pending { anchored: position }
    };
    assert_eq!(anchor_status(log, anchor), status);
    assert_eq!(confirmed_len(log, anchor), at + 1);
    let mut bytes = *head.as_bytes();
    bytes[at % 32] ^= 1;
    let other = Some(Anchor {
        position,
        head: Digest::from_bytes(bytes),
    });
    assert_eq!(
        anchor_status(log, other),
        AnchorStatus::Fork { at: position }
    );
    assert_eq!(confirmed_len(log, other), 0);
    let far = (entries.len() as u64).saturating_add(u64::MAX >> (r.byte() % 64));
    let ahead = Some(Anchor {
        position: far,
        head,
    });
    assert_eq!(
        anchor_status(log, ahead),
        AnchorStatus::Behind { anchored: far }
    );
    assert_eq!(confirmed_len(log, ahead), 0);
}

/// The account as its kinds, with the wallet the log binds.
fn kinds(log: &Log, r: &mut Reader<'_>) {
    let state = log.state();
    let wallet = id_eth::bound_address(state);
    assert_eq!(
        wallet.is_some(),
        state.bindings.contains_key(id_eth::SCHEME)
    );
    let local = Account::local(state.id.clone());
    match local.connect_wallet(state) {
        Ok(account) => {
            assert_eq!(account.kind(), AccountKind::Wallet);
            assert!(wallet.is_some() && account.wallet_address() == wallet);
            assert_eq!(
                account.unlink_wallet(state),
                Err(AccountError::WalletIsAccount)
            );
            assert!(account.admit(JoinWay::EmailCode).is_err());
        }
        Err(e) => assert_eq!((e, wallet), (AccountError::NoWallet, None)),
    }
    let email = Email::parse("someone@example.com").expect("an address");
    let by_email = local
        .sign_in_with_email(email)
        .expect("a local identity signs in");
    match by_email.link_wallet(state) {
        Ok(account) => {
            assert!(wallet.is_some() && account.methods().wallet == wallet);
            assert_eq!(account.wallet_address(), None);
            assert_eq!(account.unlink_wallet(state), Err(AccountError::StillBound));
        }
        Err(e) => assert_eq!((e, wallet), (AccountError::NoWallet, None)),
    }
    let stranger = Account::local(name(r.byte()));
    assert_eq!(
        stranger.connect_wallet(state),
        Err(AccountError::OtherIdentity)
    );
    let strict = by_email
        .set_strict(r.byte() & 1 == 1)
        .expect("an email account");
    assert_eq!(strict.admit(JoinWay::EmailCode).is_ok(), !strict.strict());
    let _ = strict.sign_out_guard(state.keys.len(), r.byte() & 1 == 1);
}

/// One account entry, tried on the log.
fn step(log: &mut Log, r: &mut Reader<'_>) {
    let checks = checks();
    let before = log.state().clone();
    let len = log.entries().len();
    let (what, pick, exact) = (r.byte(), r.byte(), r.byte() & 1 == 1);
    let signer = key(what >> 2);
    let signed_by = signer.public_key().fingerprint();
    let subject = key(pick).public_key();
    let other = key(pick >> 3).public_key();
    let at = before.at + u64::from(pick >> 6);
    let without = |gone: &[Digest]| -> Vec<Commitment> {
        let kept = before.next.iter().filter(|c| !gone.contains(&c.key));
        kept.copied().collect()
    };
    let result = match what % 4 {
        0 => {
            let login = subject.fingerprint();
            let mut next = without(&[signed_by]);
            next.extend([Commitment::device(&other), managed::managed(login)]);
            let next = if exact { next } else { commitments(r) };
            managed::commit_managed_entry(log, login, next, at, signer, &checks)
                .cloned()
                .inspect(|after| {
                    assert!(managed::has_managed(after, &login));
                    assert!(!committed(&before, &login) && !committed(after, &signed_by));
                    assert_eq!(after.keys, before.keys);
                    assert_eq!(
                        of_role(after, Role::Recovery),
                        of_role(&before, Role::Recovery)
                    );
                    assert_eq!(after.next.len(), before.next.len() + 1);
                })
        }
        1 => {
            let keys = Handover {
                now: signed_by,
                then: subject.fingerprint(),
            };
            let joining = Joining {
                key: other.clone(),
                rotation: key(r.byte()).public_key().fingerprint(),
            };
            let next = managed::admission_next(&before, keys, joining.rotation);
            let next = if exact { next } else { commitments(r) };
            managed::admit_entry(log, joining.clone(), keys, next, at, signer, &checks)
                .cloned()
                .inspect(|after| {
                    assert!(managed::has_managed(&before, &keys.now));
                    assert!(!committed(after, &keys.now));
                    assert!(managed::has_managed(after, &keys.then));
                    assert!(managed::has_managed(after, &joining.rotation));
                    assert!(!before.keys.contains_key(&other) && after.keys.contains_key(&other));
                    assert_eq!(after.keys.len(), before.keys.len() + 1);
                    assert_eq!(
                        of_role(after, Role::Recovery),
                        of_role(&before, Role::Recovery)
                    );
                    assert_eq!(after.next.len(), before.next.len() + 1);
                })
        }
        2 => {
            let login = subject.fingerprint();
            let mut next = without(&[signed_by, login]);
            next.push(Commitment::recovery(&other));
            let next = if exact { next } else { commitments(r) };
            managed::remove_managed_entry(log, login, next, at, signer, &checks)
                .cloned()
                .inspect(|after| {
                    assert!(managed::has_managed(&before, &login));
                    assert!(!committed(after, &login));
                    assert_eq!(after.keys, before.keys);
                    let mut devices = of_role(&before, Role::Device);
                    devices.remove(&login);
                    assert_eq!(of_role(after, Role::Device), devices);
                })
        }
        _ => {
            let next = if exact {
                without(&[signed_by])
            } else {
                commitments(r)
            };
            sign_out_entry(log, &subject, next, at, signer, &checks)
                .cloned()
                .inspect(|after| {
                    assert!(before.keys.contains_key(&subject));
                    assert!(!after.keys.contains_key(&subject));
                    assert_eq!(after.keys.len() + 1, before.keys.len());
                })
        }
    };
    match result {
        Ok(after) => {
            assert_eq!(log.entries().len(), len + 1);
            assert_eq!(log.state(), &after);
            assert_eq!(replay(log.entries(), &checks).as_ref(), Ok(&after));
        }
        Err(_) => {
            assert_eq!(log.entries().len(), len);
            assert_eq!(log.state(), &before);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    let Some(built) = build_log(&mut r, 6) else {
        return;
    };
    let mut log = Log::open(built.entries, &checks()).expect("a verified log opens");
    read(&log, &mut r);
    kinds(&log, &mut r);
    for _ in 0..6 {
        if r.is_empty() {
            break;
        }
        step(&mut log, &mut r);
    }
    read(&log, &mut r);
    kinds(&log, &mut r);
});
