// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Signing in: email sign-in on this computer, a new computer let in with
//! the email code, connecting a wallet, and a new computer reading the
//! account's log and its computers.

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use iam_account::managed::{admission_next, admit_entry, commit_managed_entry};
use iam_account::{devices, new_computers, Account, Email, JoinWay};
use iam_bench::{
    email_account, joining, managed_key, person, rotation, sign_in_next, wallet_log, ETH, T0,
};
use id_core::log::Log;
use id_core::Signer;
use std::hint::black_box;

fn email(c: &mut Criterion) {
    let mut group = c.benchmark_group("account/email");
    let log = person(1);
    let key = managed_key(1).public_key().fingerprint();
    let (signer, next) = (rotation(1), sign_in_next());
    group.bench_function("sign_in", |b| {
        b.iter_batched(
            || (log.clone(), next.clone()),
            |(mut log, next)| {
                let local = Account::local(log.id().clone());
                let email = Email::parse("ana@example.com").expect("address");
                let account = local.sign_in_with_email(email).expect("in");
                commit_managed_entry(&mut log, key, next, T0 + 1, &signer, &[]).expect("entry");
                account
            },
            BatchSize::SmallInput,
        );
    });
    let start = email_account();
    let (join, keys) = joining();
    let m1 = managed_key(1);
    group.bench_function("admit_new_computer", |b| {
        b.iter_batched(
            || start.log.clone(),
            |mut log| {
                start.account.admit(JoinWay::EmailCode).expect("code alone");
                let next = admission_next(log.state(), keys, join.rotation);
                admit_entry(&mut log, join.clone(), keys, next, T0 + 2, &m1, &[])
                    .map(|s| s.seq)
                    .expect("admitted")
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

fn wallet(c: &mut Criterion) {
    let mut group = c.benchmark_group("account/wallet");
    let log = wallet_log();
    let local = Account::local(log.id().clone());
    group.bench_function("connect", |b| {
        b.iter(|| {
            local
                .connect_wallet(black_box(log.state()))
                .expect("connect")
        })
    });
    let entries = log.entries().to_vec();
    group.bench_function("open_log", |b| {
        b.iter_batched(
            || entries.clone(),
            |e| Log::open(e, &[ETH]).expect("opens"),
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

fn computers(c: &mut Criterion) {
    let mut group = c.benchmark_group("account/computers");
    let mut log = email_account().log;
    let (join, keys) = joining();
    let next = admission_next(log.state(), keys, join.rotation);
    admit_entry(&mut log, join, keys, next, T0 + 2, &managed_key(1), &[]).expect("admitted");
    let before = devices(&email_account().log);
    group.bench_function("devices_and_notice", |b| {
        b.iter(|| new_computers(&before, &devices(black_box(&log))))
    });
    group.finish();
}

criterion_group!(benches, email, wallet, computers);
criterion_main!(benches);
