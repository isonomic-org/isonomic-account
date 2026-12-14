// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The recovery kit: making one and deriving what it holds, and opening
//! one from typed words to find the key that signs the recovery.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use iam_bench::{kit, person_with, recovered, KIT_WORDS};
use id_core::Signer;
use id_recovery::RecoveryKit;
use std::hint::black_box;

fn derive(c: &mut Criterion) {
    let kit = kit();
    let mut group = c.benchmark_group("kit/derive");
    group.bench_function("generate", |b| b.iter(RecoveryKit::generate));
    group.bench_function("phrase", |b| b.iter(|| kit.phrase()));
    group.bench_function("recovery_key", |b| {
        b.iter(|| kit.recovery_key(black_box(7)).public_key())
    });
    group.bench_function("commitment", |b| b.iter(|| kit.commitment(black_box(0))));
    group.bench_function("eth_key", |b| b.iter(|| kit.eth_key().address()));
    group.finish();
}

fn open(c: &mut Criterion) {
    let mut group = c.benchmark_group("kit/open");
    group.bench_function("restore", |b| {
        b.iter(|| RecoveryKit::restore(black_box(KIT_WORDS)).expect("valid"))
    });
    let kit = kit();
    for index in [0u32, 16, 256, 4095] {
        let log = recovered(index);
        group.bench_with_input(BenchmarkId::new("find", index), log.state(), |b, s| {
            b.iter(|| kit.find(black_box(s)).expect("found"))
        });
    }
    // Another person's kit: nothing matches, so every key is tried.
    let other = person_with(1, RecoveryKit::generate().commitment(0));
    group.sample_size(10);
    group.bench_function("find_not_this_kit", |b| {
        b.iter(|| assert!(kit.find(black_box(other.state())).is_none()))
    });
    group.finish();
}

criterion_group!(benches, derive, open);
criterion_main!(benches);
