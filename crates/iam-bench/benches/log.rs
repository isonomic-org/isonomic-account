// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log: appending one entry, verifying a whole log, and a verifier
//! taking a continuation of a log it knows.

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use iam_bench::{append_rotation, kit, person, rotation, T0};
use id_core::log::Commitment;
use id_core::log::{replay, Directory};
use id_core::Signer;
use std::hint::black_box;

/// Log lengths measured. 4096 is the longest a log may grow.
fn device(key: &dyn Signer) -> Commitment {
    Commitment::device(&key.public_key())
}

const LENGTHS: [usize; 4] = [1, 16, 256, 4096];

fn append(c: &mut Criterion) {
    let recovery = kit().commitment(0);
    let mut group = c.benchmark_group("log/append");
    for len in LENGTHS {
        if len == 4096 {
            continue; // a full log refuses to grow
        }
        let log = person(len);
        // Keys are derived before timing, so only the append is measured.
        let n = len as u64;
        let (signer, next) = (rotation(n), vec![device(&rotation(n + 1)), recovery]);
        group.bench_function(BenchmarkId::from_parameter(len), |b| {
            b.iter_batched(
                || (log.clone(), next.clone()),
                |(mut log, next)| {
                    log.append(Vec::new(), next, T0 + n, &signer, &[])
                        .map(|s| s.seq)
                        .expect("append")
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("log/replay");
    group.sample_size(20);
    for len in LENGTHS {
        let log = person(len);
        group.bench_with_input(BenchmarkId::from_parameter(len), log.entries(), |b, e| {
            b.iter(|| replay(black_box(e), &[]).expect("verifies"));
        });
    }
    group.finish();
}

fn accept(c: &mut Criterion) {
    let recovery = kit().commitment(0);
    let mut group = c.benchmark_group("log/directory_accept_next");
    group.sample_size(20);
    for len in [16, 256] {
        let old = person(len);
        let mut new = old.clone();
        append_rotation(&mut new, len as u64, recovery).expect("append");
        let mut known = Directory::default();
        known.accept(old.entries(), &[]).expect("accept");
        group.bench_with_input(BenchmarkId::from_parameter(len), new.entries(), |b, e| {
            b.iter_batched(
                || known.clone(),
                |mut dir| {
                    dir.accept(black_box(e), &[])
                        .map(|s| s.seq)
                        .expect("accept")
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, append, verify, accept);
criterion_main!(benches);
