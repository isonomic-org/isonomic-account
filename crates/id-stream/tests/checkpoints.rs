// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Rows chained into a stream, and checkpoints over them, held to
//! `vectors/stream/vectors.txt`. To write the file again after a deliberate
//! change, run the tests with `ISONOMIC_WRITE_STREAM_VECTORS=1`.

use id_core::log::{replay, Commitment, Directory, Kind, Log, Op};
use id_core::{hex, Digest, Error, KeyAlg, PrincipalId, PublicKey, Signed, Signer};
use id_stream::{
    chain, chain_bytes, row_data, verify_checkpoint, Checkpoint, Expected, Head, KeyHistory,
    SignedCheckpoint, Standing, StreamError, StreamId, CHECKPOINT_DOMAIN,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fmt::Write as _;
use std::time::Instant;

/// An Ed25519 key made from a number, so every run is the same.
struct Ed(Ed25519KeyPair);

impl Ed {
    fn new(n: u64) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&n.to_be_bytes());
        seed[31] = 0x57;
        Ed(Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed"))
    }
}

impl Signer for Ed {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyAlg::Ed25519, self.0.public_key().as_ref().to_vec()).expect("key")
    }
    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(framed).as_ref().to_vec())
    }
}

const STREAM: StreamId = StreamId([0x51; 16]);
const NOW: u64 = 1_000;

fn rows(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("row {i}").into_bytes()).collect()
}

fn head_of(stream: &StreamId, rows: &[Vec<u8>]) -> Head {
    let mut at = None;
    for row in rows {
        at = Some(chain_bytes(stream, at.as_ref(), row).expect("chain"));
    }
    at.expect("at least one row")
}

fn digests(rows: &[Vec<u8>]) -> Vec<Digest> {
    rows.iter().map(|r| row_data(r)).collect()
}

/// An author whose log adds `first`, then replaces it with `second`.
struct Author {
    log: Log,
    first: Ed,
    second: Ed,
    rotation: [Ed; 2],
}

fn author() -> Author {
    let first = Ed::new(1);
    let rotation = [Ed::new(100), Ed::new(101)];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(first.public_key())],
        vec![Commitment::device(&rotation[0].public_key())],
        100,
        &first,
    )
    .expect("create");
    Author {
        log,
        first,
        second: Ed::new(2),
        rotation,
    }
}

impl Author {
    /// Replaces the first key with the second at stated time 200.
    fn replace(&mut self) {
        let ops = vec![
            Op::RemoveKey(self.first.public_key()),
            Op::add(self.second.public_key()),
        ];
        let next = vec![Commitment::device(&self.rotation[1].public_key())];
        self.log
            .append(ops, next, 200, &self.rotation[0], &[])
            .expect("replace");
    }

    fn directory(&self) -> Directory {
        let mut dir = Directory::default();
        dir.accept(self.log.entries(), &[]).expect("accept");
        dir
    }

    fn checkpoint(&self, by: &Ed, head: Head, at: u64) -> SignedCheckpoint {
        Checkpoint::new(self.log.id().clone(), STREAM, head, at)
            .sign(by)
            .expect("sign")
    }
}

#[test]
fn a_checkpoint_over_the_whole_stream_verifies() {
    let a = author();
    let rows = rows(5);
    let cp = a.checkpoint(&a.first, head_of(&STREAM, &rows), 150);
    let dir = a.directory();
    let checked = verify_checkpoint(
        &cp,
        Expected {
            stream: &STREAM,
            author: a.log.id(),
            from: None,
        },
        digests(&rows),
        &dir,
        NOW,
        None,
    )
    .expect("verifies");
    assert!(checked.is_verified());
    assert_eq!(checked.id, cp.id());
    assert_eq!(checked.checkpoint.seq, 4);
}

#[test]
fn changing_any_row_breaks_it() {
    let a = author();
    let rows = rows(6);
    let cp = a.checkpoint(&a.first, head_of(&STREAM, &rows), 150);
    let dir = a.directory();
    let check = |d: Vec<Digest>| {
        verify_checkpoint(
            &cp,
            Expected {
                stream: &STREAM,
                author: a.log.id(),
                from: None,
            },
            d,
            &dir,
            NOW,
            None,
        )
    };
    for i in 0..rows.len() {
        let mut d = digests(&rows);
        d[i] = row_data(b"changed");
        assert_eq!(check(d).err(), Some(StreamError::Broken), "row {i}");
    }
    let mut swapped = digests(&rows);
    swapped.swap(1, 2);
    assert_eq!(check(swapped).err(), Some(StreamError::Broken));
    let mut dropped = digests(&rows);
    dropped.remove(3);
    assert_eq!(check(dropped).err(), Some(StreamError::Short));
    let mut doubled = digests(&rows);
    doubled.insert(3, doubled[3]);
    assert_eq!(check(doubled).err(), Some(StreamError::Extra));
    let mut inserted = digests(&rows);
    inserted.insert(0, row_data(b"new"));
    assert_eq!(check(inserted).err(), Some(StreamError::Extra));
    assert_eq!(check(Vec::new()).err(), Some(StreamError::Short));
}

#[test]
fn another_stream_is_refused() {
    let a = author();
    let rows = rows(3);
    let other = StreamId([0x52; 16]);
    let dir = a.directory();
    let cp = a.checkpoint(&a.first, head_of(&STREAM, &rows), 150);
    assert_eq!(
        verify_checkpoint(
            &cp,
            Expected {
                stream: &other,
                author: a.log.id(),
                from: None
            },
            digests(&rows),
            &dir,
            NOW,
            None
        )
        .err(),
        Some(StreamError::WrongStream)
    );
    // The same rows chained under another stream do not reach the head.
    assert_ne!(head_of(&other, &rows), head_of(&STREAM, &rows));
}

#[test]
fn a_checkpoint_signed_for_another_purpose_is_refused() {
    let a = author();
    let rows = rows(2);
    let body = Checkpoint::new(a.log.id().clone(), STREAM, head_of(&STREAM, &rows), 150);
    let payload = id_core::to_cbor(&body).expect("encode");
    for domain in [id_core::log::DOMAIN, "grant", "transfer"] {
        let sealed = Signed::seal(domain, payload.clone(), &a.first).expect("seal");
        let cp = SignedCheckpoint::from_bytes(&sealed.to_bytes().expect("encode")).expect("decode");
        assert_eq!(
            verify_checkpoint(
                &cp,
                Expected {
                    stream: &STREAM,
                    author: a.log.id(),
                    from: None
                },
                digests(&rows),
                &a.directory(),
                NOW,
                None
            )
            .err(),
            Some(StreamError::BadSignature)
        );
    }
    let sealed = Signed::seal(CHECKPOINT_DOMAIN, payload, &a.first).expect("seal");
    let cp = SignedCheckpoint::from_bytes(&sealed.to_bytes().expect("encode")).expect("decode");
    assert!(verify_checkpoint(
        &cp,
        Expected {
            stream: &STREAM,
            author: a.log.id(),
            from: None
        },
        digests(&rows),
        &a.directory(),
        NOW,
        None
    )
    .expect("verifies")
    .is_verified());
}

#[test]
fn a_suffix_verifies_from_a_trusted_earlier_point() {
    let a = author();
    let rows = rows(10);
    let dir = a.directory();
    let cp = a.checkpoint(&a.first, head_of(&STREAM, &rows), 150);
    let earlier = head_of(&STREAM, &rows[..4]);
    let tail = digests(&rows[4..]);
    assert!(verify_checkpoint(
        &cp,
        Expected {
            stream: &STREAM,
            author: a.log.id(),
            from: Some(&earlier)
        },
        tail.clone(),
        &dir,
        NOW,
        None
    )
    .expect("suffix")
    .is_verified());
    // A wrong starting point does not reach the head.
    let wrong = Head {
        seq: 3,
        digest: row_data(b"not the fourth row"),
    };
    assert_eq!(
        verify_checkpoint(
            &cp,
            Expected {
                stream: &STREAM,
                author: a.log.id(),
                from: Some(&wrong)
            },
            tail,
            &dir,
            NOW,
            None
        )
        .err(),
        Some(StreamError::Broken)
    );
    // Starting at the checkpoint itself needs no rows.
    let all = head_of(&STREAM, &rows);
    assert!(verify_checkpoint(
        &cp,
        Expected {
            stream: &STREAM,
            author: a.log.id(),
            from: Some(&all)
        },
        [],
        &dir,
        NOW,
        None
    )
    .is_ok());
    // A starting point past the checkpoint is refused.
    let early = a.checkpoint(&a.first, earlier, 150);
    assert_eq!(
        verify_checkpoint(
            &early,
            Expected {
                stream: &STREAM,
                author: a.log.id(),
                from: Some(&all)
            },
            [],
            &dir,
            NOW,
            None
        )
        .err(),
        Some(StreamError::BeyondCheckpoint)
    );
}

#[test]
fn a_checkpoint_from_a_removed_key_is_reported_and_not_verified() {
    let mut a = author();
    let rows = rows(3);
    let head = head_of(&STREAM, &rows);
    let old = a.checkpoint(&a.first, head, 150);
    a.replace();
    let dir = a.directory();
    let history = KeyHistory::from_log(a.log.entries(), &[]).expect("history");
    let check = |cp: &SignedCheckpoint, h: Option<&KeyHistory>| {
        verify_checkpoint(
            cp,
            Expected {
                stream: &STREAM,
                author: a.log.id(),
                from: None,
            },
            digests(&rows),
            &dir,
            NOW,
            h,
        )
        .expect("rows")
    };

    let seen = check(&old, Some(&history));
    assert_eq!(
        seen.standing,
        Standing::Earlier {
            added: (0, 100),
            removed: (1, 200)
        }
    );
    assert!(!seen.is_verified());
    assert_eq!(check(&old, None).standing, Standing::NotTheAuthors);

    // Stated after the removal, or before the key was added.
    let late = a.checkpoint(&a.first, head, 200);
    assert_eq!(
        check(&late, Some(&history)).standing,
        Standing::OutsidePeriod
    );
    let early = a.checkpoint(&a.first, head, 99);
    assert_eq!(
        check(&early, Some(&history)).standing,
        Standing::OutsidePeriod
    );

    // A holder of the removed key can backdate: reported, never accepted.
    let backdated = a.checkpoint(&a.first, head, 120);
    let seen = check(&backdated, Some(&history));
    assert!(matches!(seen.standing, Standing::Earlier { .. }));
    assert!(!seen.is_verified());

    // A stranger's key, and someone else's history.
    let stranger = a.checkpoint(&Ed::new(9), head, 150);
    assert_eq!(
        check(&stranger, Some(&history)).standing,
        Standing::NotTheAuthors
    );
    let other = author_with_seed(7);
    let theirs = KeyHistory::from_log(other.log.entries(), &[]).expect("history");
    assert_eq!(check(&old, Some(&theirs)).standing, Standing::NotTheAuthors);

    // An old history that still holds the key, given to a resolver that
    // knows better, is not taken as proof either way.
    let stale = KeyHistory::from_log(&a.log.entries()[..1], &[]).expect("history");
    assert_eq!(check(&old, Some(&stale)).standing, Standing::NotTheAuthors);

    // The fix: the author signs the same head again with a current key.
    let again = a.checkpoint(&a.second, head, 300);
    assert!(check(&again, Some(&history)).is_verified());
}

fn author_with_seed(n: u64) -> Author {
    let first = Ed::new(n * 10);
    let rotation = [Ed::new(n * 10 + 1), Ed::new(n * 10 + 2)];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(first.public_key())],
        vec![Commitment::device(&rotation[0].public_key())],
        100,
        &first,
    )
    .expect("create");
    Author {
        log,
        first,
        second: Ed::new(n * 10 + 3),
        rotation,
    }
}

/// A small, fixed pseudo-random sequence (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

#[test]
fn the_history_ends_with_the_keys_replay_ends_with() {
    for run in 0..20u64 {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ run);
        let first = Ed::new(10_000 + run);
        let mut rotation = Ed::new(20_000 + run * 100);
        let mut log = Log::create(
            Kind::Person,
            None,
            vec![Op::add(first.public_key())],
            vec![Commitment::device(&rotation.public_key())],
            100,
            &first,
        )
        .expect("create");
        let pool: Vec<Ed> = (0..6).map(|i| Ed::new(30_000 + run * 10 + i)).collect();
        for step in 1..30u64 {
            let mut ops = Vec::new();
            for _ in 0..(rng.next() % 3) {
                let key = pool[(rng.next() % pool.len() as u64) as usize].public_key();
                ops.push(if rng.next() % 2 == 0 {
                    Op::add(key)
                } else {
                    Op::RemoveKey(key)
                });
            }
            let next = Ed::new(20_000 + run * 100 + step);
            log.append(
                ops,
                vec![Commitment::device(&next.public_key())],
                100 + step,
                &rotation,
                &[],
            )
            .expect("append");
            rotation = next;
        }
        // After every entry, not only the last.
        for end in 1..=log.entries().len() {
            let entries = &log.entries()[..end];
            let state = replay(entries, &[]).expect("replay");
            let history = KeyHistory::from_log(entries, &[]).expect("history");
            let held: Vec<&PublicKey> = history.current_keys().collect();
            let want: Vec<&PublicKey> = state.keys.keys().collect();
            assert_eq!(held, want, "run {run}, {end} entries");
            assert_eq!(history.head(), state.head);
        }
    }
}

#[test]
fn a_key_removed_added_and_removed_again_has_two_periods() {
    let a = author();
    let key = Ed::new(5);
    let r: Vec<Ed> = (0..4).map(|i| Ed::new(500 + i)).collect();
    let mut log = a.log.clone();
    let mut rotation = &a.rotation[0];
    let steps = [
        (vec![Op::add(key.public_key())], 110),
        (vec![Op::RemoveKey(key.public_key())], 120),
        (vec![Op::add(key.public_key())], 130),
        (vec![Op::RemoveKey(key.public_key())], 140),
    ];
    for (i, (ops, at)) in steps.into_iter().enumerate() {
        let next = vec![Commitment::device(&r[i].public_key())];
        log.append(ops, next, at, rotation, &[]).expect("append");
        rotation = &r[i];
    }
    let history = KeyHistory::from_log(log.entries(), &[]).expect("history");
    let periods = history.periods(&key.public_key());
    assert_eq!(periods.len(), 2);
    assert_eq!(
        (periods[0].added, periods[0].removed),
        ((1, 110), Some((2, 120)))
    );
    assert_eq!(
        (periods[1].added, periods[1].removed),
        ((3, 130), Some((4, 140)))
    );
    assert!(!periods[0].contains(125) && periods[1].contains(135));
}

#[test]
fn a_checkpoint_by_someone_else_is_refused() {
    let a = author();
    let mallory = author_with_seed(8);
    let rows = rows(3);
    // Mallory's own current key, over rows she made up for A's stream.
    let cp = mallory.checkpoint(&mallory.first, head_of(&STREAM, &rows), 150);
    let mut dir = a.directory();
    dir.accept(mallory.log.entries(), &[]).expect("accept");
    let expected = Expected {
        stream: &STREAM,
        author: a.log.id(),
        from: None,
    };
    assert_eq!(
        verify_checkpoint(&cp, expected, digests(&rows), &dir, NOW, None).err(),
        Some(StreamError::WrongAuthor)
    );
}

#[test]
fn other_versions_a_wrong_start_and_a_full_stream_are_refused() {
    let a = author();
    let rows = rows(3);
    let dir = a.directory();
    let head = head_of(&STREAM, &rows);
    let expect = |from| Expected {
        stream: &STREAM,
        author: a.log.id(),
        from,
    };

    let mut body = Checkpoint::new(a.log.id().clone(), STREAM, head, 150);
    body.version = 2;
    let later = body.sign(&a.first).expect("sign");
    assert_eq!(
        verify_checkpoint(&later, expect(None), digests(&rows), &dir, NOW, None).err(),
        Some(StreamError::UnsupportedVersion)
    );
    assert!(SignedCheckpoint::from_bytes(&later.to_bytes().expect("encode")).is_err());

    let cp = a.checkpoint(&a.first, head, 150);
    let elsewhere = Head {
        seq: head.seq,
        digest: row_data(b"another head"),
    };
    assert_eq!(
        verify_checkpoint(&cp, expect(Some(&elsewhere)), [], &dir, NOW, None).err(),
        Some(StreamError::Broken)
    );
    assert_eq!(
        verify_checkpoint(&cp, expect(Some(&head)), [row_data(b"x")], &dir, NOW, None).err(),
        Some(StreamError::Extra)
    );

    let last = Head {
        seq: u64::MAX,
        digest: head.digest,
    };
    assert_eq!(
        chain(&STREAM, Some(&last), &row_data(b"x")).err(),
        Some(StreamError::Full)
    );
}

#[test]
fn ten_thousand_rows_and_one_checkpoint_are_quick() {
    let a = author();
    let rows = rows(10_000);
    let start = Instant::now();
    let head = head_of(&STREAM, &rows);
    let chained = start.elapsed();
    let start = Instant::now();
    let cp = a.checkpoint(&a.first, head, 150);
    let signed = start.elapsed();
    let dir = a.directory();
    let start = Instant::now();
    let checked = verify_checkpoint(
        &cp,
        Expected {
            stream: &STREAM,
            author: a.log.id(),
            from: None,
        },
        digests(&rows),
        &dir,
        NOW,
        None,
    )
    .expect("verifies");
    let verified = start.elapsed();
    assert!(checked.is_verified());
    println!("chain 10,000 rows: {chained:?}; sign one checkpoint: {signed:?}; verify it over the rows: {verified:?}");
    assert!(chained.as_secs() < 10);
}

#[test]
fn the_vectors_hold() {
    let a = author();
    let rows = rows(3);
    let mut out = String::new();
    let mut at: Option<Head> = None;
    for (i, row) in rows.iter().enumerate() {
        let data = row_data(row);
        let next = chain(&STREAM, at.as_ref(), &data).expect("chain");
        writeln!(out, "row.{i}.bytes {}", hex(row)).expect("write");
        writeln!(out, "row.{i}.data {}", data.to_hex()).expect("write");
        writeln!(out, "row.{i}.digest {}", next.digest.to_hex()).expect("write");
        at = Some(next);
    }
    let author = PrincipalId::new("iso:test:author").expect("id");
    let cp = Checkpoint::new(author.clone(), STREAM, at.expect("rows"), 150)
        .sign(&a.first)
        .expect("sign");
    let key = a.first.public_key().fingerprint();
    writeln!(out, "checkpoint.key {}", key.to_hex()).expect("write");
    writeln!(
        out,
        "checkpoint.bytes {}",
        hex(&cp.to_bytes().expect("encode"))
    )
    .expect("write");
    writeln!(out, "checkpoint.id {}", cp.id().to_hex()).expect("write");

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/stream/vectors.txt"
    );
    if std::env::var_os("ISONOMIC_WRITE_STREAM_VECTORS").is_some() {
        std::fs::write(path, &out).expect("write vectors");
    }
    let pinned = std::fs::read_to_string(path).expect("vectors/stream/vectors.txt");
    assert_eq!(out, pinned);

    // The pinned bytes decode, keep their ID and verify over the rows.
    let line = |name: &str| {
        pinned
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")))
            .expect("line")
            .to_string()
    };
    let bytes = unhex(&line("checkpoint.bytes"));
    let back = SignedCheckpoint::from_bytes(&bytes).expect("decode");
    assert_eq!(back.id().to_hex(), line("checkpoint.id"));
    assert_eq!(
        back.envelope().signer().fingerprint().to_hex(),
        line("checkpoint.key")
    );
    let one = One(author.clone(), a.first.public_key());
    let expected = Expected {
        stream: &STREAM,
        author: &author,
        from: None,
    };
    let checked =
        verify_checkpoint(&back, expected, digests(&rows), &one, NOW, None).expect("verifies");
    assert!(checked.is_verified());
}

/// A resolver that knows one key of one principal.
struct One(PrincipalId, PublicKey);

impl id_core::KeyResolver for One {
    fn is_current_key(&self, who: &PrincipalId, key: &PublicKey, _at: u64) -> bool {
        *who == self.0 && *key == self.1
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}
