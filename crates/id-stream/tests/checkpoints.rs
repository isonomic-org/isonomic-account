// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Rows chained into a stream, and checkpoints over them, held to
//! `vectors/stream/vectors.txt`. To write the file again after a deliberate
//! change, run the tests with `ISONOMIC_WRITE_STREAM_VECTORS=1`.

mod common;

use common::*;
use id_core::{hex, Digest, PrincipalId, PublicKey, Signed, Signer};
use id_stream::{
    chain, row_data, verify_checkpoint, Checkpoint, Expected, Head, SignedCheckpoint, StreamError,
    StreamId, CHECKPOINT_DOMAIN,
};
use std::fmt::Write as _;
use std::time::Instant;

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
