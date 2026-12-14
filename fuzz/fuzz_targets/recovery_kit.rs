// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The first 32 bytes as a recovery kit's seed, written out as 24 words
//! here, apart from the crate. The crate must read the words back as typed
//! in any case and spacing, give the same keys for them every time, and
//! find its own recovery key in a log that commits to it. A phrase with a
//! word missing, a word not on the list or a word changed is refused, or is
//! another kit.
#![no_main]

use id_core::log::{Commitment, Kind, Log, Op};
use id_core::Signer;
use id_fuzz::key;
use id_recovery::{word_list, Phrase, PhraseError, RecoveryKit, PHRASE_WORDS};
use libfuzzer_sys::fuzz_target;
use ring::digest::{digest, SHA256};

/// The 24 word numbers of a seed: its 256 bits and the first byte of its
/// SHA-256, cut into 11-bit numbers.
fn numbers(seed: &[u8; 32]) -> Vec<usize> {
    let mut bits = seed.to_vec();
    bits.push(digest(&SHA256, seed).as_ref()[0]);
    let bit = |i: usize| usize::from(bits[i / 8] >> (7 - i % 8) & 1);
    (0..PHRASE_WORDS)
        .map(|w| (0..11).fold(0, |n, i| n << 1 | bit(w * 11 + i)))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((seed, rest)) = data.split_first_chunk::<32>() else {
        return;
    };
    let list = word_list();
    let mut words: Vec<&str> = numbers(seed).into_iter().map(|n| list[n]).collect();
    let plain = words.join(" ");
    let mut rest = rest.iter().copied();
    let mut next = || rest.next().unwrap_or(0);

    // The words read back, and the kit shows the same words.
    let phrase = Phrase::parse(&plain).expect("the words of a seed parse");
    assert_eq!(phrase.reveal(), plain);
    let kit = RecoveryKit::restore(&plain).expect("and restore a kit");
    assert_eq!(kit.phrase().reveal(), plain);

    // As a person may type them.
    let mut typed = String::new();
    for word in &words {
        let b = next();
        typed.push_str(["", " ", "\t", "\n  "][usize::from(b & 3)]);
        if b & 4 == 0 {
            typed.push_str(word);
        } else {
            typed.push_str(&word.to_uppercase());
        }
        typed.push_str([" ", "  ", "\n", " \r\n"][usize::from(b >> 3 & 3)]);
    }
    let again = RecoveryKit::restore(&typed).expect("case and spacing do not matter");
    assert_eq!(again.phrase().reveal(), plain);

    // The same words give the same keys, and each key is its own.
    let index = u32::from(next() % 8);
    let recovery = kit.recovery_key(index);
    assert_eq!(recovery.index(), index);
    assert_eq!(
        recovery.public_key(),
        again.recovery_key(index).public_key()
    );
    assert_ne!(
        recovery.public_key(),
        kit.recovery_key(index + 1).public_key()
    );
    assert_eq!(
        kit.commitment(index),
        Commitment::recovery(&recovery.public_key())
    );
    assert_eq!(kit.eth_key().address(), again.eth_key().address());

    // The kit finds its key in a log that commits to it.
    let next_keys = vec![
        Commitment::device(&key(1).public_key()),
        kit.commitment(index),
    ];
    let ops = vec![Op::add(key(0).public_key())];
    let log = Log::create(Kind::Person, None, ops, next_keys, 1, key(0)).expect("a log");
    let found = kit.find(log.state()).expect("the kit's key is committed");
    assert_eq!(found.index(), index);
    assert_eq!(found.public_key(), recovery.public_key());

    // Broken phrases.
    let at = usize::from(next()) % PHRASE_WORDS;
    let mut fewer = words.clone();
    fewer.remove(at);
    let fewer = Phrase::parse(&fewer.join(" ")).map(|_| ());
    assert_eq!(fewer, Err(PhraseError::Count(PHRASE_WORDS - 1)));
    let mut more = words.clone();
    more.insert(at, words[at]);
    let more = Phrase::parse(&more.join(" ")).map(|_| ());
    assert_eq!(more, Err(PhraseError::Count(PHRASE_WORDS + 1)));
    let mut stray = words.clone();
    stray[at] = "isonomic";
    let stray = Phrase::parse(&stray.join(" ")).map(|_| ());
    assert_eq!(stray, Err(PhraseError::NotAWord { position: at }));

    // Another word in one place: the checksum fails, or it is another kit.
    let other = list[(usize::from(next()) << 8 | usize::from(next())) % list.len()];
    if other != words[at] {
        words[at] = other;
        let changed = words.join(" ");
        match Phrase::parse(&changed) {
            Ok(p) => {
                assert_eq!(p.reveal(), changed);
                let kit2 = RecoveryKit::from_phrase(&p);
                assert_ne!(
                    kit2.recovery_key(0).public_key(),
                    kit.recovery_key(0).public_key()
                );
            }
            Err(e) => assert_eq!(e, PhraseError::Checksum),
        }
    }
});
