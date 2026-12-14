// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Edge cases of the phrase and of making a kit: every word in every place,
//! what a wrong phrase is refused for, and what never shows in an error.
//!
//! The seeds are fixed, so a run tries the same phrases every time. The
//! only real phrase in this file is a public test vector of the word-list
//! standard.

mod common;

use common::{indices_of, join, kit, seed, seed_from, words_of};
use id_core::{hex, Signer};
use id_eth::EthKey;
use id_recovery::{word_list, Phrase, PhraseError, RecoveryKit, PHRASE_WORDS};
use ring::hmac;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::BTreeSet;

/// A public test vector of the word-list standard (entropy 7f…).
const PUBLIC: &str = "legal winner thank year wave sausage worth useful legal winner thank \
                      year wave sausage worth useful legal winner thank year wave sausage \
                      worth title";

fn parse(text: &str) -> Result<String, PhraseError> {
    Phrase::parse(text).map(|phrase| phrase.reveal().to_string())
}

/// Recovery key `index` of `seed`, worked out from the specification with
/// HMAC alone: HKDF-SHA256 with the specification's salt, info `recovery`
/// and the index as four bytes, one block of output.
fn recovery_public(seed: &[u8; 32], index: u32) -> Vec<u8> {
    let salt = hmac::Key::new(hmac::HMAC_SHA256, b"isonomic-id/v1");
    let prk = hmac::sign(&salt, seed);
    let prk = hmac::Key::new(hmac::HMAC_SHA256, prk.as_ref());
    let mut info = b"recovery".to_vec();
    info.extend_from_slice(&index.to_be_bytes());
    info.push(1);
    let secret = hmac::sign(&prk, &info);
    let pair = Ed25519KeyPair::from_seed_unchecked(secret.as_ref()).expect("an Ed25519 seed");
    pair.public_key().as_ref().to_vec()
}

#[test]
fn any_seed_becomes_the_words_the_standard_says_and_comes_back() {
    let mut seen = BTreeSet::new();
    for n in 0..300 {
        let seed = seed(n);
        let words = words_of(&seed);
        assert_eq!(parse(&words).as_deref(), Ok(words.as_str()));
        let kit = RecoveryKit::restore(&words).expect("valid");
        assert_eq!(kit.phrase().reveal(), words);
        // The kit holds exactly those 256 bits: its keys are the ones the
        // specification derives from them.
        assert_eq!(
            kit.recovery_key(n).public_key().bytes,
            recovery_public(&seed, n)
        );
        if n < 16 {
            assert_eq!(kit.eth_key().address(), EthKey::from_seed(&seed).address());
        }
        assert!(seen.insert(words), "two seeds, one phrase");
    }
}

#[test]
fn seeds_at_the_edges_and_with_a_single_bit_set_each_have_their_own_phrase() {
    let mut seeds = vec![[0x00; 32], [0xff; 32], [0x55; 32], [0xaa; 32]];
    for bit in 0..256 {
        let mut one = [0u8; 32];
        one[bit / 8] = 0x80 >> (bit % 8);
        seeds.push(one);
        // And every bit but that one.
        seeds.push(one.map(|byte| !byte));
    }
    let mut seen = BTreeSet::new();
    for seed in &seeds {
        let words = words_of(seed);
        let phrase = Phrase::parse(&words).expect("valid");
        assert_eq!(phrase.reveal(), words);
        let again = RecoveryKit::from_phrase(&phrase).phrase();
        assert_eq!(seed_from(&indices_of(seed)), *seed);
        assert_eq!(again.reveal(), words);
        seen.insert(words);
    }
    assert_eq!(seen.len(), seeds.len());
}

#[test]
fn every_list_word_is_read_in_every_place() {
    let list = word_list();
    for word in 0..list.len() {
        // The same word 23 times, then whichever last word adds up.
        let mut indices = [word; PHRASE_WORDS];
        let seed = seed_from(&indices);
        indices = indices_of(&seed);
        assert!(indices[..23].iter().all(|&i| i == word));
        let words = join(&indices);
        assert_eq!(parse(&words).as_deref(), Ok(words.as_str()));
        assert_eq!(parse(&words.to_uppercase()).as_deref(), Ok(words.as_str()));
    }
    // The last place holds three bits of the seed and the checksum; between
    // them these phrases end in many different words.
    let last: BTreeSet<usize> = (0..2048).map(|n| indices_of(&seed(n))[23]).collect();
    assert!(last.len() > 1000, "{} different last words", last.len());
}

#[test]
fn exactly_eight_last_words_complete_any_first_23() {
    let list = word_list();
    for n in 0..12 {
        let mut indices = indices_of(&seed(n));
        let mut valid = Vec::new();
        for last in 0..list.len() {
            indices[23] = last;
            let typed = join(&indices);
            match parse(&typed) {
                Ok(words) => {
                    assert_eq!(words, typed);
                    valid.push(last);
                }
                Err(e) => assert_eq!(e, PhraseError::Checksum),
            }
        }
        // One for each value of the three seed bits in the last word.
        assert_eq!(valid.len(), 8);
        let top: BTreeSet<usize> = valid.iter().map(|last| last >> 8).collect();
        assert_eq!(top.len(), 8);
    }
}

#[test]
fn a_changed_word_is_caught_or_gives_another_phrase_never_the_same_kit() {
    let list = word_list();
    let right = indices_of(&seed(1000));
    let right_words = join(&right);
    let (mut tried, mut passed) = (0, 0);
    for position in 0..23 {
        for other in (0..list.len()).filter(|&other| other != right[position]) {
            let mut indices = right;
            indices[position] = other;
            let typed = join(&indices);
            tried += 1;
            match parse(&typed) {
                Err(e) => assert_eq!(e, PhraseError::Checksum),
                Ok(words) => {
                    assert_eq!(words, typed);
                    assert_ne!(words, right_words);
                    passed += 1;
                }
            }
        }
    }
    // An 8-bit checksum lets about one changed phrase in 256 through.
    assert_eq!(tried, 23 * 2047);
    assert!((120..=250).contains(&passed), "{passed} of {tried} passed");
}

#[test]
fn two_words_out_of_place_are_caught_or_give_another_phrase() {
    let (mut tried, mut passed) = (0, 0);
    for n in 0..60 {
        let right = indices_of(&seed(n));
        for a in 0..PHRASE_WORDS {
            for b in (a + 1)..PHRASE_WORDS {
                if right[a] == right[b] {
                    continue;
                }
                let mut indices = right;
                indices.swap(a, b);
                tried += 1;
                match parse(&join(&indices)) {
                    Err(e) => assert_eq!(e, PhraseError::Checksum),
                    Ok(words) => {
                        assert_ne!(words, join(&right));
                        passed += 1;
                    }
                }
            }
        }
    }
    assert!(passed * 64 < tried, "{passed} of {tried} passed");
}

#[test]
fn the_count_is_checked_before_anything_else() {
    let right: Vec<&str> = PUBLIC.split(' ').collect();
    for count in (0..=60).filter(|&count| count != PHRASE_WORDS) {
        // List words, and words that are on no list.
        let listed: Vec<&str> = right.iter().cycle().take(count).copied().collect();
        assert_eq!(parse(&listed.join(" ")), Err(PhraseError::Count(count)));
        let unlisted = vec!["qqq"; count];
        assert_eq!(parse(&unlisted.join(" ")), Err(PhraseError::Count(count)));
    }
    // One word missing or typed twice, wherever it is.
    for position in 0..PHRASE_WORDS {
        let mut short = right.clone();
        short.remove(position);
        assert_eq!(parse(&short.join(" ")), Err(PhraseError::Count(23)));
        let mut long = right.clone();
        long.insert(position, right[position]);
        assert_eq!(parse(&long.join(" ")), Err(PhraseError::Count(25)));
    }
    // Nothing but spacing is no words.
    for blank in ["", " ", "\n", " \t \r\n ", "\u{a0}\u{3000}"] {
        assert_eq!(parse(blank), Err(PhraseError::Count(0)));
    }
    // Two words run together are one.
    let run = PUBLIC.replacen("legal winner", "legalwinner", 1);
    assert_eq!(parse(&run), Err(PhraseError::Count(23)));
}

#[test]
fn the_first_word_off_the_list_is_named_by_its_place() {
    let right: Vec<&str> = PUBLIC.split(' ').collect();
    for position in 0..PHRASE_WORDS {
        let word = right[position];
        let wrong = [
            format!("{word}s"),
            format!("{word},"),
            format!("{word}."),
            format!("{}.{word}", position + 1),
            format!("\"{word}\""),
            format!("{word}-"),
            format!("{word}\0"),
            // A zero-width space is not spacing.
            format!("{word}\u{200b}"),
            format!("\u{feff}{word}"),
            word[..word.len() - 1].to_string() + "0",
            "1".to_string(),
            "-".to_string(),
            "é".to_string(),
        ];
        for bad in &wrong {
            let mut typed = right.clone();
            typed[position] = bad;
            let refused = parse(&typed.join(" "));
            assert_eq!(refused, Err(PhraseError::NotAWord { position }));
            // A later bad word changes nothing: the first one is named.
            typed[23] = "qqq";
            let refused = parse(&typed.join(" "));
            assert_eq!(refused, Err(PhraseError::NotAWord { position }));
        }
    }
    // A bad word is reported even when the rest would not add up.
    let mut typed = right.clone();
    typed.swap(0, 1);
    typed[9] = "winnner";
    let refused = parse(&typed.join(" "));
    assert_eq!(refused, Err(PhraseError::NotAWord { position: 9 }));
}

#[test]
fn a_word_cut_short_is_not_guessed() {
    let list = word_list();
    let right: Vec<&str> = PUBLIC.split(' ').collect();
    let mut refused = 0;
    for (n, word) in list.iter().enumerate() {
        let position = n % PHRASE_WORDS;
        for cut in 1..word.len() {
            let short = &word[..cut];
            if list.binary_search(&short).is_ok() {
                // A shorter list word: read as that word, not as this one.
                continue;
            }
            let mut typed = right.clone();
            typed[position] = short;
            let got = parse(&typed.join(" "));
            assert_eq!(got, Err(PhraseError::NotAWord { position }));
            refused += 1;
        }
    }
    assert!(refused > 2048);
}

#[test]
fn only_the_letters_a_to_z_are_letters() {
    // Characters that fold to a plain letter when their case is changed,
    // and look-alikes from other alphabets, are not that letter.
    let swaps = [
        ('k', '\u{212a}'), // the kelvin sign
        ('s', '\u{17f}'),  // long s
        ('i', '\u{131}'),  // dotless i
        ('i', '\u{130}'),  // capital i with a dot
        ('a', '\u{430}'),  // Cyrillic a
        ('e', '\u{435}'),  // Cyrillic e
        ('o', '\u{3bf}'),  // Greek omicron
        ('l', '\u{ff4c}'), // full-width l
        ('w', '\u{ff37}'), // full-width capital w
    ];
    let right: Vec<&str> = PUBLIC.split(' ').collect();
    for (letter, other) in swaps {
        let position = right
            .iter()
            .position(|word| word.contains(letter))
            .expect("the letter is in the phrase");
        let changed = right[position].replacen(letter, &other.to_string(), 1);
        for word in [changed.clone(), changed.to_uppercase()] {
            if word.is_ascii() {
                // Upper case of the look-alike is the plain letter itself.
                continue;
            }
            let mut typed = right.clone();
            typed[position] = &word;
            let refused = parse(&typed.join(" "));
            assert_eq!(
                refused,
                Err(PhraseError::NotAWord { position }),
                "{other:?}"
            );
        }
    }
    // No character outside a to z is ever read as a list word's letter.
    let all = (0x80..=0x10_ffffu32).filter_map(char::from_u32);
    for c in all.filter(|c| c.to_lowercase().all(|l| l.is_ascii_lowercase())) {
        let typed = PUBLIC.replacen("thank", &format!("than{c}"), 1);
        let refused = parse(&typed);
        assert_eq!(refused, Err(PhraseError::NotAWord { position: 2 }), "{c:?}");
    }
}

#[test]
fn any_case_and_any_spacing_read_the_same() {
    let gaps = [
        " ", "  ", "\t", "\n", "\r\n", " \n ", "\u{a0}", "\u{3000}", "\u{2003}",
    ];
    for n in 0..200u32 {
        let words = words_of(&seed(n));
        let noise = seed(n + 10_000);
        let mut typed = String::from(gaps[usize::from(noise[0]) % gaps.len()]);
        for (i, word) in words.split(' ').enumerate() {
            for (j, letter) in word.chars().enumerate() {
                let upper = noise[(i * 7 + j) % 32] >> (j % 8) & 1 == 1;
                typed.push(if upper {
                    letter.to_ascii_uppercase()
                } else {
                    letter
                });
            }
            typed.push_str(gaps[usize::from(noise[i]) % gaps.len()]);
        }
        assert_eq!(parse(&typed).as_deref(), Ok(words.as_str()));
        if n % 4 == 0 {
            typed.truncate(typed.trim_end().len());
            assert_eq!(parse(&typed).as_deref(), Ok(words.as_str()));
        }
    }
}

#[test]
fn an_error_counts_places_from_one_and_shows_no_word() {
    let at = |position| PhraseError::NotAWord { position }.to_string();
    assert_eq!(at(0), "word 1 is not on the word list");
    assert_eq!(at(23), "word 24 is not on the word list");
    let count = PhraseError::Count(25).to_string();
    assert_eq!(count, "a recovery phrase has 24 words, not 25");

    // Whatever is typed, neither the error's text nor its `Debug` holds any
    // of it.
    let secret = "zebraquartz";
    let mut typed: Vec<&str> = PUBLIC.split(' ').collect();
    typed[4] = secret;
    let cases = [
        typed.join(" "),
        typed[..10].join(" "),
        secret.repeat(40),
        PUBLIC.replacen("legal", "sausage", 1),
    ];
    for case in &cases {
        let error = Phrase::parse(case).expect_err("refused");
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(secret));
        for word in ["legal", "winner", "thank", "sausage", "title"] {
            assert!(!shown.contains(word), "{shown}");
        }
    }
}

#[test]
fn new_kits_are_well_formed_and_no_two_are_alike() {
    let list = word_list();
    let mut phrases = BTreeSet::new();
    let mut prints = BTreeSet::new();
    let mut used = BTreeSet::new();
    for n in 0..200 {
        let kit = RecoveryKit::generate();
        let phrase = kit.phrase();
        let text = phrase.reveal();
        let words: Vec<&str> = text.split(' ').collect();
        assert_eq!(words.len(), PHRASE_WORDS);
        for word in &words {
            used.insert(list.binary_search(word).expect("a list word"));
        }
        assert_eq!(text, text.trim());
        assert_eq!(text, text.to_lowercase());
        // Asking for the words twice gives the same words, and a copy of a
        // phrase is the same phrase.
        assert_eq!(kit.phrase().reveal(), text);
        assert_eq!(phrase.clone().reveal(), text);
        let again = RecoveryKit::restore(text).expect("its own words");
        let print = hex(again.recovery_key(0).public_key().fingerprint().as_bytes());
        assert_eq!(
            again.recovery_key(0).public_key(),
            kit.recovery_key(0).public_key()
        );
        if n < 8 {
            assert_eq!(again.eth_key().address(), kit.eth_key().address());
        }
        assert!(phrases.insert(text.to_string()));
        assert!(prints.insert(print));
        // Nothing of the kit shows when it is printed for a log.
        let shown = format!("{kit:?} {phrase:?} {:?}", kit.recovery_key(0));
        assert_eq!(shown, "RecoveryKit Phrase(24 words) RecoveryKey(0)");
    }
    // 4800 random words are not drawn from a corner of the list.
    assert!(used.len() > 1500, "{} different words", used.len());
}

#[test]
fn keys_do_not_collide_within_a_kit_or_across_kits() {
    let mut prints = BTreeSet::new();
    let indices = [
        0,
        1,
        2,
        255,
        256,
        257,
        65_535,
        65_536,
        4095,
        4096,
        1 << 24,
        u32::MAX - 1,
        u32::MAX,
    ];
    for n in 0..8 {
        let kit = kit(n);
        for index in indices {
            let key = kit.recovery_key(index);
            assert_eq!(key.index(), index);
            assert_eq!(key.public_key().bytes, recovery_public(&seed(n), index));
            assert!(prints.insert(key.public_key().fingerprint()));
            assert_eq!(kit.commitment(index).key, key.public_key().fingerprint());
            assert_eq!(kit.commitment(index).role, id_core::log::Role::Recovery);
        }
        // The Ethereum key is not one of them and differs from kit to kit.
        assert!(prints.insert(id_core::Digest::of("eth", &kit.eth_key().address())));
    }
    assert_eq!(prints.len(), 8 * (indices.len() + 1));
}

#[test]
fn the_same_words_always_sign_the_same_way() {
    let words = words_of(&seed(7));
    let (a, b) = (
        RecoveryKit::restore(&words).expect("valid"),
        RecoveryKit::restore(&words.to_uppercase()).expect("valid"),
    );
    let framed = id_core::frame("log", b"an entry");
    for index in [0, 1, 4095] {
        let (ka, kb) = (a.recovery_key(index), b.recovery_key(index));
        assert_eq!(ka.public_key(), kb.public_key());
        let signature = ka.sign(&framed).expect("signs");
        assert_eq!(signature, kb.sign(&framed).expect("signs"));
        assert!(ka
            .public_key()
            .verify("log", b"an entry", &signature)
            .is_ok());
        // Not under another domain, another message or the next key.
        assert!(ka
            .public_key()
            .verify("grant", b"an entry", &signature)
            .is_err());
        assert!(ka
            .public_key()
            .verify("log", b"an entrY", &signature)
            .is_err());
        let next = a.recovery_key(index + 1).public_key();
        assert!(next.verify("log", b"an entry", &signature).is_err());
    }
}
