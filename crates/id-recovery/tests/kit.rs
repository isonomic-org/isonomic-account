// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The phrase and what it derives, held to `vectors/kit/vectors.txt`.
//!
//! The only words in these tests are the word-list standard's public
//! 256-bit test vectors. To write the file again after a deliberate change,
//! run the tests with `ISONOMIC_WRITE_KIT_VECTORS=1`.

use id_core::{hex, Signer};
use id_recovery::{Phrase, PhraseError, RecoveryKit, PHRASE_WORDS};
use std::fmt::Write as _;

/// The public test vectors: entropy 00…, 7f…, 80…, ff….
const VECTORS: [(&str, u8); 4] = [
    ("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art", 0x00),
    ("legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title", 0x7f),
    ("letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless", 0x80),
    ("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote", 0xff),
];

fn fingerprint(kit: &RecoveryKit, index: u32) -> String {
    hex(kit
        .recovery_key(index)
        .public_key()
        .fingerprint()
        .as_bytes())
}

#[test]
fn the_public_vectors_parse_and_come_back_word_for_word() {
    for (words, _) in VECTORS {
        let phrase = Phrase::parse(words).expect("valid");
        assert_eq!(phrase.reveal(), words);
        let kit = RecoveryKit::from_phrase(&phrase);
        assert_eq!(kit.phrase().reveal(), words);
    }
}

#[test]
fn case_and_spacing_do_not_matter() {
    let (words, _) = VECTORS[1];
    let typed = format!("  {}\n", words.to_uppercase().replace(' ', " \t "));
    assert_eq!(Phrase::parse(&typed).expect("valid").reveal(), words);
}

#[test]
fn a_new_kit_is_random_and_its_words_restore_it() {
    let kit = RecoveryKit::generate();
    let phrase = kit.phrase();
    assert_eq!(phrase.reveal().split(' ').count(), PHRASE_WORDS);
    let again = RecoveryKit::restore(phrase.reveal()).expect("restores");
    assert_eq!(fingerprint(&again, 0), fingerprint(&kit, 0));
    assert_eq!(again.eth_key().address(), kit.eth_key().address());
    assert_ne!(
        fingerprint(&RecoveryKit::generate(), 0),
        fingerprint(&kit, 0)
    );
}

#[test]
fn every_seed_comes_back_from_its_words_and_one_wrong_word_is_caught() {
    let list = id_recovery::word_list();
    for round in 0..500 {
        let kit = RecoveryKit::generate();
        let phrase = kit.phrase();
        let again = RecoveryKit::restore(phrase.reveal()).expect("restores");
        assert_eq!(fingerprint(&again, 0), fingerprint(&kit, 0));

        // Change one word to its neighbour on the list: at most one such
        // change in 256 slips past an 8-bit checksum, and it is never the
        // same kit.
        let mut words: Vec<&str> = phrase.reveal().split(' ').collect();
        let at = round % PHRASE_WORDS;
        let index = list.binary_search(&words[at]).expect("a list word");
        words[at] = list[(index + 1) % list.len()];
        match RecoveryKit::restore(&words.join(" ")) {
            Err(e) => assert_eq!(e, PhraseError::Checksum),
            Ok(other) => assert_ne!(fingerprint(&other, 0), fingerprint(&kit, 0)),
        }
    }
}

#[test]
fn bad_phrases_are_refused_by_position_and_never_quoted() {
    let mut words: Vec<&str> = VECTORS[0].0.split(' ').collect();
    let parse = |words: &[&str]| Phrase::parse(&words.join(" ")).map(|_| ());

    // A list word in the wrong place.
    words[23] = "abandon";
    assert_eq!(parse(&words), Err(PhraseError::Checksum));
    // Two words swapped.
    let mut swapped: Vec<&str> = VECTORS[1].0.split(' ').collect();
    swapped.swap(0, 1);
    assert_eq!(parse(&swapped), Err(PhraseError::Checksum));
    // Not a word.
    words[5] = "abandonn";
    let wrong = parse(&words);
    assert_eq!(wrong, Err(PhraseError::NotAWord { position: 5 }));
    // Too few, too many, none.
    assert_eq!(parse(&words[..12]), Err(PhraseError::Count(12)));
    let long = [VECTORS[0].0, "art"].join(" ");
    assert_eq!(Phrase::parse(&long).err(), Some(PhraseError::Count(25)));
    assert_eq!(Phrase::parse("").err(), Some(PhraseError::Count(0)));

    // Neither an error nor a phrase's or kit's `Debug` shows a word.
    let kit = RecoveryKit::restore(VECTORS[3].0).expect("valid");
    let shown = format!(
        "{wrong:?} {} {:?} {kit:?} {:?}",
        wrong.expect_err("refused"),
        kit.phrase(),
        kit.recovery_key(0)
    );
    assert!(!shown.contains("aband") && !shown.contains("zoo"));
}

#[test]
fn every_recovery_key_is_different_and_signs() {
    let kit = RecoveryKit::restore(VECTORS[0].0).expect("valid");
    let prints: std::collections::BTreeSet<String> =
        (0..64).map(|i| fingerprint(&kit, i)).collect();
    assert_eq!(prints.len(), 64);
    let key = kit.recovery_key(3);
    assert_eq!(key.index(), 3);
    let framed = id_core::frame("log", b"entry");
    let sig = key.sign(&framed).expect("signs");
    assert!(key.public_key().verify("log", b"entry", &sig).is_ok());
    assert!(kit
        .recovery_key(4)
        .public_key()
        .verify("log", b"entry", &sig)
        .is_err());
}

/// What a kit restores must never change: the seed, the first recovery
/// keys and the Ethereum address of each public phrase, held to a file.
#[test]
fn derivation_matches_the_vectors_file() {
    let mut text = String::new();
    for (n, (words, byte)) in VECTORS.iter().enumerate() {
        let kit = RecoveryKit::restore(words).expect("valid");
        // The words stand for the entropy the standard says they do.
        assert_eq!(kit.phrase().reveal(), *words);
        writeln!(text, "kit.{n}.phrase {words}").expect("write");
        writeln!(text, "kit.{n}.seed {}", hex(&[*byte; 32])).expect("write");
        for i in 0..2 {
            writeln!(text, "kit.{n}.recovery.{i} {}", fingerprint(&kit, i)).expect("write");
        }
        let address = hex(&kit.eth_key().address());
        assert_eq!(
            address,
            hex(&id_eth::EthKey::from_seed(&[*byte; 32]).address())
        );
        writeln!(text, "kit.{n}.eth {address}").expect("write");
    }
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/kit/vectors.txt");
    if std::env::var_os("ISONOMIC_WRITE_KIT_VECTORS").is_some() {
        std::fs::write(&path, &text).expect("write vectors");
    }
    let frozen = std::fs::read_to_string(&path).expect("vectors/kit/vectors.txt");
    assert_eq!(text, frozen, "a kit no longer restores what it did");
}
