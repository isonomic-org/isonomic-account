// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Email addresses read from many generated texts: every address read
//! keeps every promise, and the length limits hold at their edges. The
//! seeds are fixed, so a failure repeats.

mod common;

use common::Rng;
use iam_account::{AccountError, Email};

/// Characters that make parsing interesting: separators, spaces, control
/// characters, upper case, and letters whose lower case is longer or
/// shorter in bytes than the letter itself.
const CHARS: &[char] = &[
    'a', 'b', 'Z', 'Q', '0', '9', '.', '.', '-', '+', '_', '@', '@', ' ', '\t', '\n', '\u{7}',
    '\u{a0}', '\u{130}', '\u{212a}', '\u{e9}', '\u{c9}', '\u{3a3}',
];

/// Characters that are fine in a domain label, upper case among them.
const LABEL: &[char] = &['a', 'z', 'B', 'X', '0', '7', '-', '\u{c9}', '\u{130}'];

fn random_text(rng: &mut Rng, max: usize) -> String {
    (0..rng.below(max + 1)).map(|_| rng.pick(CHARS)).collect()
}

/// Mostly well-formed: a name, an `@` and dotted labels, any of which may
/// still be empty, long or start with a dash.
fn shaped_text(rng: &mut Rng) -> String {
    let name = random_text(rng, 6).replace(['@', ' ', '\t', '\n'], "");
    let labels: Vec<String> = (0..1 + rng.below(3))
        .map(|_| (0..rng.below(6)).map(|_| rng.pick(LABEL)).collect())
        .collect();
    let pad = if rng.coin() { " " } else { "" };
    format!("{pad}{name}@{}{pad}", labels.join("."))
}

fn check_parsed(text: &str, e: &Email) {
    let s = e.as_str();
    assert!(s.len() <= Email::MAX_LEN, "{text:?} kept as {s:?}");
    assert_eq!(s.matches('@').count(), 1, "{text:?}");
    assert!(!s.chars().any(|c| c.is_whitespace() || c.is_control()));
    let (name, domain) = s.split_once('@').expect("@");
    assert!(!name.is_empty() && name.len() <= 64, "{text:?}");
    assert_eq!(domain, domain.to_lowercase(), "domain kept in lower case");
    assert!(domain.contains('.'));
    for label in domain.split('.') {
        assert!(!label.is_empty() && !label.starts_with('-') && !label.ends_with('-'));
    }
    let typed_name = text.trim().split_once('@').expect("@").0;
    assert_eq!(name, typed_name, "the name is kept as typed");
    assert_eq!(
        Email::parse(s).as_ref(),
        Ok(e),
        "reading it back is the same"
    );
}

#[test]
fn every_address_read_keeps_every_promise() {
    let mut rng = Rng(0x0e3a_11ad_d7e5_5e5d);
    let mut read = 0;
    for i in 0..20_000 {
        let text = if i % 2 == 0 {
            random_text(&mut rng, 24)
        } else {
            shaped_text(&mut rng)
        };
        let parsed = Email::parse(&text);
        assert_eq!(
            Email::parse(&format!(" \t{text}\n ")),
            parsed,
            "space around the address is ignored: {text:?}"
        );
        match parsed {
            Ok(e) => {
                read += 1;
                check_parsed(&text, &e);
                let upper = match text.trim().split_once('@') {
                    Some((n, d)) => format!("{n}@{}", d.to_ascii_uppercase()),
                    None => unreachable!("read without an @"),
                };
                assert_eq!(Email::parse(&upper), Ok(e), "{text:?}: the domain's case");
            }
            Err(err) => assert_eq!(err, AccountError::BadEmail),
        }
    }
    assert!(
        read > 1_000,
        "the generator reaches good addresses ({read})"
    );
}

#[test]
fn the_length_limits_hold_at_their_edges() {
    let name = |n: usize| format!("{}@example.com", "a".repeat(n));
    assert!(Email::parse(&name(64)).is_ok());
    assert_eq!(Email::parse(&name(65)), Err(AccountError::BadEmail));
    // The whole address: 254 bytes, and one more.
    let whole = |n: usize| format!("a@{}.com", "b".repeat(n - 6));
    assert_eq!(whole(254).len(), 254);
    assert_eq!(Email::parse(&whole(254)).expect("254").as_str().len(), 254);
    assert_eq!(Email::parse(&whole(255)), Err(AccountError::BadEmail));
    // Lower case can add bytes: U+0130 is two bytes and its lower case
    // three. Typed in 206 bytes, the address would be kept in 306.
    let grows = format!("a@{}.com", "\u{130}".repeat(100));
    assert!(grows.len() <= Email::MAX_LEN);
    assert_eq!(Email::parse(&grows), Err(AccountError::BadEmail));
    let fits = format!("a@{}.com", "\u{130}".repeat(80));
    let kept = Email::parse(&fits).expect("fits");
    assert!(kept.as_str().len() <= Email::MAX_LEN);
    assert_eq!(Email::parse(kept.as_str()), Ok(kept));
    // A multi-byte name is counted in bytes.
    let wide = format!("{}@example.com", "\u{e9}".repeat(33));
    assert_eq!(Email::parse(&wide), Err(AccountError::BadEmail));
    assert!(Email::parse(&format!("{}@example.com", "\u{e9}".repeat(32))).is_ok());
}
