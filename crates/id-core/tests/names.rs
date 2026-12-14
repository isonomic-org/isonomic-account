//! The product is called Isonomic IAM. The earlier name survives only inside
//! frozen wire values: keys, signatures and stored items depend on their
//! bytes. This test holds the list of those places, so the name cannot come
//! back anywhere else and no frozen value can be renamed by mistake.
//!
//! It also checks the form of `CONTRACTS_REF`, the commit of the contracts
//! repository this one is written against.

use std::path::{Path, PathBuf};

/// Every place the earlier name may appear: the file, relative to the root,
/// and the frozen text that carries it. Everything under `vectors/` is
/// frozen as well and is not searched.
const ALLOWED: &[(&str, &str)] = &[
    ("crates/id-core/src/key.rs", "b\"isonomic-id/v1/\""),
    ("crates/id-eth/src/lib.rs", "Isonomic ID binding v1"),
    ("crates/id-eth/src/lib.rs", "b\"isonomic-id/v1/account\\0\""),
    ("crates/id-eth/src/lib.rs", "b\"isonomic-id/v1\""),
    ("crates/id-eth/tests/eth.rs", "Isonomic ID binding v1"),
    ("crates/id-keys/src/macos.rs", "\"isonomic-id:\""),
    ("crates/id-keys/src/macos.rs", "\"isonomic-id\""),
    ("crates/id-keys/src/macos.rs", "\"isonomic-id:probe\""),
    ("crates/id-recovery/src/lib.rs", "\"isonomic-id/v1\""),
    ("docs/spec.md", "\"isonomic-id/v1/\""),
    ("docs/spec.md", "`Isonomic ID binding v1`"),
    ("docs/spec.md", "`isonomic-id/v1`"),
    ("docs/spec.md", "`isonomic-id:<label>`"),
    ("docs/status.md", "`isonomic-id/v1`"),
    ("spikes/root/src/keylog.rs", "Isonomic ID binding v1"),
];

/// Not searched: build output, local fuzzing data, git's own files, the
/// frozen vectors and this file, which has to spell the values out.
const SKIPPED: &[&str] = &[
    ".git",
    "target",
    "fuzz/target",
    "fuzz/corpus",
    "fuzz/artifacts",
    "fuzz/coverage",
    "vectors",
    "crates/id-core/tests/names.rs",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read a directory")
        .map(|e| e.expect("read an entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let rel = path
            .strip_prefix(root)
            .expect("under the root")
            .to_string_lossy()
            .replace('\\', "/");
        if SKIPPED.contains(&rel.as_str()) {
            continue;
        }
        if path.is_dir() {
            files(root, &path, out);
        } else {
            out.push(rel);
        }
    }
}

/// Whether `c` can be part of a word.
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Whether `needle` occurs in `haystack` as a whole word: not directly
/// preceded or followed by a word character.
fn contains_word(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(i, m)| {
        let before = haystack[..i].chars().next_back();
        let after = haystack[i + m.len()..].chars().next();
        !before.is_some_and(is_word) && !after.is_some_and(is_word)
    })
}

/// The earlier name, in either spelling, found in `line` (any case), on word
/// boundaries.
fn has_earlier_name(line: &str) -> bool {
    let lower = line.to_lowercase();
    // Spelled in two parts so that a search of the sources finds only the
    // list above.
    let product = ["isonomic", " id"].concat();
    let slug = ["isonomic", "-id"].concat();
    contains_word(&lower, &product) || contains_word(&lower, &slug)
}

#[test]
fn the_earlier_name_matches_on_word_boundaries() {
    let product = ["Isonomic", " ID"].concat();
    let slug = ["isonomic", "-id"].concat();
    assert!(has_earlier_name(&format!("see {product} here")));
    assert!(has_earlier_name(&format!("{product}.")));
    assert!(has_earlier_name(&format!("crate {slug}-core")));
    assert!(!has_earlier_name("Isonomic identity"));
    assert!(!has_earlier_name("isonomic idle"));
    assert!(!has_earlier_name("isonomic-identity"));
    assert!(!has_earlier_name("nonisonomic id"));
}

#[test]
fn the_earlier_name_is_only_in_frozen_values() {
    let root = root();
    let mut all = Vec::new();
    files(&root, &root, &mut all);
    assert!(
        all.iter().any(|f| f == "Cargo.toml"),
        "walked the workspace"
    );

    let mut stray = Vec::new();
    let mut used = vec![false; ALLOWED.len()];
    for file in &all {
        let Ok(bytes) = std::fs::read(root.join(file)) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for (n, line) in text.lines().enumerate() {
            if !has_earlier_name(line) {
                continue;
            }
            // Take out every allowed text of this file, longest first, and
            // look again.
            let mut rest = line.to_string();
            let mut allowed: Vec<(usize, &str)> = ALLOWED
                .iter()
                .enumerate()
                .filter(|(_, (f, _))| f == file)
                .map(|(i, (_, t))| (i, *t))
                .collect();
            allowed.sort_by_key(|(_, t)| std::cmp::Reverse(t.len()));
            for (i, t) in allowed {
                if rest.contains(t) {
                    used[i] = true;
                    rest = rest.replace(t, "");
                }
            }
            if has_earlier_name(&rest) {
                stray.push(format!("{file}:{}: {line}", n + 1));
            }
        }
    }
    assert!(
        stray.is_empty(),
        "the earlier name outside a frozen value:\n{}",
        stray.join("\n")
    );
    let unused: Vec<_> = ALLOWED
        .iter()
        .zip(&used)
        .filter(|(_, u)| !**u)
        .map(|((f, t), _)| format!("{f}: {t}"))
        .collect();
    assert!(
        unused.is_empty(),
        "listed but not found; a frozen value may have been renamed:\n{}",
        unused.join("\n")
    );
}

#[test]
fn the_contracts_ref_is_one_commit() {
    let text = std::fs::read_to_string(root().join("CONTRACTS_REF")).expect("CONTRACTS_REF");
    let commit = text.strip_suffix('\n').expect("ends with one newline");
    assert_eq!(commit.len(), 40, "a full commit, 40 characters");
    assert!(
        commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "lower-case hexadecimal"
    );
}
