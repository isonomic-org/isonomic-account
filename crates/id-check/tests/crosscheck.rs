// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every line under `vectors/`, read a second time by code that shares
//! nothing with the crates.
//!
//! `vectors/crosscheck.py` is a second implementation of the formats,
//! written from `docs/spec.md` with the Python standard library only. The
//! tests beside this one hold the crates to the vectors; this one holds the
//! vectors to the specification, so the two cannot change together
//! unnoticed. It needs `python3` (3.8 or later) on the path.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

/// Runs the script with `args`. A missing interpreter fails the test: a
/// check that is skipped would let the vectors change unnoticed.
fn run(args: &[&std::ffi::OsStr]) -> Output {
    let script = vectors().join("crosscheck.py");
    for python in ["python3", "python"] {
        // -I: the script imports the standard library and nothing else.
        match Command::new(python)
            .arg("-I")
            .arg(&script)
            .args(args)
            .output()
        {
            Ok(output) => return output,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("could not run {python}: {e}"),
        }
    }
    panic!("python3 is needed to cross-check the vectors and was not found");
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn a_second_implementation_agrees_with_every_vector() {
    let out = run(&["--self-test".as_ref()]);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(out.status.success(), "{stdout}{stderr}");

    // Each file was read to its last line, and the script showed that it
    // notices a change to any of them.
    for name in ["v1", "kit", "stream"] {
        let file = vectors().join(name).join("vectors.txt");
        let lines = std::fs::read_to_string(file)
            .expect("vectors")
            .lines()
            .count();
        assert!(
            stdout.contains(&format!("{name}: {lines} lines hold\n")),
            "{stdout}"
        );
    }
    assert!(stdout.contains("changes caught"), "{stdout}");
}

#[test]
fn a_changed_vector_fails_the_script() {
    // A copy in which the Ethereum address of the first kit differs in one
    // character.
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join("crosscheck-changed");
    for name in ["v1", "kit", "stream"] {
        let from = vectors().join(name).join("vectors.txt");
        let mut text = std::fs::read_to_string(from).expect("vectors");
        if name == "kit" {
            let line = "kit.0.eth 6a9a";
            assert!(text.contains(line), "the line to change");
            text = text.replace(line, "kit.0.eth 6a9b");
        }
        std::fs::create_dir_all(copy.join(name)).expect("make a directory");
        std::fs::write(copy.join(name).join("vectors.txt"), text).expect("write a copy");
    }
    let out = run(&[copy.as_os_str()]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("vectors do not hold: the Ethereum address"),
        "{stderr}"
    );

    // The same copy, unchanged, holds: the failure came from the change.
    let kit = vectors().join("kit/vectors.txt");
    std::fs::copy(kit, copy.join("kit/vectors.txt")).expect("copy");
    let out = run(&[copy.as_os_str()]);
    assert!(out.status.success(), "{}", text(&out.stderr));
}
