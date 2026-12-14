# Benchmarks

The key log, the recovery kit and signing in are measured with criterion in
the `iam-bench` crate. It is a development crate: nothing in it is shipped,
and criterion is not a dependency of any library crate.

```sh
cargo bench -p iam-bench                  # everything, a few minutes
cargo bench -p iam-bench --bench log      # one file: log, recovery or account
cargo bench -p iam-bench -- kit/open      # one group
```

Criterion keeps the last run under `target/criterion` and reports the change
against it on the next run, so run the baseline first, then the change.

## Baseline

Measured on 14 Dec 2026: release build, Linux on an 8-core Arm Neoverse-V1,
Rust 1.100. Every key here is Ed25519 and held in memory; the Mac's secure
chip is slower to sign. The middle of criterion's estimate is shown; the
spread was under 1% everywhere.

### Key log (`benches/log.rs`)

| Benchmark | What it does | Time |
| --- | --- | --- |
| `log/append/1` | Append one entry to a 1-entry log: encode, sign, verify, step the state | 80 µs |
| `log/append/16` | The same on a 16-entry log | 81 µs |
| `log/append/256` | The same on a 256-entry log | 93 µs |
| `log/replay/1` | Verify a 1-entry log from scratch | 58 µs |
| `log/replay/16` | Verify a 16-entry log from scratch | 925 µs |
| `log/replay/256` | Verify a 256-entry log from scratch | 15.2 ms |
| `log/replay/4096` | Verify the longest log allowed from scratch | 243 ms |
| `log/directory_accept_next/16` | A verifier that knows 16 entries takes the 17th | 71 µs |
| `log/directory_accept_next/256` | A verifier that knows 256 entries takes the 257th | 238 µs |

Verifying costs about 58 µs an entry, nearly all of it the signature check,
and grows with the log's length. Appending costs the same whatever the
length: the log only checks the new entry.

### Recovery kit (`benches/recovery.rs`)

| Benchmark | What it does | Time |
| --- | --- | --- |
| `kit/derive/generate` | A new kit from the system's random generator | 0.32 µs |
| `kit/derive/phrase` | The 24 words of a kit | 0.30 µs |
| `kit/derive/recovery_key` | Recovery key `i` and its public key | 22 µs |
| `kit/derive/commitment` | The commitment to recovery key `i` | 22 µs |
| `kit/derive/eth_key` | The Ethereum key and its address | 80 µs |
| `kit/open/restore` | Check 24 typed words and take the kit up | 5.3 µs |
| `kit/open/find/0` | Find the key that signs a recovery, kit never used | 22 µs |
| `kit/open/find/16` | The same after 16 recoveries | 376 µs |
| `kit/open/find/256` | The same after 256 recoveries | 5.7 ms |
| `kit/open/find/4095` | The same after the most recoveries a log can hold | 91 ms |
| `kit/open/find_not_this_kit` | Another identity's kit: every key is tried | 91 ms |

`find` derives keys in order until one matches, 22 µs each. A kit used a
few times is found in well under a millisecond; the worst case, a kit that
is not this identity's, takes about a tenth of a second, once per recovery.

### Signing in (`benches/account.rs`)

| Benchmark | What it does | Time |
| --- | --- | --- |
| `account/email/sign_in` | Email sign-in on this computer: the account and the entry that commits the managed key | 81 µs |
| `account/email/admit_new_computer` | The email code lets a new computer in: the rule, then the entry the managed key signs | 82 µs |
| `account/wallet/connect` | A local identity becomes a wallet account from its verified log | 0.04 µs |
| `account/wallet/open_log` | Open a 2-entry log that binds a wallet, checking the binding | 390 µs |
| `account/computers/devices_and_notice` | Read the computers from a 3-entry log and pick the new ones to tell about | 5.8 µs |

Each sign-in step is one log entry, so it costs what an append costs.
Opening a wallet account's log is dominated by recovering the wallet's
address from its signature.

## Changes measured

| Path | Before | After |
| --- | --- | --- |
| `Directory::accept`, one new entry after 16 known | 975 µs | 71 µs |
| `Directory::accept`, one new entry after 256 known | 15.1 ms | 238 µs |

`Directory::accept` used to verify the whole log again each time a known
identity's log grew. It now remembers a digest of every accepted envelope,
signature included, and the log's bindings. For a continuation it checks
those bindings again with the checkers passed in, then verifies only the
new entries, so its answer is still the one a full verification gives.
Anything that differs from what it accepted, even a signature alone, is
verified from scratch as before (`crates/id-core/tests/directory.rs`).
What is left is hashing each entry once, under a microsecond an entry, and
checking any bindings.
