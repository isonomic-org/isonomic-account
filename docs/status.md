# Status

Updated 14 Dec 2026.

## Summary

Version 1 has been frozen since 15 Nov 2026. This section is the state in
brief; the rest of the file has the detail.

**Done.** Key-log identities, grants, the check function with a cache of
verified chains, the Ethereum binding, the Mac key store (tested on the Intel
Mac), fuzzing, frozen reference bytes, and `--locked` CI. Since then: the
recovery kit, signed approvals for "ask first", owners' consents to moving an
agent, and streams with signed checkpoints, none of which changes version 1.
The log refuses to grow past its longest replayable length and refuses keys
of the wrong length, both under test. Fourteen fuzz targets run with no
failure, and CI runs each for a few seconds. Issues 7, 8, 9, 14, 15 and 17
are closed, and no pull request or issue is open in this repository.

**Open.**

- **isonomic-sdk**: the request for `permission_denied` and
  `approval_required` wire errors (isonomic-sdk #23, merged) is accepted and
  scheduled after that repository's version 1.
- **Adoption requests**, open: isonomic-capsule R7 (the engine adopts IDs,
  grants and `ChainCache`; it has started, at `d39a507`), isonomic-harness
  (agents as principals), and one other component (running under a grant
  chain). Updates to the first two, pinned at `b16468e` with signed approvals
  and owners' consents, are proposed in isonomic-capsule #139 and
  isonomic-harness #119. Answer their questions; do not change the frozen
  formats to suit them without `needs-master`.
- **Issue 14:** the recovery kit is built (`id-recovery`, below). The
  small items left around it are listed under "Open" at the end of this file.
- **Issue 15:** signed checkpoints for data are built (`id-stream`, specified
  in `docs/spec.md`).
- **Not decided:** the account factory, so no smart-account address is bound.
- **Version 2 formats, proposed.** The account-address identifier, the
  genesis record, wallet keys, P-256 recovery keys, the key-change statement,
  new domains, organisations and per-device rotation keys are written up as
  exact bytes in `docs/spec-v2.md` with draft vectors under
  `vectors/v2-draft/`, on the branch `iam2-spec-v2`. It changes no code and
  waits for the owner's approval with `needs-master`. Version 2 code waits
  for that approval.
- **The account crate** (`iam-account`). Its first part is built: the
  account model and everything that needs no contract bindings (below).
  The account's address on the chain, the operations that create it and
  the key-change statements need the contracts' shared bindings, and this
  public repository cannot build against `isonomic-contracts` while that
  repository is private. They wait for that to change.
- **New computers and the managed key, built.** An email code alone signs a
  new computer into an email account, and every other computer shows a
  notice. Strict sign-in, off by default, asks for the recovery kit or an
  approval from a computer already in the account instead; a wallet
  account always does. The email login's key is a device-role rotation key
  of the account, so it can add a computer and nothing more: each entry is
  checked against all of the account's commitments, an admission also
  commits the new computer's own rotation key (so it can sign itself out
  or approve another later), and only a recovery key removes the managed
  key. "Only this device" pauses chain checks and every call to the email
  login, and signing out waits for it to be off, since sign-out also tells
  the email login and the other computers. The log does not yet name which
  commitment is the managed one (a version 2 item); the computer keeps its
  fingerprint.
- **Not built, open:** the flow that takes an email account out of the
  managed login, and the export file.

**Must know.**

- **History was rewritten on 15 Nov 2026.** Every commit ID changed. Reclone,
  or run `git fetch && git reset --hard origin/main` in an old clone. Anything
  pinned by an older commit ID is stale; `d39a507` is the merge of #22 in the
  new history. Closed pull request pages still show the old commits.
- **Frozen formats.** The ID rule, key log, grant format and check function
  change only with the `needs-master` label. Never edit
  `vectors/v1/vectors.txt` by hand; a new format version gets `vectors/v2/`.
- **Names.** CI fails if the older product name appears anywhere, history
  included. The product is Isonomic IAM; the name it had before stays only
  in frozen wire values, listed in `crates/id-core/tests/names.rs`, which
  fails on any other occurrence and on a listed value that is gone.
- **`CONTRACTS_REF`** pins the commit of `isonomic-contracts` this
  repository is written against (`9fe3a41`). Move it by hand, with the
  reason in the pull request.
- **CI.** `main` is protected by org rulesets: pull requests only, merged
  once green. Pull requests and pushes to `main` run on Linux only; macOS
  is added only on manual and scheduled runs, and `ci.yml` has neither
  trigger. The Mac test below is ignored by default and CI runs `cargo test`
  without `--ignored`, on any system; it is run by hand. Builds use
  `--locked`, so a manifest change needs its lockfile change, and every new
  package needs a reviewed line in `docs/deps-allow.txt`. Source and doc
  files stay under 20 KB.
- **Mac key store.** Its keychain test is ignored by default; run it by hand
  on a Mac with `cargo test -p id-keys --test macos -- --ignored
  --nocapture`. The secure chip is used only by a signed app with a keychain
  access group entitlement; otherwise keys go to the login keychain.
- **Fuzzing.** See `fuzz/README.md`. On a stable toolchain use
  `RUSTC_BOOTSTRAP=1` and `-s none`.
- **Timings.** `cargo run --release -p root-spike` prints them; the Intel Mac
  figures below are the reference.

## The root is decided

Omar decided on 15 Nov 2026: an identity is rooted in a key log, with an
Ethereum account bound in.

## Frozen

Version 1 of the ID, the key log, the grant format and the check function is
frozen. `vectors/v1/vectors.txt` holds a person's three-entry log (first
device, Ethereum binding, recovery), an agent and a subagent, and a two-link
grant chain, as bytes, with the IDs, the Ethereum address and the decisions
they must produce. Every later version must reproduce them. A change to any
of these needs `needs-master`.

One rule changed after the freeze. Omar approved it on 6 Dec 2026 as a
version 1 change with no new version number, because nothing had shipped on
version 1: a rotation key committed under both roles signs as a recovery key,
whatever the order of its commitments (spec, key log rule 4). Before, the
first commitment alone decided the role. The earlier vectors are unchanged;
`vectors.txt` gained a `dual` log, a person whose rotation key is committed
under both roles and replaces the recovery commitment.

## Built

| Crate | State |
| --- | --- |
| `id-core` | IDs, the key log, the directory, keys, digests, codec, envelope |
| `id-keys` | Trait, in-memory store, and `MacKeyStore`: the secure chip where allowed, the login keychain otherwise. Tested on the Intel Mac. |
| `id-resource` | IDs, record, graph walks, selectors |
| `id-grants` | Format, narrowing, revocation, chain verification |
| `id-check` | The check function, tested over real key logs; a cache of verified chains |
| `id-eth` | Key derivation, address, two-way binding, account address arithmetic |
| `id-recovery` | The recovery kit: a 24-word phrase, recovery keys derived from it, the key a log is waiting for found without stored state, the Ethereum key restored. Pinned by `vectors/kit/vectors.txt`. |
| `id-stream` | Rows chained by digest, signed checkpoints over a stream's head, verified from row 0 or from a trusted earlier point. Pinned by `vectors/stream/vectors.txt`; described in `docs/streams.md`. |
| `iam-account` | The account on a computer, part 1. A person is local, or has an email account or a wallet account; there are exactly two ways in, email and a wallet, and no passkey creates an account. Email sign-in keeps the local identity; a wallet is taken from the binding its log proves; strict sign-in, linking and unlinking, and the sign-out guard. What a new computer needs (the email code alone, or the kit or an approval with strict sign-in and for wallet accounts) and the notice the others show. The managed key's entries, each checked against all of the account's commitments: committed at email sign-in, an admission signed by it that also commits the new computer's rotation key, its removal by a recovery key only. "Only this device" gates, and "Checking paused". The computers in an account from its log, and signing out by one entry, offline. The anchor read from the chain compared with the held log (anchored, pending, behind, fork, not anchored), and the status line: "Not on the chain yet" until the network is live. |
| `id-testkit` | Principals, world, clock |
| `spikes/root` | The evidence behind the root decision. Kept, not shipped. |

## Decisions taken here

Newest first; the kit decisions of 6 Dec 2026 are lettered.

- **An owner's agreement to a move is a signed consent beside the log**
  (8 Dec 2026). It names the agent, the owner before and after, and the
  exact entry. The answer is verified only when every move was agreed, so
  consents left out can only lose verification. The key log and its rules
  do not change.
- **Approval of an "ask first" use is a signed, one-use format of its own**
  (8 Dec 2026). It names one caller, action, resource and chain, a cost
  ceiling and an expiry, and is signed by a principal upstream of the
  restriction. The host verifies it and records it as used before it sets
  the request's approval flag, so neither the grant format nor the check
  function changes.
- **A. The kit is 24 words and no more.** The standard list and checksum,
  with no version word: isonomic-sdk's `isonomic-words` already checks
  exactly 24 words in the window, and a 25th would not fit backups made for
  the standard. The version lives in the derivation salt, `isonomic-id/v1`.
- **B. The kit keeps no counter.** Recovery key `i` commits to key `i + 1`,
  and the right key is found by trying them in order against the log's head.
- **C. No passphrase.** The seed has 256 bits; a passphrase would need a
  memory-hard function, which is a new dependency.
- **D. The kit is not a key store.** It signs directly and is wiped when
  dropped, so the words never rest on a device.

1. **Verified chains are cached, and nothing else is.** A cached chain is
   found by the digest of its exact bytes and dropped whenever the world's
   version moves (a key log or the revocation list changed) or the time
   leaves any link's dates. Ownership, scope, budgets, membership and
   approval are decided on every check, so a cache can never allow what a
   fresh check would deny; a test asserts the two agree.
2. **A fork is shown to a person, never resolved by rule.** The directory
   refuses a competing branch and reports whether a recovery key signed it.
   A rule that lets the recovery kit win automatically would also let an old,
   stolen kit rewrite history for everyone, so there is none.
3. **Only a recovery key may change the recovery commitments.** A stolen
   device can add itself; it cannot lock the kit out, so the kit can always
   evict it without a fork.
4. **A device is a key, not a principal.** It has no log of its own.
5. **Agents and apps have their own logs**, naming their owner. Moving one to
   a new owner is one entry. That both owners agreed is shown by their
   signed consents, read beside the log by `transfer::verify_ownership`.
6. **Bindings are checked by a pluggable checker.** `id-core` knows no
   scheme; a log with a binding does not verify unless a checker for its
   scheme is present.
7. **The Ethereum key's address is bound from day one; the smart-account
   address is not.** It depends on an account factory, which is chosen with
   the chain. `account_salt` already fixes its salt to the ID.
8. **The Ethereum key is derived from a seed**, so the recovery kit restores
   it.
9. **Encoding.** CBOR. Signatures and IDs cover bytes as received.
10. **Schemes.** P-256 for keys in a secure chip, Ed25519 for keys in
   software. Every signature and digest carries a domain.
11. **Grant format: our own.** Size and speed are close to existing
    capability tokens. Ours names the recipient of every link, gives every
    link an ID to revoke, and returns allow, deny or ask.
12. **A chain covers only what every link covers.**
13. **A signing key must be current at check time.**
14. **No policy engine in version 1.** Membership is one lookup.
15. **Derived data** needs read access to every source.
16. **Purity.** A test fails when a package outside `docs/deps-allow.txt`
    enters `Cargo.lock`.

## Version 1 checklist

| Item | State |
| --- | --- |
| ID created, devices added, removed, replaced, recovered, all offline; a second verifier from the log alone | Done, from encoded bytes. |
| A stolen old key cannot extend the log | Done for signing keys, used rotation keys and uncommitted keys. Limit stated in the spec: a newcomer can be shown a forged branch. |
| User issues an agent ID; user → agent → subagent only narrows; widening, expired and revoked grants refused | Done, over real logs. |
| Check denies by default; allow, deny or ask with a reason; vectors frozen | Done. Version 1 frozen: `vectors/v1/vectors.txt`. |
| Ethereum key and address derived; two-way binding verifies offline; no chain call; allow-list | Done. |
| Private keys stay in the key store; macOS store tested on the Intel Mac | Done. On the Intel Mac, P-256 and Ed25519 keys were made in the login keychain, signed, verified and destroyed. A test build may not use the secure chip, so P-256 fell back to the keychain, as designed. Rerun with `cargo test -p id-keys --test macos -- --ignored --nocapture`. |
| Timings on the Intel Mac; three-link grant chain under 1 ms | Done. 256 µs for a first check and 7.2 µs from the cache on the Intel Mac. |
| Decoders fuzzed for ten minutes | Done: eight targets, ten minutes each; six more, five minutes each. No failure. See below. |
| Requests filed with the engine, harness, SDK and one other component | Done: isonomic-capsule R7, and requests to the others, pinned to `d39a507`; updates to `b16468e` proposed on 9 Dec 2026. |

## Timings

Release build, software keys, measured with `cargo run --release -p
root-spike`. The prototype log does the same work as the library's.

| Step | Linux, x86-64 2.1 GHz | Intel test Mac |
| --- | --- | --- |
| Create an identity (3 P-256 keys, first log entry) | 261 µs | 267 µs |
| Sign, P-256 | 29 µs | 38 µs |
| Sign, Ed25519 | 33 µs | 24 µs |
| Verify, P-256 | 70 µs | 98 µs |
| Verify, Ed25519 | 47 µs | 94 µs |
| Verify a 10-entry key log from scratch | 735 µs | 904 µs |
| Sign the Ethereum binding | 73 µs | 132 µs |
| Verify the Ethereum binding | 199 µs | 336 µs |
| Check a three-link grant chain, first time (target under 1000 µs) | 173 µs | 256 µs |
| Check the same chain again, from the cache (target under 100 µs) | 1.7 µs | 7.2 µs |

The three grants together are 720 bytes.

Streams (`cargo test --release -p id-stream ten_thousand -- --nocapture`,
Linux, arm64): chaining 10,000 rows takes 2.6 ms, signing one checkpoint
26 µs, and verifying it over all 10,000 rows 2.6 ms.

The Intel figures are from a second run on 15 Nov. The first run, on a busy
machine, took 1499 µs for a first chain check, over the target; that is why
verified chains are cached: the broker verifies a chain once per session, and
`ChainCache` makes every later check a few microseconds.

To measure again on the Intel Mac, from a checkout:

```sh
cargo run --release -p root-spike
```

## Fuzzing

One process per target, on Linux with a stable toolchain and no sanitizer
(this workspace forbids `unsafe`): ten minutes for the first eight targets,
five for the six added on 14 Dec 2026. How to run them is in
`fuzz/README.md`; CI runs each for five seconds on every pull request.

| Target | Runs | Failures |
| --- | --- | --- |
| `envelope`: any bytes as a signed envelope | 59.8 million | 0 |
| `key_log`: entries replayed with Ethereum bindings, offered to a directory | 18.3 million | 0 |
| `grant_chain`: grants decoded and the chain verified | 65.0 million | 0 |
| `grant_logic`: mutated grants signed again, checked plain and cached | 9.9 million | 0 |
| `phrase`: any text read as a recovery phrase, kits read back | 349.2 million | 0 |
| `signed_formats`: approvals, consents and checkpoints decoded and read back | 22.2 million | 0 |
| `ownership`: agents' logs and consents held to a plain model | 107,934 | 0 |
| `stream`: rows chained, checkpoints verified from every head, any change refused | 927,916 | 0 |
| `records`: every record decoded and read back; IDs, actions and email addresses as text | 13.1 million | 0 |
| `key_log_logic`: key logs built and signed, every reader held to the same answer | 190,159 | 0 |
| `account`: computers, stored heads, wallets and the email login's entries | 343,999 | 0 |
| `recovery_kit`: seeds written as words apart from the crate, read back, keys found | 582,447 | 0 |
| `checkpoint_standing`: where a checkpoint's key stands, against the log | 249,471 | 0 |
| `eth`: wallet signatures and bindings from any bytes, and signed ones recovered | 129,189 | 0 |

Random bytes almost never carry a valid signature, so the first three
targets mostly test decoding and stop at the signature check. `grant_logic`
signs each mutated grant again with its issuer's test key, so the narrowing,
scope, budget and delegation rules are reached, and it asserts that the cached
check always gives the plain check's answer. `key_log_logic` does the same
for key logs, so the log rules behind the signature check are fuzzed too,
and `account` and `checkpoint_standing` read such logs. `phrase`
reads any text as a recovery phrase and checks that a phrase that parses
gives a kit whose words parse back to it. `ownership` builds real agents'
logs and signed consents, and holds `verify_ownership` to a plain model of
which moves need whose consent; it also checks that leaving out any one
consent never produces verification. The same model runs over 100 random
histories in `crates/id-core/tests/transfer_model.rs` on every CI run.

## Open

- A checkpoint signed with a key the author has since removed is reported,
  not accepted. A proof that holds against a stolen key needs the key log to
  commit to checkpoints, which would be a format change.
- `Log::create` still accepts a person with no recovery commitment. Such an
  identity has no kit.
- The kit document that isonomic-sdk's `identity.kit_*` calls carry (the ID,
  the log, a fingerprint) is the engine's; this crate supplies the words and
  the keys.
- The check function still reads approval as a flag on the request. A host
  sets it only for a signed approval that passes `verify_approval` and that
  it has recorded as used. Having the check function verify the approval
  itself would change the check function, which needs `needs-master`.
- `Directory` and the check function take an agent's owner from its log,
  as before. A host that needs the owners' agreement calls
  `transfer::verify_ownership` and keeps its answer.
- No account factory is pinned, so no smart-account address is bound.
- `MacKeyStore` makes P-256 keys in the secure chip only for a program
  signed with a keychain entitlement. A test binary is not, so it falls back
  to the login keychain. The engine gets the chip once its signed app carries
  that entitlement (isonomic-capsule R7).
