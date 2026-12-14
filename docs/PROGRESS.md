# Progress

## 14 Dec 2026, a computer already in the account approves a new one

- This is the way into a wallet account, or an email account with strict
  sign-in on, without the recovery kit. It works for every account and
  needs no network beyond the two computers.
- `Offer`: a computer in the account shows a six-digit code (`JoinCode`)
  with a ten-minute countdown. The random bytes for the code are handed
  in, so the crate still draws none. A local identity, or a key that is
  not in the account, cannot open one.
- `JoinRequest`: the new computer sends the account, its device key, the
  fingerprint of its first rotation key, the code typed and its own end
  time, signed by that device key under the domain `join-request`
  (version 1, not frozen). `SignedJoinRequest::from_bytes` is in the
  `signed_formats` fuzz target; the ten-minute run with it is still to do.
- `Offer::receive` refuses a request that is badly signed, for another
  account, out of time, for a key already in the account, or with the
  wrong code. Only a wrong code uses one of five tries; the last closes
  the offer. A code takes one request: a match uses the offer up.
- The match gives a `Pending` with the key's fingerprint for the person
  to compare. `Pending::refuse` drops it and changes nothing.
  `approval_entry` is the one entry, signed by the approving computer's
  rotation key, that adds the device key and commits the new computer's
  rotation key and the approver's next one; every other commitment stays
  (`approval_next`). It is refused once the time is up, when signed by a
  recovery key, or when the key got in meanwhile.
- The code matches a request to the offer on screen and nothing more: the
  person's check of the fingerprint and the approver's signature are what
  let the computer in.
- No frozen format changes.

## 14 Dec 2026, the managed key's entries made exact

- `managed::admit_entry` takes the joining computer's device key and its
  first rotation key (`Joining`). Its commitments must be exactly
  `admission_next`: the current ones with the managed key handed on and the
  new computer's rotation key added, so no other computer's commitment can
  be dropped or added. The new computer can then sign itself out.
- `commit_managed_entry` and `remove_managed_entry` likewise change only
  the commitments their step is for. A computer's key passed as the managed
  key is refused at sign-in, and at removal takes out that one commitment
  only.
- Signing out waits while "Only this device" is on; the entry itself still
  needs no network. Both are documented and tested.

## 14 Dec 2026, the account crate, new computers and the managed key

- `Account::admit` says whether the email code, the recovery kit or an
  approval from another computer lets a new computer in, and who signs it
  in. The email code alone works for an email account with strict sign-in
  off; strict sign-in and every wallet account need the kit or an approval.
- `new_computers` gives the computers to show "A new computer signed in to
  your account" for.
- `KeyHolder`: the email login's key is a device key like a computer's,
  and the recovery kit outranks both.
- `managed`: the entry that commits the first managed key at email sign-in,
  the admission the managed key signs (one new device key, the next managed
  key, recovery commitments unchanged), and its removal, by a recovery key
  only.
- `Reach`: "Only this device" pauses chain checks and the email login; the
  status line reads "Checking paused" once the network is live.

## 14 Dec 2026, the account crate, part 1

- `iam-account`: local, email account or wallet account, with the email
  address and a wallet as the only two sign-in methods. Email sign-in keeps
  the identity and marks the managed key; a wallet account is at the
  wallet the key log binds; linking, unlinking, adding and changing an
  email, strict sign-in, and what signing out the last computer needs.
- `anchor_status` compares the head stored on the chain with the held log:
  not anchored, anchored, pending, behind, or a fork. `confirmed_len` is how
  far a computer with no head of its own accepts a log.
- `ChainStatus` is the account page's line. Until the network is live it is
  "Not on the chain yet", an ordinary state.
- `devices` lists the computers from the log, and `sign_out_entry` removes
  this computer's own key in one entry, offline.
- No frozen format changes. The parts that need the contracts' bindings
  wait for that repository to be public.

## 14 Dec 2026, the name and the contracts pin

- The prose says Isonomic IAM: `README.md`, `NOTICE`, `SECURITY.md`,
  `docs/`. Crate names and every frozen wire value are unchanged, and the
  vectors are untouched.
- `names.rs` lists every place the earlier name is still allowed and fails
  on any other.
- `CONTRACTS_REF` pins `isonomic-contracts` at `9fe3a41`.
- The version 2 format proposal is on the branch `iam2-spec-v2`, waiting
  for the owner.

## 9 Dec 2026, fuzzing the new formats

- Three fuzz targets, ten minutes each, no failure: `signed_formats`
  (approvals, consents and checkpoints decoded and read back), `ownership`
  (`verify_ownership` against a plain model, and never verified with fewer
  consents) and `stream` (rows and checkpoints).
- `transfer_model`: the same ownership model over 100 random histories, in
  the normal tests.

## 9 Dec 2026, adoption requests

- Updates to the engine and agent host requests proposed: pinned at
  `b16468e`, with signed approvals and owners' consents.

## 9 Dec 2026, streams and checkpoints

- `id-stream` (issue 15): rows chained by a fixed 88-byte digest, signed
  checkpoints over a stream's head, and `verify_checkpoint` from row 0 or
  from a trusted earlier point. `KeyHistory` reads when each key was an
  identity's key, so a checkpoint from a removed key is reported, never
  accepted.
- `vectors/stream/vectors.txt` pins row digests and one checkpoint.
- No frozen format changes; `docs/spec.md` specifies it, and `docs/streams.md`
  explains removed keys.

## 8 Dec 2026, ownership of agents

- `id_core::transfer`: a signed consent to one change of owner, under the
  domain `transfer`, pinned to the log entry that makes it.
- `verify_ownership` reads an agent's log with consents and reports the
  owner the log claims, the verified owner, and every move with who agreed.
  A move needs the consent of the owner before and of the owner after. One
  move without them makes the answer not verified for good, so consents
  left out can only lose verification, never produce it. A consent whose
  key is not current makes the answer incomplete, not wrong. A person's log
  has no verified owner.
- The key log, its rules and `vectors/v1/` are unchanged.

## 8 Dec 2026, signed approvals

- `id_grants::Approval`: a signed approval of one "ask first" use, under
  the domain `approval`, with its ID from the payload.
- `id_check::verify_approval` checks one against a request: version,
  signature and current key, expiry, an approver upstream of the restriction
  and not the caller, the exact caller, action, resource and chain, a cost
  ceiling in the same unit, and not used before. `Approvals::is_used` is the
  host's record of used approvals; `TestWorld` keeps one.
- The check function, the grant format and `vectors/v1/` are unchanged.

## 8 Dec 2026, stress tests and two fixes

- Stress, property and end-to-end tests for the key log, the check
  function and its cache, and the recovery kit.
- `Log::append` refuses to grow a log past `MAX_ENTRIES`, which `replay`
  already refuses.
- A log refuses an entry that adds a key of the wrong length for its scheme,
  using the lengths in the spec's key table. Valid logs and `vectors/v1/` are unchanged.
- `id_check::MAX_CACHED` is exported.
- The `phrase` fuzz target ran for ten minutes: 349.2 million runs, no
  failures.

## 6 Dec 2026, the key log rule

- Key log rule 4: a rotation key committed under both roles signs as a
  recovery key, in either order. A version 1 rule change with no new version
  number, approved by Omar. Tests cover both orders; `vectors/v1/vectors.txt`
  gained a `dual` log that pins it, with the earlier lines unchanged.

## 6 Dec 2026, the recovery kit

- `id-recovery` (issue 14): a 24-word phrase on the standard list, read
  back with errors that name a position and never a word; Ed25519 recovery
  keys derived from its seed; `RecoveryKit::find` picks the key a log is
  waiting for; the Ethereum key comes back from the same seed.
- `vectors/kit/vectors.txt` pins phrase, seed, the first two recovery
  fingerprints and the Ethereum address for the four public test phrases.
  The fingerprints were checked against a second implementation.
- Tests: recovery from the words alone, twice running; a spent key and a
  strange kit refused; a kit replaced; a stolen kit shown as a fork.
- A fifth fuzz target, `phrase`.
- No frozen format changed.

## 15 Nov 2026, version 1 frozen

- CI builds with `--locked` (issue 7).
- `id-check`: `ChainCache` remembers verified chains; a repeated check takes
  1.7 µs on Linux against 174 µs from cold (issue 17). The directory has a
  version that moves whenever a log changes.
- Four fuzz targets, ten minutes each with no failure (issue 9). One signs
  mutated grants again so the chain rules themselves are reached, and checks
  that the cached and plain answers always agree.
- Version 1 frozen: `vectors/v1/vectors.txt` holds real logs and grants as
  bytes with the IDs and decisions they must keep producing.
- `id-keys`: `MacKeyStore`, the secure chip where allowed, the login
  keychain otherwise (issue 8). Tested on the Intel Mac, where a cached chain
  check takes 7.2 µs and a first check 256 µs.
- Adoption requests filed with the engine, the harness, the SDK and one other
  component.

## 15 Nov 2026, after the decision

- Omar decided the root: a key log with an Ethereum account bound in.
- `id-core`: the key log. IDs are `did:iso:` plus the digest of the first
  entry. Rotation keys with device and recovery roles, used once. The
  directory accepts continuations and refuses forks.
- `id-eth`: key derivation from a seed, address, personal-message signing
  and recovery, the two-way binding, account address arithmetic.
- `id-check`: a test over real logs. A person issues an agent and a
  subagent; a lost device is recovered from the kit; old grants stop and are
  issued again under the same ID.
- Spec, status and README rewritten for the key-log root.
- 37 tests across the workspace.

## 15 Nov 2026

- Repository created. Workspace, shared CI, README, spec.
- `id-core`: principal IDs (opaque), public keys and signature checks for
  Ed25519 and P-256, digests with domains, CBOR codec, signed envelope.
- Dependency allow-list and the test that enforces it.
- `id-keys`: key-store trait, in-memory store, seeded keys for tests.
- `id-resource`: resource IDs, the resource record, parent and provenance
  walks, selectors.
- `id-grants`: the grant format and chain verification.
- `id-check`: the check function. `id-testkit`: principals, world, clock.
- `spikes/root`: a smart-account root (two variants) and a key-log root run
  through the same ten tests, with timings. 28 tests across the workspace.
- The root decision: an identity is rooted in a key log.
