# Isonomic ID version 2: the chain side

Section 8 of `isonomic-id-v2.md`, kept in its own file for the size limit. A
proposal, like the rest: no chain code exists yet. The recovery kit does.

Everything here builds on version 1's key-log rules as `docs/spec.md`
states them, including rule 4: a key committed under both roles signs as a
recovery key.

## Step 1: on Base, version 1 formats

The chain cannot check a log in step 1. So the account's keys are managed
beside the log, and an anchor is a statement by a rotation key, not a proof.

The account keeps the log's two kinds of key apart, as the spec does. A
signing key never changes keys, on the account as in the log:

| On the account | Which keys | May | May not |
| --- | --- | --- | --- |
| **Signer** | The ID's signing keys that a chain can check | Sign for the account: messages and transactions | Change signers or commitments, write an anchor, upgrade the account |
| **Device rotation key** | Committed by fingerprint, role `device` | Once: change signers and device commitments, move the anchor forward | Change recovery commitments, replace an anchor, upgrade the account |
| **Recovery rotation key** | Committed by fingerprint, role `recovery` | Once: all of that, and change recovery commitments, replace the anchor, upgrade the account | Nothing is closed to it |

- **Deployment sets no key.** Anyone may deploy an ID account and pay for
  it. The factory takes the ID and nothing else, so being first gains
  nothing.
- **First keys come from the first log entry, never from the caller.**
  Anyone presents the first entry. The account checks that its digest is
  the ID (SHA-256, cheap on a chain) and installs what the entry names: its
  P-256 signing key as a signer, and the rotation keys it commits to, by
  fingerprint and with their roles. This runs once and means decoding one
  version 1 entry in a contract, a cost to measure.
- **After that, only a rotation key changes anything.** When a host appends
  a log entry, the rotation key that signs the entry also signs one
  *key-change statement*, and is then destroyed. The statement names Base,
  the account, the entry's position and digest, the signers after the
  entry, and the fingerprints and roles the entry commits to. One signed
  by a recovery rotation key may also name new account code, which is the
  only way to upgrade. It is made with no network. Anyone submits it later
  and pays. The kit's recovery keys are Ed25519 (`id-recovery`, pinned by
  `vectors/kit/`), so the account checks a recovery statement with one slow
  Ed25519 check, cost to measure; P-256 device keys stay cheap.
- **What the account checks.** The key that signed the statement has a
  fingerprint the account holds (a SHA-256 it can recompute), and its
  signature is good. A device rotation key must raise the position by one
  and leave the recovery commitments as they are (spec rule 4). A recovery
  rotation key may set any position and head. No signer may be a key the
  account holds a commitment to, so the two kinds cannot mix here even
  before F1 forbids it in the log. The account then replaces its
  signers and commitments and writes the anchor. The key that signed is not
  accepted again (spec rule 3).
- **At most one statement per rotation key.** The spec's "used once" is
  one log entry and, alongside it, at most one chain statement (main
  document, section 9). So a key signs the statement for the entry it
  signs or none at all, and never one per chain: a second chain gets its key
  state by copy (main document, section 6), not by a new statement. The kit
  keeps no state and derives the same key again, so the account records each
  key's statement and refuses a second one. A kit key may sign only its
  entry's statement, and only if none was made.
  The log format does not change.
- **Limit of first setup.** The chain honours the first entry until told
  otherwise. So in an account nobody set up, a first signing key the log has
  removed can still sign, and the first entry's rotation keys still rule.
  That is the attacker the spec names, a lost and unlocked first device.
  The remedy is the kit's first recovery key, if it is unused: the kit
  derives it again from the words (issue 14), but a key whose statement was
  made cannot make another.
  Hosts should set a person's account up when the kit is made, and make a
  statement with every entry from then on. If a statement is missing, later
  device statements do not apply, and the next recovery statement does. The
  limit ends at step 2.
- **Ed25519 agent and app IDs.** No chain offers a cheap Ed25519 check, so
  such a key cannot be a useful signer. In order of preference:
  (a) a new agent or app that needs an account starts with a software P-256
  signing key and P-256 rotation keys, which needs no format change, and is
  then set up like a person; (b) an existing one adds a P-256 signing key
  in its log, as any ID adds a key. Its Ed25519 rotation key signs that
  statement, and the account checks the one signature in contract code,
  slow, cost to measure. The same entry should commit to P-256 rotation
  keys, so it is slow once; (c) otherwise it has an address and no usable
  account. The owner named in `ctl` is not used: the log does not prove it
  until F1 (main document, section 9).
- **Registry.** `ID → (position, head, role of the writer, block)`. Only the
  ID account writes its own entry, and only when it accepts a statement. A
  recovery rotation key may write any head, so a wrong one, even one that
  is no log at all, can be replaced. Every write is an event, so a replaced
  head stays visible.
- **What a verifier does.** It always verifies the log bytes itself, then
  compares. A newcomer accepts a log only up to the anchored head: later
  entries are unconfirmed, because a forged branch can extend an old
  anchor. A host that has pinned a head (with the proposed `pin_head` in
  the directory, main document, section 10) treats a different anchor as a
  fork: it reports it and switches nothing. Anyone holding the log can also
  check that the account's signers are the log's signing keys.
- **What is left of the forged-branch gap.** A forger must now anchor the
  branch, which takes an unused rotation key the account holds a commitment
  to. A signing key alone anchors nothing. A thief with an unlocked device
  has that device's unused rotation key, exactly as in the log. Until
  another device or the kit drops its commitment, the thief can write one
  statement: a forged head, with signers and device commitments of the
  thief's choosing. The thief cannot touch the recovery commitments, so the
  kit replaces all of it, and both writes show. Whether a device-written
  head should wait some hours, so a recovery key can cancel it, is an open
  question in the main document.
- **Binding.** The log binds the kit-derived key's address, as now. The
  account address needs no stored proof: a checker recomputes it from the ID.
  Pinning the factory and proxy closes the "account factory not decided"
  item in `docs/status.md`.

## Step 2: version 2, chain-verified

- The registry accepts log entries, checks each signature and commitment
  itself, and advances the head only for a valid continuation. Anyone may
  submit. It starts each ID from its whole log, not from a step 1 head.
- **What this closes.** Each ID has one branch on the chain, the same for
  every verifier, so a newcomer cannot be shown a private one. A thief
  with an unused rotation key can still publish a valid entry first. It is
  then public, and the kit recovers by extending that branch. The chain
  has no rule that lets a recovery key replace a branch, for the reason
  the library has none (`docs/status.md`, decision 2).
- The ID account reads its signers from the registry's state: they are the
  log's signing keys, and they still change nothing. Key-change statements
  end, because a key change is now a log entry the registry has verified.
  Adding a device in the log adds it on every chain where the log is
  presented. A log whose
  entries are signed by Ed25519 rotation keys costs one slow check per
  entry, so an agent or app that wants an account should commit to P-256
  rotation keys and add a P-256 signing key to sign for it.
- Cost drivers to measure before committing: decoding entries in a contract,
  and signature schemes. Base offers a low-cost P-256 check. Keys that a
  chain must verify often should be P-256. The recovery kit is built with
  Ed25519 recovery keys, pinned by `vectors/kit/`; changing them would change
  the kit's vectors. They sign rarely, so the slow check is paid rarely;
  measure it. In step 2 each recovery entry costs one.
