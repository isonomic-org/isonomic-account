# Isonomic ID version 2: the chain side

Section 8 of `isonomic-id-v2.md`, kept in its own file for the size limit. A
proposal, like the rest: nothing here is deployed or built.

Everything here assumes the key-log rules hold as the spec states them,
which is why F1 comes first in the order of work.

## Step 1: on Base, version 1 formats

The chain cannot check a log in step 1. So the account's owners are managed
beside the log, and an anchor is a statement by those owners, not a proof.

- **Deployment sets no owner.** Anyone may deploy an ID account and pay for
  it. The factory takes the ID and nothing else, so being first gains
  nothing.
- **First owners come from the first log entry, never from the caller.**
  Anyone presents the first entry. The account checks that its digest is
  the ID (SHA-256, cheap on a chain) and installs what the entry names: its
  P-256 signing key as a device owner, and the recovery keys it commits to,
  by fingerprint, as recovery owners. This runs once and means decoding one
  version 1 entry in a contract, a cost to measure.
- **After that, owners mirror the log's roles** by their own acts. A device
  owner may add or remove device owners. Only a recovery owner may change
  recovery owners, and it may remove any device owner.
- **Limit of first owners.** The chain honours the first entry until told
  otherwise. A first key the log has since removed can still set up an
  account nobody set up. That is the attacker the spec names, a lost and
  unlocked first device, with the same remedy, the kit. Hosts should set a
  person's account up when the kit is made. The limit ends at step 2.
- **Ed25519 agent and app IDs.** No chain offers a cheap Ed25519 check, so
  such a key cannot be a useful owner. In order of preference:
  (a) a new agent or app that needs an account starts with a software P-256
  signing key, which needs no format change, and is then set up like a
  person; (b) an existing one proves itself once: its first key signs a
  statement naming a P-256 or secp256k1 owner key, and the account checks
  that one Ed25519 signature in contract code, slow but done once, cost to
  measure; (c) otherwise it has an address and no usable account. The
  owner named in `ctl` is not used: the log does not prove it until F2
  (main document, section 9).
- **Registry.** `ID → (position, head, role of the writer, block)`. Only the
  ID account writes its own entry. A device owner must raise the position.
  A recovery owner may write any head, so a wrong one, even one that is no
  log at all, can be replaced. Every write is an event, so a replaced head
  stays visible.
- **What a verifier does.** It always verifies the log bytes itself, then
  compares. A newcomer accepts a log only up to the anchored head: later
  entries are unconfirmed, because a forged branch can extend an old
  anchor. A host that has pinned a head (`Directory::pin_head` in the
  review) treats a different anchor as a fork: it reports it and switches
  nothing.
- **What is left of the forged-branch gap.** A forger must now anchor the
  branch, which takes an owner key of the account. A thief with an unlocked
  device has one until another device or the kit removes it, and until
  then can anchor a forged head. The recovery owner replaces it, and both
  writes show. Whether a device-written head should wait some hours, so an
  owner can cancel it, is an open question in the main document.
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
- The ID account reads its owners from the registry's state. Adding a device
  in the log adds it on every chain where the log is presented. A log whose
  entries are signed by Ed25519 keys costs one slow check per entry, so an
  agent or app should add a P-256 or bound Ethereum key to act as owner.
- Cost drivers to measure before committing: decoding entries in a contract,
  and signature schemes. Base offers a low-cost P-256 check. Keys that a
  chain must verify often should be P-256. The recovery kit is not built
  yet (issue 14), so its keys can be derived as P-256 now at no format
  cost; the review's suggestion of Ed25519 should be reconsidered for this
  reason.
