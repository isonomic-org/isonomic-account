# Isonomic ID: version 2 proposal

Written 6 Dec 2026 at `90967db`. A proposal: it changes no code and no frozen
format. Every change to the ID rule, the key log, the grant format or the
check function is listed in section 9 and needs `needs-master` before any
work starts.

**Inputs read:** `docs/spec.md`, `docs/status.md`, the architecture review
(`docs/architecture.md` on branch `docs/architecture-review`), and the
evidence in `spikes/root`. **Not reachable from this checkout:** the decision
memo of 15 Nov, architecture v0.1, and the "V1, built ready for V2" proposal.
Where this document explains why version 1 is the way it is, it relies on the
spec, the status file and the spike, not on those three texts. Check it
against them before it is accepted.

Hardware makers and wallets are described by role, not by name.

## 1. Recommendation

1. **Keep the key log as the one root.** The ID stays `did:iso:` plus the
   digest of the first log entry. No existing ID changes.
2. **Give every ID an Ethereum face.** Each ID gets one smart account, the
   *ID account*, at an address computed from the ID alone and equal on every
   EVM chain. An ID whose keys are P-256 can use it at once. Agent and app
   IDs with only Ed25519 keys have the address and need one more step to
   control it (section 8).
3. **Anchor the log head on Base now** (step 1), with version 1 formats
   untouched. This narrows the forged-branch gap the spec states. It does
   not close it: section 8 says what is left.
4. **In version 2, let the chain verify the log itself** (step 2), so the
   anchor and the ID account's keys follow the log instead of being
   managed beside it.
5. **Never put a chain, a chip or a vendor inside the ID.** That is what
   keeps it movable from Base to Isonomic's own Layer 2, and from one device
   maker to another.

This is the hybrid in section 3. It is reached in two steps, and the first
step is the completed version 1 design, so nothing built is thrown away.

## 2. Layers and names

One thing is called an ID. Everything else is a key, an account or a host.

| Layer | Name | What it is | Changes when |
| --- | --- | --- | --- |
| 5 | **Grant** | A signed permission from one ID to another | Issued, narrowed, revoked |
| 4 | **ID account**, **anchor** | The ID's smart account on a chain; the log head recorded on a chain | A chain is added; the head moves |
| 3 | **Isonomic ID** | `did:iso:…`, the digest of the first entry of a key log. Kind: person, agent or app | Never |
| 2 | **Key log** | The signed, append-only list of key changes behind an ID | A key is added, removed or recovered |
| 1 | **Keys** | Device signing key, device rotation key, recovery key, Ethereum key | A device is added or lost |
| 0 | **Key store** | Where a private key lives: secure chip, OS keychain, memory | Hardware changes |

Hosts hold keys and logs. A host is never an ID:

| Host | Holds | Called |
| --- | --- | --- |
| Capsule (the engine on one device) | That device's signing and rotation keys; copies of logs | It has **no ID**. Where one Capsule must be told from another, use the *device key fingerprint*. |
| Desktop app, as installed | The keys of one *app ID* | An **app ID** is an Isonomic ID of kind `app`, owned (`ctl`) by the person who installed it. It receives grants like an agent. |
| Agent | The keys of one *agent ID* | An Isonomic ID of kind `agent`, owned by a person or another agent. |
| Wallet | A device signing key for a person's ID, or nothing but the ID account address | A device, in the log's terms. |

Rules for names, in docs, code and UI:

- "Isonomic ID", or "ID" alone, means layer 3 and nothing else. "Agent ID"
  and "app ID" are Isonomic IDs of that kind, not a different kind of thing.
- Do not write "Capsule ID", "Desktop ID" or "device ID". A device is a key
  in its owner's log (spec, Principals). Write "device key".
- Do not write "Ethereum ID". Write "ID account" for the smart account and
  "bound Ethereum key" for the kit-derived key the log binds today.
- The person's ID, not the app ID, owns the person's data. An app acts only
  through grants.

To confirm with the Capsule and Desktop owners: that an app ID is per
installation and owned by the person. A publisher signing a release is a
separate matter and uses the publisher's own ID.

## 3. The three designs compared

- **A. Pure smart account on Base.** The ID is an account address. Keys are
  contract state.
- **B. Key log with a bound, anchored Base account.** Version 1 as decided,
  completed: the account is an attachment the log binds, and Base records the
  log head.
- **C. Hybrid.** B, plus: the account's address follows from the ID, the
  same on every EVM chain, and from version 2 the chain verifies log entries
  and the account takes its keys from the log.

| Question | A | B | C |
| --- | --- | --- | --- |
| Create, add a device, recover with no network and no fee | Create only (spike tests 2–4 fail) | Yes | Yes |
| A second verifier needs nothing but bytes | No: needs a chain read (test 5) | Yes | Yes |
| Agents and apps made by the thousand, free | No: one deployment or stored record each | Yes | Yes; an account is deployed only when used |
| Everyday signing key cannot change keys | No, owner keys do both (test 8) | Yes | Yes, in the log and on the ID account (section 8) |
| Newcomer cannot be shown a forged branch | Only on chains already updated (test 7) | Narrowed, not closed (section 8, step 1) | Step 1 as B. Step 2: one public branch per ID |
| Usable by any Ethereum app as an account | Yes, natively | Only if the person sets an account up and binds it | Yes at a known address; Ed25519-only IDs need section 8's extra step |
| Same identity on a second chain | Address can match; key state is one copy per chain, synced by hand | ID is chain-free; account is per chain | ID is chain-free; address matches; key state is per chain in step 1, from the log in step 2 |
| Survives a new account version | No: the name is the factory and code (test 10) | Yes, the account is replaceable | Yes, behind a fixed proxy (section 5) |
| Chain enforces the right keys | Yes, by definition | No: the account's keys are managed beside the log | Step 1 no, step 2 yes |
| New on-chain code to audit | Account | Registry | Registry, account, and in step 2 a log verifier |
| Frozen-format change | Replaces the ID rule | None | Step 1: none, with the note in section 9. Step 2: section 9 |

A variant of A that signs key changes offline and replays them later passes
tests 2–5, and the spike's own note on it is "a key log by another name". It
keeps A's other failures.

A fourth shape, two roots (a log for offline use and an account for chain
use, each able to change keys), is rejected. Two authorities over one
identity means two recovery paths and a permanent question of which one
wins.

**Why C over B.** B answers every offline question and leaves the chain side
optional and hand-made: each wallet integration would have to learn what a
key log is before it could do anything. C costs one more contract and gives
every Ethereum wallet and app something it already understands.

## 4. Question 1: why not a pure Ethereum ID, and should version 2 be one?

Why not, from the evidence kept in `spikes/root`
(`cargo run --release -p root-spike`):

- **Offline.** A device must be added, replaced and recovered with no network
  and no fee. With an account as the root, each of those is a transaction.
- **One copy of the truth.** An account's owners are stored per chain. An
  identity used on two chains has two owner lists that can disagree, and an
  old key keeps its power on whichever chain was not updated.
- **Separation of keys.** Account owner keys both sign everyday data and
  change the owners. The log keeps those apart, so a misused signing key
  cannot take the identity.
- **Lifetime.** An account address is fixed by its factory and code. The
  identity would be tied to one contract design for life.
- **Scale.** Agents and apps are principals too and are created freely. They
  cannot each cost a transaction.
- **Hardware.** Secure chips sign with P-256. Ethereum's own key type is
  secp256k1, which those chips do not hold. Smart accounts can now check
  P-256 signatures, so this reason is weaker than it was; the others stand.

Should version 2 be a pure Ethereum ID? **No.** It should make every
Isonomic ID *usable as* one:

- The ID account's address is `create2(factory, account_salt(id), proxy)`,
  which `id-eth` already computes. Anyone can go from ID to address offline.
- The account stores its ID, so anyone can go from address to ID with one
  read, and check it by recomputing the address.
- The account answers the standard contract-signature check, so "sign in
  with Ethereum" and typed-data signatures work unchanged, once the account
  has a signer a chain can check (section 8).

## 5. Question 2: how a Layer 2 wallet holds an Isonomic ID

A wallet that already holds several IDs, a government ID among them, holds
two kinds of thing: accounts and credentials. An Isonomic ID fits both.

1. **As an account.** The wallet adds the ID account's address like any other
   smart account. It can sign for it once its own key is a signer of the
   account, which way 2 below makes it.
2. **As a device.** The wallet makes a key in its own secure hardware. An
   existing device, or the recovery kit, appends one log entry that adds it.
   The wallet is now a device of that ID, equal to any other, and can sign
   grants and present the ID, like a second laptop.
3. **As a credential.** The wallet stores the ID, the log (a few kilobytes)
   and its device key, as it stores a government credential and its holder
   key. A verifier checks a presentation against the log, offline, with this
   library, and compares the head with the anchor (section 8).

What that needs:

- **P-256 wallets** (most phone and passkey hardware): nothing new in the
  format. Way 2 works with version 1.
- **Wallets that hold only Ethereum keys:** a `secp256k1` signing-key scheme
  in the log. That is a format addition (section 9).
- **A published `did:iso` method description**, so a wallet's existing DID
  and credential code can resolve the ID: resolution is "fetch the log,
  verify it, check the head against the anchor".
- **A verifier the wallet can embed.** The library is pure and makes no
  network call, so it can be built for phones and for WebAssembly. That
  build is not done.

What the wallet must not be: the root. It holds a device key. The recovery
kit stays with the person, outside every wallet.

## 6. Question 3: from Base to Isonomic's own Layer 2, unchanged

The ID is not on Base. It is the digest of bytes its owner holds, so the ID,
the log and every grant move with no change in step 1 or step 2. What a
chain carries moves differently in each, and **the move should come after
step 2** (section 10), when all of it can be rebuilt from the log:

| On chain | After step 2 | If the move came in step 1 |
| --- | --- | --- |
| **Anchor** | Any holder presents the log to the new registry, which verifies it. Nothing is copied and nobody is trusted. | Heads are rotation-key statements the new chain cannot check. The registry is seeded from Base's state at a cut-over block, against a published state root, so anyone can check the copy. |
| **ID account address** | Same address: it follows from the ID, the factory and the proxy code. | The same. |
| **ID account keys** | Read from the verified log. | Per-chain state. Signers and rotation commitments are copied at the cut-over block with the anchors, or set again as on first setup (section 8). Until then the new account has no key. |

In both cases the Base registry is then sealed and names its successor.

Rules that make this true, to be fixed before anything is deployed:

1. **No chain in the ID, the log or a grant.** Grants name `did:iso:` IDs,
   never addresses. A chain ID appears only in chain-side signatures, where
   it belongs.
2. **One factory address everywhere.** Deploy the factory through a
   deterministic deployer that exists at the same address on Base and on the
   new chain, with no chain-specific constructor data.
3. **A fixed proxy.** The address commits to a small proxy whose code never
   changes. Account logic sits behind it, so a new account version does not
   move the address. An upgrade is authorised by a recovery rotation key
   in step 1 and by the verified log in step 2, never by a signing key, the
   factory or the network.
4. **The new Layer 2 keeps Ethereum's address rule and offers a P-256 check.**
   A chain that derives contract addresses differently would break rule 2.
   This is a requirement on the Layer 2 design.
5. **Verifiers read a list of registries**, set by the network, not by each
   ID: "Base until block N, then the Layer 2". No per-ID entry is needed, so
   the log format does not change for the move.

Assets held by an ID account on Base stay on Base at that address until
their owner bridges them. That is ordinary bridging and no part of identity.
After step 2 the account at the same address on the Layer 2 is controlled by
the same log. In step 1 it is controlled by whatever keys were copied or
set there, which is one more reason to move after step 2.

During the overlap, a verifier that finds different heads on the two chains
for one ID treats it as the directory treats a fork: it reports it and
switches nothing.

## 7. Question 4: portability across vendors and secure chips

A device maker ships Isonomic under its own name. Later the person moves to
another maker's device. The ID moves because it was never in the first
device:

- **A chip holds device keys, and device keys are meant to stay behind.**
  They cannot be exported, by design. Moving is: the new device makes its own
  key; the old device, or the kit, signs one entry adding it; the old key is
  removed. The ID, every grant chain's issuer and the ID account's address
  are unchanged. Grants signed by the removed key are issued again, as today.
- **The log holds a public key and a scheme, nothing about the chip.** No
  vendor, model or attestation field exists, and none should be added as a
  condition of validity: that is exactly what would lock an ID to a maker.
  Hardware attestation can travel as a separate signed statement for hosts
  that want it.
- **P-256 is the common ground.** Phone secure elements, laptop secure
  chips and TPM 2.0 modules all offer it. A new maker implements one trait,
  `KeyStore`, over its chip; nothing else in the library is
  platform-specific.
- **The recovery kit is paper.** It is not in any maker's cloud. A maker may
  offer its own backup as a convenience, never as the only way back.
- **A rebrand changes the label, not the protocol.** `did:iso`, the framing
  string `isonomic-id/v1/` and the binding text are protocol constants. A
  maker that changes any of them has made a different identity system.
- **Conformance is testable.** `vectors/v1/vectors.txt` is the test a
  maker's build must pass: same bytes, same IDs, same decisions.

Missing today: only the Mac key store exists. Needed: key stores for the
common phone keystore, for TPM-based PCs, and a stated software fallback,
each reporting how it protects keys; a device-to-device "add this device"
exchange defined once (the new device shows its public key, the old one
signs) so that makers do not each invent one; and the recovery kit, which the
review ranks as the first gap.

## 8. The chain side

The detail is in `isonomic-id-v2-chain.md`. It assumes the key-log
rules hold as the spec states them, so F1 comes first (section 10). In short:

- **Step 1, on Base, version 1 formats.** The chain cannot check a log. An
  ID account is deployed by anyone with no key, and takes its first keys
  from the ID's first log entry, never from the caller: the signing key as
  a *signer*, the committed rotation keys by fingerprint and role.
- **Signing keys cannot change keys, on the account either.** A signer
  signs for the account and nothing more. Signers, commitments and the
  anchor change only by a statement that the rotation key signing a log
  entry also signs, one per key (section 9). A device rotation key may
  only move the anchor forward and cannot touch recovery commitments; a
  recovery rotation key may replace anything. An anchor is such a
  statement, not a proof. A newcomer accepts a log only up to it.
- **What step 1 leaves open.** A thief with an unlocked device holds its
  unused rotation key, as in the log, and can anchor a forged head with it
  until the kit replaces that. In an account nobody set up, a first signing
  key the log has removed can still sign. Both are the attacker the spec
  already names, and the kit is the remedy for both.
- **Ed25519 agent and app IDs** have an address in step 1 and no usable
  signer, because no chain checks Ed25519 cheaply. New ones start with
  software P-256 keys; existing ones add a P-256 signing key in their log.
- **Step 2, version 2, chain-verified.** The registry verifies log entries
  itself. Each ID then has one public branch, and the account's keys are
  read from it. A thief can still publish a valid entry first; it is public,
  and the kit recovers by extending it.

The library stays pure throughout. Reading and writing a chain belongs to a
host crate outside this workspace, and contracts to their own repository.

## 9. Proposed format changes (`needs-master`; proposals only)

Nothing below is to be built before it is approved. Version 1 logs, IDs and
grants must keep verifying to the same answers, and version 2 entries must
be able to extend a version 1 log, so no ID is reissued.

| # | Proposal | Why |
| --- | --- | --- |
| F1 | The key-log rule change tracked in the private advisory | Review H1. Details stay in the advisory until a fix is released. |
| F2 | Full single use of rotation keys; signing and rotation keys disjoint; owner-signed `ctl`; a bound on `at` | Review M2, M3, M4, L1 |
| F3 | A `secp256k1` scheme for signing keys | Ethereum-only wallets as devices (section 5) |
| F4 | A deterministic encoding for version 2 entries | A contract can decode them at a known cost (step 2). Version 1 entries stay "bytes as received". |
| F5 | A binding scheme for the ID account whose check is address arithmetic | Section 8. Bindings are pluggable, so this is additive; listed here because it reads the proof field differently. |

**Approved by Omar: "used once".** A rotation key signs exactly one log
entry, and alongside it may sign exactly one chain statement (section 8).
It signs nothing else. `docs/spec.md` now says so. No format changes. F2
enforces the same rule in the log. In step 2 statements end.

One naming question for the same review: `did:iso` may be read as belonging
to a standards body with that short name. Changing the prefix is an ID-rule
change. Decide it before outside wallets store these IDs, because after that
it cannot be changed.

## 10. Order of work

1. The security fix (F1) and the recovery kit (issue 14), as the review
   ranks them. The kit's key scheme is decided with section 8 in mind.
2. Decide the factory, the fixed proxy and the deterministic deployer. Bind
   nothing until they are pinned.
3. Registry and ID account on Base (step 1), after measuring first
   setup; `pin_head` in the directory.
4. Publish the names in section 2 and the `did:iso` method description.
5. Key stores for a second and third platform; the add-device exchange.
6. Version 2 formats (section 9), with `vectors/v2/`, after approval.
7. The log verifier contract (step 2), after its cost is measured.
8. The move to Isonomic's Layer 2, by the rules in section 6.

## 11. Open questions

- Is an app ID per installation and owned by the person (section 2)?
- Does the Layer 2 plan accept requirement 4 of section 6?
- Who pays to deploy an ID account and to anchor: the person, the host, or
  a sponsor?
- A public anchor shows when an ID's keys change. Is that acceptable for
  every person, or should anchoring be a choice per ID?
- Does the P-256 check on Base cost what step 2 assumes? Measure it, and
  the one-off Ed25519 check and first-entry decoding of step 1.
- Should a device-written anchor wait before it counts, so that a recovery
  key can cancel it? That delays every honest key change for newcomers.
- Should ID accounts hold value before step 2, given the first-setup limit?
