# Specification

What the Isonomic IAM crates promise. **Version 1 is frozen** as of 15 Nov 2026.
`vectors/v1/vectors.txt` holds real key logs and grants as bytes, with the
IDs and the decision they must produce; every later version must still
decode and verify them to the same answers (`crates/id-check/tests/vectors.rs`).
`vectors/crosscheck.py`, a second implementation that shares no code with
the crates, checks every line under `vectors/` against this document
(`crates/id-check/tests/crosscheck.rs`); a new vector needs a check there.
A change to a format, the ID rule or the check function needs the label
`needs-master`.

One rule changed after the freeze, on 6 Dec 2026, with no new version number
because nothing had shipped on version 1: a rotation key committed under both
roles signs as a recovery key (rule 4 of the key log). The frozen bytes
verify as before, and the `dual` lines in the vectors pin the rule.

## Principals

A principal is anything that can hold authority. Version 1 has three kinds
with a key log of their own: a person, an agent and an app. Organizations and
teams come later, in the same format.

A device is not a principal. It is a signing key in its owner's log, and a
signature shows which device made it.

A principal's ID is `did:iso:` followed by the digest of the first entry of
its key log, in hexadecimal: 72 characters. It never changes when keys do.

Whether a key speaks for a principal is answered by one trait,
`KeyResolver::is_current_key(principal, key, at)`. Grants and checks ask that
question and nothing else about identities. `log::Directory` answers it.

## Keys and signatures

| Scheme | Used for | Public key | Signature |
| --- | --- | --- | --- |
| P-256 with SHA-256 | Keys in a Mac's secure chip | 65 bytes, uncompressed | 64 bytes, `r` then `s` |
| Ed25519 | Keys held in software: agents, apps | 32 bytes | 64 bytes |

Everything signed or hashed is framed first:

```
"isonomic-id/v1/" + domain + 0x00 + message
```

The domain names the purpose (`log`, `grant`, `key`, and the later
`approval`, `transfer`, `row-data`, `row` and `checkpoint`), so a signature
or digest made for one purpose is never valid for another.

## Encoding

CBOR, at most 64 KiB, at most 32 levels deep, no trailing bytes.

Signatures and IDs are computed over bytes exactly as received. Nothing is
re-encoded before it is verified, so no two encoders ever have to agree byte
for byte.

## The signed envelope

| Field | Meaning |
| --- | --- |
| `p` | The payload bytes |
| `k` | The public key that signed: `a` scheme, `k` bytes |
| `s` | The signature over the framed payload |

An object's ID is the digest of its payload under its domain.

## The key log

An identity is an append-only list of signed entries, in the envelope above
under the domain `log`. Its owner keeps it; anyone handed it can verify all of
it offline.

| Field | Meaning |
| --- | --- |
| `v` | Version, 1 |
| `seq` | Position, from 0 |
| `prev` | The ID of the entry before. Absent in the first entry. |
| `gen` | First entry only: `kind` (person, agent, app), `ctl` the owner of an agent or app, `n` 16 random bytes |
| `ops` | Changes, below |
| `next` | The rotation keys that may sign the next entry: `k` fingerprint, `r` role |
| `at` | When the author says it was written. Never goes backwards. |

| Change | Meaning |
| --- | --- |
| `add` | Adds a signing key `k`, with an optional encryption key `e` |
| `remove` | Removes a signing key |
| `bind` | Binds an outside account: scheme `s`, account `a`, the account's signature over the ID `p` |
| `unbind` | Drops the binding of a scheme |
| `ctl` | Moves an agent or app to a new owner |

Two kinds of key never mix:

- **Signing keys** sign grants and data. They have no power over the log.
- **Rotation keys** change the log. Each is committed in advance by
  fingerprint, with a role: `device` or `recovery`. Each is used once and
  then destroyed.

Rules a log must pass:

1. The first entry is signed by a signing key it adds.
2. Every later entry names the entry before it and is signed by a rotation
   key that entry committed to.
3. An entry may not commit again to the key that signed it.
4. Only a recovery key may change which recovery keys are committed. A
   stolen device cannot lock the recovery kit out. A key committed under
   both roles signs as a recovery key.
5. A binding is accepted only when a checker for its scheme verifies the
   account's signature. It cannot be in the first entry.
6. At most 4096 entries.

`Directory` remembers the logs it has accepted. A longer continuation
replaces what it knew; an older copy changes nothing; a log that parts ways
with the known one is refused as a fork, with the position and whether the
competing entry was signed by a recovery key. A person decides what to do
with a fork. Nothing switches branches on its own. `Directory::version`
goes up whenever what it knows changes.

What this does not stop: someone holding an unused rotation key from a lost,
unlocked device can show a forged branch to a verifier that has never seen
the real log. Publishing the latest entry's digest (`State::head`) to a chain
closes that. This library defines the digest; it publishes nothing.

## Ownership of agents and apps

An agent's or app's log names its owner (`ctl`), and a move to a new owner
is one entry, signed by the agent's own rotation key. The log shows what is
claimed. Whether the owners agreed is a separate answer beside the log: the
key log and its rules above do not change, and a log that verifies still
verifies.

A consent is an owner's signed agreement to one change of owner, in the
envelope under the domain `transfer`. Its ID is the digest of its payload.
It is not part of the frozen version 1 formats.

| Field | Meaning |
| --- | --- |
| `v` | Version, 1 |
| `iss` | Who agrees: the owner before or the owner after |
| `sub` | The agent or app |
| `from` | The owner before (below). Absent when the log named none. |
| `to` | The owner after |
| `entry` | The ID of the log entry that makes the change |

Naming the entry pins everything it does, including the rotation keys it
commits to, and makes the consent good for that entry only. To get the ID
before publishing, the agent drafts the entry on a copy of its log.

`transfer::verify_ownership(log, consents, keys, now, checks)` verifies the
log and reports the owner it claims, the verified owner, and every move with who
agreed:

1. A person has no owner: a person's log reports no moves and no verified
   owner, whatever it names.
2. An entry is a move when it names an owner (the first entry's `ctl`, or a
   `ctl` change) and leaves the log naming someone other than the owner
   before. Several changes in one entry count as their result.
3. The owner before is the last owner reached by an agreed move, or, if
   none, the first owner the log named. A move needs the consent of the
   owner before and of the new owner. The first owner the log names needs
   only its own. No agent or app owns itself.
4. A move without the consents it needs leaves the owner the moves reach
   where it was, and makes the answer not verified for good: it may be a
   move whose consents were left out, and later entries would then be
   judged against the wrong owner. The answer is verified only when every
   move was agreed, nothing is unknown, and the owner the log names is the
   one the moves reach. So consents left out can only lose verification,
   never produce it.
5. A consent counts when it is version 1, its signature verifies, its key
   speaks for its issuer at `now`, and it names this agent, this entry, and
   this `from` and `to`. Other consents are ignored, so a stray one never
   blocks a good one. Consents are grouped by entry first.

As for grants, a consent's key must be current when it is checked. A consent
that names a move and is well signed, but by a key that does not speak for
its issuer now, makes that side of the move unknown and the answer
incomplete: the key may have been replaced since, or may never have been the
issuer's. A host checks a move when it first sees it and keeps the answer.
It passes the latest log it has accepted, since an older copy gives an older
answer, and takes consents only from the party it is checking: whoever
supplies them can make the answer not verified or incomplete, though never
verified for an owner who did not agree. An owner who has lost a device
recovers it with the kit and then signs. Nothing stands in for an owner who
does not sign. A former owner who kept a rotation key of the agent can write
a competing branch, as for any key log (above); a verifier that has never
seen the real log may accept it. So the new owner requires the moving entry
to commit only to rotation keys the new owner holds, and the host keeps the
log it accepted.

## Ethereum

`id-eth` is arithmetic only.

- A key is derived from a seed with HKDF, so the recovery kit brings it back.
- The binding scheme is `eth`. The account is the key's 20-byte address. The
  proof is the key's personal-message signature over
  `Isonomic ID binding v1` and, on the next line, the ID.
- `create2` computes the address a smart account would have, and
  `account_salt` its salt from the ID. No account address is bound yet: it
  depends on the account factory, which is chosen with the chain.

## The recovery kit

`id-recovery`. A kit is 24 words and nothing else. It is not one of the
frozen version 1 formats; `vectors/kit/vectors.txt` pins what it derives.

- **Words.** The standard 2048-word English list and checksum: 256 random
  bits, then the first 8 bits of their SHA-256, in 24 groups of 11 bits, one
  word each. Case and spacing are ignored when a phrase is read. A phrase
  with the wrong count, a word off the list or a failed checksum is refused;
  the error names a position, never a word.
- **Seed.** The 256 bits are the seed. Nothing is stretched and there is no
  passphrase.
- **Recovery keys.** Key `i` is the Ed25519 key whose 32-byte seed is
  HKDF-SHA256 of the kit seed with salt `isonomic-id/v1` and info `recovery`
  followed by `i` as four bytes, big-endian. Key 0 is committed to, with the
  role `recovery`, when the identity is made. Key `i` signs one entry, which
  commits to key `i + 1`, or to key 0 of a new kit.
- **No state.** `RecoveryKit::find` derives keys in order, at most 4096, and
  returns the first one the head of a log commits to as a recovery key. No
  match means the kit is another identity's, or was replaced.
- **Ethereum.** `RecoveryKit::eth_key` is `EthKey::from_seed` of the kit
  seed, unchanged.
- **Handling.** A kit is held in memory only during setup and recovery; its
  seed and phrase are wiped when dropped. It is never put in a key store.
  The keys are not derived the way wallets derive theirs: typing the words
  into a wallet shows an unrelated account and hands that wallet the kit.

## Key stores

`KeyStore` creates keys, signs with them and deletes them. It has no export
call. `StoredKey` is one key in a store, usable wherever a `Signer` is
expected. A store reports how it protects keys: memory, operating-system
keychain or hardware.

`MacKeyStore`, on macOS only:

- P-256 keys are made inside the secure chip when the running program may
  keep keys there, which needs a signed app with a keychain entitlement.
  Otherwise they are made in software and kept in the login keychain.
  `p256_protection` says which.
- Ed25519 keys, which the chip does not offer, are kept in the login
  keychain.
- Every item it writes is labelled `isonomic-id:<label>`; it touches
  nothing else.

## Resources

Every protected thing has one record:

| Field | Meaning |
| --- | --- |
| `id` | 128 bits: 48 bits of creation time in milliseconds, 80 random bits. Needs no coordination. |
| `kind` | What it is, for example `doc` |
| `owner` | A principal. A field, so ownership can move. |
| `parent` | The resource it sits under, if any |
| `collection` | Its collection, which is also its encryption scope |
| `derived_from` | What it was computed from |

Derived data (summaries, embeddings, indexes) is only as open as its sources:
to use it, a caller must be able to read every source, direct or indirect.

A selector names the resources a grant covers: `any`, one collection (`col`),
one resource and everything under it (`tree`), or exactly one resource
(`one`).

## Grants

One signed format for every permission, in the envelope above under the
domain `grant`.

| Field | Meaning |
| --- | --- |
| `v` | Version, 1 |
| `iss` | Who gives the permission |
| `aud` | Who receives it |
| `res` | A selector |
| `act` | The actions allowed, for example `read`, `write`, `network`, `spend` |
| `nbf`, `exp` | Valid from, valid until |
| `bud` | A budget: unit `u` and limit `l` |
| `ask` | Ask a person before every use |
| `dep` | How many further links may hang below this grant |
| `par` | The ID of the grant this one narrows |
| `n` | 16 random bytes, so every grant ID is unique |

A chain is verified owner's grant first:

1. Every signature verifies, and each signing key currently speaks for its
   link's issuer. When a key is removed from a log, grants it signed stop
   working and are issued again.
2. Each link names the link before it as its parent, and is issued by that
   link's recipient.
3. Each link only narrows: no new action, no later expiry, no larger or
   dropped budget, "ask first" never removed, fewer delegations left.
4. Every link is within its dates.
5. No link is revoked. Revoking a link ends everything below it.
6. At most 8 links.

A chain covers only what every link covers. Where narrowing cannot be judged
from two grants alone (one folder inside another), a link that names
something its parent did not cover grants nothing.

## The check function

`check(request, world)` returns allow, deny or ask, with a reason. In order:

1. The resource must exist.
2. Its owner is allowed.
3. Anyone else needs a verified chain that starts at the resource's owner,
   ends at the caller, allows the action, covers the resource at every link
   and has budget left at every link.
4. For derived data, the caller must also be able to read every source.
5. If any link says "ask first" and no person has approved, the answer is
   ask. Approval never rescues a request that would be denied.
6. Everything else is denied.

There is no policy engine. Shared workspaces add one lookup,
`World::is_member(who, group)`, so a grant issued to a team is usable by its
members. Callers do not change.

### Approvals

An approval is a principal's signed "yes" to one use of a chain that says
"ask first". It is a format of its own, in the envelope under the domain
`approval`, and its ID is the digest of its payload, as for grants. It is
not part of the frozen version 1 formats, and it does not change the check
function: the check still reads the request's `approved` flag, and a host
sets that flag only for an approval that passes `verify_approval`.

| Field | Meaning |
| --- | --- |
| `v` | Version, 1 |
| `iss` | Who approves |
| `aud` | Who may make the request: the caller (for a chain issued to a team, the member) |
| `act` | The one action approved |
| `res` | The one resource it may be performed on |
| `leaf` | The ID of the chain's last link, which pins the whole chain |
| `max` | The most the use may cost: unit `u` and limit `l` |
| `exp` | Valid until |
| `n` | 16 random bytes, so every approval ID is unique |

`verify_approval(request, approval, world, used)` accepts an approval only
when:

1. The request's chain verifies and some link says "ask first". When none
   does, no approval is needed and none is checked.
2. It is version 1, its signature verifies, and the signing key currently
   speaks for `iss`.
3. It has not expired.
4. `iss` is an approver of the chain: the issuer of a link up to and
   including the first that says "ask first". That may be an agent, when a
   delegate added the restriction. Each already holds the authority without
   the restriction. Membership of a team does not count, and `iss` is never
   the caller, even when a chain loops back to it.
5. `aud`, `act`, `res` and `leaf` are the request's caller, action, resource
   and last link.
6. A request with a cost has a `max` in the same unit that covers it.
7. It has not been used (`Approvals::is_used`).

An approval is good for one use. Before it acts, the host records its ID as
used in one insert-if-absent step; if the ID was already there, the approval
is used and the host stops. It keeps the record until the approval or the
chain expires, whichever is first. The approval covers reading the sources
of derived data within the same request.

### Checking the same chain again

`ChainCache::check` gives the same answer as `check`, but remembers chains
that verified. A chain is found again by the digest of its bytes exactly as
presented, so a changed byte means a fresh verification. A remembered chain
is used only while:

- the world's version (`VersionedWorld::version`) is unchanged, which a host
  bumps whenever a key log or the revocation list changes, and
- the time is within every link's dates.

Only the signatures and the chain's own rules are remembered. Ownership,
scope, budgets, membership, approval and derived data are decided afresh on
every check. The cache holds at most 4096 chains and starts again from empty
when full.

## Streams and checkpoints

Session logs and document changes are streams of rows, chained by digest; an
author signs a checkpoint over a stream's head instead of every row. Not
part of the frozen version 1 formats. Why removed keys are only reported is
in `docs/streams.md`.

A stream's ID is 16 opaque bytes, typically a resource ID. Rows count from 0.

```
data = digest("row-data", the row's stored bytes)
row  = digest("row", stream ‖ seq ‖ prev ‖ data)
```

`seq` is 8 bytes big-endian and `prev` the digest of the row before, or 32
zero bytes for row 0: always 88 bytes. Rows can be dropped later and the
chain still checked from digests. Where data is encrypted, the stored bytes
are the encrypted ones.

A checkpoint is in the envelope under `checkpoint`; its ID is the digest of
its payload.

| Field | Meaning |
| --- | --- |
| `v` | Version, 1 |
| `iss` | The author |
| `str` | The stream |
| `seq`, `head` | The position and digest of the last row covered |
| `at` | When the author says it was signed |

`verify_checkpoint` checks the version, the stream, the expected author, the
signature, and that the rows, from row 0 or a trusted earlier head, end
exactly at `seq` and `head`. It then reports the signing key's standing:
`Current` when it speaks for the author now, the only verified case;
`Earlier` or `OutsidePeriod` when the author's key log shows it was theirs,
at the stated time or not, and was removed; otherwise `NotTheAuthors`.
