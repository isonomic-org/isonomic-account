# Version 2 formats: proposal

**Status: proposed, not approved.** Nothing here is built, and no code path
changes until the owner approves it under the label `needs-master`. Version
1 stays frozen: every byte in `vectors/v1/`, `vectors/kit/` and
`vectors/stream/` must still decode and verify to the same answers, and the
version 1 rules of `docs/spec.md` keep applying to version 1 logs.

Version 2 opens the formats once, for all of the items below together, so
that an identity can be an account on the chain. Draft values are in
`vectors/v2-draft/vectors.txt`, written by `vectors/v2-draft/derive.py`
(standard library Python, so every value can be traced). When this is
approved, the library reproduces them and they are frozen as `vectors/v2/`.

Where a choice is left open, the item says so on a line that starts
**Open question**, instead of choosing silently.

## Shared encodings

These are fixed by the account contract and are copied here, not redesigned.
The same bytes are used by the contract, the contracts' shared bindings and
this library.

```solidity
struct Key    { uint8 scheme; bytes publicKey; }
struct Commit { bytes32 fingerprint; uint8 role; }
struct GenesisRecord { uint8 kind; address owner; Key signer; Commit[] next; bytes16 nonce; }
struct KeyChange { uint64 position; bytes32 head; Key[] signersAfter; Commit[] nextAfter; address newImplementation; }
```

| Value | Definition |
| --- | --- |
| `scheme` | `1` Ed25519 (never accepted by a contract), `2` P-256, `3` secp256k1. The numbers are the ones the version 1 fingerprint already uses for the first two |
| `publicKey` | Ed25519: 32 bytes. P-256: 65 bytes, `0x04 ‖ x ‖ y`. secp256k1: the 20-byte address |
| `kind` | `1` person, `2` agent, `3` app. `owner` is zero for a person and non-zero otherwise |
| `role` | `1` device, `2` recovery. A fingerprint committed under both signs as recovery, as in version 1 |
| Fingerprint and key id | `sha256("isonomic-iam/v2/key" ‖ 0x00 ‖ scheme ‖ publicKey)`: one function. The contract's `isSigner` takes it as `keyId`, its `commitment` as `fingerprint` |
| Limits | At most 16 signing keys and 16 commitments in one record or statement |

## F1. A principal is named by its account address

```
genesis      = keccak256(abi.encode(record))            // record: GenesisRecord
accountSalt  = keccak256("isonomic-iam/v2/account" ‖ 0x00 ‖ genesis)
address      = last20(keccak256(0xff ‖ ACCOUNT_FACTORY ‖ accountSalt ‖ ACCOUNT_PROXY_INIT_CODE_HASH))
```

- `abi.encode(record)` is the standard ABI encoding of the one tuple, so it
  starts with the offset word `0x…20`. Vector: `person.record`.
- A version 2 principal ID is the address as text: `0x` and 40 hexadecimal
  digits with the mixed-case checksum (EIP-55), 42 characters. Where a chain
  must be named, CAIP-10: `eip155:<chain id>:<address>`. The address names
  no chain. Vectors: `person.id`, `org.caip10`.
- A version 1 ID (`did:iso:` and 64 hexadecimal digits) is still read and
  still means what it meant. The two forms cannot be confused: one starts
  with `did:iso:`, the other with `0x`.
- The first entry of a version 2 log carries the record's fields, and a log
  whose first entry does not give the same record is refused. Its `gen`
  field becomes: `kind` (text, as version 1), `ctl` (the owner's address
  ID, absent for a person), `n` (16 bytes), and the entry adds exactly one
  signing key, which is `signer`, and commits to exactly `next`.
- A wallet account's address is the wallet's own address; its genesis is
  still the record's hash and its head after setup is `(0, genesis)`.
- `ACCOUNT_FACTORY` and `ACCOUNT_PROXY_INIT_CODE_HASH` come from the
  contracts and are not chosen here. The vectors use a placeholder factory
  and a placeholder hash (`placeholder.*`) so that the arithmetic is pinned;
  the real values replace them when the factory is pinned.

**Open question:** whether the text form is the canonical form inside CBOR
payloads (a string, as version 1 IDs are) or the 20 bytes are. This
proposal keeps a string, so every field that holds an ID keeps its type.

## F2. Wallet keys: scheme secp256k1

- Key algorithm `secp256k1` (CBOR text `secp256k1`, scheme byte `3`). The
  public key is the 20-byte address; the signature is 65 bytes, `r ‖ s ‖ v`,
  with low `s`, and is checked by recovering the address.
- It is a signing key only. A log that commits to a secp256k1 key as a
  rotation or recovery key is refused, and so is an entry it signs.
- Vector: `key.secp256k1.fingerprint`.

**Open question:** what the wallet signs. Either the Keccak-256 of the
framed bytes directly (one hash, but most wallets will not sign a raw
digest), or the framed bytes as a personal message (EIP-191), which every
wallet can show. This proposal suggests the personal message, which is
also how the version 1 binding is signed.

## F3. Recovery keys become P-256

The kit's 24 words and its seed are unchanged. Only the derivation changes:

```
okm  = HKDF-SHA256(ikm = seed, salt = "isonomic-iam/v2",
                   info = "recovery" ‖ u32_be(i), length = 48)
d    = (okm as a big-endian integer mod (n − 1)) + 1      // n: the P-256 group order
key  = P-256 public key of d, 65 bytes uncompressed
```

Reducing 48 bytes gives a scalar with negligible bias and never zero. Key
`i` is committed with role `recovery`, signs one entry and at most one
statement (F5), and commits to key `i + 1`, as in version 1. The kit's
Ethereum key is unchanged. Vectors: `kit.0.recovery.*` and `kit.1.recovery.*`,
for the same seeds as `kit.0` and `kit.1` of `vectors/kit/vectors.txt`.

**Open question:** whether a kit made under version 1 is moved by one
version 1 recovery entry that commits to the version 2 key 0, or the log is
started again. This proposal suggests the move: it keeps the identity.

## F4. New agents and apps start with P-256 software keys

An agent or app made under version 2 has a P-256 signing key held in
software and P-256 rotation keys, so that it can have a usable account.
Ed25519 stays valid for signing keys in version 1 logs and for data
signatures that no contract checks. Vector: `agent.record`, an agent owned
by the person of F1, and its `agent.genesis` and `agent.salt`.

## F5. The key-change statement

Each time a log entry is appended, the rotation key that signs the entry
also signs one statement for the account contract. A rotation key signs one
log entry and at most one statement, and nothing else.

| Part | Bytes |
| --- | --- |
| Domain | EIP-712, `EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)` with name `IsonomicAccount`, version `1`, the chain id and the account's address |
| Type | `KeyChange(uint64 position,bytes32 head,Key[] signersAfter,Commit[] nextAfter,address newImplementation)Commit(bytes32 fingerprint,uint8 role)Key(uint8 scheme,bytes publicKey)` |
| `position`, `head` | The entry's position and its digest under the domain `log` |
| `signersAfter`, `nextAfter` | The whole signing-key set and the whole set of commitments after the entry. They replace the stored sets whole |
| `newImplementation` | Zero, or set by a recovery key only |
| Digest | `keccak256(0x19 ‖ 0x01 ‖ domainSeparator ‖ hashStruct(statement))` |
| What a P-256 key signs | The 32-byte digest itself: `0 < r < n`, `0 < s ≤ n/2` |
| Signature, as submitted | `abi.encode(Key rotationKey, bytes32 r, bytes32 s)` |
| Operation and ERC-1271 signature | `abi.encode(Key key, bytes sig)`: `sig` is `r ‖ s` for P-256, `r ‖ s ‖ v` for secp256k1 |
| Head after creation or wallet setup | `(0, genesis)`. A device key's statement carries `position` one above the stored one; a recovery key's may carry any. A device key's statement may not change the recovery commitments |

`KeyStore` gains one call: sign a 32-byte digest as given, with no framing,
for P-256 keys only, since a contract checks the digest itself.

Vectors: `statement.typehash`, `statement.structhash`,
`statement.domain_separator` and `statement.digest` for one statement (a
device key added at position 1, a new device commitment, the recovery
commitment kept) on chain id 31337 at the person's draft address.

## F6. Framing prefix and new domains

```
"isonomic-iam/v2/" ‖ domain ‖ 0x00 ‖ message
```

Version 2 payloads are framed with the new prefix; version 1 payloads keep
theirs. The domains of version 1 carry over (`log`, `grant`, `key`,
`approval`, `transfer`, `row-data`, `row`, `checkpoint`), and three are
added in the same batch: `device` (pairing a new device), `approve` (a
person's answer shown on a device) and `caller` (a request's proof of who
calls). Vectors: `frame.*` and `digest.*.empty` for every domain.

**Open question:** the domains needed by backup and by organisations
are not known yet. This proposal reserves the batch:
any domain added before version 2 is frozen joins it, and none after.

**Open question:** whether `approve` is needed beside `approval`, or the
device's answer is an `approval` with one more field. Both are listed so
that the choice is made with the rest.

## F7. Organisations: kind `org`

An organisation is a principal with an address and no key log. Its signers
are its owners' accounts. It appears as `iss` of a grant and as a group in
`World::is_member`. The kind is the text `org` wherever a kind is written;
it never appears in a `GenesisRecord` (whose kinds stay `1` to `3`),
because an organisation account comes from its own factory. Vector:
`org.id` and `org.caip10`.

**Open question:** whether a grant from an organisation is checked against a
member set read from the chain and cached, or against a signed member list
the organisation publishes. Membership is one lookup either way, so the
check function's shape does not change.

## F8. Rotation keys per device, same-position entries, pending removals

- **Per device.** A device commitment may name the device it belongs to:
  `next` items gain an optional `d`, the fingerprint of that device's
  signing key. A device's rotation key may then only remove or replace its
  own device key, or add one key. Recovery commitments carry no `d`. Vector:
  `commitment.device`, the CBOR of one commitment `{k, r: "device", d}`.
- **Two entries at the same position.** Two valid entries at one position
  are a fork. If one is signed by a recovery key and the other by a device
  key, the recovery entry is reported as the one to keep, but nothing
  switches on its own: a person decides, as in version 1.
- **Pending removals.** An entry may mark a signing key as removed from a
  stated time (`ops` gains `retire`, with the key and the time). Grants it
  signed stop working at that time, not at once, so a device can be retired
  without breaking work in flight.

**Open question:** how long a pending removal may run, and whether a device
key's statement should only count after a delay (a stolen, unlocked device
can publish one forged entry before the recovery key replaces it). This
proposal sets no limit and no delay, and leaves both to the owner.

## What does not change

The CBOR rules, the envelope, the grant format, the check function and its
rules, approvals, consents and streams. Their version 2 forms differ only
by the framing prefix of F6 and by IDs in the F1 form.
