# Account export

What a computer keeps about its account can be written to one file and
read back, on the same computer or another: the identity's key log and the
account's settings. The crate is `iam-account` (`AccountState::export`,
`AccountState::import`). None of this is part of the frozen version 1
formats, and it changes none of them.

## What is in it, and what is not

In it: the key log, entry by entry as it was signed; whether the person is
local or has an email account or a wallet account; the email address and
the linked wallet's address; strict sign-in; "Only this device"; and the
fingerprint of the email login's managed key.

Never in it: a private key, the recovery kit's words or anything derived
from them, a sign-in code or a session. Private keys stay in the key store
and the format has no field that could carry one.

So an export moves what a computer knows about the account, not the power
to sign for it. A computer that imports one still joins the account in an
ordinary way: the email code, the recovery kit, or an approval from a
computer already in it.

The file is not encrypted and not signed as a whole. The key log is public
by design. The email address is personal: it is in no key log and not on
the chain, and it is in this file, so the file is to be kept like any
document with an email address in it.

## The format

One CBOR map, at most 16 MiB, at most 32 levels deep, no trailing bytes.
Keys are text. Version 1 has exactly these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `f` | text | The format's name, `iam-account` |
| `v` | unsigned | The version, `1` |
| `id` | text | The identity, a principal ID |
| `kind` | text | `local`, `email` or `wallet` |
| `email` | text, optional | The email address, as the account keeps it: trimmed, the domain in lower case |
| `wallet` | 20 bytes, optional | The linked wallet's address; for a wallet account, the account's own |
| `managed` | boolean | Whether the email login holds a key committed in the log |
| `mk` | 32 bytes, optional | The fingerprint of that key, as the email login last reported it |
| `strict` | boolean | Strict sign-in |
| `only` | boolean | "Only this device" |
| `log` | array of byte strings | The key log from its first entry. Each item is one signed envelope, encoded as `docs/spec.md` says |

An optional field that has no value is left out; it is never null. The
writer puts the fields in the order of the table, so the same state gives
the same bytes. A reader takes them in any order.

A log entry is carried as bytes, not as a nested map, and its signature
covers the payload inside those bytes. Nothing is re-encoded before it is
verified.

## Versions

A reader looks at `f` and `v` before anything else. A file whose `f` is not
`iam-account` is not an account export. A file with another `v` is refused
by name, as a version this reader does not read, whatever else is in it;
it is never read as if it were version 1.

Version 1 is closed: a field that is not in the table is refused, and so is
a missing required one. Anything added later, a field or a new value of
`kind`, comes with a new version number. A later reader keeps reading
version 1.

## What an import checks

An export may come from anywhere, so nothing in it is believed that the
log does not prove or the account's own steps would not allow.

1. The key log is verified from its first entry: signatures, the chain of
   entries, rotation keys, and each wallet binding from both sides.
2. `id` is the identity that log makes.
3. The settings are replayed over the verified log by the steps that make
   an account, starting from a local identity: email sign-in, connecting
   or linking the wallet the log binds, adding an email address, strict
   sign-in. The result must say exactly what the file says.
4. `mk`, when present, is a commitment with the role `device` in the log's
   last entry, and the account is an email account.

So a file cannot claim a wallet the log does not bind, put strict sign-in
or a managed key on an account that has none, or attach settings to
another identity's log:

| Kind | `email` | `wallet` | `managed` | `strict` | `mk` |
| --- | --- | --- | --- | --- | --- |
| `local` | absent | absent | false | false | absent |
| `email` | present | absent, or the wallet the log binds | true | either | optional |
| `wallet` | optional | the wallet the log binds | false | false | absent |

One thing the file cannot prove is that the email address is the one the
email login keeps, because the address is in no log. The email login says
so the next time it is asked; until then the address is what the computer
shows, as it was before the export.

Writing an export applies the same checks, so what is written is what
reads back. An email account whose log has stopped binding its wallet is
exported after the wallet is unlinked.

An import gives back the account, the verified log, the switch and the
fingerprint. It does not compare the log with one the computer already
holds; a computer that holds one treats the imported log like a log from
anywhere else and accepts it only as a continuation of its own.

## Pinned bytes

`vectors/account/vectors.txt` holds one export of each kind as hexadecimal,
`export.local`, `export.email` and `export.wallet`. Each must import, say
what it said, and be written again byte for byte
(`crates/iam-account/tests/export.rs`).
