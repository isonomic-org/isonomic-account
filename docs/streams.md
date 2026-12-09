# Streams and checkpoints

Session logs and document changes are stored as streams of rows. Each row's
digest covers the one before it, so the latest digest commits to the whole
stream, and an author signs a checkpoint over that digest now and then
instead of signing every row. Stored rows can later be synced and verified
without being rewritten. The crate is `id-stream`. None of this is part of
the frozen version 1 formats, and it changes none of them.

A checkpoint says: the author holds this stream, up to this row, with this
digest. It does not say who wrote each row; who may write is a question for
grants.

## Rows

A stream's ID is 16 opaque bytes, typically the ID of the resource it
belongs to. Rows count from 0.

```
data = digest("row-data", the row's stored bytes)
row  = digest("row", stream ‖ seq ‖ prev ‖ data)
```

`stream` is 16 bytes, `seq` 8 bytes big-endian, `prev` the digest of the row
before (32 zero bytes for row 0), `data` 32 bytes: always 88 bytes, with no
encoding to repeat. `digest(domain, bytes)` is the domain-separated digest
of the spec's "Keys and signatures" section.

Because the data is hashed apart, rows can be dropped or shipped later and a
chain checked from digests alone. Where a collection is encrypted, the
stored bytes are the encrypted ones: the digest of a short, guessable row
can be confirmed by guessing.

## Checkpoints

In the envelope under the domain `checkpoint`. Its ID is the digest of its
payload.

| Field | Meaning |
| --- | --- |
| `v` | Version, 1 |
| `iss` | The author |
| `str` | The stream |
| `seq` | The position of the last row covered |
| `head` | That row's digest |
| `at` | When the author says it was signed |

`verify_checkpoint(checkpoint, stream, from, rows, keys, now, history)`
checks, in order: the version; that the checkpoint is for this stream; its
signature; and that the rows, chained from `from` (a trusted earlier point)
or from row 0, end exactly at `seq` and `head`. Too few rows, too many, or a
different digest is an error. Then it reports where the signing key stands:

| Standing | When |
| --- | --- |
| Current | The key speaks for the author at `now`. Only this is verified. |
| Earlier | The author's key log (`KeyHistory`, read from the log the host accepted) shows the key was the author's over a period that includes `at`, and has since been removed. |
| Outside its period | The key was the author's, but not at `at`. |
| Not the author's | No history was given, it is someone else's, the key is not in it, or it still holds the key although the resolver does not. |

## Keys removed later

`at` is the author's own statement, and so are the times in a key log. A
holder of a removed key can state any time, so no stated time tells "signed
while the key was current" apart from "signed after it was removed". Hence:

1. A checkpoint is verified only when its key is current now, as for grants,
   approvals and consents.
2. A host that verified a checkpoint while its key was current keeps that
   answer, by checkpoint ID.
3. After removing a key, the author signs a new checkpoint over the same
   head with a current key. No row is rewritten. This is how a stream keeps
   proving what it proved, as grants are issued again.
4. "Earlier" and "outside its period" are information. They catch honest and
   careless cases and never accept a checkpoint.

What this does not stop: someone holding a removed key can sign a checkpoint
that a verifier with no kept answer cannot tell from an old one. Closing
that needs the key log itself to commit to checkpoints, or the log's head to
be published; neither is done here.
