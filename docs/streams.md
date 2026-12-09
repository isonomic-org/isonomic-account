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

The formats are specified in `docs/spec.md`, "Streams and checkpoints".
A checkpoint is only as good as its author, and anyone can sign one for any
stream, so the host says whose checkpoint it expects. The digest of a short,
guessable row can be confirmed by guessing, which is why rows are hashed as
stored, encrypted where the collection is.

## Keys removed later

`at` is the author's own statement, and so are the times in a key log. A
holder of a removed key can state any time, so no stated time tells "signed
while the key was current" apart from "signed after it was removed". Hence:

1. A checkpoint is verified only when its key is current now, as for grants,
   approvals and consents.
2. A host that verified a checkpoint while its key was current should keep
   that answer, by checkpoint ID. The library stores nothing.
3. After removing a key, the author signs a new checkpoint over the same
   head with a current key. No row is rewritten. This is how a stream keeps
   proving what it proved, as grants are issued again.
4. "Earlier" and "outside its period" are information. They catch honest and
   careless cases and never accept a checkpoint. A key's period runs from
   the stated time of the entry that added it up to, not including, that of
   the entry that removed it, so a key added and removed at the same stated
   time has none.

What this does not stop: someone holding a removed key can sign a checkpoint
that a verifier with no kept answer cannot tell from an old one. Closing
that needs the key log itself to commit to checkpoints, or the log's head to
be published; neither is done here.
