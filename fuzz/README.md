# Fuzzing

Fourteen targets, each built to never panic on any input. Between them they
reach every parser and decoder in the workspace.

Reading bytes and text:

| Target | Input | What it exercises |
| --- | --- | --- |
| `envelope` | Any bytes | Decoding a signed envelope, verifying it, encoding it again |
| `records` | Any bytes | Every record the workspace decodes: a log entry and its parts, a grant, an approval, a consent, a checkpoint, a resource record, a selector. Whatever decodes encodes to bytes that decode to the same value. The same bytes as text: a principal ID, an action name and an email address keep to their limits and read back as themselves. |
| `signed_formats` | Any bytes | Decoding a grant, an approval, a consent and a checkpoint; whatever decodes encodes back to the same thing with the same ID |
| `key_log` | Length-prefixed entries | Replaying a key log with Ethereum bindings checked; offering it to a directory twice |
| `grant_chain` | Length-prefixed grants | Decoding grants and verifying the chain |
| `phrase` | Any text | Reading a recovery phrase; a phrase that parses gives a kit whose words parse back to it |
| `eth` | Any bytes | A wallet signature and a binding read from any bytes. Any 32 bytes that are a key sign a message that recovers to the key's address; a changed message or signature does not. |

Random bytes almost never carry a valid signature, so the targets above
mostly stop at the signature check. The ones below sign what they build with
test keys and so reach the rules behind it:

| Target | Input | What it exercises |
| --- | --- | --- |
| `key_log_logic` | Bytes read as a program | Builds a key log entry by entry, some entries breaking the rules on purpose. A refused entry is refused at its own position. Replaying the log, opening it, its key history and a directory all give the same answer; every shorter log verifies; a directory never goes back and refuses a log with an entry left out. |
| `account` | Bytes read as a program | An account read from a built log: its computers, how it compares with a head stored on the chain, its wallet. Then the entries that commit, use and remove the email login's key or sign a computer out: a refused one changes nothing, an accepted one does what its step says and no more. |
| `recovery_kit` | 32 bytes of seed, then choices | Writes the seed out as 24 words apart from the crate. The crate reads them back in any case and spacing, gives the same keys every time and finds its key in a log that commits to it. A missing, unknown or changed word is refused or gives another kit. |
| `checkpoint_standing` | Bytes read as a program | A checkpoint signed by a key a built log holds now, held earlier or never held, stored and read back. Where the key stands must match a plain reading of the log. |
| `grant_logic` | Length-prefixed grant bodies | Each body is signed again by its issuer's test key. Also asserts the cached check always equals the plain one. |
| `ownership` | Bytes read as a program | Builds an agent's log and owners' consents. `verify_ownership` must match a plain model, and a subset of the consents never verifies where the whole set does not. |
| `stream` | Length-prefixed rows | Chains the rows and signs a checkpoint. They verify from row 0 and from every earlier head; one changed byte, a dropped row or an added row never verifies. |

"Length-prefixed" means the input is cut into parts by a two-byte big-endian
length before each part. `src/lib.rs` holds what the targets share: the test
keys and the key log built from input.

## Running

`cargo fuzz` (`cargo install cargo-fuzz`) needs a nightly toolchain. On a
stable toolchain, set `RUSTC_BOOTSTRAP=1` and add `-s none` (no sanitizer;
the workspace forbids `unsafe`); the coverage guidance still works.

Every target for a few seconds each, from anywhere:

```sh
fuzz/smoke.sh        # 5 seconds per target
fuzz/smoke.sh 60     # or as many as you give
```

CI runs this on every pull request. The script first writes the vectors in
`vectors/v1/vectors.txt` into the corpora: each entry or grant on its own
for `envelope`, `signed_formats` and `records`, and the log and the chain
with length prefixes for `key_log` and `grant_chain`.

One target for ten minutes, from this folder:

```sh
cargo fuzz run -O <target> -- -max_total_time=600 -max_len=16384
```

A failure prints the input's path under `artifacts/<target>/`; run it again
with `cargo fuzz run -O <target> <path>`. Fix the cause and add a test that
fails without the fix, next to the crate's other tests.

The crate is kept out of the main workspace, so the workspace's own build
and tests do not build it. Corpora, crash files and the lockfile stay local
(`.gitignore`).
