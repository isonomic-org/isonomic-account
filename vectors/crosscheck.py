#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""A second reading of every line under vectors/.

Written from docs/spec.md with the Python standard library only: its own
CBOR reader, Ed25519, P-256, secp256k1, Keccak-256 and HKDF (the arithmetic
is in crosscheck_lib.py). It shares no code with the crates, so a change
to the crates and to a vectors file that agree with each other but not with
the specification is caught here.

    python3 vectors/crosscheck.py              check the three files
    python3 vectors/crosscheck.py --self-test  also show every line is held
    python3 vectors/crosscheck.py <directory>  check a copy somewhere else

Every line must be known to this script and every known line must be
there: a new vector needs a check here before the tests pass again.
`crates/id-check/tests/crosscheck.rs` runs both commands.
"""
import hashlib
import hmac
import os
import sys

# The arithmetic is in the file beside this one. It is found by its place,
# whatever the interpreter's search path, and leaves no cache behind.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crosscheck_lib import (  # noqa: E402
    K256, Bad, cbor, ed_public, ed_verify, eth_address, eth_recover, known_answers, need,
    p256_verify)

NOW = 1_800_000_000  # the time the version 1 grant chain is checked at


# --- Digests and framing ---------------------------------------------------

def frame(domain, msg):
    return b"isonomic-id/v1/" + domain.encode() + b"\0" + msg


def digest(domain, msg):
    return hashlib.sha256(frame(domain, msg)).digest()


def hkdf(seed, info):
    prk = hmac.new(b"isonomic-id/v1", seed, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def eth_from_seed(seed):
    for counter in range(256):
        k = int.from_bytes(hkdf(seed, b"eth" + bytes([counter])), "big")
        if 0 < k < K256.n:
            return eth_address(K256.mul(k, K256.g))
    raise Bad("no Ethereum key from the seed")


# --- Envelopes, keys and the vectors files ---------------------------------

def fields(value, required, optional=()):
    need(isinstance(value, dict), "expected a map")
    need(all(k in value for k in required), f"needs the fields {required}")
    need(all(k in required or k in optional for k in value), f"unknown field in {sorted(value)}")
    return value


def key_of(value):
    """A public key as (scheme, bytes), with the length its scheme has."""
    k = fields(value, ("a", "k"))
    need(isinstance(k["k"], bytes), "key bytes")
    need((k["a"], len(k["k"])) in (("ed25519", 32), ("p256", 65)), "key scheme and length")
    return (k["a"], k["k"])


def fingerprint(key):
    return digest("key", bytes([1 if key[0] == "ed25519" else 2]) + key[1])


def seed_fingerprint(n):
    """The fingerprint of the Ed25519 key whose seed is the byte `n`, 32 times."""
    return fingerprint(("ed25519", ed_public(bytes([n]) * 32)))


class Envelope:
    """A signed envelope, decoded and verified under `domain`."""

    def __init__(self, raw, domain):
        outer = fields(cbor(raw), ("p", "k", "s"))
        self.payload, self.key, sig = outer["p"], key_of(outer["k"]), outer["s"]
        need(isinstance(self.payload, bytes) and isinstance(sig, bytes), "payload and signature")
        verify = ed_verify if self.key[0] == "ed25519" else p256_verify
        verify(self.key[1], frame(domain, self.payload), sig)
        self.id = digest(domain, self.payload)
        self.body = cbor(self.payload)


def unhex(text):
    need(text == text.lower() and len(text) % 2 == 0, "lower-case hexadecimal")
    try:
        return bytes.fromhex(text)
    except ValueError:
        raise Bad("not hexadecimal") from None


class Lines:
    """The lines of one vectors file; every one has to be asked for."""

    def __init__(self, text):
        need(text.endswith("\n"), "the file ends with a newline")
        self.values, self.unread = {}, set()
        for line in text[:-1].split("\n"):
            name, space, value = line.partition(" ")
            need(space and name not in self.values, f"badly formed or repeated line: {name}")
            self.values[name] = value
            self.unread.add(name)

    def text(self, name):
        need(name in self.values, f"the line {name} is missing")
        self.unread.discard(name)
        return self.values[name]

    def hex(self, name):
        return unhex(self.text(name))

    def done(self):
        need(not self.unread, f"lines with no check: {sorted(self.unread)}")


# --- vectors/v1: key logs and grants ---------------------------------------

class Log:
    """A key log replayed by the rules of the specification."""

    def __init__(self, lines, name, count):
        self.keys, self.eth, self.owner, self.seq = set(), None, None, -1
        self.next, self.at, self.head = [], 0, None
        for n in range(count):
            self.entry(Envelope(lines.hex(f"{name}.{n}"), "log"), n)
        self.id = "did:iso:" + self.first.hex()
        need(lines.text(f"{name}.id") == self.id, f"{name}.id is the digest of its first entry")
        for n, proof in self.proofs:
            # Rule 5: the account signed this identity's ID, and not in entry 0.
            need(n > 0, "a binding in the first entry")
            message = b"Isonomic ID binding v1\n" + self.id.encode()
            need(eth_recover(message, proof["p"]) == proof["a"], "the binding's proof")

    def entry(self, env, n):
        body = fields(env.body, ("v", "seq", "ops", "next", "at"), ("prev", "gen"))
        need(body["v"] == 1 and body["seq"] == n, "version 1, in order")
        need(body["at"] >= self.at, "time goes backwards")
        need(n < 4096, "more than 4096 entries")
        signer = fingerprint(env.key)
        nxt = [(c["k"], c["r"]) for c in (fields(c, ("k", "r")) for c in body["next"])]
        need(all(len(k) == 32 and r in ("device", "recovery") for k, r in nxt), "commitments")
        recovery = sorted(k for k, r in nxt if r == "recovery")
        if n == 0:
            need("prev" not in body, "the first entry names no entry before it")
            gen = fields(body.get("gen"), ("kind", "n"), ("ctl",))
            need(gen["kind"] in ("person", "agent", "app") and len(gen["n"]) == 16, "gen")
            self.kind, self.owner = gen["kind"], gen.get("ctl")
            self.first, self.proofs = env.id, []
        else:
            need("gen" not in body and body.get("prev") == self.head, "names the entry before")
            roles = {r for k, r in self.next if k == signer}
            need(roles, "rule 2: signed by a committed rotation key")
            need(signer not in [k for k, _ in nxt], "rule 3: commits again to its signer")
            before = sorted(k for k, r in self.next if r == "recovery")
            need("recovery" in roles or recovery == before, "rule 4: only a recovery key")
        for op in body["ops"]:
            need(isinstance(op, dict) and len(op) == 1, "one change per item")
            (what, arg), = op.items()
            if what == "add":
                self.keys.add(key_of(fields(arg, ("k",), ("e",))["k"]))
            elif what == "remove":
                self.keys.discard(key_of(arg))
            elif what == "bind":
                need(fields(arg, ("s", "a", "p"))["s"] == "eth", "a known binding scheme")
                self.eth = arg["a"]
                self.proofs.append((n, arg))
            else:
                raise Bad(f"a change with no check here: {what}")
        need(n > 0 or env.key in self.keys, "rule 1: signed by a key the first entry adds")
        self.next, self.at, self.head, self.seq = nxt, body["at"], env.id, n


def check_v1(lines):
    person = Log(lines, "person", 3)
    agent = Log(lines, "agent", 1)
    sub = Log(lines, "subagent", 1)
    dual = Log(lines, "dual", 2)
    logs = {log.id: log for log in (person, agent, sub, dual)}

    # The story the file tells, from the documented seeds of its keys.
    need((person.kind, agent.kind, sub.kind, dual.kind)
         == ("person", "agent", "agent", "person"), "kinds")
    need((person.owner, agent.owner, sub.owner) == (None, person.id, agent.id), "owners")
    need(person.seq == 2 and dual.seq == 1, "positions")
    need(person.keys == {("ed25519", ed_public(bytes([6]) * 32))}, "the person's signing key")
    need(agent.keys == {("ed25519", ed_public(bytes([10]) * 32))}, "the agent's signing key")
    need(sub.keys == {("ed25519", ed_public(bytes([11]) * 32))}, "the subagent's signing key")
    need(dual.keys == {("ed25519", ed_public(bytes([20]) * 32))}, "the dual log's signing key")
    need(person.next == [(seed_fingerprint(3), "device"), (seed_fingerprint(5), "recovery")],
         "the person's commitments")
    need(dual.next == [(seed_fingerprint(22), "device"), (seed_fingerprint(23), "recovery")],
         "the dual log's commitments")
    need(person.eth == lines.hex("person.eth"), "person.eth is the bound address")
    need(person.eth == eth_from_seed(bytes([9]) * 32), "the address of the documented seed")

    # The grant chain, owner's grant first, checked at NOW.
    doc = (1_700_000_000_000).to_bytes(6, "big") + bytes([7]) * 10
    chain = []
    for name in ("grant.1", "grant.2"):
        env = Envelope(lines.hex(name), "grant")
        need(env.id == lines.hex(f"{name}.id"), f"{name}.id is the digest of its payload")
        g = fields(env.body, ("v", "iss", "aud", "res", "act", "n"),
                   ("nbf", "exp", "bud", "ask", "dep", "par"))
        need(g["v"] == 1 and len(g["n"]) == 16, "version 1 with 16 random bytes")
        need(g["iss"] in logs and env.key in logs[g["iss"]].keys, "a current key of the issuer")
        need(g.get("nbf", 0) <= NOW <= g.get("exp", NOW), "within its dates")
        need(g["res"] == {"one": doc}, "covers the document")
        if chain:
            up, up_id = chain[-1]
            need(g.get("par") == up_id and g["iss"] == up["aud"], "hangs below its parent")
            need(set(g["act"]) <= set(up["act"]), "no new action")
            need(g["exp"] <= up["exp"], "no later expiry")
            need(g["bud"]["u"] == up["bud"]["u"] and g["bud"]["l"] <= up["bud"]["l"], "budget")
            need(g.get("ask", False) or not up.get("ask", False), "ask first is kept")
            need(g.get("dep", 0) < up.get("dep", 0), "fewer delegations left")
        else:
            need("par" not in g, "the owner's grant has no parent")
        chain.append((g, env.id))
    need(len(chain) <= 8, "at most 8 links")
    (first, _), (last, _) = chain[0], chain[-1]
    need(first["iss"] == person.id and last["aud"] == sub.id, "from the owner to the subagent")
    need(first["act"] == ["read", "write"] and first["dep"] == 1, "what the owner gave")
    need(all(g["exp"] == NOW + 86_400 and g["bud"] == {"u": "tokens", "l": 50_000}
             for g, _ in chain), "expiry and budget")
    # The decision: the subagent may read the document and may not write it.
    allowed = set.intersection(*(set(g["act"]) for g, _ in chain))
    need("read" in allowed and "write" not in allowed, "read is allowed, write is not")


# --- vectors/kit: the recovery phrase and what it derives -------------------

WORDS_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


def check_kit(lines, words):
    for n, byte in enumerate((0x00, 0x7F, 0x80, 0xFF)):
        phrase = lines.text(f"kit.{n}.phrase").split(" ")
        need(len(phrase) == 24 and all(w in words for w in phrase), "24 words of the list")
        bits = 0
        for word in phrase:
            bits = bits << 11 | words[word]
        seed = (bits >> 8).to_bytes(32, "big")
        need(hashlib.sha256(seed).digest()[0] == bits & 0xFF, "the phrase's checksum")
        need(seed == bytes([byte]) * 32, "the public test phrase for this seed")
        need(lines.hex(f"kit.{n}.seed") == seed, "the seed is the phrase's 256 bits")
        for i in range(2):
            key = ed_public(hkdf(seed, b"recovery" + i.to_bytes(4, "big")))
            need(lines.hex(f"kit.{n}.recovery.{i}") == fingerprint(("ed25519", key)),
                 f"recovery key {i}")
        need(lines.hex(f"kit.{n}.eth") == eth_from_seed(seed), "the Ethereum address")


# --- vectors/stream: chained rows and a checkpoint --------------------------

def check_stream(lines):
    env = Envelope(lines.hex("checkpoint.bytes"), "checkpoint")
    cp = fields(env.body, ("v", "iss", "str", "seq", "head", "at"))
    need((cp["v"], cp["iss"], cp["at"]) == (1, "iso:test:author", 150), "the checkpoint says")
    need(cp["str"] == bytes([0x51]) * 16, "the stream")
    need(env.id == lines.hex("checkpoint.id"), "checkpoint.id is the digest of its payload")
    need(fingerprint(env.key) == lines.hex("checkpoint.key"), "checkpoint.key is the signer")
    need(env.key[1] == ed_public((1).to_bytes(8, "big") + bytes(23) + b"\x57"), "the test key")
    prev = bytes(32)
    for seq in range(3):
        row = lines.hex(f"row.{seq}.bytes")
        need(row == f"row {seq}".encode(), "the row's bytes")
        data = digest("row-data", row)
        need(lines.hex(f"row.{seq}.data") == data, "row data digest")
        prev = digest("row", cp["str"] + seq.to_bytes(8, "big") + prev + data)
        need(lines.hex(f"row.{seq}.digest") == prev, "row digest")
    need((cp["seq"], cp["head"]) == (2, prev), "the checkpoint covers the last row")


# --- Running ---------------------------------------------------------------

def load(root):
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "crates", "id-recovery", "src", "english.txt"), "rb") as f:
        listed = f.read()
    need(hashlib.sha256(listed).hexdigest() == WORDS_SHA256, "the standard English word list")
    words = {w: i for i, w in enumerate(listed.decode().split())}
    files = {}
    for name in ("v1", "kit", "stream"):
        with open(os.path.join(root, name, "vectors.txt"), encoding="utf-8", newline="") as f:
            files[name] = f.read()
    known = sorted(d for d in os.listdir(root)
                   if os.path.isdir(os.path.join(root, d)) and d[0] not in "._")
    need(known == sorted(files), f"a directory of vectors with no check here: {known}")
    return files, words


def check(name, text, words):
    lines = Lines(text)
    if name == "kit":
        check_kit(lines, words)
    else:
        {"v1": check_v1, "stream": check_stream}[name](lines)
    lines.done()


def self_test(files, words):
    """Changes each line in turn and expects the change to be caught."""
    changed = 0
    for name, text in files.items():
        rows = text[:-1].split("\n")
        variants = []
        for n, row in enumerate(rows):
            start = row.index(" ") + 1
            for at in sorted({(start + len(row)) // 2, len(row) - 1}):
                other = "1" if row[at] == "0" else "0"
                variants.append((f"{row[:start - 1]} changed at {at - start}",
                                 rows[:n] + [row[:at] + other + row[at + 1:]] + rows[n + 1:]))
            variants.append((f"{row[:start - 1]} removed", rows[:n] + rows[n + 1:]))
        variants.append(("a line added", rows + ["extra.line 00"]))
        for what, lines in variants:
            try:
                check(name, "\n".join(lines) + "\n", words)
            except Bad:
                changed += 1
                continue
            raise Bad(f"{name}: not caught: {what}")
    return changed


def main(args):
    # A directory named on the command line is checked in place of this one.
    named = [a for a in args if not a.startswith("--")]
    root = named[0] if named else os.path.dirname(os.path.abspath(__file__))
    try:
        need(sys.version_info >= (3, 8), "Python 3.8 or later is needed")
        known_answers()
        files, words = load(root)
        for name, text in files.items():
            check(name, text, words)
            print(f"{name}: {text.count(chr(10))} lines hold")
        if "--self-test" in args:
            print(f"self-test: {self_test(files, words)} changes caught")
    except Bad as bad:
        print(f"vectors do not hold: {bad}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
