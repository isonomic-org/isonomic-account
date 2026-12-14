# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""The arithmetic and the CBOR reader of `crosscheck.py`.

Verification of public test data only: Keccak-256, Ed25519 (RFC 8032),
ECDSA over P-256, key recovery over secp256k1 and a strict CBOR reader, in
plain Python integers. Nothing here handles a secret that matters or is
built into a crate; the crates take their cryptography from libraries.
"""
import hashlib



class Bad(Exception):
    """A vector does not say what the specification says it must."""


def need(ok, what):
    if not ok:
        raise Bad(what)


def _keccak_tables():
    rot, x, y = [0] * 25, 1, 0
    for t in range(24):
        rot[x + 5 * y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    rcs, r = [], 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            r = ((r << 1) ^ ((r >> 7) * 0x71)) % 256
            if r & 2:
                rc ^= 1 << ((1 << j) - 1)
        rcs.append(rc)
    return rot, rcs


ROT, RCS = _keccak_tables()
M64 = (1 << 64) - 1


def keccak256(data):
    msg = bytearray(data) + b"\x01"
    msg += bytes(-len(msg) % 136)
    msg[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(msg), 136):
        for i in range(17):
            a[i] ^= int.from_bytes(msg[off + 8 * i:off + 8 * i + 8], "little")
        for rc in RCS:
            c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ ((c[(x + 1) % 5] << 1 | c[(x + 1) % 5] >> 63) & M64)
                 for x in range(5)]
            b = [0] * 25
            for i in range(25):
                x, y, v, n = i % 5, i // 5, a[i] ^ d[i % 5], ROT[i]
                b[y + 5 * ((2 * x + 3 * y) % 5)] = (v << n | v >> (64 - n)) & M64
            a = [b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & b[(i % 5 + 2) % 5 + 5 * (i // 5)])
                 for i in range(25)]
            a[0] ^= rc
    return b"".join(v.to_bytes(8, "little") for v in a[:4])


# --- Ed25519 (RFC 8032) ----------------------------------------------------

EP = 2**255 - 19
EL = 2**252 + 27742317777372353535851937790883648493
ED = -121665 * pow(121666, -1, EP) % EP
EI = pow(2, (EP - 1) // 4, EP)


def ed_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % EP
    b = (p[1] + p[0]) * (q[1] + q[0]) % EP
    c = 2 * p[3] * q[3] * ED % EP
    d = 2 * p[2] * q[2] % EP
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % EP, g * h % EP, f * g % EP, e * h % EP)


def ed_mul(k, p):
    q = (0, 1, 1, 0)
    while k:
        if k & 1:
            q = ed_add(q, p)
        p, k = ed_add(p, p), k >> 1
    return q


def ed_point(raw):
    need(len(raw) == 32, "an Ed25519 point is 32 bytes")
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    need(y < EP, "Ed25519 point out of range")
    x2 = (y * y - 1) * pow(ED * y * y + 1, -1, EP) % EP
    x = pow(x2, (EP + 3) // 8, EP)
    if (x * x - x2) % EP:
        x = x * EI % EP
    need((x * x - x2) % EP == 0 and (x or not sign), "not an Ed25519 point")
    if x & 1 != sign:
        x = EP - x
    return (x, y, 1, x * y % EP)


def ed_bytes(p):
    z = pow(p[2], -1, EP)
    x, y = p[0] * z % EP, p[1] * z % EP
    return (y | (x & 1) << 255).to_bytes(32, "little")


EB = ed_point((4 * pow(5, -1, EP) % EP).to_bytes(32, "little"))


def ed_public(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | 1 << 254
    return ed_bytes(ed_mul(a, EB))


def ed_verify(key, msg, sig):
    need(len(sig) == 64, "an Ed25519 signature is 64 bytes")
    s = int.from_bytes(sig[32:], "little")
    need(s < EL, "Ed25519 signature out of range")
    h = int.from_bytes(hashlib.sha512(sig[:32] + key + msg).digest(), "little") % EL
    left = ed_bytes(ed_mul(s, EB))
    right = ed_bytes(ed_add(ed_point(sig[:32]), ed_mul(h, ed_point(key))))
    need(left == right, "Ed25519 signature does not verify")


# --- P-256 and secp256k1 ---------------------------------------------------

class Curve:
    def __init__(self, p, a, b, n, gx, gy):
        self.p, self.a, self.b, self.n, self.g = p, a, b, n, (gx, gy)

    def on(self, pt):
        x, y = pt
        return 0 <= x < self.p and 0 <= y < self.p and \
            (y * y - x * x * x - self.a * x - self.b) % self.p == 0

    def add(self, p1, p2):
        if p1 is None or p2 is None:
            return p1 or p2
        (x1, y1), (x2, y2) = p1, p2
        if x1 == x2:
            if (y1 + y2) % self.p == 0:
                return None
            m = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)
        else:
            m = (y2 - y1) * pow(x2 - x1, -1, self.p)
        x3 = (m * m - x1 - x2) % self.p
        return (x3, (m * (x1 - x3) - y1) % self.p)

    def mul(self, k, pt):
        out = None
        while k:
            if k & 1:
                out = self.add(out, pt)
            pt, k = self.add(pt, pt), k >> 1
        return out


P256 = Curve(
    2**256 - 2**224 + 2**192 + 2**96 - 1, -3,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
K256 = Curve(
    2**256 - 2**32 - 977, 0, 7,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def p256_verify(key, msg, sig):
    need(len(key) == 65 and key[0] == 4, "a P-256 key is 65 bytes, uncompressed")
    need(len(sig) == 64, "a P-256 signature is 64 bytes")
    q = (int.from_bytes(key[1:33], "big"), int.from_bytes(key[33:], "big"))
    need(P256.on(q), "not a P-256 point")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    need(0 < r < P256.n and 0 < s < P256.n, "P-256 signature out of range")
    z, w = int.from_bytes(hashlib.sha256(msg).digest(), "big"), pow(s, -1, P256.n)
    pt = P256.add(P256.mul(z * w % P256.n, P256.g), P256.mul(r * w % P256.n, q))
    need(pt is not None and pt[0] % P256.n == r, "P-256 signature does not verify")


def eth_address(pt):
    return keccak256(pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))[12:]


def eth_recover(msg, sig):
    """The address whose key signed `msg` as a personal message."""
    need(len(sig) == 65 and sig[64] in (0, 1, 27, 28), "an Ethereum signature is 65 bytes")
    z = int.from_bytes(
        keccak256(b"\x19Ethereum Signed Message:\n" + str(len(msg)).encode() + msg), "big")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")
    need(0 < r < K256.n and 0 < s < K256.n, "Ethereum signature out of range")
    y = pow(r**3 + 7, (K256.p + 1) // 4, K256.p)
    need(K256.on((r, y)), "Ethereum signature names no point")
    if y & 1 != sig[64] % 27 & 1:
        y = K256.p - y
    u = K256.add(K256.mul(s, (r, y)), K256.mul(-z % K256.n, K256.g))
    key = K256.mul(pow(r, -1, K256.n), u)
    need(key is not None, "Ethereum signature recovers no key")
    return eth_address(key)



# --- CBOR ------------------------------------------------------------------

def cbor(raw):
    need(len(raw) <= 65536, "more than 64 KiB")
    value, end = _cbor(raw, 0, 0)
    need(end == len(raw), "trailing bytes")
    return value


def _cbor(raw, i, depth):
    need(depth <= 32, "nested more than 32 levels")
    need(i < len(raw), "cut short")
    major, n = raw[i] >> 5, raw[i] & 31
    i += 1
    if major == 7:
        need(n in (20, 21, 22), "unsupported simple value")
        return {20: False, 21: True, 22: None}[n], i
    if n >= 24:
        need(n <= 27, "indefinite or reserved length")
        size = 1 << (n - 24)
        need(i + size <= len(raw), "cut short")
        n, i = int.from_bytes(raw[i:i + size], "big"), i + size
    if major == 0:
        return n, i
    if major in (2, 3):
        need(i + n <= len(raw), "cut short")
        chunk = raw[i:i + n]
        return (chunk if major == 2 else chunk.decode("utf-8")), i + n
    if major == 4:
        out = []
        for _ in range(n):
            item, i = _cbor(raw, i, depth + 1)
            out.append(item)
        return out, i
    need(major == 5, "unsupported type")
    out = {}
    for _ in range(n):
        key, i = _cbor(raw, i, depth + 1)
        need(isinstance(key, str) and key not in out, "map keys are distinct text")
        out[key], i = _cbor(raw, i, depth + 1)
    return out, i



# --- Published test values --------------------------------------------------


def known_answers():
    """Published test values, so a slip in the arithmetic above shows first."""
    need(keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0"
         "e500b653ca82273b7bfad8045d85a470", "Keccak-256")
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    need(ed_public(seed)
         == bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
         "Ed25519")
    need(eth_address(K256.g).hex() == "7e5f4552091a69125d5dfcb7b8c2659029395bdf", "secp256k1")
    need(P256.on(P256.g) and P256.mul(P256.n, P256.g) is None, "P-256")
