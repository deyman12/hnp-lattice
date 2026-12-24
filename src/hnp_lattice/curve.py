"""Minimal pure-Python secp256k1 helpers.

Standalone copy of the curve arithmetic the lab uses for its own
synthetic keys: point operations, ECDSA signing with an explicit
nonce, and address derivation. Slow by design (pure Python).
No network access, no balance checking, no mainnet targeting.
"""

import hashlib

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if a == b:
        m = (3 * x1 * x1) * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k, point=G):
    k %= N
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def pubkey_bytes(priv, compressed=True):
    x, y = point_mul(priv)
    if compressed:
        return (b"\x03" if y & 1 else b"\x02") + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def hash160(data):
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()


def b58check(payload):
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    raw = payload + chk
    num = int.from_bytes(raw, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = B58[rem] + out
    pad = 0
    for byte in raw:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + out


def p2pkh_address(priv, compressed=True):
    return b58check(b"\x00" + hash160(pubkey_bytes(priv, compressed)))


def ecdsa_sign(priv, z, k):
    """Sign hash integer z with an explicit nonce k.

    Callers pass synthetic nonces to demonstrate why biased
    nonces leak the key. Never use with a real key.
    """
    r_point = point_mul(k)
    r = r_point[0] % N
    s = (pow(k, -1, N) * (z + r * priv)) % N
    return r, s


def ecdsa_verify(pub, z, r, s):
    """Verify an ECDSA signature against a public point."""
    if not (1 <= r < N and 1 <= s < N):
        return False
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    point = point_add(point_mul(u1), point_mul(u2, pub))
    if point is None:
        return False
    return point[0] % N == r
