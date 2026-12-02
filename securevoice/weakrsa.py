"""Deliberately weak, textbook RSA for the "MITM breaks the cipher" demo.

This is NOT secure and is not meant to be: it uses a tiny modulus (256 bits by
default) so that a man in the middle can factor the public modulus and recover
the private key.  Real RSA uses 2048+ bits, which is why the main project used
RSA-2048; this module exists only to be broken, as a proof of concept.

It is hand-written (not the `cryptography` library) for two reasons: the library
refuses to generate keys under 512 bits, and doing the math by hand makes the
RSA steps visible for the write-up.

Layout of the weak mode:
    receiver makes a fresh weak keypair, sends (n, e) on the wire  -> WEAK_HELLO
    sender wraps a random AES-128 key with (n, e), PKCS#1 v1.5     -> WEAK_WRAP
    sender encrypts the voice with AES-128-CBC (see AesOnlySender) -> MESSAGE
The MITM sees (n, e) and the wrapped key, factors n, and decrypts.
"""
from __future__ import annotations

import math
import secrets
import struct
from dataclasses import dataclass

PUBLIC_EXPONENT = 65537
AES128_KEY_LEN = 16


# ------------------------------------------------------------ primality / primes
def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1   # top and bottom bit set
        if _is_probable_prime(candidate):
            return candidate


def _next_prime(start: int) -> int:
    candidate = start | 1
    while not _is_probable_prime(candidate):
        candidate += 2
    return candidate


@dataclass
class WeakKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def k(self) -> int:
        return (self.n.bit_length() + 7) // 8


def generate(bits: int = 256, close: bool = False) -> WeakKey:
    """Make a weak RSA keypair with a `bits`-bit modulus (two bits/2-bit primes).

    close=True puts the two primes right next to each other, which makes the
    modulus trivially Fermat-factorable without yafu - used by the self-test and
    the automated tests so they don't depend on the external yafu binary.  The
    real app uses close=False (random primes), which is what needs yafu.
    """
    if bits < 24:
        raise ValueError("bits too small to carry a padded key")
    half = bits // 2
    while True:
        p = _random_prime(half)
        q = _next_prime(p + 2) if close else _random_prime(bits - half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(PUBLIC_EXPONENT, phi) != 1:
            continue
        n = p * q
        d = pow(PUBLIC_EXPONENT, -1, phi)
        return WeakKey(n, PUBLIC_EXPONENT, d, p, q)


def private_from_factors(n: int, e: int, p: int, q: int) -> int:
    """Rebuild the private exponent d once the MITM has factored n = p*q."""
    return pow(e, -1, (p - 1) * (q - 1))


# ------------------------------------------------------------ PKCS#1 v1.5 (type 2)
def _k(n: int) -> int:
    return (n.bit_length() + 7) // 8


def wrap(key_bytes: bytes, n: int, e: int) -> bytes:
    """Encrypt a short secret (the AES-128 key) under the public key (n, e)."""
    k = _k(n)
    if len(key_bytes) > k - 11:
        raise ValueError(f"key of {len(key_bytes)} B does not fit a {n.bit_length()}-bit modulus "
                         f"(max {k - 11} B); use a bigger modulus or a shorter key")
    ps = bytearray()
    while len(ps) < k - 3 - len(key_bytes):                 # non-zero random padding
        b = secrets.token_bytes(1)
        if b != b"\x00":
            ps += b
    em = b"\x00\x02" + bytes(ps) + b"\x00" + key_bytes
    c = pow(int.from_bytes(em, "big"), e, n)
    return c.to_bytes(k, "big")


def unwrap(wrapped: bytes, n: int, d: int) -> bytes:
    """Recover the secret with the private exponent d."""
    k = _k(n)
    m = pow(int.from_bytes(wrapped, "big"), d, n)
    em = m.to_bytes(k, "big")
    if em[0] != 0x00 or em[1] != 0x02:
        raise ValueError("bad PKCS#1 v1.5 padding")
    sep = em.find(b"\x00", 2)
    if sep < 10:
        raise ValueError("bad PKCS#1 v1.5 padding (separator)")
    return em[sep + 1:]


# ------------------------------------------------------------ wire format for (n, e)
def serialize_public(n: int, e: int) -> bytes:
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    eb = e.to_bytes((e.bit_length() + 7) // 8, "big")
    return struct.pack(">H", len(nb)) + nb + struct.pack(">H", len(eb)) + eb


def deserialize_public(data: bytes) -> tuple[int, int]:
    (nlen,) = struct.unpack(">H", data[:2])
    n = int.from_bytes(data[2:2 + nlen], "big")
    off = 2 + nlen
    (elen,) = struct.unpack(">H", data[off:off + 2])
    e = int.from_bytes(data[off + 2:off + 2 + elen], "big")
    return n, e
