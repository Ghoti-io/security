#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Security. See COPYING.LESSER.
"""Write tests/data/vectors/rsa_crt.vec: RSA private keys with all their
numbers, and the signatures they make.

The arithmetic here is Python's integers and the encodings are written from
RFC 8017, so nothing in the file comes from this library. The keys are made
from a fixed seed: a run writes the same file every time. They are test keys
and nothing else.

The shapes are the ones a Chinese remainder implementation can get wrong:
primes of equal and of unequal length, in both orders, lengths that are not a
whole number of limbs, primes just below a power of two, and public exponents
from 3 to eight bytes.
"""

import hashlib
import math
import pathlib
import random
import sys

OUT = pathlib.Path(__file__).resolve().parent.parent / "tests" / "data" \
    / "vectors" / "rsa_crt.vec"

SMALL = [p for p in range(3, 2000, 2)
         if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]

RNG = random.Random(20260000)


def probably_prime(n):
    if n < 3 or n % 2 == 0:
        return n == 2
    for p in SMALL:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(40):
        x = pow(RNG.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits, e):
    while True:
        p = RNG.getrandbits(bits) | (3 << (bits - 2)) | 1
        if math.gcd(p - 1, e) == 1 and probably_prime(p):
            return p


def high_prime(bits, e, skip=0):
    """The largest prime below 2^bits that suits e, after skip of them."""
    p = (1 << bits) - 1
    while True:
        if math.gcd(p - 1, e) == 1 and probably_prime(p):
            if skip == 0:
                return p
            skip -= 1
        p -= 2


def i2osp(x, n):
    return x.to_bytes(n, "big")


def octets(x):
    return i2osp(x, (x.bit_length() + 7) // 8)


PREFIX = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def pkcs1_em(name, msg, k):
    t = PREFIX[name] + hashlib.new(name, msg).digest()
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def mgf1(name, seed, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.new(name, seed + i2osp(i, 4)).digest()
        i += 1
    return out[:n]


def pss_em(name, msg, salt, mod_bits):
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    h = hashlib.new(name, b"\0" * 8 + hashlib.new(name, msg).digest()
                    + salt).digest()
    db = b"\0" * (em_len - len(salt) - len(h) - 2) + b"\x01" + salt
    masked = bytearray(a ^ b for a, b in zip(db, mgf1(name, h, len(db))))
    masked[0] &= 0xff >> (8 * em_len - em_bits)
    return bytes(masked) + h + b"\xbc"


def key(p, q, e):
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1) // math.gcd(p - 1, q - 1))
    # d as RFC 8017 has it, reduced modulo lambda(n), and the other one in
    # use, reduced modulo phi(n). Both are the private exponent.
    dphi = pow(e, -1, (p - 1) * (q - 1))
    return dict(n=n, e=e, d=d, dphi=dphi, p=p, q=q, dp=d % (p - 1),
                dq=d % (q - 1), qinv=pow(q, -1, p))


def hidden(k, prime, other, exponent, other_exponent):
    """A wrong CRT exponent that no run of the key on 2 can tell from the
    right one, and a d that agrees with it and with the other exponent. None
    where the primes allow none: 2 has to be a square modulo the prime, and
    the two congruences on d have to have a common answer."""
    order, rest = k[prime] - 1, k[other] - 1
    if k[prime] % 8 != 1:
        return None
    wrong = (k[exponent] + order // 2) % order
    g = math.gcd(order, rest)
    if (k[other_exponent] - wrong) % g:
        return None
    step = (k[other_exponent] - wrong) // g * pow(order // g, -1, rest // g)
    d = wrong + order * (step % (rest // g))
    assert d % order == wrong and d % rest == k[other_exponent]
    assert pow(2, k["e"] * wrong, k[prime]) == 2
    assert k["e"] * wrong % order != 1
    return wrong, d


def cases():
    f4 = 65537
    wide_e = 0xf000000000000001
    yield "balanced-1024", random_prime(512, f4), random_prime(512, f4), f4
    p, q = random_prime(512, f4), random_prime(512, f4)
    yield "p-above-q", max(p, q), min(p, q), f4
    yield "p-below-q", min(p, q), max(p, q), f4
    yield "p-shorter", random_prime(400, f4), random_prime(624, f4), f4
    yield "p-longer", random_prime(624, f4), random_prime(400, f4), f4
    # q * R would be below n if each prime had only its own width.
    yield "q-tiny", random_prime(896, f4), random_prime(128, f4), f4
    yield "p-tiny", random_prime(128, f4), random_prime(896, f4), f4
    yield "odd-length-1032", random_prime(516, f4), random_prime(516, f4), f4
    yield "one-over-1025", random_prime(513, f4), random_prime(512, f4), f4
    yield "below-power-of-two", high_prime(512, f4), high_prime(512, f4, 1), f4
    yield "exponent-3", random_prime(512, 3), random_prime(512, 3), 3
    yield "exponent-8-bytes", random_prime(512, wide_e), \
        random_prime(512, wide_e), wide_e
    yield "balanced-2048", random_prime(1024, f4), random_prime(1024, f4), f4
    yield "balanced-3072", random_prime(1536, f4), random_prime(1536, f4), f4
    yield "balanced-4096", random_prime(2048, f4), random_prime(2048, f4), f4
    # One prime wider than half of the largest modulus. Last, so that the
    # keys above are the ones the seed gave before this one was here.
    yield "p-over-2048", random_prime(2304, f4), random_prime(512, f4), f4


def main():
    lines = [
        "# RSA private keys with their primes, and what they sign. Written by",
        "# tools/gen-rsa-crt-vectors.py from a fixed seed; the arithmetic is",
        "# Python's integers. msg is the ASCII bytes of \"sample\", salt is",
        "# the PSS salt, and both hashes are sha256 (mgf included) below 2048",
        "# bits, sha512 from there.",
        "primitive rsa_crt",
    ]
    msg = b"sample"
    for name, p, q, e in cases():
        k = key(p, q, e)
        n = k["n"]
        size = (n.bit_length() + 7) // 8
        hash_name = "sha512" if n.bit_length() >= 2048 else "sha256"
        salt = bytes(range(32))
        lines.append("case " + name)
        lines.append("hash " + hash_name)
        for field in ("n", "e", "d", "dphi", "p", "q", "dp", "dq", "qinv"):
            lines.append("%s %s" % (field, octets(k[field]).hex()))
        for field, found in (
                ("hidden_dp", hidden(k, "p", "q", "dp", "dq")),
                ("hidden_dq", hidden(k, "q", "p", "dq", "dp"))):
            if found:
                lines.append("%s %s" % (field, octets(found[0]).hex()))
                lines.append("%s_d %s" % (field, octets(found[1]).hex()))
        lines.append("msg " + msg.hex())
        lines.append("salt " + salt.hex())
        for field, em in (
                ("pkcs1", pkcs1_em(hash_name, msg, size)),
                ("pss", pss_em(hash_name, msg, salt, n.bit_length()))):
            m = int.from_bytes(em, "big")
            s = pow(m, k["d"], n)
            assert pow(s, e, n) == m
            lines.append("%s %s" % (field, i2osp(s, size).hex()))
    OUT.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
