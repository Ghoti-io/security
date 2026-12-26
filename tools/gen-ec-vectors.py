#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Security.
#
# Ghoti.io Security is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""Write tests/data/vectors/ec_p256_edge.vec, ec_p384_edge.vec and
ec_p521_edge.vec.

A second implementation of P-256, P-384 and P-521, over Python's integers: affine
coordinates, the group law as SEC 1 section 2.2.1 states it, and nothing
shared with the C. The cases are the ones a point multiplication gets wrong:
scalars at the ends of the range and at every bit position, and signatures
made for chosen u1 and u2, so that verification's two products are equal,
opposite, zero, or meet on the way. `--check` only compares.

  gmul K R                K * G = R, a point as x then y
  mul K P R               K * P = R
  verify OK PUB HASH SIG  OK is 1 when the signature must be accepted
"""

import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# SEC 2, sections 2.4.2 and 2.5.1; FIPS 186-4 appendix D.
CURVES = {
    "p256": {
        "len": 32,
        "p": 2**256 - 2**224 + 2**192 + 2**96 - 1,
        "n": 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
        "b": 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        "gx": 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        "gy": 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
    },
    "p384": {
        "len": 48,
        "p": 2**384 - 2**128 - 2**96 + 2**32 - 1,
        "n": 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
        "b": 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
        "gx": 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
        "gy": 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f,
    },
    "p521": {
        "len": 66,
        "p": 2**521 - 1,
        "n": 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
        "b": 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
        "gx": 0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
        "gy": 0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650,
        # An element is itself in src/p521/fe_p521.c.
        "plain": True,
    },
}


class Curve:
    def __init__(self, c):
        self.__dict__.update(c)
        self.g = (self.gx, self.gy)
        assert self.on(self.g)

    def on(self, pt):
        x, y = pt
        return (y * y - (x * x * x - 3 * x + self.b)) % self.p == 0

    def add(self, a, b):
        """None is the point at infinity."""
        p = self.p
        if a is None:
            return b
        if b is None:
            return a
        if a[0] == b[0]:
            if (a[1] + b[1]) % p == 0:
                return None
            slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, p) % p
        else:
            slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, p) % p
        x = (slope * slope - a[0] - b[0]) % p
        return (x, (slope * (a[0] - x) - a[1]) % p)

    def mul(self, k, pt):
        r = None
        for bit in bin(k)[2:]:
            r = self.add(r, r)
            if bit == "1":
                r = self.add(r, pt)
        return r

    def neg(self, pt):
        return (pt[0], -pt[1] % self.p)


def check_constants(c):
    assert c.mul(c.n, c.g) is None
    assert c.mul(c.n - 1, c.g) == c.neg(c.g)


def scalars(c, rng):
    n = c.n
    bits = n.bit_length()
    out = list(range(1, 36)) + [n - i for i in range(1, 36)]
    out += [(n - 1) // 2, (n + 1) // 2]
    for i in range(1, bits):
        out += [2**i % n, (2**i - 1) % n]
    # Every window of a signed recoding at one end of its range.
    for width in (4, 5, 6, 7, 8):
        for digit in (1, 2**(width - 1) - 1, 2**(width - 1),
                      2**(width - 1) + 1, 2**width - 1):
            value = 0
            for at in range(0, bits, width):
                value |= digit << at
            out.append(value % n)
    out += [rng.randrange(1, n) for _ in range(32)]
    seen = []
    for k in out:
        if k != 0 and k not in seen:
            seen.append(k)
    return seen


def hexn(c, v):
    return "%0*x" % (2 * c.len, v)


def point_hex(c, pt):
    return hexn(c, pt[0]) + hexn(c, pt[1])


def signature(c, d, u1, u2, rng):
    """A verify case whose products are u1 * G and u2 * (d * G)."""
    pub = c.mul(d, c.g)
    k = (u1 + u2 * d) % c.n
    at = c.mul(k, c.g) if k else None
    r = (at[0] if at else c.gx) % c.n
    s = r * pow(u2, -1, c.n) % c.n
    e = u1 * s % c.n
    ok = 1 if at is not None else 0
    return (ok, pub, e, r, s)


def verify_line(c, ok, pub, e, r, s):
    return "verify %d %s %s %s%s" % (ok, point_hex(c, pub), hexn(c, e),
                                      hexn(c, r), hexn(c, s))


def generate(name):
    c = Curve(CURVES[name])
    check_constants(c)
    rng = random.Random("gsec " + name)
    n = c.n
    lines = ["# Written by tools/gen-ec-vectors.py. Do not edit.",
             "primitive ec_%s_edge" % name]

    for k in scalars(c, rng):
        r = c.mul(k, c.g)
        lines.append("gmul %s %s" % (hexn(c, k), point_hex(c, r)))
    # Variable base: points that are not the generator.
    for i, k in enumerate(scalars(c, rng)):
        if i % 3 != 0:
            continue
        base = c.mul(rng.randrange(1, n), c.g)
        r = c.mul(k, base)
        lines.append("mul %s %s %s" % (hexn(c, k), point_hex(c, base),
                                       point_hex(c, r)))

    small = [0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65,
             127, 128, 129, 255, n - 1, n - 2]
    for d in (1, n - 1, 2):
        for u1 in small:
            for u2 in (1, 2, 3, 5, 15, 16, 17, 31, n - 1):
                lines.append(verify_line(c, *signature(c, d, u1, u2, rng)))
    # The two products opposite (the sum is infinity, so the signature is
    # refused) and equal (the sum is a doubling), at full width.
    for i in range(24):
        d = [1, n - 1, 2, n - 2][i % 4] if i < 12 else rng.randrange(1, n)
        u2 = rng.randrange(1, n)
        for u1 in (-u2 * d % n, u2 * d % n, (u2 * d + 1) % n):
            lines.append(verify_line(c, *signature(c, d, u1, u2, rng)))
    for _ in range(24):
        case = signature(c, rng.randrange(1, n), rng.randrange(n),
                         rng.randrange(1, n), rng)
        lines.append(verify_line(c, *case))
        ok, pub, e, r, s = case
        lines.append(verify_line(c, 0, pub, (e + 1) % n, r, s))
        lines.append(verify_line(c, 0, pub, e, (r + 1) % n or 1, s))

    # r is the x coordinate reduced modulo n, so a point whose x is at or
    # above n has an r that is x - n. p is 3 modulo 4: a square root is a
    # power. Four such points, each with a key made to fit.
    assert c.p % 4 == 3
    x = n + 1
    found = 0
    while found < 4:
        square = (x * x * x - 3 * x + c.b) % c.p
        y = pow(square, (c.p + 1) // 4, c.p)
        if y * y % c.p == square:
            at = (x, y if found % 2 == 0 else c.p - y)
            r = x - n
            s = rng.randrange(1, n)
            # A digest is at most 64 bytes.
            e = rng.randrange(min(n, 2**512))
            pub = c.mul(pow(r, -1, n),
                        c.add(c.mul(s, at), c.neg(c.mul(e, c.g))))
            lines.append(verify_line(c, 1, pub, e, r, s))
            # The coordinate itself is not an r: it is not below n.
            lines.append(verify_line(c, 0, pub, e, x, s))
            found += 1
        x += 1
    return "\n".join(lines) + "\n"


def main():
    status = 0
    for name in CURVES:
        target = ROOT / "tests/data/vectors" / ("ec_%s_edge.vec" % name)
        text = generate(name)
        if "--check" in sys.argv[1:]:
            if target.read_text() != text:
                print("gen-ec-vectors: %s is not what the generator writes" %
                      target.relative_to(ROOT), file=sys.stderr)
                status = 1
        else:
            target.write_text(text)
    return status


if __name__ == "__main__":
    sys.exit(main())
