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
"""Write tests/data/vectors/rsa_keygen.vec: the edges of the conditions on the
primes of a 2048-bit key, which no NIST vector reaches.

    gen-rsa-keygen-vectors.py > tests/data/vectors/rsa_keygen.vec

Each case is the candidates a generator is offered, in order, and the two it
has to keep. The primes come from this file's own seeded generator and
Python's integers, so a run writes the same bytes.
"""

import math
import random
import sys

HALF = 1024
E = 65537
# The smallest number whose square has bit 2047 set.
LOWEST = math.isqrt(1 << (2 * HALF - 1)) + 1
APART = 1 << (HALF - 100)
RANDOM = random.Random(1865)
SMALL = [s for s in range(3, 2000, 2)
         if all(s % t for t in range(3, int(s ** 0.5) + 1, 2))]


def prime(n):
    if n < 2 or n % 2 == 0:
        return n == 2
    if any(n % s == 0 for s in SMALL):
        return n in SMALL
    d, a = n - 1, 0
    while d % 2 == 0:
        d //= 2
        a += 1
    for _ in range(40):
        x = pow(RANDOM.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(a - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def usable(n, e=E):
    return math.gcd(n - 1, e) == 1 and prime(n)


def search(start, step, e=E):
    n = start | 1
    while not usable(n, e):
        n += step
    return n


def anywhere(e=E):
    while True:
        n = RANDOM.randrange(LOWEST, 1 << HALF) | 1
        if usable(n, e):
            return n


def small_d():
    """p, q and e whose d is at most 2^1024: p - 1 = 4 g and q - 1 = 3 g, so
    lambda is 12 g, and e divides lambda + 1, which makes d the quotient."""
    e = search(1 << 32, 2)
    low = LOWEST // 3 + 1
    high = (1 << HALF) // 4
    base = -pow(12, -1, e) % e
    while True:
        g = RANDOM.randrange(low, high)
        g += base - g % e
        if g % 2:
            g += e
        p, q = 4 * g + 1, 3 * g + 1
        if not (LOWEST <= q and p < 1 << HALF):
            continue
        if any(p % s == 0 or q % s == 0 for s in SMALL):
            continue
        if prime(p) and prime(q):
            d = pow(e, -1, math.lcm(p - 1, q - 1))
            assert d <= 1 << HALF and math.gcd(e, (p - 1) * (q - 1)) == 1
            return p, q, e


def cube_root(n):
    x = 1 << (n.bit_length() // 3 + 1)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            return x
        x = y


def carmichael():
    """(6k+1)(12k+1)(18k+1) with all three prime, in the range of a p."""
    k = cube_root(LOWEST // 1296) + 1
    while True:
        k += 1
        parts = (6 * k + 1, 12 * k + 1, 18 * k + 1)
        if any(x % s == 0 for s in SMALL for x in parts):
            continue
        if not all(pow(2, x - 1, x) == 1 for x in parts):
            continue
        n = math.prod(parts)
        assert n < 1 << HALF
        if all(prime(x) for x in parts) and math.gcd(n - 1, E) == 1:
            return n


def passes(n, b):
    """Whether n passes the Miller-Rabin test with the base b."""
    d, a = n - 1, 0
    while d % 2 == 0:
        d //= 2
        a += 1
    x = pow(b, d, n)
    if x in (1, n - 1):
        return True
    for _ in range(a - 1):
        x = x * x % n
        if x == n - 1:
            return True
    return False


def strong_liar():
    """A composite r (2 r - 1) in the range of a p, both factors prime, a base
    it passes and a base that shows it composite. About a quarter of the bases
    of such a number are of the first kind."""
    low = math.isqrt(LOWEST // 2) + 1
    high = math.isqrt((1 << HALF) // 2)
    while True:
        r = RANDOM.randrange(low, high) | 1
        if any(r % s == 0 or (2 * r - 1) % s == 0 for s in SMALL):
            continue
        n = r * (2 * r - 1)
        if (LOWEST <= n < 1 << HALF and math.gcd(n - 1, E) == 1 and
                prime(r) and prime(2 * r - 1)):
            break
    liar = witness = None
    while liar is None or witness is None:
        b = RANDOM.randrange(2, n - 1)
        if passes(n, b):
            liar = liar or b
        else:
            witness = witness or b
    return n, liar, witness


def minimal(value):
    text = "%x" % value
    return "0" * (len(text) % 2) + text


def case(name, e, offered, keep):
    p, q = keep
    lam = math.lcm(p - 1, q - 1)
    d = pow(e, -1, lam)
    assert d > 1 << HALF and abs(p - q) > APART
    out = ["", "case %s" % name, "e %s" % minimal(e)]
    out += ["offer %s" % minimal(n) for n in offered]
    out += ["p %s" % minimal(p), "q %s" % minimal(q), "d %s" % minimal(d)]
    return out


def main():
    lines = ["# The edges of the conditions on the primes of a 2048-bit RSA key.",
             "# Written by tools/gen-rsa-keygen-vectors.py.",
             "primitive rsa_keygen"]
    p, q = anywhere(), anywhere()

    # The square root of two times 2^1023, from each side.
    below = search(LOWEST - 2, -2)
    above = search(LOWEST, 2)
    assert below < LOWEST <= above
    lines += case("sqrt2-bound", E, [below, above, q], (above, q))

    # |p - q| > 2^924, from each side of p, both ways round.
    base = search(LOWEST + 4 * APART, 2)
    for name, sign in (("q-below", -1), ("q-above", 1)):
        near = search(base + sign * APART - sign * 1001, -sign * 2)
        far = search(base + sign * APART + sign * 1001, sign * 2)
        assert abs(near - base) <= APART < abs(far - base)
        lines += case("distance-" + name, E, [base, near, base, far],
                      (base, far))

    # A p with p - 1 not coprime to e.
    bad = search(anywhere() // (2 * E) * 2 * E + 1, 2 * E, 1)
    assert bad % E == 1 and prime(bad)
    lines += case("p-minus-1-shares-e", E, [bad, p, q], (p, q))

    # Composites: with the largest prime trial division has, and with the next
    # prime after it; and a Carmichael number (6k+1)(12k+1)(18k+1).
    for name, factor in (("factor-3", 3), ("factor-8191", 8191),
                         ("factor-8209", 8209)):
        other = anywhere() // factor
        while other * factor < LOWEST or other % 2 == 0 or not prime(other):
            other += 1
        assert other * factor < 1 << HALF
        lines += case(name, E, [other * factor, p, q], (p, q))
    n = carmichael()
    lines += case("carmichael", E, [n, p, q], (p, q))

    # A d at most 2^1024, for which both primes are drawn again.
    a, b, e = small_d()
    p2, q2 = anywhere(e), anywhere(e)
    lines += case("d-too-small", e, [a, b, p2, q2], (p2, q2))

    # A composite that passes one base and not another. Last, so that the
    # cases above keep the numbers they had.
    n, liar, witness = strong_liar()
    lines += case("strong-liar", E, [n, p, q], (p, q))
    lines += ["liar %0*x" % (HALF // 4, liar),
              "witness %0*x" % (HALF // 4, witness)]
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
