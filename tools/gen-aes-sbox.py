#!/usr/bin/env python3
"""Write src/aes/aes_sbox.h: the AES S-box and its inverse as boolean circuits.

The circuits are derived here, from FIPS 197's definition and nothing else.
The S-box is the inverse in GF(2^8) followed by an affine map. GF(2^8) is
written as a tower, GF(((2^2)^2)^2), where an inverse is a handful of small
multiplications:

    a = a1*y + a0, with a1 and a0 in GF(2^4) and y^2 = y + v
    D = v*a1^2 + a1*a0 + a0^2
    1/a = (a1/D)*y + (a0 + a1)/D

and the same step again takes GF(2^4) down to GF(2^2), where inverting is
squaring and squaring is linear. A multiplication in GF(2^4) is nine ANDs
with Karatsuba's identity applied twice, so the whole inverse is 9 for a1*a0,
9 for 1/D, and 18 for the two products: 36 ANDs. Everything else is XOR.

There are several towers. Each gives different linear layers, and the script
tries them all and keeps the smallest. A linear layer is shortened by taking
the pair of signals that occurs together most often, again and again.

The result is checked on all 256 inputs before it is written. `--check` only
compares, and is what the build runs.
"""

import itertools
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "src/aes/aes_sbox.h"


def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11b
        b >>= 1
    return r


def ginv(a):
    r = 1
    for _ in range(254):
        r = gmul(r, a)
    return r if a else 0


def affine(b):
    r = 0x63
    for i in range(8):
        bit = (b >> i) ^ (b >> ((i + 4) % 8)) ^ (b >> ((i + 5) % 8)) \
            ^ (b >> ((i + 6) % 8)) ^ (b >> ((i + 7) % 8))
        r ^= (bit & 1) << i
    return r


SBOX = [affine(ginv(x)) for x in range(256)]
INV_SBOX = [SBOX.index(x) for x in range(256)]

GF4 = [x for x in range(256) if gmul(gmul(gmul(x, x), x), x) == x]
GF16 = []
for _x in range(256):
    _y = _x
    for _ in range(4):
        _y = gmul(_y, _y)
    if _y == _x:
        GF16.append(_x)


def towers():
    """(basis of GF(2^8) over GF(2), n, v): eight elements in the order
    y^i z^j w^k, and the two constants of the tower."""
    for w in GF4:
        if w in (0, 1):
            continue
        for z in GF16:
            if z in GF4:
                continue
            n = gmul(z, z) ^ z
            if n not in GF4:
                continue
            for y in range(256):
                if y in GF16:
                    continue
                v = gmul(y, y) ^ y
                if v not in GF16:
                    continue
                basis = [gmul(gmul(yy, zz), ww)
                         for yy in (1, y) for zz in (1, z) for ww in (1, w)]
                yield basis, n, v


def matrix_inverse(cols):
    """cols[i] is the image of bit i. Returns the inverse in the same form."""
    n = len(cols)
    rows = [(sum(((cols[c] >> r) & 1) << c for c in range(n)), 1 << r)
            for r in range(n)]
    for c in range(n):
        p = next((r for r in range(c, n) if (rows[r][0] >> c) & 1), None)
        if p is None:
            return None
        rows[c], rows[p] = rows[p], rows[c]
        for r in range(n):
            if r != c and (rows[r][0] >> c) & 1:
                rows[r] = (rows[r][0] ^ rows[c][0], rows[r][1] ^ rows[c][1])
    inv_rows = [rows[r][1] for r in range(n)]
    return [sum(((inv_rows[r] >> c) & 1) << r for r in range(n))
            for c in range(n)]


def apply(cols, x):
    r = 0
    for i, c in enumerate(cols):
        if (x >> i) & 1:
            r ^= c
    return r


class Circuit:
    def __init__(self):
        self.lines = []
        self.count = 0

    def fresh(self):
        self.count += 1
        return "t%d" % self.count

    def emit(self, op, a, b):
        name = self.fresh()
        self.lines.append((name, op, a, b))
        return name

    def linear(self, signals, targets):
        """targets: list of bit masks over signals. Returns one name each."""
        names = list(signals)
        work = [set(i for i in range(len(signals)) if (t >> i) & 1)
                for t in targets]
        while True:
            pairs = {}
            for t in set(frozenset(x) for x in work):
                for p in itertools.combinations(sorted(t), 2):
                    pairs[p] = pairs.get(p, 0) + 1
            if not pairs:
                break
            best = max(pairs.values())
            p = min(q for q in pairs if pairs[q] == best)
            names.append(self.emit("^", names[p[0]], names[p[1]]))
            k = len(names) - 1
            for t in work:
                if p[0] in t and p[1] in t:
                    t.discard(p[0])
                    t.discard(p[1])
                    t.add(k)
        out = []
        for t in work:
            assert len(t) == 1
            out.append(names[next(iter(t))])
        return out


# The nine linear forms of a GF(2^4) operand (bits 0..3) that Karatsuba over
# GF(2^2) and then over GF(2) multiplies, as masks.
FORMS = []
for hi, lo in ((0, 1), (1, 0), (1, 1)):
    # Low half, high half, their sum; inside each, bit 0, bit 1, their sum.
    half = [0, 0]
    for j in range(2):
        if lo:
            half[j] |= 1 << j
        if hi:
            half[j] |= 1 << (2 + j)
    FORMS += [half[0], half[1], half[0] ^ half[1]]


def gf4_mul_masks():
    """Products of forms -> bits, for GF(2^2) with w^2 = w + 1.
    (b1 w + b0)(c1 w + c0): m0 = b0c0, m1 = b1c1, m2 = (b0+b1)(c0+c1).
    bit 0 = m0 + m1, bit 1 = m2 + m0."""
    return [0b011, 0b101]


def gf16_product(n_times):
    """The four result bits as masks over the nine products, where z^2 = z+n.
    (p1 z + p0)(q1 z + q0) = (p1q1 + p1q0 + p0q1) z + (p0q0 + n p1q1).
    With L = p0q0, H = p1q1, M = (p0+p1)(q0+q1): hi = M + L, lo = L + n H."""
    g = gf4_mul_masks()
    L = [m for m in g]
    H = [m << 3 for m in g]
    M = [m << 6 for m in g]
    nH = [0, 0]
    for bit in range(2):
        image = n_times[bit]          # n * w^bit, as two bits
        for o in range(2):
            if (image >> o) & 1:
                nH[o] ^= H[bit]
    return [L[0] ^ nH[0], L[1] ^ nH[1], M[0] ^ L[0], M[1] ^ L[1]]


def build(basis, n, v, inverse):
    to_aes = basis
    to_tower = matrix_inverse(to_aes)
    w_cols = {}
    gf4_bits = {}
    for bits in range(4):
        gf4_bits[apply(basis[:2], bits)] = bits
    n_times = [gf4_bits[gmul(n, basis[b])] for b in range(2)]
    prod = gf16_product(n_times)
    gf16_bits = {apply(basis[:4], bits): bits for bits in range(16)}

    c = Circuit()
    inputs = ["q[%d]" % i for i in range(8)]
    # Forward: the tower form of x. Inverse: of the undone affine map of x,
    # whose constant is applied as complements by the caller of this circuit.
    if inverse:
        cols = [apply(to_tower, INV_AFFINE[i]) for i in range(8)]
    else:
        cols = to_tower
    rows = [sum(((cols[i] >> r) & 1) << i for i in range(8)) for r in range(8)]

    def combine(mask):
        m = 0
        for r in range(8):
            if (mask >> r) & 1:
                m ^= rows[r]
        return m

    lo = [combine(f) for f in FORMS]
    hi = [combine(f << 4) for f in FORMS]
    both = [a ^ b for a, b in zip(lo, hi)]
    # v*a1^2 + a0^2 is linear.
    lin = [0] * 4
    for bit in range(4):
        sq0 = gf16_bits[gmul(basis[bit], basis[bit])]
        sq1 = gf16_bits[gmul(v, gmul(basis[bit], basis[bit]))]
        for o in range(4):
            if (sq0 >> o) & 1:
                lin[o] ^= combine(1 << bit)
            if (sq1 >> o) & 1:
                lin[o] ^= combine(1 << (bit + 4))
    names = c.linear(inputs, lo + hi + both + lin)
    lo_n, hi_n, both_n, lin_n = names[:9], names[9:18], names[18:27], names[27:]
    m = [c.emit("&", a, b) for a, b in zip(hi_n, lo_n)]
    d = c.linear(m + lin_n, [prod[o] | (1 << (9 + o)) for o in range(4)])

    # 1/D in GF(2^4), the same step one level down.
    def gf4(a, b):
        sa = c.emit("^", a[0], a[1])
        sb = c.emit("^", b[0], b[1])
        return [c.emit("&", a[0], b[0]), c.emit("&", a[1], b[1]),
                c.emit("&", sa, sb)]

    d0, d1 = d[:2], d[2:]
    p = gf4(d1, d0)
    sq = [0, 0]
    masks = [0, 0]
    for bit in range(2):
        s0 = gf4_bits[gmul(basis[bit], basis[bit])]
        s1 = gf4_bits[gmul(n, gmul(basis[bit], basis[bit]))]
        for o in range(2):
            if (s0 >> o) & 1:
                masks[o] |= 1 << (3 + bit)
            if (s1 >> o) & 1:
                masks[o] |= 1 << (5 + bit)
    g = gf4_mul_masks()
    e = c.linear(p + d0 + d1, [g[o] | masks[o] for o in range(2)])
    # e^-1 = e^2: w^2 = w + 1.
    inv_masks = [0, 0]
    for bit in range(2):
        s = gf4_bits[gmul(basis[bit], basis[bit])]
        for o in range(2):
            if (s >> o) & 1:
                inv_masks[o] |= 1 << bit
    i = c.linear(e, inv_masks)
    d01 = [c.emit("^", d0[0], d1[0]), c.emit("^", d0[1], d1[1])]
    r0 = gf4(d01, i)
    r1 = gf4(d1, i)
    r = c.linear(r0 + r1, [g[0], g[1], g[0] << 3, g[1] << 3])
    forms = c.linear(r, FORMS)
    out0 = [c.emit("&", a, b) for a, b in zip(both_n, forms)]
    out1 = [c.emit("&", a, b) for a, b in zip(hi_n, forms)]
    # Tower bits of the inverse, as masks over the 18 products, then back.
    tower = [prod[o] for o in range(4)] + [prod[o] << 9 for o in range(4)]
    if inverse:
        back = to_aes
    else:
        back = [apply(AFFINE, to_aes[k]) for k in range(8)]
    targets = []
    for o in range(8):
        t = 0
        for k in range(8):
            if (back[k] >> o) & 1:
                t ^= tower[k]
        targets.append(t)
    outputs = c.linear(out0 + out1, targets)
    return c, outputs


AFFINE = [affine(1 << i) ^ 0x63 for i in range(8)]
INV_AFFINE = matrix_inverse(AFFINE)


def simulate(c, outputs, x, pre, post):
    env = {"q[%d]" % i: ((x ^ pre) >> i) & 1 for i in range(8)}
    for name, op, a, b in c.lines:
        env[name] = (env[a] ^ env[b]) if op == "^" else (env[a] & env[b])
    return sum(env[o] << i for i, o in enumerate(outputs)) ^ post


def best(inverse):
    table = INV_SBOX if inverse else SBOX
    pre, post = (0x63, 0) if inverse else (0, 0x63)
    found = None
    for basis, n, v in towers():
        c, outputs = build(basis, n, v, inverse)
        if found is None or len(c.lines) < len(found[0].lines):
            found = (c, outputs)
    c, outputs = found
    for x in range(256):
        assert simulate(c, outputs, x, pre, post) == table[x], hex(x)
    return c, outputs, pre, post


def render(name, inverse, comment):
    c, outputs, pre, post = best(inverse)
    ands = sum(1 for l in c.lines if l[1] == "&")
    out = []
    out.append("/* %s %d ANDs and %d XORs. */" %
               (comment, ands, len(c.lines) - ands))
    out.append("static inline void %s(uint64_t q[8]) {" % name)
    # Straight-line code; a name is assigned once, so each is const.
    for i in range(8):
        if (pre >> i) & 1:
            out.append("  q[%d] = ~q[%d];" % (i, i))
    body = []
    for n, op, a, b in c.lines:
        body.append("  const uint64_t %s = %s %s %s;" % (n, a, op, b))
    out += body
    out.append("")
    for i, o in enumerate(outputs):
        out.append("  q[%d] = %s%s;" % (i, "~" if (post >> i) & 1 else "", o))
    out.append("}")
    return "\n".join(out)


def license_header():
    text = (ROOT / "src/security.c").read_text()
    return text[:text.index("*/") + 2]


def generate():
    return "\n".join([
        license_header(), "",
        "/**", " * @file", " *",
        " * The AES S-box and its inverse on bit planes: q[i] holds bit i of 64",
        " * bytes. Written by tools/gen-aes-sbox.py, which derives both from FIPS",
        " * 197 and checks them on every byte. Do not edit.",
        " */", "",
        "#ifndef GHOTI_IO_GSEC_AES_SBOX_H",
        "#define GHOTI_IO_GSEC_AES_SBOX_H", "",
        "#include <ghoti.io/security/macros.h>", "",
        "#include <stdint.h>", "",
        render("aes_sbox", False, "SubBytes."), "",
        render("aes_inv_sbox", True, "InvSubBytes."), "",
        "#endif /* GHOTI_IO_GSEC_AES_SBOX_H */", ""])


def main():
    text = generate()
    if "--check" in sys.argv[1:]:
        if TARGET.read_text() != text:
            print("gen-aes-sbox: %s is not what the generator writes" %
                  TARGET.relative_to(ROOT), file=sys.stderr)
            return 1
        print("gen-aes-sbox: aes_sbox.h is what the generator writes")
        return 0
    TARGET.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
