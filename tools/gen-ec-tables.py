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
"""Write src/p256/p256_table.c, src/p384/p384_table.c, src/p521/p521_table.c
src/brainpool/bp256_table.c, bp384_table.c and bp512_table.c and
src/ed448/ed448_table.c: multiples of G.

The points are affine, in the field's own form: the Montgomery form of
src/ec/mont.h for P-256, P-384 and Brainpool, and the integer itself for
P-521. The group law is the one of tools/gen-ec-vectors.py, over Python's
integers, and for Brainpool the one of tools/gen-brainpool.py, whose numbers
from RFC 5639 are used; the Brainpool points are on the twist. edwards448's
law and base point are those of tools/gen-curve448.py. `--check` only
compares, and is what the build runs.
"""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WINDOW = 5
ODD_WIDTH = 8

spec = importlib.util.spec_from_file_location(
    "gen_ec_vectors", ROOT / "tools" / "gen-ec-vectors.py")
ec = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(ec)

LICENSE = """/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Security.
 *
 * Ghoti.io Security is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Security is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
"""


def element(c, v):
    limbs = (c.len + 7) // 8
    m = v if getattr(c, "plain", False) else v * 2**(64 * limbs) % c.p
    words = ["UINT64_C(0x%016x)" % ((m >> (64 * i)) & (2**64 - 1))
             for i in range(limbs)]
    rows = [", ".join(words[i:i + 2]) for i in range(0, limbs, 2)]
    return "{{%s}}" % ",\n      ".join(rows)


def point(c, pt):
    return "{%s,\n     %s}" % (element(c, pt[0]), element(c, pt[1]))


gb_spec = importlib.util.spec_from_file_location(
    "gen_brainpool", ROOT / "tools" / "gen-brainpool.py")
gb = importlib.util.module_from_spec(gb_spec)
gb_spec.loader.exec_module(gb)


class Twist:
    """brainpoolP<bits>t1 and the generator of brainpoolP<bits>r1 moved to
    it, in the shape of an ec.Curve."""

    def __init__(self, bits):
        r1 = {k: int(v, 16)
              for k, v in gb.CURVES["brainpoolP%dr1" % bits].items()}
        t1 = {k: int(v, 16)
              for k, v in gb.CURVES["brainpoolP%dt1" % bits].items()}
        self.p, self.n, self.len = r1["p"], r1["q"], bits // 8
        z = t1["Z"]
        self.g = (r1["x"] * z ** 2 % self.p, r1["y"] * z ** 3 % self.p)
        assert (self.g[1] ** 2 - self.g[0] ** 3 + 3 * self.g[0]
                - t1["B"]) % self.p == 0

    def add(self, one, two):
        return gb.add(self.p, self.p - 3, one, two)


def generate_brainpool(bits):
    c = Twist(bits)
    windows = (bits + WINDOW) // WINDOW
    out = [LICENSE, """
/**
 * @file
 *
 * Written by tools/gen-ec-tables.py. Do not edit.
 *
 * BP%d_COMB[i][j] is (j + 1) 2^(%d i) G, G the generator of brainpoolP%dr1
 * moved to its twist brainpoolP%dt1. All are public, and in Montgomery form.
 */

#include "bp_table.h"
""" % (bits, WINDOW, bits, bits)]
    out.append("\nconst bp%d_affine BP%d_COMB[%d][%d] = {" %
               (bits, bits, windows, 2**(WINDOW - 1)))
    base = c.g
    for _ in range(windows):
        at = None
        out.append("\n  {")
        for _ in range(2**(WINDOW - 1)):
            at = c.add(at, base)
            out.append("\n    " + point(c, at) + ",")
        out.append("\n  },")
        for _ in range(WINDOW):
            base = c.add(base, base)
    out.append("\n};\n")
    return "".join(out)


cv_spec = importlib.util.spec_from_file_location(
    "gen_curve448", ROOT / "tools" / "gen-curve448.py")
cv = importlib.util.module_from_spec(cv_spec)
cv_spec.loader.exec_module(cv)


class Edwards448:
    p, len = cv.P, 56


def generate_ed448():
    c = Edwards448()
    windows = (448 + WINDOW) // WINDOW
    base = (cv.BX, cv.BY)
    cv.check()
    # X448's public key is made from this table: the 4-isogeny of RFC 7748
    # section 4.2 must take the base point to curve448's, u = 5.
    assert cv.BY * cv.BY * pow(cv.BX * cv.BX, -1, cv.P) % cv.P == 5
    out = [LICENSE, """
/**
 * @file
 *
 * Written by tools/gen-ec-tables.py. Do not edit.
 *
 * ED448_COMB[i][j] is (j + 1) 2^(%d i) B, B the base point of edwards448. All
 * are public, and in Montgomery form.
 */

#include "ge448_base.h"
""" % WINDOW]
    out.append("\nconst ge448_affine ED448_COMB[%d][%d] = {" %
               (windows, 2**(WINDOW - 1)))
    for _ in range(windows):
        at = (0, 1)
        out.append("\n  {")
        for _ in range(2**(WINDOW - 1)):
            at = cv.add(at, base)
            out.append("\n    " + point(c, at) + ",")
        out.append("\n  },")
        for _ in range(WINDOW):
            base = cv.add(base, base)
    out.append("\n};\n")
    return "".join(out)


def generate(name):
    c = ec.Curve(ec.CURVES[name])
    bits = c.n.bit_length()
    # One more bit than the scalar, for the carry of a signed recoding.
    windows = (bits + WINDOW) // WINDOW
    upper = name.upper()
    out = [LICENSE, """
/**
 * @file
 *
 * Written by tools/gen-ec-tables.py. Do not edit.
 *
 * %s_COMB[i][j] is (j + 1) 2^(%d i) G, and %s_ODD[j] is (2 j + 1) G. All
 * are public, and %s.
 */

#include "%s_point.h"
""" % (upper, WINDOW, upper,
       "plain integers" if name == "p521" else "in Montgomery form", name)]
    out.append("\nconst %s_affine %s_COMB[%d][%d] = {" %
               (name, upper, windows, 2**(WINDOW - 1)))
    base = c.g
    for _ in range(windows):
        at = None
        out.append("\n  {")
        for _ in range(2**(WINDOW - 1)):
            at = c.add(at, base)
            out.append("\n    " + point(c, at) + ",")
        out.append("\n  },")
        for _ in range(WINDOW):
            base = c.add(base, base)
    out.append("\n};\n")
    out.append("\nconst %s_affine %s_ODD[%d] = {" %
               (name, upper, 2**(ODD_WIDTH - 2)))
    twice = c.add(c.g, c.g)
    at = c.g
    for _ in range(2**(ODD_WIDTH - 2)):
        out.append("\n  " + point(c, at) + ",")
        at = c.add(at, twice)
    out.append("\n};\n")
    return "".join(out)


def main():
    status = 0
    targets = [(ROOT / "src" / name / ("%s_table.c" % name),
                lambda name=name: generate(name)) for name in ec.CURVES]
    targets += [(ROOT / "src" / "brainpool" / ("bp%d_table.c" % bits),
                 lambda bits=bits: generate_brainpool(bits))
                for bits in (256, 384, 512)]
    targets.append((ROOT / "src" / "ed448" / "ed448_table.c", generate_ed448))
    for target, make in targets:
        text = make()
        if "--check" in sys.argv[1:]:
            if not target.is_file() or target.read_text() != text:
                print("gen-ec-tables: %s is not what the generator writes" %
                      target.relative_to(ROOT), file=sys.stderr)
                status = 1
        else:
            target.write_text(text)
    return status


if __name__ == "__main__":
    sys.exit(main())
