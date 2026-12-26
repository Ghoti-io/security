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
"""Write src/p256/p256_table.c, src/p384/p384_table.c and
src/p521/p521_table.c: multiples of G.

The points are affine, in the field's own form: the Montgomery form of
src/ec/mont.h for P-256 and P-384, and the integer itself for P-521. The group law
is the one of tools/gen-ec-vectors.py, over Python's integers. `--check` only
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
    for name in ec.CURVES:
        target = ROOT / "src" / name / ("%s_table.c" % name)
        text = generate(name)
        if "--check" in sys.argv[1:]:
            if target.read_text() != text:
                print("gen-ec-tables: %s is not what the generator writes" %
                      target.relative_to(ROOT), file=sys.stderr)
                status = 1
        else:
            target.write_text(text)
    return status


if __name__ == "__main__":
    sys.exit(main())
