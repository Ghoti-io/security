#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
"""Write src/ed448/curve448_params.h: the field, the group order, d and the
base point of edwards448 (RFC 7748 section 4.2, RFC 8032 section 5.2), in the
Montgomery form of src/ec/mont.h. It checks that the base point is on the
curve and has the order. With --check, fail when the file is not what this
writes."""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "src/ed448/curve448_params.h"
N = 7
R = 1 << (64 * N)

P = 2**448 - 2**224 - 1
L = 2**446 - 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d
D = P - 39081
BX = int("22458004029592430018760433409989603624678964163256413424612546168"
         "69504154674060329090291928693579532825780320751464461736746026352"
         "47710")
BY = int("29881921007848149267601793044393067343754404015408024209592824137"
         "23315061898358760035368786554187847339823032335034625005315450628"
         "32660")


def add(a, b):
    x1, y1 = a
    x2, y2 = b
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, P) % P,
            (y1 * y2 - x1 * x2) * pow(1 - t, -1, P) % P)


def check():
    assert (BX * BX + BY * BY - 1 - D * BX * BX * BY * BY) % P == 0
    point, k, result = (BX, BY), L, (0, 1)
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    assert result == (0, 1)


def limbs(v):
    words = ["0x%016xu" % ((v >> (64 * i)) & (2**64 - 1)) for i in range(N)]
    lines = [", ".join(words[i:i + 3]) for i in range(0, N, 3)]
    return "{%s}" % ",\n    ".join(lines)


def modulus(name, comment, m):
    return ("/* %s */\nstatic const gsec_mont %s = {\n    %s,\n"
            "    0x%016xu,\n    %s,\n    %s};\n" % (
                comment, name, limbs(m),
                (-pow(m, -1, 2**64)) % 2**64,
                limbs(R * R % m), limbs(R % m)))


def render():
    check()
    header = (ROOT / "src/aes/kw.c").read_text()
    header = header[:header.index("\n */\n") + 5]
    out = [header, "\n/* Written by tools/gen-curve448.py. Do not edit. */\n\n"
           "#ifndef GHOTI_IO_GSEC_ED448_CURVE448_PARAMS_H\n"
           "#define GHOTI_IO_GSEC_ED448_CURVE448_PARAMS_H\n\n"
           "#include <ghoti.io/security/macros.h>\n\n#include \"../ec/mont.h\"\n\n#define CURVE448_N %du\n\n" % N,
           modulus("CURVE448_P", "p = 2^448 - 2^224 - 1.", P), "\n",
           modulus("CURVE448_L", "The order of the base point.", L), "\n"]
    for name, comment, value in (("CURVE448_D", "d = -39081", D),
                                 ("CURVE448_BX", "the base point's x", BX),
                                 ("CURVE448_BY", "and its y", BY)):
        out.append("/* %s, in Montgomery form. */\n#define %s_LIMBS \\\n    %s\n\n"
                   % (comment, name,
                      limbs(value * R % P).replace(",\n", ", \\\n")))
    out.append("#endif /* GHOTI_IO_GSEC_ED448_CURVE448_PARAMS_H */\n")
    return "".join(out)


def main():
    text = render()
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != text:
            sys.stderr.write("%s is not what %s writes\n" % (OUT, sys.argv[0]))
            return 1
        print("gen-curve448: the file is current")
        return 0
    OUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
