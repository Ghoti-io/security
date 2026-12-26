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
"""Fail if a P-384 or P-521 file is not its P-256 file with the names changed.

Each curve has its own field and scalar arithmetic, but signing and key
agreement are one algorithm written three times. A fix made to one and not the
others would be invisible: each compiles and passes its own vectors. `--write`
regenerates the P-384 and P-521 files.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ("src/ecdsa_%s/ecdsa_%s.c", "src/ecdh_%s/ecdh_%s.c")


def names(bits, sha):
    return (("P256", "P" + bits), ("p256", "p" + bits),
            ("P-256", "P-" + bits), ("SHA256", "SHA" + sha),
            ("sha256", "sha" + sha))


# The curve, and the names that change from P-256 to it.
CURVES = (("p384", names("384", "384")), ("p521", names("521", "512")))


def mirror(text, pairs):
    # Simultaneously, so the sentence naming the other file swaps too.
    for a, b in pairs:
        text = text.replace(b, "\0").replace(a, b).replace("\0", a)
    return text


def main():
    write = "--write" in sys.argv[1:]
    status = 0
    for curve, pairs in CURVES:
        other = curve
        # The control: a changed line must be reported.
        if mirror("gsec_p256 + 1", pairs) == "gsec_%s + 2" % other or \
                mirror("gsec_p256", pairs) != "gsec_%s" % other:
            print("check-mirror: the transform is wrong", file=sys.stderr)
            return 1
        for name in FILES:
            a = name % ("p256", "p256")
            b = name % (curve, curve)
            want = mirror((ROOT / a).read_text(), pairs)
            if write:
                (ROOT / b).write_text(want)
            elif (ROOT / b).read_text() != want:
                print("check-mirror: %s is not %s with the names changed" %
                      (b, a), file=sys.stderr)
                status = 1
    if status == 0:
        print("check-mirror: the P-384 and P-521 files are the P-256 files "
              "renamed")
    return status


if __name__ == "__main__":
    sys.exit(main())
