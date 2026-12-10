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
"""Write the multi-block SHAKE file from Python's hashlib.

    shake_squeeze_vec.py > tests/data/vectors/shake_squeeze.vec

NIST's ACVP SHAKE128 set asks for at most 512 bits of output, less than one
168-byte block, so it never reaches a second permutation of the squeeze; the
SHAKE256 set asks for up to 4096 bits, almost four of its 136-byte blocks,
but only in one call. ML-KEM's SampleNTT squeezes SHAKE128 a block at a time
for as long as its rejection loop needs.
This file is a second source for that: outputs of one, two, several and a
fraction of blocks, around each block edge, for messages around the rate,
including the 34-byte rho || j || i that SampleNTT absorbs. The messages are
a fixed pattern, so running this again writes the same file; the header
names the Python and the hashlib backend that computed the outputs.
"""

import hashlib
import ssl
import sys

RATES = {"shake128": 168, "shake256": 136}


def message(n):
    return bytes((7 * i + n) & 0xFF for i in range(n))


def main():
    out = sys.stdout
    out.write("# shake_squeeze, multi-block SHAKE outputs from Python %s's "
              "hashlib\n" % sys.version.split()[0])
    out.write("# (%s), written by tools/shake_squeeze_vec.py. Message n is\n"
              % ssl.OPENSSL_VERSION)
    out.write("# byte i = (7i + n) mod 256.\n")
    out.write("primitive shake_squeeze\n")
    count = 0
    for fn, rate in sorted(RATES.items()):
        for n in (0, 34, rate - 1, rate, rate + 1, 2 * rate + 5):
            for size in (rate - 1, rate, rate + 1, 2 * rate, 2 * rate + 1,
                         5 * rate + 3):
                h = getattr(hashlib, "shake_%s" % fn[5:])(message(n))
                out.write("\ncase %s-msg%d-out%d\n" % (fn, n, size))
                out.write("fn %s\n" % fn)
                out.write("msg %s\n" % (message(n).hex() if n else "-"))
                out.write("outlen %d\n" % (8 * size))
                out.write("md %s\n" % h.hexdigest(size))
                count += 1
    sys.stderr.write("%d cases\n" % count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
