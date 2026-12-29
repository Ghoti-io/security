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
"""Write a known-answer file from NIST's CAVP hash vectors.

    cavp_sha_vec.py <shabytetestvectors.zip> <hash> > tests/data/vectors/<hash>_cavp.vec

where <hash> is sha224 or sha512_256.

The archive is the byte-oriented set from
https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
and its SHA-256 goes into the file's header, beside that of each member read,
so the file names exactly what it was made from. Nothing is fetched here.

Every short message is kept: one of each length from 0 to a block. The
long messages are 99 bytes apart and go to 12 KB, which is over a megabyte
of hex, so the first 32 and the longest are kept and the header says how many
were not. The Monte Carlo chain is kept whole.
"""

import hashlib
import sys
import zipfile

FOLDER = "shabytetestvectors/"
STEMS = {"sha224": "SHA224", "sha512_256": "SHA512_256"}
LONG_KEPT = 32


def records(text):
    """Each blank-line-separated group of `Key = value` lines, as a dict."""
    current = {}
    for line in text.splitlines() + [""]:
        line = line.strip()
        if not line:
            if current:
                yield current
            current = {}
        elif line[0] not in "#[":
            key, value = line.split(" = ")
            current[key] = value


def messages(text, kind):
    out = []
    for item in records(text):
        bits = int(item["Len"])
        if bits % 8:
            raise SystemExit("%s: %d bits" % (kind, bits))
        # A message of no bits is written as one zero byte.
        msg = item["Msg"] if bits else "-"
        if bits and len(msg) != bits // 4:
            raise SystemExit("%s: length %d" % (kind, bits))
        out.append((bits // 8, msg, item["MD"]))
    return out


def main(argv):
    if len(argv) != 3 or argv[2] not in STEMS:
        sys.stderr.write(__doc__)
        return 2
    primitive = argv[2]
    stem = STEMS[primitive]
    with open(argv[1], "rb") as handle:
        whole = hashlib.sha256(handle.read()).hexdigest()
    texts = {}
    lines = ["# %s, from NIST's CAVP byte-oriented vectors," % primitive,
             "# shabytetestvectors.zip,", "#   sha256 %s" % whole]
    with zipfile.ZipFile(argv[1]) as archive:
        for part in ("ShortMsg", "LongMsg", "Monte"):
            name = "%s%s%s.rsp" % (FOLDER, stem, part)
            raw = archive.read(name)
            texts[part] = raw.decode("ascii")
            lines += ["#   %s" % name,
                      "#   sha256 %s" % hashlib.sha256(raw).hexdigest()]
    short = messages(texts["ShortMsg"], "ShortMsg")
    every = messages(texts["LongMsg"], "LongMsg")
    long = every[:LONG_KEPT] + every[-1:]
    chain = list(records(texts["Monte"]))
    lines += ["# Written by tools/cavp_sha_vec.py.",
              "# %d short messages, %d long ones, and a Monte Carlo chain of %d"
              % (len(short), len(long), len(chain) - 1),
              "# checkpoints. Left out: %d long messages."
              % (len(every) - len(long)),
              "primitive %s" % primitive]
    for kind, cases in (("short", short), ("long", long)):
        for size, msg, digest in cases:
            lines += ["", "case %s-%d" % (kind, size), "kind %s" % kind,
                      "msg %s" % msg, "md %s" % digest]
    lines += ["", "case monte", "kind monte", "msg %s" % chain[0]["Seed"]]
    for number, item in enumerate(chain[1:]):
        if int(item["COUNT"]) != number:
            raise SystemExit("Monte: checkpoint %s" % item["COUNT"])
        lines.append("md %s" % item["MD"])
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
