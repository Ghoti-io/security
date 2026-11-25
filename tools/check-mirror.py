#!/usr/bin/env python3
"""Fail if a P-384 file is not its P-256 file with the names changed.

The two curves have their own field and scalar arithmetic, but signing and key
agreement are one algorithm written twice. A fix made to one and not the other
would be invisible: each compiles and passes its own vectors. `--write`
regenerates the P-384 file.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAIRS = (
    ("src/ecdsa_p256/ecdsa_p256.c", "src/ecdsa_p384/ecdsa_p384.c"),
    ("src/ecdh_p256/ecdh_p256.c", "src/ecdh_p384/ecdh_p384.c"),
)
NAMES = (("P256", "P384"), ("p256", "p384"), ("P-256", "P-384"),
         ("SHA256", "SHA384"), ("sha256", "sha384"))


def mirror(text):
    # Simultaneously, so the sentence naming the other file swaps too.
    for a, b in NAMES:
        text = text.replace(b, "\0").replace(a, b).replace("\0", a)
    return text


def main():
    write = "--write" in sys.argv[1:]
    # The control: a changed line must be reported.
    if mirror("gsec_p256 + 1") == "gsec_p384 + 2" or \
            mirror("gsec_p256") != "gsec_p384":
        print("check-mirror: the transform is wrong", file=sys.stderr)
        return 1
    status = 0
    for a, b in PAIRS:
        want = mirror((ROOT / a).read_text())
        if write:
            (ROOT / b).write_text(want)
        elif (ROOT / b).read_text() != want:
            print("check-mirror: %s is not %s with the names changed" % (b, a),
                  file=sys.stderr)
            status = 1
    if status == 0:
        print("check-mirror: the P-384 files are the P-256 files renamed")
    return status


if __name__ == "__main__":
    sys.exit(main())
