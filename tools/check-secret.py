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
"""Reject a secret-dependent idiom anywhere under src/.

The patterns are applied to a planted snippet first. A pattern that matches
nothing, including the plant, fails the build: a check that has rotted into
matching nothing reports a clean tree.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

# Each pattern is a defect on its own. Comments count: a comment that names
# the call is how the next edit copies it into the file.
PATTERNS = [
    ("memcmp", re.compile(r"\bmemcmp\b")),
    ("bcmp", re.compile(r"\bbcmp\b")),
    ("timingsafe_bcmp", re.compile(r"\btimingsafe_bcmp\b")),
    ("mt", re.compile(r"\bgcu_random_mt")),
    ("urandom", re.compile(r"/dev/urandom")),
    ("RAND_bytes", re.compile(r"\bRAND_bytes\b")),
    ("printf", re.compile(r"\b(?:f|s|sn)?printf\b")),
    # A mask made in the open, which a compiler may turn back into a choice.
    # src/core/mask.h is where one is made, behind a barrier.
    ("naked mask", re.compile(
        r"\(\w+\)0u? - |\bmask\w* = [^;]*\b0u? - |return 0u? - ")),
    # A carry taken by comparing two wide values. GCC writes that as a branch
    # on 32-bit PowerPC; bit 32 of the difference is the same answer.
    ("compared carry", re.compile(
        r"\(uint(?:32|64)_t\)\(\w+ [<>] [\w>.\[\]-]+\)")),
    # A division or remainder by the ML-KEM modulus. A divide instruction's
    # time depends on its operands on many processors, and memcheck reports
    # no such instruction, so ML-KEM and ML-DSA reduce and divide by multiplication.
    ("divide by q", re.compile(
        r"[/%]=?\s*\(?\s*(?:Q|MLKEM_Q|MLDSA_Q|3329u?|8380417u?)\b")),
]

# The file a pattern is the subject of rather than a defect in.
EXEMPT = {("naked mask", "src/core/mask.h")}

# Each planted line, with the pattern that must catch it. Every line is checked
# on its own, so a shape one pattern was widened to cover is seen to be caught
# and is not hidden behind another line that the pattern already matched.
PLANT = [
    ("memcmp", "memcmp(a, b, n);"),
    ("bcmp", "bcmp(a, b, n);"),
    ("timingsafe_bcmp", "timingsafe_bcmp(a, b, n);"),
    ("mt", "gcu_random_mt32_next(s);"),
    ("urandom", 'fopen("/dev/urandom", "r");'),
    ("RAND_bytes", "RAND_bytes(p, n);"),
    ("printf", 'printf("%s", key); fprintf(stderr, "x");'),
    ("naked mask", "mask = 0u - bit;"),
    ("naked mask", "return (bn_limb)0 - (bn_limb)(bit & 1u);"),
    ("naked mask", "return 0u - (word >> 31);"),
    ("compared carry", "borrow = (uint64_t)(d > r->v[i]);"),
    ("divide by q", "t = x / Q;"),
    ("divide by q", "r = (x << d) % (Q);"),
    ("divide by q", "x %= 3329u;"),
    ("divide by q", "return y / MLKEM_Q;"),
    ("divide by q", "t = x % MLDSA_Q;"),
    ("divide by q", "t = x / 8380417u;"),
]


def hits(text):
    found = []
    for name, pattern in PATTERNS:
        if pattern.search(text):
            found.append(name)
    return found


# The variable-time functions, and where they may be named: their own files,
# the namespace list, and the verify_digest of each ECDSA.
VARTIME = re.compile(r"\b\w*_vartime\b(?!\.h)")
VARTIME_FILES = {"src/ec/point_vartime.h", "src/p256/p256_vartime.c",
                 "src/p256/p256_vartime.h", "src/p384/p384_vartime.c",
                 "src/p384/p384_vartime.h", "src/p521/p521_vartime.c",
                 "src/p521/p521_vartime.h", "src/core/internal_names.h"}
VARTIME_CALLERS = {
    "src/ecdsa_p256/ecdsa_p256.c": "gsec_ecdsa_p256_verify_digest",
    "src/ecdsa_p384/ecdsa_p384.c": "gsec_ecdsa_p384_verify_digest",
    "src/ecdsa_p521/ecdsa_p521.c": "gsec_ecdsa_p521_verify_digest",
}


def vartime_misuse(where, text):
    if where in VARTIME_FILES:
        return False
    caller = VARTIME_CALLERS.get(where)
    if caller is not None:
        body = re.compile(r"^GSEC_Result %s\(.*?^}$" % caller, re.M | re.S)
        text = body.sub("", text)
    return VARTIME.search(text) is not None


def vartime_plants_caught():
    call = "p256_verify_vartime(a, b, q, r);"
    verify = "GSEC_Result gsec_ecdsa_p256_verify_digest(x) {\n%s\n}\n" % call
    sign = "GSEC_Result gsec_ecdsa_p256_sign_digest(x) {\n%s\n}\n" % call
    path = "src/ecdsa_p256/ecdsa_p256.c"
    return (vartime_misuse("src/ecdh_p256/ecdh_p256.c", call) and
            vartime_misuse(path, verify + sign) and
            not vartime_misuse(path, verify))


def main():
    if not vartime_plants_caught():
        print("check-secret: a planted variable-time call was not caught",
              file=sys.stderr)
        return 1
    missing = [line for name, line in PLANT if name not in hits(line)]
    unplanted = [name for name, _ in PATTERNS
                 if name not in {n for n, _ in PLANT}]
    if missing or unplanted:
        print("check-secret: planted lines not caught: %s; patterns with no "
              "plant: %s. This gate would be measuring nothing" %
              (missing, unplanted), file=sys.stderr)
        return 1
    problems = []
    for path in sorted(SRC.rglob("*.c")) + sorted(SRC.rglob("*.h")):
        text = path.read_text(encoding="utf-8")
        found = [name for name in hits(text)
                 if (name, str(path.relative_to(ROOT))) not in EXEMPT]
        if vartime_misuse(str(path.relative_to(ROOT)), text):
            found.append("variable-time call outside verification")
        if found:
            problems.append("%s: %s" % (path.relative_to(ROOT),
                ", ".join(found)))
    if problems:
        print("check-secret: secret-dependent or disclosing calls:",
            file=sys.stderr)
        for problem in problems:
            print("  " + problem, file=sys.stderr)
        return 1
    print("check-secret: no memcmp, userspace generator, printf, naked mask, "
          "division by q, or stray variable-time call under src/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
