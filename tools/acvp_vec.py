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
"""Write a known-answer file from one NIST ACVP-Server vector set.

    acvp_vec.py <kind> <internalProjection.json> <commit> > tests/data/vectors/<file>.vec

kind is sha3_256, sha3_512, shake128, shake256, mlkem768, mlkem768_tr1,
mldsa44, mldsa65 or mldsa87.
The JSON is gen-val/json-files/<set>/internalProjection.json from
github.com/usnistgov/ACVP-Server at <commit>; its SHA-256 goes into the
file's header beside the commit, so the file names exactly what it was made
from. Nothing is fetched here.

What is left out is said in the header, with the count:

- SHA-3 messages whose length is not a whole number of bytes. This library's
  sponge takes bytes, which is all FIPS 203 asks of it (section 4.1).
- The large-data tests, which hash up to 8 GiB. The sponge has no length
  counter for them to reach, and ML-KEM-768 never hashes more than the
  1,184 bytes of an encapsulation key.
- Every ML-KEM case whose parameter set is not ML-KEM-768.
- Each ML-DSA file takes the cases of its own parameter set, and leaves out
  the pre-hash (HashML-DSA) ones, which this library does not have.

An ML-DSA key pair and an ML-DSA signature that the library has to produce are
written as their SHA3-256, which compares them as exactly as the bytes would
and keeps the files a fraction of the size.

SHAKE outputs whose length is not a whole number of bytes are kept: the
ACVP hex puts the last byte's remaining bits at its top, and the test
compares them that way.
"""

import hashlib
import json
import sys

SETS = {
    "sha3_256": "SHA3-256-2.0",
    "sha3_512": "SHA3-512-2.0",
    "shake128": "SHAKE-128-FIPS202",
    "shake256": "SHAKE-256-FIPS202",
    "mlkem768": "ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203",
    "mlkem768_tr1": "ML-KEM-encapDecap-FIPS203-tr1",
    "mldsa44": "ML-DSA-44",
    "mldsa65": "ML-DSA-65",
    "mldsa87": "ML-DSA-87",
}


def hexs(text):
    out = text.lower()
    int(out or "0", 16)
    if len(out) % 2:
        raise SystemExit("odd hex")
    return out


def header(kind, sources, commit, notes):
    lines = ["# %s, from NIST ACVP-Server (github.com/usnistgov/ACVP-Server)"
             % kind, "# at commit %s:" % commit]
    for name, digest in sources:
        lines.append("#   %s" % name)
        lines.append("#   sha256 %s" % digest)
    lines.append("# Written by tools/acvp_vec.py.")
    for note in notes:
        lines.append("# " + note)
    lines.append("primitive %s" % kind)
    return lines


def hash_set(kind, data):
    out = []
    kept = 0
    bits = 0
    large = 0
    for group in data["testGroups"]:
        kind_of = group["testType"]
        for case in group["tests"]:
            if kind_of == "LDT":
                large += 1
                continue
            if case["len"] % 8:
                bits += 1
                continue
            nbytes = case["len"] // 8
            msg = hexs(case["msg"])[:2 * nbytes]
            out.append("")
            out.append("case %s-%d" % (kind_of.lower(), case["tcId"]))
            out.append("kind %s" % kind_of.lower())
            out.append("msg %s" % (msg if msg else "-"))
            if kind_of == "AFT":
                if "outLen" in case:
                    out.append("outlen %d" % case["outLen"])
                out.append("md %s" % hexs(case["md"]))
            elif kind_of == "MCT":
                for row in case["resultsArray"]:
                    out.append("md %s" % hexs(row["md"]))
            else:
                raise SystemExit("test type %s" % kind_of)
            kept += 1
    notes = ["%d cases. Left out: %d whose message is not whole bytes, %d "
             "large-data tests." % (kept, bits, large)]
    return notes, out


def mlkem_cases(data, tr1):
    out = []
    kept = 0
    other = 0
    for group in data["testGroups"]:
        if group["parameterSet"] != "ML-KEM-768":
            other += len(group["tests"])
            continue
        function = group.get("function", "keyGen")
        form = group.get("keyFormat", "")
        for case in group["tests"]:
            name = "%s%s-%d" % (function, "-" + form if form else "",
                                case["tcId"])
            out.append("")
            out.append("case %s" % name)
            if function == "keyGen":
                out.append("kind keygen")
                out += ["d %s" % hexs(case["d"]), "z %s" % hexs(case["z"]),
                        "ek %s" % hexs(case["ek"]), "dk %s" % hexs(case["dk"])]
            elif function == "encapsulation":
                out.append("kind encaps")
                out += ["ek %s" % hexs(case["ek"]), "m %s" % hexs(case["m"]),
                        "c %s" % hexs(case["c"]), "k %s" % hexs(case["k"])]
            elif function == "decapsulation":
                out.append("kind decaps")
                if form == "seed":
                    out += ["d %s" % hexs(case["d"]),
                            "z %s" % hexs(case["z"]),
                            "ek %s" % hexs(case["ek"])]
                out += ["dk %s" % hexs(case["dk"]), "c %s" % hexs(case["c"]),
                        "k %s" % hexs(case["k"])]
            elif function == "encapsulationKeyCheck":
                out.append("kind ek-check")
                out += ["ek %s" % hexs(case["ek"]),
                        "expect %s" % ("ok" if case["testPassed"] else "corrupt")]
            elif function == "decapsulationKeyCheck":
                out.append("kind dk-check")
                out += ["dk %s" % hexs(case["dk"]),
                        "expect %s" % ("ok" if case["testPassed"] else "corrupt")]
            else:
                raise SystemExit("function %s" % function)
            if "reason" in case:
                out.append("# %s" % case["reason"])
            kept += 1
    return kept, other, out


def sha3(text):
    return hashlib.sha3_256(bytes.fromhex(hexs(text))).hexdigest()


def mldsa_cases(data, wanted):
    """The cases of one parameter set from a keyGen, sigGen or sigVer file."""
    out = []
    kept = 0
    other = 0
    prehash = 0
    mode = data["mode"]
    for group in data["testGroups"]:
        if group["parameterSet"] != wanted:
            other += len(group["tests"])
            continue
        if group.get("preHash") == "preHash":
            prehash += len(group["tests"])
            continue
        form = ""
        if group.get("signatureInterface") == "internal":
            form = "-mu" if group["externalMu"] else "-internal"
        for case in group["tests"]:
            out.append("")
            out.append("case %s%s-%d" % (mode, form, case["tcId"]))
            if mode == "keyGen":
                out += ["kind keygen", "seed %s" % hexs(case["seed"]),
                        "pk_sha3 %s" % sha3(case["pk"]),
                        "sk_sha3 %s" % sha3(case["sk"])]
                kept += 1
                continue
            sign = mode == "sigGen"
            out.append("kind %s%s" % ("sign" if sign else "verify", form))
            out.append("sk %s" % hexs(case["sk"]) if sign
                       else "pk %s" % hexs(case["pk"]))
            if form == "-mu":
                out.append("mu %s" % hexs(case["mu"]))
            else:
                out.append("msg %s" % (hexs(case["message"]) or "-"))
            if not form:
                out.append("ctx %s" % (hexs(case["context"]) or "-"))
            if sign:
                if "rnd" in case:
                    out.append("rnd %s" % hexs(case["rnd"]))
                out.append("sig_sha3 %s" % sha3(case["signature"]))
            else:
                out.append("sig %s" % (hexs(case["signature"]) or "-"))
                out.append("expect %s" %
                           ("ok" if case["testPassed"] else "refused"))
                out.append("# %s" % case["reason"])
            kept += 1
    return kept, other, prehash, out


def main(argv):
    if len(argv) < 4 or argv[1] not in SETS:
        sys.stderr.write(__doc__)
        return 2
    kind = argv[1]
    commit = argv[-1]
    paths = argv[2:-1]
    sources = []
    datas = []
    for path in paths:
        with open(path, "rb") as handle:
            raw = handle.read()
        sources.append((path.split("json-files/")[-1],
                        hashlib.sha256(raw).hexdigest()))
        datas.append(json.loads(raw))
    if kind.startswith("mlkem"):
        body = []
        kept = 0
        other = 0
        for data in datas:
            k, o, b = mlkem_cases(data, kind.endswith("tr1"))
            kept += k
            other += o
            body += b
        notes = ["%d cases; %d for ML-KEM-512 and ML-KEM-1024 left out."
                 % (kept, other)]
    elif kind.startswith("mldsa"):
        body = []
        kept = 0
        other = 0
        prehash = 0
        for data in datas:
            k, o, p, b = mldsa_cases(data, SETS[kind])
            kept += k
            other += o
            prehash += p
            body += b
        notes = ["%d cases; %d pre-hash and %d of the other parameter sets "
                 "left out." % (kept, prehash, other)]
    else:
        if len(datas) != 1:
            raise SystemExit("one file for a hash set")
        notes, body = hash_set(kind, datas[0])
    lines = header(kind, sources, commit, notes) + body
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
