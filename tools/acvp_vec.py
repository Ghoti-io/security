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

kind is sha3_224, sha3_256, sha3_384, sha3_512, hmac_acvp, shake128, shake256, mlkem512, mlkem512_tr1,
mlkem768, mlkem768_tr1,
mlkem1024, mlkem1024_tr1,
mldsa44, mldsa65, mldsa87, slhdsa, slhdsa_all, ecdsa_p521_acvp,
ecdh_p521_acvp or rsa_keygen_acvp.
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
- Each ML-KEM file takes the cases of its own parameter set.
- Each ML-DSA file takes the cases of its own parameter set, and leaves out
  the pre-hash (HashML-DSA) ones, which this library does not have.

An ML-DSA key pair and an ML-DSA signature that the library has to produce are
written as their SHA3-256, which compares them as exactly as the bytes would
and keeps the files a fraction of the size.

SLH-DSA has two kinds. ``slhdsa`` is the selection the unit tests run: the
whole of the sets' signatures would be some 60 MB of vector file. It takes,
for each of the twelve parameter sets, the first three key pairs; for signing
the shortest message of each interface and pre-hash (all of them for the `f`
sets, three for the `s` sets, whose signing is slow); and for verification a
valid signature of each interface and one of the invalid ones, the reason
rotating over the sets so that every reason appears twice. ``slhdsa_all``
takes every case, for a full run that is not committed. Both leave out the
pre-hash functions this library does not have, and mark the ones FIPS 205
section 10.2.2 does not allow for a set as refused.

The two P-521 kinds take the P-521 groups of the ECDSA keyGen, keyVer,
sigVer, DetECDSA sigGen and sigGen sets, and of the KAS-ECC 1.0 set, whose
static unified Z is one ECDH and is judged by its hash. Left out, with the counts in the header: hashes
this library cannot make (SHA2-512/224), SP 800-106 randomized hashing, the
DetECDSA digests sign_digest does not take (SHA2-512/256). SHAKE digests of 32 and 64 bytes are verified; no nonce
generator is defined over SHAKE, and the sets have none to sign with it.

hmac_acvp takes the HMAC-SHA2-224 and HMAC-SHA3 sets. Their MACs are cut to
macLen.

rsa_keygen_acvp takes the RSA-KeyGen-FIPS186-4 and -FIPS186-5 sets, for the
two things a generator of random probable primes can be held to. Every key of
every group that has p and q, however NIST's were made, gives n, dP, dQ and
qInv from p, q and e. None of the sets gives d, so it is computed here, as
1/e modulo lcm(p - 1, q - 1). The B.3.3 known-answer group of 186-4 gives
pairs that do or do not meet the conditions on the primes, which 186-5 keeps.

SHAKE outputs whose length is not a whole number of bytes are kept: the
ACVP hex puts the last byte's remaining bits at its top, and the test
compares them that way.
"""

import hashlib
import json
import math
import sys

SETS = {
    "sha3_224": "SHA3-224-2.0",
    "sha3_256": "SHA3-256-2.0",
    "sha3_384": "SHA3-384-2.0",
    "sha3_512": "SHA3-512-2.0",
    "shake128": "SHAKE-128-FIPS202",
    "shake256": "SHAKE-256-FIPS202",
    "hmac_acvp": "HMAC",
    "mlkem512": "ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203",
    "mlkem512_tr1": "ML-KEM-encapDecap-FIPS203-tr1",
    "mlkem768": "ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203",
    "mlkem768_tr1": "ML-KEM-encapDecap-FIPS203-tr1",
    "mlkem1024": "ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203",
    "mlkem1024_tr1": "ML-KEM-encapDecap-FIPS203-tr1",
    "mldsa44": "ML-DSA-44",
    "mldsa65": "ML-DSA-65",
    "mldsa87": "ML-DSA-87",
    "slhdsa": "SLH-DSA",
    "slhdsa_all": "SLH-DSA",
    "ecdsa_p521_acvp": "ECDSA",
    "ecdh_p521_acvp": "KAS-ECC",
    "rsa_keygen_acvp": "RSA-KeyGen",
}

# The hash names of the ACVP sets, and this library's.
EC_HASHES = {"SHA2-224": "sha224", "SHA2-256": "sha256",
    "SHA2-384": "sha384", "SHA2-512": "sha512",
    "SHA2-512/256": "sha512_256", "SHA3-224": "sha3_224",
    "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512",
    "SHAKE-128": "shake128", "SHAKE-256": "shake256"}

SLHDSA_SETS = ["SLH-DSA-%s-%s%s" % (family, bits, shape)
    for family in ("SHA2", "SHAKE") for bits in (128, 192, 256)
    for shape in "sf"]
# ACVP's name, this library's, and the largest n it is strong enough for.
SLHDSA_HASHES = {"SHA2-256": ("sha256", 16), "SHA2-512": ("sha512", 32),
    "SHAKE-128": ("shake128", 16), "SHAKE-256": ("shake256", 32)}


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


def mlkem_cases(data, wanted):
    out = []
    kept = 0
    other = 0
    for group in data["testGroups"]:
        if group["parameterSet"] != wanted:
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


def slhdsa_n(name):
    return int(name.split("-")[-1][:-1]) // 8


def slhdsa_kind(group, case):
    """The interface a case is for, or None for a pre-hash not offered."""
    if group.get("signatureInterface") == "internal":
        return "internal"
    if group.get("preHash") == "preHash":
        if case["hashAlg"] not in SLHDSA_HASHES:
            return None
        return SLHDSA_HASHES[case["hashAlg"]][0]
    return "pure"


def slhdsa_case(mode, group, case, kind):
    name = group["parameterSet"]
    lines = ["", "case %s-%d" % (mode, case["tcId"])]
    if mode == "keyGen":
        return lines + ["kind keygen", "set %s" % name,
            "seed %s" % hexs(case["skSeed"] + case["skPrf"] + case["pkSeed"]),
            "pk %s" % hexs(case["pk"]), "sk %s" % hexs(case["sk"])]
    sign = mode == "sigGen"
    lines += ["kind %s" % ("sign" if sign else "verify"), "set %s" % name,
        "interface %s" % kind]
    lines.append("sk %s" % hexs(case["sk"]) if sign
                 else "pk %s" % hexs(case["pk"]))
    lines.append("msg %s" % (hexs(case["message"]) or "-"))
    if kind != "internal":
        lines.append("ctx %s" % (hexs(case["context"]) or "-"))
    refused = kind not in ("pure", "internal") and \
        slhdsa_n(name) > SLHDSA_HASHES[case["hashAlg"]][1]
    if sign:
        if not group["deterministic"]:
            lines.append("addrnd %s" % hexs(case["additionalRandomness"]))
        if refused:
            lines.append("expect invalid")
        else:
            lines.append("sig_sha3 %s" % sha3(case["signature"]))
    else:
        lines.append("sig %s" % (hexs(case["signature"]) or "-"))
        lines.append("expect %s" % ("invalid" if refused else
                     "ok" if case["testPassed"] else "refused"))
        lines.append("# %s" % case["reason"])
    return lines


def slhdsa_select(entries, mode):
    """The committed selection of one mode's (group, case, kind) entries."""
    picked = []
    reasons = []
    for index, name in enumerate(SLHDSA_SETS):
        mine = [e for e in entries if e[0]["parameterSet"] == name]
        if mode == "keyGen":
            picked += mine[:3]
            continue

        def shortest(kind, want):
            found = [e for e in mine if e[2] == kind and want(e)]
            return min(found, key=lambda e: (len(e[1]["message"]),
                       e[1]["tcId"]), default=None)

        fits = lambda e: e[2] in ("pure", "internal") or \
            slhdsa_n(name) <= SLHDSA_HASHES[e[1]["hashAlg"]][1]
        if mode == "sigGen":
            if name.endswith("s"):
                wanted = [("pure", index % 2 == 0), ("internal",
                    index % 2 == 1), ("sha512", True)]
            else:
                wanted = [(k, d) for k in ("pure", "internal")
                    for d in (True, False)] + \
                    [(k, True) for k, _ in SLHDSA_HASHES.values()]
            for kind, deterministic in wanted:
                entry = shortest(kind, lambda e: fits(e) and
                    e[0]["deterministic"] == deterministic) or \
                    shortest(kind, fits)
                if entry:
                    picked.append(entry)
            continue
        passed = lambda e: e[1]["testPassed"] and fits(e)
        for kind in ("pure", "internal", "sha512"):
            entry = shortest(kind, passed)
            if entry:
                picked.append(entry)
        if not reasons:
            reasons = sorted({e[1]["reason"] for e in entries
                              if not e[1]["testPassed"]})
        for offset in range(len(reasons)):
            reason = reasons[(index + offset) % len(reasons)]
            bad = [e for e in mine if e[1]["reason"] == reason and fits(e)]
            if bad:
                picked.append(min(bad, key=lambda e: (len(e[1]["message"]),
                                  e[1]["tcId"])))
                break
    return picked


def slhdsa_cases(data, everything):
    mode = data["mode"]
    entries = []
    left_out = 0
    other = 0
    for group in data["testGroups"]:
        for case in group["tests"]:
            if group["parameterSet"] not in SLHDSA_SETS:
                other += 1
                continue
            kind = None if mode == "keyGen" else slhdsa_kind(group, case)
            if mode != "keyGen" and kind is None:
                left_out += 1
                continue
            entries.append((group, case, kind))
    picked = entries if everything else slhdsa_select(entries, mode)
    out = []
    for group, case, kind in picked:
        out += slhdsa_case(mode, group, case, kind)
    note = "%s: %d of %d cases; %d with a pre-hash not offered" % (
        mode, len(picked), len(entries), left_out)
    if other:
        note += "; %d for other parameter sets" % other
    return note + ".", out


def p521(text):
    """A P-521 integer as its 66 bytes."""
    value = int(text, 16)
    if value >= 2**528:
        raise SystemExit("not a P-521 value")
    return "%0132x" % value


def hmac_cases(data):
    """The cases of one HMAC set."""
    name = data["algorithm"]
    alg = name[len("HMAC-"):].replace("SHA2-", "sha").replace("SHA3-", "sha3_")
    out = []
    kept = 0
    for group in data["testGroups"]:
        for case in group["tests"]:
            if case["msgLen"] % 8 or case["keyLen"] % 8 or case["macLen"] % 8:
                raise SystemExit("%s has a partial byte" % name)
            out += ["", "case %s-%d" % (alg, case["tcId"]),
                    "hash %s" % alg,
                    "key %s" % hexs(case["key"]),
                    "msg %s" % (hexs(case["msg"]) or "-"),
                    "mac %s" % hexs(case["mac"])]
            kept += 1
    return "%s: %d cases." % (name, kept), out


def ecdsa_p521_cases(data):
    """The P-521 cases of one ECDSA set."""
    mode = data["mode"]
    deterministic = data["algorithm"] == "DetECDSA"
    name = "det-sigGen" if deterministic else mode
    out = []
    kept = 0
    left_out = 0
    for group in data["testGroups"]:
        if group["curve"] != "P-521":
            continue
        hash_name = EC_HASHES.get(group.get("hashAlg"))
        unusable = "hashAlg" in group and (hash_name is None or
            "conformance" in group or
            (deterministic and hash_name == "sha512_256"))
        for case in group["tests"]:
            if unusable:
                left_out += 1
                continue
            out += ["", "case %s-%d" % (name, case["tcId"])]
            if mode == "keyGen":
                out += ["kind keygen", "d %s" % p521(case["d"]),
                        "q %s" % (p521(case["qx"]) + p521(case["qy"]))]
            elif mode == "keyVer":
                out += ["kind keyver",
                        "q %s" % (p521(case["qx"]) + p521(case["qy"])),
                        "expect %s" %
                        ("ok" if case["testPassed"] else "refused"),
                        "# %s" % case["reason"]]
            elif deterministic:
                out += ["kind sign", "hash %s" % hash_name,
                        "d %s" % p521(group["d"]),
                        "msg %s" % (hexs(case["message"]) or "-"),
                        "sig %s" % (p521(case["r"]) + p521(case["s"]))]
            else:
                # sigVer has a key and an answer a case; sigGen one key a
                # group, and every signature in it is valid.
                key = case if mode == "sigVer" else group
                out += ["kind verify", "hash %s" % hash_name,
                        "q %s" % (p521(key["qx"]) + p521(key["qy"])),
                        "msg %s" % (hexs(case["message"]) or "-"),
                        "sig %s" % (p521(case["r"]) + p521(case["s"])),
                        "expect %s" % ("ok" if case.get("testPassed", True)
                                       else "refused")]
                if "reason" in case:
                    out.append("# %s" % case["reason"])
            kept += 1
    return "%s: %d P-521 cases; %d with a hash or conformance not offered." % (
        name, kept, left_out), out


def ecdh_p521_cases(data):
    """The P-521 cases of the KAS-ECC static unified groups."""
    out = []
    kept = 0
    for group in data["testGroups"]:
        if group.get("curve") != "P-521":
            continue
        if group["hashAlg"] != "SHA2-512":
            raise SystemExit("a P-521 group with another hash of Z")
        for case in group["tests"]:
            why = case["testCaseDisposition"]
            # A changed Z or tag is a changed hashZIut in these cases: a
            # NoKdfNoKc answer is the hash of Z.
            if case["testPassed"]:
                expect = "ok"
            elif "static public key" in why:
                expect = "refused"
            elif "changed" in why:
                expect = "differ"
            else:
                raise SystemExit("a disposition this does not know: " + why)
            out += ["", "case kas-%d" % int(case["tcId"]), "kind agree",
                    "d %s" % p521(case["staticPrivateIut"]),
                    "q %s" % (p521(case["staticPublicIutX"]) +
                              p521(case["staticPublicIutY"])),
                    "peer_d %s" % p521(case["staticPrivateServer"]),
                    "peer %s" % (p521(case["staticPublicServerX"]) +
                                 p521(case["staticPublicServerY"])),
                    "hash_z %s" % hexs(case["hashZIut"]),
                    "expect %s" % expect,
                    "# %s" % why]
            kept += 1
    return ["%d cases." % kept], out


def rsa_keygen_cases(datas):
    out = []
    derived = 0
    accepted = 0
    refused = 0
    for data in datas:
        revision = data["revision"].replace("FIPS", "").replace("-", "")
        for group in data["testGroups"]:
            bits = group["modulo"]
            for case in group["tests"]:
                name = "%s-%d" % (revision, case["tcId"])
                e = int(case["e"], 16)
                pair = [int(case[key] or "0", 16) for key in ("p", "q")]
                if group["testType"] == "KAT":
                    passed = case["testPassed"]
                    out += ["", "case accept-%s" % name, "bits %d" % bits,
                            "e %s" % minimal(e)]
                    for key, value in zip(("p", "q"), pair):
                        out.append("%s %s" % (key, minimal(value)))
                    out.append("expect %s" % ("ok" if passed else "refused"))
                    accepted += passed
                    refused += not passed
                    continue
                p, q = pair
                d = pow(e, -1, math.lcm(p - 1, q - 1))
                out += ["", "case derive-%s" % name, "bits %d" % bits,
                        "e %s" % minimal(e), "p %s" % minimal(p),
                        "q %s" % minimal(q), "n %s" % minimal(int(case["n"], 16)),
                        "d %s" % minimal(d)]
                for key, ours in (("dmp1", "dp"), ("dmq1", "dq"),
                                  ("iqmp", "qinv")):
                    out.append("%s %s" % (ours, minimal(int(case[key], 16))))
                derived += 1
    return ["%d keys derived; %d pairs accepted and %d refused." %
            (derived, accepted, refused)], out


def minimal(value):
    """Big-endian hex without leading zero bytes, or - for no number."""
    text = "%x" % value
    return "-" if value == 0 else "0" * (len(text) % 2) + text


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
        wanted = "ML-KEM-" + kind[len("mlkem"):].split("_")[0]
        body = []
        kept = 0
        other = 0
        for data in datas:
            k, o, b = mlkem_cases(data, wanted)
            kept += k
            other += o
            body += b
        rest = [name for name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
                if name != wanted]
        notes = ["%d cases; %d for %s left out."
                 % (kept, other, " and ".join(rest))]
    elif kind.startswith("slhdsa"):
        body = []
        notes = []
        for data in datas:
            note, b = slhdsa_cases(data, kind.endswith("all"))
            notes.append(note)
            body += b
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
    elif kind == "hmac_acvp":
        body = []
        notes = []
        for data in datas:
            note, b = hmac_cases(data)
            notes.append(note)
            body += b
    elif kind == "ecdsa_p521_acvp":
        body = []
        notes = []
        for data in datas:
            note, b = ecdsa_p521_cases(data)
            notes.append(note)
            body += b
    elif kind == "ecdh_p521_acvp":
        if len(datas) != 1:
            raise SystemExit("one file for KAS-ECC")
        notes, body = ecdh_p521_cases(datas[0])
    elif kind == "rsa_keygen_acvp":
        notes, body = rsa_keygen_cases(datas)
    else:
        if len(datas) != 1:
            raise SystemExit("one file for a hash set")
        notes, body = hash_set(kind, datas[0])
    lines = header("slhdsa" if kind == "slhdsa_all" else kind, sources,
                   commit, notes) + body
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
