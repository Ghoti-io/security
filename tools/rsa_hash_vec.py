#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Security.
#
# Ghoti.io Security is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# Ghoti.io Security is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
# or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""Write tests/data/vectors/rsa_hashes.vec: RSA over SHA-224, SHA-3 and SHAKE.

    rsa_hash_vec.py <RSA-SigVer-FIPS186-5/internalProjection.json> <commit>

Three sources. The `openssl` on PATH makes a 2048-bit key, signs "sample" with
PKCS#1 v1.5 and with PSS under an empty salt, which are both deterministic,
and encrypts it with OAEP, under SHA-224 and each SHA-3. It does not do PSS
with SHAKE, so this script encodes those signatures itself, from RFC 8017
section 9.1.1 and RFC 8702 section 3.2.1, with Python's hashlib and integer
arithmetic: a signer apart from the library, whose bytes the library's must
equal. They are over a 2048-bit and a 2049-bit key, the second having one byte
more than its encoded message, with no salt and with the salt as long as the
digest. NIST's verification cases, and the SHA3-256 ones with a salt, are NIST's
ACVP RSA signature verification set: the groups whose hash and mask function
are the same, which for a SHAKE is the only pairing this library takes (RFC
8702). A new run makes a new key, so it writes different signatures.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile

HASHES = [("sha224", "sha224"), ("sha3_224", "sha3-224"),
    ("sha3_256", "sha3-256"), ("sha3_384", "sha3-384"),
    ("sha3_512", "sha3-512")]
# ACVP's hash and mask function, and this library's id.
# The XOF, its output as a digest, in bytes (RFC 8702).
SHAKES = [("shake128", hashlib.shake_128, 32),
    ("shake256", hashlib.shake_256, 64)]
ACVP = {("SHA3-256", "mgf1"): "sha3_256",
    ("SHAKE-128", "shake-128"): "shake128",
    ("SHAKE-256", "shake-256"): "shake256"}


def openssl(*args, data=None):
    return subprocess.run(["openssl"] + list(args), input=data, check=True,
                          capture_output=True).stdout


def number(text, label):
    """One big number of `openssl pkey -text`."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith(label + ":"):
            continue
        rest = line.split(":", 1)[1].strip()
        if rest:
            value = "%x" % int(rest.split()[0])
        else:
            value = ""
            for follow in lines[index + 1:]:
                if not follow.startswith(" "):
                    break
                value += follow.strip().replace(":", "")
        return "0" * (len(value) % 2) + value
    raise SystemExit("openssl printed no " + label)


def make_key(scratch, bits):
    """A new key: its file, and its numbers as vector file lines."""
    key = os.path.join(scratch, "key%d.pem" % bits)
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt",
            "rsa_keygen_bits:%d" % bits, "-out", key)
    text = openssl("pkey", "-in", key, "-noout", "-text").decode()
    values = [number(text, label)
              for label in ("modulus", "publicExponent", "privateExponent")]
    return key, values, ["%s %s" % pair for pair in zip("ned", values)]


def pss_shake(xof, size, message, salt, n, d):
    """RSASSA-PSS with a SHAKE as the hash and as the mask."""
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    inner = bytes(8) + xof(message).digest(size) + salt
    h = xof(inner).digest(size)
    db = bytes(em_len - len(salt) - size - 2) + b"\x01" + salt
    masked = bytearray(a ^ b for a, b in zip(db, xof(h).digest(len(db))))
    masked[0] &= 0xff >> (8 * em_len - em_bits)
    encoded = int.from_bytes(bytes(masked) + h + b"\xbc", "big")
    return pow(encoded, d, n).to_bytes((n.bit_length() + 7) // 8, "big")


def main(argv):
    if len(argv) != 3:
        sys.stderr.write(__doc__)
        return 2
    with open(argv[1], "rb") as handle:
        raw = handle.read()
    version = openssl("version").decode().split()[1]
    lines = [
        "# RSA over SHA-224, SHA-3 and SHAKE, written by tools/rsa_hash_vec.py.",
        "# The openssl- cases are OpenSSL %s's, over \"sample\". The script-"
        % version,
        "# cases are PSS with SHAKE as tools/rsa_hash_vec.py encodes it. The",
        "# acvp- cases are NIST ACVP-Server (github.com/usnistgov/ACVP-Server) at commit",
        "# %s:" % argv[2],
        "#   RSA-SigVer-FIPS186-5/internalProjection.json",
        "#   sha256 %s" % hashlib.sha256(raw).hexdigest(),
        "primitive rsa_hashes",
    ]
    message = b"sample"
    with tempfile.TemporaryDirectory() as scratch:
        key, values, numbers = make_key(scratch, 2048)
        for name, flag in HASHES:
            made = {
                "pkcs1": openssl("dgst", "-" + flag, "-sign", key,
                                 data=message),
                "pss": openssl("dgst", "-" + flag, "-sign", key, "-sigopt",
                               "rsa_padding_mode:pss", "-sigopt",
                               "rsa_pss_saltlen:0", data=message),
                "oaep": openssl("pkeyutl", "-encrypt", "-inkey", key,
                                "-pkeyopt", "rsa_padding_mode:oaep",
                                "-pkeyopt", "rsa_oaep_md:" + flag,
                                "-pkeyopt", "rsa_mgf1_md:" + flag,
                                data=message),
            }
            for scheme, out in made.items():
                lines += ["", "case openssl-%s-%s" % (scheme, name),
                          "kind " + scheme, "hash " + name] + numbers
                lines += ["msg " + message.hex(), "out " + out.hex()]
                if scheme == "pss":
                    lines.append("salt 0")
        for bits in (2048, 2049):
            if bits != 2048:
                key, values, numbers = make_key(scratch, bits)
            n, d = int(values[0], 16), int(values[2], 16)
            for name, xof, size in SHAKES:
                for salt in (b"", bytes(range(1, size + 1))):
                    signature = pss_shake(xof, size, message, salt, n, d)
                    lines += ["", "case script-pss-%s-%d-salt%d"
                              % (name, bits, len(salt)),
                              "kind pss-shake", "hash " + name] + numbers
                    lines += ["msg " + message.hex(),
                              "out " + signature.hex(),
                              "salt %d" % len(salt),
                              "saltbytes " + (salt.hex() or "-")]
    for group in json.loads(raw)["testGroups"]:
        name = ACVP.get((group["hashAlg"], group["maskFunction"]))
        if group["sigType"] != "pss" or name is None:
            continue
        for case in group["tests"]:
            lines += ["", "case acvp-%d" % case["tcId"], "kind verify",
                      "hash " + name, "n " + group["n"].lower(),
                      "e " + group["e"].lower(),
                      "msg " + case["message"].lower(),
                      "out " + case["signature"].lower(),
                      "salt %d" % group["saltLen"],
                      "expect %s" % ("ok" if case["testPassed"]
                                     else "refused")]
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
