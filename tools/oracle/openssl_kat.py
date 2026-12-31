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
"""Ask the pinned image whether it is the reference, then whether we match it.

SHA-256 of the three bytes 61 62 63 is the NIST known answer
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.
Wycheproof's aes_gcm_test.json, chacha20_poly1305_test.json,
x25519_test.json, ed25519_test.json, ecdh_secp256r1_ecpoint_test.json, and
ecdsa_secp256r1_sha256_p1363_test.json, and
ecdsa_secp384r1_sha384_p1363_test.json at the pinned commit have the
digests in containers/CORPUS.
Those checks judge the oracle. The messages after
them are hashed by this library and by `openssl dgst -sha256` in the
image, and the digests must be the same. GSEC_SHA256_BIN is that library,
built by `make check-oracle`.
"""

import collections
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare
import oracle_env

HERE = os.path.dirname(os.path.abspath(__file__))
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
WYCHEPROOF_FILE = "/opt/wycheproof/testvectors_v1/aes_gcm_test.json"
# make check-oracle-aes sets this, and the AES binaries to examples forced
# onto one AES implementation: only the AES block, CTR, GCM and CBC sections
# run, once per implementation, and each must still be reached.
AES_ONLY = os.environ.get("GSEC_ORACLE_AES_ONLY") == "1"
AES_SECTIONS = ("aes_encrypt", "aes_decrypt", "aes_ctr", "aes_gcm", "aes_cbc")
WYCHEPROOF_CHACHA = "/opt/wycheproof/testvectors_v1/chacha20_poly1305_test.json"
WYCHEPROOF_X25519 = "/opt/wycheproof/testvectors_v1/x25519_test.json"
WYCHEPROOF_ED25519 = "/opt/wycheproof/testvectors_v1/ed25519_test.json"
WYCHEPROOF_ECDH_P256 = "/opt/wycheproof/testvectors_v1/ecdh_secp256r1_ecpoint_test.json"
WYCHEPROOF_ECDSA_P256 = "/opt/wycheproof/testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json"
WYCHEPROOF_ECDSA_P384 = "/opt/wycheproof/testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json"
WYCHEPROOF_ECDH_P384 = "/opt/wycheproof/testvectors_v1/ecdh_secp384r1_ecpoint_test.json"
WYCHEPROOF_ECDSA_P521 = "/opt/wycheproof/testvectors_v1/ecdsa_secp521r1_sha512_p1363_test.json"
WYCHEPROOF_ECDH_P521 = "/opt/wycheproof/testvectors_v1/ecdh_secp521r1_ecpoint_test.json"
# Files of cases this library computes, and how many of each to expect.
HMAC_FILES = (
    ("hmac_sha1_test.json", "sha1", 170),
    ("hmac_sha256_test.json", "sha256", 174),
    ("hmac_sha384_test.json", "sha384", 174),
    ("hmac_sha512_test.json", "sha512", 174),
    ("hmac_sha224_test.json", "sha224", 172),
    ("hmac_sha3_224_test.json", "sha3_224", 172),
    ("hmac_sha3_256_test.json", "sha3_256", 174),
    ("hmac_sha3_384_test.json", "sha3_384", 174),
    ("hmac_sha3_512_test.json", "sha3_512", 174),
)
HKDF_FILES = (
    ("hkdf_sha1_test.json", "sha1", 87),
    ("hkdf_sha256_test.json", "sha256", 86),
    ("hkdf_sha384_test.json", "sha384", 83),
    ("hkdf_sha512_test.json", "sha512", 83),
)
PBKDF2_FILES = (
    ("pbkdf2_hmacsha1_test.json", "sha1", 64),
    ("pbkdf2_hmacsha256_test.json", "sha256", 60),
    ("pbkdf2_hmacsha384_test.json", "sha384", 58),
    ("pbkdf2_hmacsha512_test.json", "sha512", 58),
    ("pbkdf2_hmacsha224_test.json", "sha224", 58),
)
RSAES_FILES = (
    ("rsa_pkcs1_2048_test.json", 67),
    ("rsa_pkcs1_3072_test.json", 67),
    ("rsa_pkcs1_4096_test.json", 67),
)
# The pairing the curve's own function does not hash with.
ECDSA_DIGEST_FILES = (
    ("ecdsa_secp256r1_sha512_p1363_test.json", "GSEC_ECDSA_P256_BIN", 64, 332),
    ("ecdsa_secp384r1_sha512_p1363_test.json", "GSEC_ECDSA_P384_BIN", 96, 318),
)

OAEP_FILES = (
    "rsa_oaep_2048_sha1_mgf1sha1_test.json",
    "rsa_oaep_2048_sha224_mgf1sha224_test.json",
    "rsa_oaep_2048_sha256_mgf1sha1_test.json",
    "rsa_oaep_2048_sha256_mgf1sha256_test.json",
    "rsa_oaep_2048_sha384_mgf1sha1_test.json",
    "rsa_oaep_2048_sha384_mgf1sha384_test.json",
    "rsa_oaep_2048_sha512_mgf1sha1_test.json",
    "rsa_oaep_2048_sha512_mgf1sha512_test.json",
    "rsa_oaep_3072_sha256_mgf1sha1_test.json",
    "rsa_oaep_3072_sha256_mgf1sha256_test.json",
    "rsa_oaep_3072_sha512_mgf1sha1_test.json",
    "rsa_oaep_3072_sha512_mgf1sha512_test.json",
    "rsa_oaep_4096_sha256_mgf1sha1_test.json",
    "rsa_oaep_4096_sha256_mgf1sha256_test.json",
    "rsa_oaep_4096_sha512_mgf1sha1_test.json",
    "rsa_oaep_4096_sha512_mgf1sha512_test.json",
)
HASH_NAME = {
    "SHA-1": "sha1",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
}

# Every implemented primitive with an outside judge. check_foundation
# requires this set to match primitives.txt. Each name is passed to saw()
# when that comparison actually runs, and finish() fails if one did not.
COVERED = (
    "sha224", "sha256", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
    "shake128", "shake256", "sha384", "sha512", "sha512_256", "sha1", "md5",
    "hmac", "hkdf", "pbkdf2", "x963kdf", "aes_kw", "aes_kwp", "ed448", "x448", "ecdsa_brainpoolp256r1", "ecdh_brainpoolp256r1", "ecdsa_brainpoolp384r1", "ecdh_brainpoolp384r1", "ecdsa_brainpoolp512r1", "ecdh_brainpoolp512r1",
    "aes_encrypt", "aes_decrypt", "aes_ctr", "aes_cbc", "aes_gcm",
    "chacha20_poly1305", "des", "rc2", "rc4",
    "x25519", "ed25519", "ecdh_p256", "ecdh_p384", "ecdh_p521",
    "ecdsa_p256", "ecdsa_p384", "ecdsa_p521",
    "rsa_pss", "rsa_pkcs1_v15_verify", "rsa_private", "rsa_public_key",
    "rsa_pkcs1_v15", "rsa_oaep", "rsa_keygen",
    "scrypt", "bcrypt", "argon2",
    "mlkem512", "mlkem768", "mlkem1024",
    "mldsa44", "mldsa65", "mldsa87",
    "slhdsa",
)
SEEN = set()


def saw(*idents):
    SEEN.update(idents)


# AES key wrap. The pinned image's OpenSSL command line does not stream the
# wrap modes, so the judge is Wycheproof: its two files run both ways through
# the library. A "valid" case unwraps to its message and the message wraps to
# its ciphertext; every other case is refused. "acceptable" in these files is
# the 8-byte key of RFC 3394, which KW does not define (SP 800-38F wants two
# blocks), so it is refused too.
KW_FILES = (
    ("aes_wrap_test.json", "kw", 36, 129),
    ("aes_kwp_test.json", "kwp", 77, 177),
)


def diff_aes_kw():
    saw("aes_kw", "aes_kwp")
    binary = os.environ.get("GSEC_AES_KW_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_AES_KW_BIN is not set\n")
        return 1
    for name, mode, least_valid, least_refused in KW_FILES:
        if check_wycheproof_file("/opt/wycheproof/testvectors_v1/" + name,
                "testvectors_v1/" + name):
            return 1
        data = load_wycheproof(name)
        if data is None:
            return 1
        valid = 0
        refused = 0
        for group in data["testGroups"]:
            for case in group["tests"]:
                proc = subprocess.run([binary, mode + "-unwrap", case["key"],
                    case["ct"] or "-"], capture_output=True, text=True)
                if case["result"] != "valid":
                    if proc.returncode != 1 or proc.stdout.strip():
                        sys.stderr.write("%s tc %s was accepted\n" % (
                            name, case["tcId"]))
                        return 1
                    refused += 1
                    continue
                back = subprocess.run([binary, mode + "-wrap", case["key"],
                    case["msg"] or "-"], capture_output=True, text=True)
                if proc.returncode != 0 or back.returncode != 0 \
                        or proc.stdout.strip() != case["msg"] \
                        or back.stdout.strip() != case["ct"]:
                    sys.stderr.write("%s tc %s differs\n" % (
                        name, case["tcId"]))
                    return 1
                valid += 1
        if valid < least_valid or refused < least_refused:
            sys.stderr.write("%s ran %s valid and %s refused\n" % (
                name, valid, refused))
            return 1
        print("%s %s valid, %s refused" % (name, valid, refused))
    return diff_x963kdf()


def diff_x963kdf():
    saw("x963kdf")
    binary = os.environ.get("GSEC_X963KDF_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_X963KDF_BIN is not set\n")
        return 1
    z = "1c7d7b5f0597b03d06a018466ed1a93e30ed4b04dc64ccdd"
    info = "75eef81aa3041e33b80971203d2c0c52"
    for alg, digest in (("sha1", "SHA1"), ("sha224", "SHA224"),
            ("sha256", "SHA256"), ("sha384", "SHA384"), ("sha512", "SHA512")):
        for info_hex, n in (("", 16), (info, 200)):
            command = ["openssl", "kdf", "-keylen", str(n), "-kdfopt",
                "digest:" + digest, "-kdfopt", "hexkey:" + z]
            if info_hex:
                command.extend(["-kdfopt", "hexinfo:" + info_hex])
            command.append("X963KDF")
            ref = subprocess.run(oracle_env.command("openssl", command),
                capture_output=True, text=True)
            want = colon_hex(ref.stdout)
            got = subprocess.run([binary, alg, z, info_hex or "-", str(n)],
                capture_output=True, text=True)
            if ref.returncode != 0 or got.returncode != 0 \
                    or len(want) != 2 * n \
                    or not compare.hex_equal(got.stdout.strip(), want):
                sys.stderr.write("x963kdf %s is %s, openssl says %s\n" % (
                    alg, got.stdout.strip(), want))
                return 1
            print("x963kdf %s %s" % (alg, want))
    return diff_brainpool()


def finish():
    missing = [name for name in COVERED if name not in SEEN]
    extra = sorted(name for name in SEEN if name not in COVERED)
    if missing or extra:
        sys.stderr.write(
            "oracle coverage missing %s extra %s\n" % (missing, extra))
        return 1
    return 0


def load_cases(path):
    """Read a known-answer file. A version field is hexadecimal."""
    cases = []
    current = None
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            key, value = line.split(None, 1)
            if key == "primitive":
                continue
            if key == "case":
                if current:
                    cases.append(current)
                current = {"name": value}
                continue
            if current is None:
                raise SystemExit("%s has %s before a case" % (path, key))
            current[key] = value
    if current:
        cases.append(current)
    if not cases:
        raise SystemExit("%s has no cases" % path)
    return cases


def corpus_digest(filename):
    path = os.path.join(HERE, "containers", "CORPUS")
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            digest, name = line.split()
            if name == filename:
                return digest
    raise SystemExit("CORPUS has no digest for %s" % filename)


def check_wycheproof_file(path, filename):
    wy = subprocess.run(
        oracle_env.command("wycheproof", ["sha256sum", path]),
        capture_output=True)
    if wy.returncode != 0:
        sys.stderr.write(wy.stderr.decode("utf-8", "replace"))
        return 1
    fields = wy.stdout.decode("utf-8", "replace").split()
    if not fields:
        sys.stderr.write("sha256sum produced no digest\n")
        return 1
    got = fields[0]
    want = corpus_digest(filename)
    if not compare.hex_equal(got, want):
        sys.stderr.write(
            "wycheproof %s is %s, CORPUS says %s\n" % (filename, got, want))
        return 1
    print("wycheproof %s %s" % (filename, got))
    return 0


def last_field(text):
    parts = text.strip().split()
    if not parts:
        raise SystemExit("oracle produced no digest")
    return parts[-1]


def main():
    compare.self_test()
    sha = subprocess.run(
        oracle_env.command("openssl", ["openssl", "dgst", "-sha256"]),
        input=b"abc", capture_output=True)
    if sha.returncode != 0:
        sys.stderr.write(sha.stderr.decode("utf-8", "replace"))
        return 1
    got = last_field(sha.stdout.decode("utf-8", "replace"))
    if not compare.hex_equal(got, SHA256_ABC):
        sys.stderr.write(
            "openssl SHA-256(\"abc\") is %s, NIST says %s\n" % (got, SHA256_ABC))
        return 1
    print("sha256(abc) %s" % got)

    wy = subprocess.run(
        oracle_env.command("wycheproof", ["sha256sum", WYCHEPROOF_FILE]),
        capture_output=True)
    if wy.returncode != 0:
        sys.stderr.write(wy.stderr.decode("utf-8", "replace"))
        return 1
    # sha256sum prints "<digest>  <path>". openssl dgst prints the digest
    # last. Taking the last field here would compare the path.
    fields = wy.stdout.decode("utf-8", "replace").split()
    if not fields:
        sys.stderr.write("sha256sum produced no digest\n")
        return 1
    got = fields[0]
    want = corpus_digest("testvectors_v1/aes_gcm_test.json")
    if not compare.hex_equal(got, want):
        sys.stderr.write(
            "wycheproof aes_gcm_test.json is %s, CORPUS says %s\n" % (got, want))
        return 1
    print("wycheproof aes_gcm_test.json %s" % got)
    if AES_ONLY:
        return diff_aes()

    wy = subprocess.run(
        oracle_env.command("wycheproof", ["sha256sum", WYCHEPROOF_CHACHA]),
        capture_output=True)
    if wy.returncode != 0:
        sys.stderr.write(wy.stderr.decode("utf-8", "replace"))
        return 1
    fields = wy.stdout.decode("utf-8", "replace").split()
    if not fields:
        sys.stderr.write("sha256sum produced no digest\n")
        return 1
    got = fields[0]
    want = corpus_digest("testvectors_v1/chacha20_poly1305_test.json")
    if not compare.hex_equal(got, want):
        sys.stderr.write(
            "wycheproof chacha20_poly1305_test.json is %s, CORPUS says %s\n"
            % (got, want))
        return 1
    print("wycheproof chacha20_poly1305_test.json %s" % got)

    wy = subprocess.run(
        oracle_env.command("wycheproof", ["sha256sum", WYCHEPROOF_X25519]),
        capture_output=True)
    if wy.returncode != 0:
        sys.stderr.write(wy.stderr.decode("utf-8", "replace"))
        return 1
    fields = wy.stdout.decode("utf-8", "replace").split()
    if not fields:
        sys.stderr.write("sha256sum produced no digest\n")
        return 1
    got = fields[0]
    want = corpus_digest("testvectors_v1/x25519_test.json")
    if not compare.hex_equal(got, want):
        sys.stderr.write(
            "wycheproof x25519_test.json is %s, CORPUS says %s\n" % (got, want))
        return 1
    print("wycheproof x25519_test.json %s" % got)

    wy = subprocess.run(
        oracle_env.command("wycheproof", ["sha256sum", WYCHEPROOF_ED25519]),
        capture_output=True)
    if wy.returncode != 0:
        sys.stderr.write(wy.stderr.decode("utf-8", "replace"))
        return 1
    fields = wy.stdout.decode("utf-8", "replace").split()
    if not fields:
        sys.stderr.write("sha256sum produced no digest\n")
        return 1
    got = fields[0]
    want = corpus_digest("testvectors_v1/ed25519_test.json")
    if not compare.hex_equal(got, want):
        sys.stderr.write(
            "wycheproof ed25519_test.json is %s, CORPUS says %s\n" % (got, want))
        return 1
    print("wycheproof ed25519_test.json %s" % got)

    wy = subprocess.run(
        oracle_env.command("wycheproof", ["sha256sum", WYCHEPROOF_ECDH_P256]),
        capture_output=True)
    if wy.returncode != 0:
        sys.stderr.write(wy.stderr.decode("utf-8", "replace"))
        return 1
    fields = wy.stdout.decode("utf-8", "replace").split()
    if not fields:
        sys.stderr.write("sha256sum produced no digest\n")
        return 1
    got = fields[0]
    want = corpus_digest("testvectors_v1/ecdh_secp256r1_ecpoint_test.json")
    if not compare.hex_equal(got, want):
        sys.stderr.write(
            "wycheproof ecdh_secp256r1_ecpoint_test.json is %s, CORPUS says %s\n"
            % (got, want))
        return 1
    print("wycheproof ecdh_secp256r1_ecpoint_test.json %s" % got)

    wy = subprocess.run(
        oracle_env.command("wycheproof", ["sha256sum", WYCHEPROOF_ECDSA_P384]),
        capture_output=True)
    if wy.returncode != 0:
        sys.stderr.write(wy.stderr.decode("utf-8", "replace"))
        return 1
    fields = wy.stdout.decode("utf-8", "replace").split()
    if not fields:
        sys.stderr.write("sha256sum produced no digest\n")
        return 1
    got = fields[0]
    want = corpus_digest("testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json")
    if not compare.hex_equal(got, want):
        sys.stderr.write(
            "wycheproof ecdsa_secp384r1_sha384_p1363_test.json is %s, CORPUS says %s\n"
            % (got, want))
        return 1
    print("wycheproof ecdsa_secp384r1_sha384_p1363_test.json %s" % got)
    pinned = [("ecdh_secp384r1_ecpoint_test.json", WYCHEPROOF_ECDH_P384),
        ("ecdh_secp521r1_ecpoint_test.json", WYCHEPROOF_ECDH_P521),
        ("ecdsa_secp521r1_sha512_p1363_test.json", WYCHEPROOF_ECDSA_P521)]
    pinned += [(name, "/opt/wycheproof/testvectors_v1/" + name) for name in OAEP_FILES]
    for table in (HMAC_FILES, HKDF_FILES, PBKDF2_FILES, RSAES_FILES,
            ECDSA_DIGEST_FILES):
        pinned += [(row[0], "/opt/wycheproof/testvectors_v1/" + row[0])
                   for row in table]
    for filename, path in pinned:
        if check_wycheproof_file(path, "testvectors_v1/" + filename) != 0:
            return 1
    return diff_library()


def openssl_digest(data):
    proc = subprocess.run(
        oracle_env.command("openssl", ["openssl", "dgst", "-sha256"]),
        input=data, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    return last_field(proc.stdout.decode("utf-8", "replace"))


def library_digest(binary, data, chunk):
    command = [binary] if chunk is None else [binary, "--chunk", str(chunk)]
    proc = subprocess.run(command, input=data, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.stderr.write("sha256 helper exited %s\n" % proc.returncode)
        raise SystemExit(1)
    got = proc.stdout.decode("utf-8", "replace").strip()
    if len(got) != 64:
        sys.stderr.write("sha256 helper wrote %r\n" % got)
        raise SystemExit(1)
    return got


def diff_library():
    saw("sha256")
    binary = os.environ.get("GSEC_SHA256_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_SHA256_BIN is not set\n")
        return 1
    messages = [
        ("empty", b""),
        ("abc", b"abc"),
        ("two-block",
         b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        ("pad-55", b"a" * 55),
        ("pad-56", b"a" * 56),
        ("pad-63", b"a" * 63),
        ("pad-64", b"a" * 64),
        ("pad-65", b"a" * 65),
        ("thousand", b"a" * 1000),
        ("bytes", bytes(range(256))),
    ]
    for name, data in messages:
        want = openssl_digest(data)
        for chunk in (None, 1, 64):
            got = library_digest(binary, data, chunk)
            if not compare.hex_equal(got, want):
                how = "oneshot" if chunk is None else "chunk %s" % chunk
                sys.stderr.write(
                    "%s %s is %s, openssl says %s\n" % (name, how, got, want))
                return 1
        print("sha256 %s %s" % (name, want))
    return diff_wide()


def openssl_wide(flag, data):
    proc = subprocess.run(
        oracle_env.command("openssl", ["openssl", "dgst"] + flag.split()),
        input=data, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    return last_field(proc.stdout.decode("utf-8", "replace"))


def library_wide(binary, alg, data, chunk, hexlen):
    command = [binary, alg] if chunk is None else [binary, alg, "--chunk", str(chunk)]
    proc = subprocess.run(command, input=data, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.stderr.write("%s helper exited %s\n" % (alg, proc.returncode))
        raise SystemExit(1)
    got = proc.stdout.decode("utf-8", "replace").strip()
    if len(got) != hexlen:
        sys.stderr.write("%s helper wrote %r\n" % (alg, got))
        raise SystemExit(1)
    return got


def diff_wide():
    saw("sha224", "sha384", "sha512", "sha512_256", "sha3_224", "sha3_256",
        "sha3_384", "sha3_512", "shake128", "shake256")
    binary = os.environ.get("GSEC_HASH_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_HASH_BIN is not set\n")
        return 1
    messages = [
        ("empty", b""),
        ("abc", b"abc"),
        ("two-block",
         b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        ("two-wide-blocks",
         b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
         b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
        ("pad-55", b"a" * 55),
        ("rate-71", b"a" * 71),
        ("rate-72", b"a" * 72),
        ("rate-103", b"a" * 103),
        ("rate-104", b"a" * 104),
        ("rate-135", b"a" * 135),
        ("rate-136", b"a" * 136),
        ("rate-143", b"a" * 143),
        ("rate-144", b"a" * 144),
        ("rate-167", b"a" * 167),
        ("rate-168", b"a" * 168),

        ("pad-56", b"a" * 56),
        ("pad-63", b"a" * 63),
        ("pad-64", b"a" * 64),
        ("pad-65", b"a" * 65),
        ("pad-111", b"a" * 111),
        ("pad-112", b"a" * 112),
        ("pad-127", b"a" * 127),
        ("pad-128", b"a" * 128),
        ("pad-129", b"a" * 129),
        ("thousand", b"a" * 1000),
        ("bytes", bytes(range(256))),
    ]
    algs = (("sha512", "-sha512", 128), ("sha384", "-sha384", 96),
            ("sha224", "-sha224", 56),
            ("sha3_224", "-sha3-224", 56), ("sha3_256", "-sha3-256", 64),
            ("sha3_384", "-sha3-384", 96), ("sha3_512", "-sha3-512", 128),
            ("shake128", "-shake128 -xoflen 32", 64), ("shake256", "-shake256 -xoflen 64", 128),
            ("sha512_256", "-sha512-256", 64))
    for alg, flag, hexlen in algs:
        for name, data in messages:
            want = openssl_wide(flag, data)
            for chunk in (None, 1, 128):
                got = library_wide(binary, alg, data, chunk, hexlen)
                if not compare.hex_equal(got, want):
                    how = "oneshot" if chunk is None else "chunk %s" % chunk
                    sys.stderr.write(
                        "%s %s %s is %s, openssl says %s\n"
                        % (alg, name, how, got, want))
                    return 1
            print("%s %s %s" % (alg, name, want))
    return diff_sha1()


def diff_sha1():
    saw("sha1")
    binary = os.environ.get("GSEC_HASH_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_HASH_BIN is not set\n")
        return 1
    messages = [
        ("empty", b""),
        ("abc", b"abc"),
        ("two-block",
         b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        ("pad-55", b"a" * 55),
        ("pad-56", b"a" * 56),
        ("pad-63", b"a" * 63),
        ("pad-64", b"a" * 64),
        ("pad-65", b"a" * 65),
        ("thousand", b"a" * 1000),
        ("bytes", bytes(range(256))),
    ]
    for name, data in messages:
        want = openssl_wide("-sha1", data)
        for chunk in (None, 1, 64):
            got = library_wide(binary, "sha1", data, chunk, 40)
            if not compare.hex_equal(got, want):
                how = "oneshot" if chunk is None else "chunk %s" % chunk
                sys.stderr.write(
                    "sha1 %s %s is %s, openssl says %s\n" % (name, how, got, want))
                return 1
        print("sha1 %s %s" % (name, want))
    return diff_md5()


def diff_md5():
    saw("md5")
    binary = os.environ.get("GSEC_HASH_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_HASH_BIN is not set\n")
        return 1
    messages = [
        ("empty", b""),
        ("abc", b"abc"),
        ("message-digest", b"message digest"),
        ("eighty",
         b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
        ("pad-55", b"a" * 55),
        ("pad-56", b"a" * 56),
        ("pad-63", b"a" * 63),
        ("pad-64", b"a" * 64),
        ("pad-65", b"a" * 65),
        ("thousand", b"a" * 1000),
        ("bytes", bytes(range(256))),
    ]
    for name, data in messages:
        want = openssl_wide("-md5", data)
        for chunk in (None, 1, 64):
            got = library_wide(binary, "md5", data, chunk, 32)
            if not compare.hex_equal(got, want):
                how = "oneshot" if chunk is None else "chunk %s" % chunk
                sys.stderr.write(
                    "md5 %s %s is %s, openssl says %s\n" % (name, how, got, want))
                return 1
        print("md5 %s %s" % (name, want))
    return diff_hmac()


def openssl_hmac(flag, key_hex, data):
    proc = subprocess.run(
        oracle_env.command("openssl", [
            "openssl", "dgst", flag, "-mac", "HMAC",
            "-macopt", "hexkey:" + key_hex]),
        input=data, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    return last_field(proc.stdout.decode("utf-8", "replace"))


def library_hmac(binary, alg, key_hex, data, chunk, hexlen):
    command = [binary, alg, key_hex] if chunk is None else [
        binary, alg, key_hex, "--chunk", str(chunk)]
    proc = subprocess.run(command, input=data, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.stderr.write("hmac helper exited %s\n" % proc.returncode)
        raise SystemExit(1)
    got = proc.stdout.decode("utf-8", "replace").strip()
    if len(got) != hexlen:
        sys.stderr.write("hmac helper wrote %r\n" % got)
        raise SystemExit(1)
    return got


def diff_hmac():
    saw("hmac")
    binary = os.environ.get("GSEC_HMAC_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_HMAC_BIN is not set\n")
        return 1
    hi = "0b" * 20
    long_key = "aa" * 131
    cases = [
        ("sha1", "-sha1", 40, hi, b"Hi There"),
        ("sha256", "-sha256", 64, hi, b"Hi There"),
        ("sha384", "-sha384", 96, hi, b"Hi There"),
        ("sha512", "-sha512", 128, hi, b"Hi There"),
        ("sha256", "-sha256", 64, long_key,
         b"Test Using Larger Than Block-Size Key - Hash Key First"),
        ("sha512", "-sha512", 128, long_key,
         b"Test Using Larger Than Block-Size Key - Hash Key First"),
        ("sha256", "-sha256", 64, "6b6579", b""),
        ("sha224", "-sha224", 56, hi, b"Hi There"),
        ("sha224", "-sha224", 56, long_key, b"a key longer than the block"),
        ("sha3_224", "-sha3-224", 56, hi, b"Hi There"),
        ("sha3_224", "-sha3-224", 56, long_key, b"a key longer than the block"),
        ("sha3_256", "-sha3-256", 64, hi, b"Hi There"),
        ("sha3_256", "-sha3-256", 64, long_key, b"a key longer than the block"),
        ("sha3_384", "-sha3-384", 96, hi, b"Hi There"),
        ("sha3_384", "-sha3-384", 96, long_key, b"a key longer than the block"),
        ("sha3_512", "-sha3-512", 128, hi, b"Hi There"),
        ("sha3_512", "-sha3-512", 128, long_key, b"a key longer than the block"),
    ]
    for alg, flag, hexlen, key, data in cases:
        want = openssl_hmac(flag, key, data)
        for chunk in (None, 1):
            got = library_hmac(binary, alg, key, data, chunk, hexlen)
            if not compare.hex_equal(got, want):
                how = "oneshot" if chunk is None else "chunk 1"
                sys.stderr.write(
                    "hmac %s %s is %s, openssl says %s\n" % (alg, how, got, want))
                return 1
        print("hmac %s %s" % (alg, want))
    return diff_hkdf()


def colon_hex(text):
    return "".join(ch for ch in text.lower() if ch in "0123456789abcdef")


def openssl_hkdf(digest, ikm, salt, info, n):
    command = [
        "openssl", "kdf", "-keylen", str(n), "-digest", digest,
        "-kdfopt", "hexkey:" + ikm]
    if salt:
        command.extend(["-kdfopt", "hexsalt:" + salt])
    if info:
        command.extend(["-kdfopt", "hexinfo:" + info])
    command.append("HKDF")
    proc = subprocess.run(
        oracle_env.command("openssl", command), capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    got = colon_hex(proc.stdout.decode("utf-8", "replace"))
    if len(got) != n * 2:
        sys.stderr.write("openssl hkdf wrote %r\n" % got)
        raise SystemExit(1)
    return got


def library_hkdf(binary, alg, ikm, salt, info, n):
    proc = subprocess.run(
        [binary, alg, ikm, salt if salt else "-", info if info else "-", str(n)],
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.stderr.write("hkdf helper exited %s\n" % proc.returncode)
        raise SystemExit(1)
    got = proc.stdout.decode("utf-8", "replace").strip()
    if len(got) != n * 2:
        sys.stderr.write("hkdf helper wrote %r\n" % got)
        raise SystemExit(1)
    return got


def diff_hkdf():
    saw("hkdf")
    binary = os.environ.get("GSEC_HKDF_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_HKDF_BIN is not set\n")
        return 1
    ikm = "0b" * 22
    ikm_sha1 = "0b" * 11
    salt = "000102030405060708090a0b0c"
    info = "f0f1f2f3f4f5f6f7f8f9"
    cases = [
        ("sha256", "SHA256", ikm, salt, info, 42),
        ("sha256", "SHA256", ikm, "", "", 42),
        ("sha1", "SHA1", ikm_sha1, salt, info, 42),
        ("sha384", "SHA384", ikm, salt, info, 42),
        ("sha512", "SHA512", ikm, salt, info, 42),
        ("sha224", "SHA224", ikm, salt, info, 38),
        ("sha3_224", "SHA3-224", ikm, salt, info, 38),
        ("sha3_256", "SHA3-256", ikm, salt, info, 42),
        ("sha3_384", "SHA3-384", ikm, salt, info, 58),
        ("sha3_512", "SHA3-512", ikm, salt, info, 74),
    ]
    for alg, digest, key, salt_hex, info_hex, n in cases:
        want = openssl_hkdf(digest, key, salt_hex, info_hex, n)
        got = library_hkdf(binary, alg, key, salt_hex, info_hex, n)
        if not compare.hex_equal(got, want):
            sys.stderr.write("hkdf %s is %s, openssl says %s\n" % (alg, got, want))
            return 1
        print("hkdf %s %s" % (alg, want))
    return diff_pbkdf2()


def openssl_pbkdf2(digest, password, salt, iterations, n):
    command = [
        "openssl", "kdf", "-keylen", str(n), "-digest", digest,
        "-kdfopt", "hexpass:" + password]
    if salt:
        command.extend(["-kdfopt", "hexsalt:" + salt])
    command.extend(["-kdfopt", "iter:" + str(iterations), "PBKDF2"])
    proc = subprocess.run(
        oracle_env.command("openssl", command), capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    got = colon_hex(proc.stdout.decode("utf-8", "replace"))
    if len(got) != n * 2:
        sys.stderr.write("openssl pbkdf2 wrote %r\n" % got)
        raise SystemExit(1)
    return got


def library_pbkdf2(binary, alg, password, salt, iterations, n):
    proc = subprocess.run(
        [binary, alg, password if password else "-", salt if salt else "-",
         str(iterations), str(n)],
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.stderr.write("pbkdf2 helper exited %s\n" % proc.returncode)
        raise SystemExit(1)
    got = proc.stdout.decode("utf-8", "replace").strip()
    if len(got) != n * 2:
        sys.stderr.write("pbkdf2 helper wrote %r\n" % got)
        raise SystemExit(1)
    return got


def diff_pbkdf2():
    saw("pbkdf2")
    binary = os.environ.get("GSEC_PBKDF2_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_PBKDF2_BIN is not set\n")
        return 1
    password = "70617373776f7264"
    salt = "73616c74"
    cases = [
        ("sha1", "SHA1", password, salt, 1, 20),
        ("sha1", "SHA1", password, salt, 2, 20),
        ("sha1", "SHA1", password, salt, 4096, 20),
        ("sha1", "SHA1", "7061737300776f7264", "7361006c74", 4096, 16),
        ("sha256", "SHA256", password, salt, 2, 32),
        ("sha384", "SHA384", password, salt, 1, 48),
        ("sha512", "SHA512", password, salt, 1, 64),
        ("sha224", "SHA224", password, salt, 3, 37),
        ("sha3_224", "SHA3-224", password, salt, 3, 37),
        ("sha3_256", "SHA3-256", password, salt, 3, 41),
        ("sha3_384", "SHA3-384", password, salt, 3, 57),
        ("sha3_512", "SHA3-512", password, salt, 3, 73),
    ]
    for alg, digest, key, salt_hex, iterations, n in cases:
        want = openssl_pbkdf2(digest, key, salt_hex, iterations, n)
        got = library_pbkdf2(binary, alg, key, salt_hex, iterations, n)
        if not compare.hex_equal(got, want):
            sys.stderr.write(
                "pbkdf2 %s c=%s is %s, openssl says %s\n"
                % (alg, iterations, got, want))
            return 1
        print("pbkdf2 %s %s" % (alg, want))
    return diff_aes()


def openssl_aes_block(bits, key_hex, block, decrypt):
    command = [
        "openssl", "enc", "-aes-%s-ecb" % bits, "-K", key_hex,
        "-nopad", "-nosalt"]
    if decrypt:
        command.append("-d")
    proc = subprocess.run(
        oracle_env.command("openssl", command),
        input=block, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    if len(proc.stdout) != 16:
        sys.stderr.write("openssl aes wrote %s bytes\n" % len(proc.stdout))
        raise SystemExit(1)
    return proc.stdout.hex()


def library_aes_block(binary, direction, bits, key_hex, block_hex):
    proc = subprocess.run(
        [binary, direction, bits, key_hex, block_hex], capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.stderr.write("aes helper exited %s\n" % proc.returncode)
        raise SystemExit(1)
    got = proc.stdout.decode("utf-8", "replace").strip()
    if len(got) != 32:
        sys.stderr.write("aes helper wrote %r\n" % got)
        raise SystemExit(1)
    return got


def diff_aes():
    saw("aes_encrypt", "aes_decrypt")
    binary = os.environ.get("GSEC_AES_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_AES_BIN is not set\n")
        return 1
    cases = [
        ("128", "000102030405060708090a0b0c0d0e0f",
         bytes.fromhex("00112233445566778899aabbccddeeff")),
        ("192", "000102030405060708090a0b0c0d0e0f1011121314151617",
         bytes.fromhex("00112233445566778899aabbccddeeff")),
        ("256",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         bytes.fromhex("00112233445566778899aabbccddeeff")),
        ("128", "00" * 16, bytes(16)),
        ("256", "00" * 32, bytes(16)),
    ]
    for bits, key_hex, block in cases:
        want = openssl_aes_block(bits, key_hex, block, False)
        got = library_aes_block(binary, "encrypt", bits, key_hex, block.hex())
        if not compare.hex_equal(got, want):
            sys.stderr.write(
                "aes-%s encrypt is %s, openssl says %s\n" % (bits, got, want))
            return 1
        print("aes-%s encrypt %s" % (bits, want))
        back = openssl_aes_block(bits, key_hex, bytes.fromhex(want), True)
        got = library_aes_block(binary, "decrypt", bits, key_hex, want)
        if not compare.hex_equal(got, back):
            sys.stderr.write(
                "aes-%s decrypt is %s, openssl says %s\n" % (bits, got, back))
            return 1
        print("aes-%s decrypt %s" % (bits, back))
    return diff_ctr()


def openssl_aes_ctr(bits, key_hex, counter_hex, message):
    command = [
        "openssl", "enc", "-aes-%s-ctr" % bits, "-K", key_hex,
        "-iv", counter_hex, "-nosalt"]
    proc = subprocess.run(
        oracle_env.command("openssl", command),
        input=message, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    if len(proc.stdout) != len(message):
        sys.stderr.write("openssl aes-ctr wrote %s bytes\n" % len(proc.stdout))
        raise SystemExit(1)
    return proc.stdout.hex()


def library_aes_ctr(binary, bits, key_hex, counter_hex, message):
    proc = subprocess.run(
        [binary, bits, "be", key_hex, counter_hex],
        input=message, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        sys.stderr.write("aes-ctr helper exited %s\n" % proc.returncode)
        raise SystemExit(1)
    got = proc.stdout.decode("utf-8", "replace").strip()
    if len(got) != len(message) * 2:
        sys.stderr.write("aes-ctr helper wrote %r\n" % got)
        raise SystemExit(1)
    return got


def diff_ctr():
    saw("aes_ctr")
    binary = os.environ.get("GSEC_AES_CTR_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_AES_CTR_BIN is not set\n")
        return 1
    cases = [
        ("128", "000102030405060708090a0b0c0d0e0f",
         "00000000000000000000000000000001", b"hello ctr mode!!"),
        ("128", "000102030405060708090a0b0c0d0e0f",
         "00000000000000000000000000000001", b"a" * 20),
        ("192", "000102030405060708090a0b0c0d0e0f1011121314151617",
         "00000000000000000000000000000001", b"a" * 20),
        ("256",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "00000000000000000000000000000000", b"ctr-256"),
    ]
    for bits, key_hex, counter_hex, message in cases:
        want = openssl_aes_ctr(bits, key_hex, counter_hex, message)
        got = library_aes_ctr(binary, bits, key_hex, counter_hex, message)
        if not compare.hex_equal(got, want):
            sys.stderr.write(
                "aes-%s-ctr is %s, openssl says %s\n" % (bits, got, want))
            return 1
        print("aes-%s-ctr %s" % (bits, want))
    return diff_gcm()


def same_hex(got, want):
    if got == "" and want == "":
        return True
    return compare.hex_equal(got, want)


def library_gcm(binary, direction, bits, key_hex, iv_hex, aad_hex, tag_hex,
        message):
    argv = [binary, direction, bits, key_hex, iv_hex, aad_hex]
    if direction == "decrypt":
        argv.append(tag_hex)
    proc = subprocess.run(argv, input=message, capture_output=True)
    text = proc.stdout.decode("utf-8", "replace")
    return proc.returncode, text


def diff_gcm():
    saw("aes_gcm")
    binary = os.environ.get("GSEC_AES_GCM_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_AES_GCM_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_FILE]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write("wycheproof aes_gcm_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        bits = str(group["keySize"])
        for case in group["tests"]:
            aad = case["aad"] if case["aad"] else "-"
            iv = case["iv"] if case["iv"] else "-"
            message = bytes.fromhex(case["msg"]) if case["msg"] else b""
            checked += 1
            if case["result"] != "valid":
                code, _text = library_gcm(
                    binary, "decrypt", bits, case["key"], iv, aad, case["tag"],
                    bytes.fromhex(case["ct"]) if case["ct"] else b"")
                if code == 0:
                    sys.stderr.write(
                        "aes-gcm tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            code, text = library_gcm(
                binary, "encrypt", bits, case["key"], iv, aad, "", message)
            lines = text.splitlines()
            if code != 0 or len(lines) != 2:
                sys.stderr.write(
                    "aes-gcm tc %s encrypt exited %s\n" % (case["tcId"], code))
                return 1
            if not same_hex(lines[0], case["ct"]) or not compare.hex_equal(
                    lines[1], case["tag"]):
                sys.stderr.write(
                    "aes-gcm tc %s encrypt is %s %s, wycheproof says %s %s\n"
                    % (case["tcId"], lines[0], lines[1], case["ct"], case["tag"]))
                return 1
            cipher = bytes.fromhex(case["ct"]) if case["ct"] else b""
            code, text = library_gcm(
                binary, "decrypt", bits, case["key"], iv, aad, case["tag"],
                cipher)
            if code != 0 or not same_hex(text.strip(), case["msg"]):
                sys.stderr.write(
                    "aes-gcm tc %s decrypt exited %s\n" % (case["tcId"], code))
                return 1
    if checked < 300:
        sys.stderr.write("aes-gcm checked %s wycheproof cases\n" % checked)
        return 1
    print("aes-gcm wycheproof %s" % checked)
    if AES_ONLY:
        return diff_cbc()
    return diff_chacha()


def library_chacha(binary, direction, key_hex, nonce_hex, aad_hex, tag_hex,
        message):
    argv = [binary, direction, key_hex, nonce_hex, aad_hex]
    if direction == "decrypt":
        argv.append(tag_hex if tag_hex else "-")
    proc = subprocess.run(argv, input=message, capture_output=True)
    text = proc.stdout.decode("utf-8", "replace")
    return proc.returncode, text


def diff_chacha():
    saw("chacha20_poly1305")
    binary = os.environ.get("GSEC_CHACHA20_POLY1305_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_CHACHA20_POLY1305_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_CHACHA]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write("wycheproof chacha20_poly1305_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        for case in group["tests"]:
            aad = case["aad"] if case["aad"] else "-"
            nonce = case["iv"] if case["iv"] else "-"
            message = bytes.fromhex(case["msg"]) if case["msg"] else b""
            checked += 1
            if case["result"] != "valid":
                code, _text = library_chacha(
                    binary, "decrypt", case["key"], nonce, aad, case["tag"],
                    bytes.fromhex(case["ct"]) if case["ct"] else b"")
                if code == 0:
                    sys.stderr.write(
                        "chacha20-poly1305 tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            code, text = library_chacha(
                binary, "encrypt", case["key"], nonce, aad, "", message)
            lines = text.splitlines()
            if code != 0 or len(lines) != 2:
                sys.stderr.write(
                    "chacha20-poly1305 tc %s encrypt exited %s\n"
                    % (case["tcId"], code))
                return 1
            if not same_hex(lines[0], case["ct"]) or not compare.hex_equal(
                    lines[1], case["tag"]):
                sys.stderr.write(
                    "chacha20-poly1305 tc %s encrypt is %s %s, wycheproof says %s %s\n"
                    % (case["tcId"], lines[0], lines[1], case["ct"], case["tag"]))
                return 1
            cipher = bytes.fromhex(case["ct"]) if case["ct"] else b""
            code, text = library_chacha(
                binary, "decrypt", case["key"], nonce, aad, case["tag"],
                cipher)
            if code != 0 or not same_hex(text.strip(), case["msg"]):
                sys.stderr.write(
                    "chacha20-poly1305 tc %s decrypt exited %s\n"
                    % (case["tcId"], code))
                return 1
    if checked < 320:
        sys.stderr.write(
            "chacha20-poly1305 checked %s wycheproof cases\n" % checked)
        return 1
    print("chacha20-poly1305 wycheproof %s" % checked)
    return diff_x25519()


def library_x25519(binary, scalar_hex, point_hex):
    proc = subprocess.run([binary, scalar_hex, point_hex], capture_output=True)
    text = proc.stdout.decode("utf-8", "replace")
    return proc.returncode, text


def diff_x25519():
    saw("x25519")
    binary = os.environ.get("GSEC_X25519_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_X25519_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_X25519]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write("wycheproof x25519_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        for case in group["tests"]:
            checked += 1
            code, text = library_x25519(binary, case["private"], case["public"])
            shared = text.strip()
            if case["result"] == "valid":
                if code != 0 or not compare.hex_equal(shared, case["shared"]):
                    sys.stderr.write(
                        "x25519 tc %s exited %s\n" % (case["tcId"], code))
                    return 1
                continue
            if case["result"] == "acceptable":
                if code == 0 and not compare.hex_equal(shared, case["shared"]):
                    sys.stderr.write(
                        "x25519 tc %s accepted a different shared secret\n"
                        % case["tcId"])
                    return 1
                continue
            sys.stderr.write(
                "x25519 tc %s has result %s\n" % (case["tcId"], case["result"]))
            return 1
    if checked < 518:
        sys.stderr.write("x25519 checked %s wycheproof cases\n" % checked)
        return 1
    print("x25519 wycheproof %s" % checked)
    return diff_ed25519()


def library_ed25519(binary, pk_hex, sig_hex, msg_hex):
    message = msg_hex if msg_hex else "-"
    proc = subprocess.run(
        [binary, "verify", pk_hex, sig_hex, message], capture_output=True)
    return proc.returncode


def diff_ed25519():
    saw("ed25519")
    binary = os.environ.get("GSEC_ED25519_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_ED25519_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_ED25519]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write("wycheproof ed25519_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        pk = group["publicKey"]["pk"]
        for case in group["tests"]:
            checked += 1
            code = library_ed25519(binary, pk, case["sig"], case["msg"])
            if case["result"] == "valid":
                if code != 0:
                    sys.stderr.write(
                        "ed25519 tc %s exited %s\n" % (case["tcId"], code))
                    return 1
                continue
            if case["result"] == "invalid":
                if code == 0:
                    sys.stderr.write(
                        "ed25519 tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            sys.stderr.write(
                "ed25519 tc %s has result %s\n" % (case["tcId"], case["result"]))
            return 1
    if checked < 151:
        sys.stderr.write("ed25519 checked %s wycheproof cases\n" % checked)
        return 1
    print("ed25519 wycheproof %s" % checked)
    if diff_ed25519_file(binary) != 0:
        return 1
    return diff_ecdh_p256()


def library_ecdh_p256(binary, scalar_hex, peer_hex):
    proc = subprocess.run(
        [binary, scalar_hex, peer_hex], capture_output=True)
    text = proc.stdout.decode("utf-8", "replace")
    return proc.returncode, text


def diff_ecdh_p256():
    saw("ecdh_p256")
    binary = os.environ.get("GSEC_ECDH_P256_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_ECDH_P256_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_ECDH_P256]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write("wycheproof ecdh_secp256r1_ecpoint_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        for case in group["tests"]:
            checked += 1
            code, text = library_ecdh_p256(binary, case["private"], case["public"])
            shared = text.strip()
            if case["result"] == "valid":
                if code != 0 or not compare.hex_equal(shared, case["shared"]):
                    sys.stderr.write(
                        "ecdh-p256 tc %s exited %s\n" % (case["tcId"], code))
                    return 1
                continue
            if case["result"] == "invalid" or case["result"] == "acceptable":
                if code == 0:
                    sys.stderr.write(
                        "ecdh-p256 tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            sys.stderr.write(
                "ecdh-p256 tc %s has result %s\n" % (case["tcId"], case["result"]))
            return 1
    if checked < 355:
        sys.stderr.write("ecdh-p256 checked %s wycheproof cases\n" % checked)
        return 1
    print("ecdh-p256 wycheproof %s" % checked)
    return diff_ecdh_p384()


def library_ecdsa_p256(binary, pub_hex, msg_hex, sig_hex):
    message = msg_hex if msg_hex else "-"
    proc = subprocess.run(
        [binary, "verify", pub_hex, message, sig_hex], capture_output=True)
    return proc.returncode


def diff_ecdsa_p256():
    saw("ecdsa_p256")
    binary = os.environ.get("GSEC_ECDSA_P256_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_ECDSA_P256_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_ECDSA_P256]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write(
            "wycheproof ecdsa_secp256r1_sha256_p1363_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        pub = group["publicKey"]["uncompressed"]
        for case in group["tests"]:
            checked += 1
            code = library_ecdsa_p256(binary, pub, case["msg"], case["sig"])
            if case["result"] == "valid":
                if code != 0:
                    sys.stderr.write(
                        "ecdsa-p256 tc %s exited %s\n" % (case["tcId"], code))
                    return 1
                continue
            if case["result"] == "invalid":
                if code == 0:
                    sys.stderr.write(
                        "ecdsa-p256 tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            sys.stderr.write(
                "ecdsa-p256 tc %s has result %s\n" % (case["tcId"], case["result"]))
            return 1
    if checked < 262:
        sys.stderr.write("ecdsa-p256 checked %s wycheproof cases\n" % checked)
        return 1
    print("ecdsa-p256 wycheproof %s" % checked)
    return diff_ecdsa_p384()


def library_ecdsa_p384(binary, pub_hex, msg_hex, sig_hex):
    message = msg_hex if msg_hex else "-"
    proc = subprocess.run(
        [binary, "verify", pub_hex, message, sig_hex], capture_output=True)
    return proc.returncode


def library_ecdsa_p521(binary, pub_hex, msg_hex, sig_hex):
    message = msg_hex if msg_hex else "-"
    proc = subprocess.run(
        [binary, "verify", pub_hex, message, sig_hex], capture_output=True)
    return proc.returncode


# Keys and signatures made for the run, so the arithmetic sees scalars and
# points that no corpus chose: (name, OpenSSL's group, digest, length of a
# coordinate, ECDSA binary, ECDH binary).
EC_ROUNDS = 24
EC_CURVES = (
    ("p256", "P-256", "sha256", 32, "GSEC_ECDSA_P256_BIN",
        "GSEC_ECDH_P256_BIN"),
    ("p384", "P-384", "sha384", 48, "GSEC_ECDSA_P384_BIN",
        "GSEC_ECDH_P384_BIN"),
    ("p521", "P-521", "sha512", 66, "GSEC_ECDSA_P521_BIN",
        "GSEC_ECDH_P521_BIN"),
) + tuple(
    ("brainpoolp%dr1" % bits, "brainpoolP%dr1" % bits, "sha%d" % bits,
        bits // 8, "GSEC_ECDSA_BRAINPOOL_BIN", "GSEC_ECDH_BRAINPOOL_BIN")
    for bits in (256, 384, 512)
)

# (bits, fewest Wycheproof cases of each file that run)
BRAINPOOL_WYCHEPROOF = ((256, 250, 500), (384, 280, 600), (512, 320, 500))


def brainpool_wycheproof(bits, least_ecdsa, least_ecdh):
    """Every Wycheproof case of one curve. An error string, or None."""
    def load(name):
        proc = subprocess.run(oracle_env.command("wycheproof",
            ["cat", "/opt/wycheproof/testvectors_v1/" + name]),
            capture_output=True)
        if proc.returncode != 0:
            raise OSError(proc.stderr.decode("utf-8", "replace"))
        return json.loads(proc.stdout.decode("utf-8"))

    ecdsa = os.environ["GSEC_ECDSA_BRAINPOOL_BIN"]
    ecdh = os.environ["GSEC_ECDH_BRAINPOOL_BIN"]
    size = bits // 8
    checked = 0
    data = load("ecdsa_brainpoolP%dr1_sha%d_p1363_test.json" % (bits, bits))
    for group in data["testGroups"]:
        pub = group["publicKey"]["uncompressed"]
        for case in group["tests"]:
            checked += 1
            code = subprocess.run([ecdsa, "verify", pub, case["msg"] or "-",
                case["sig"]], capture_output=True).returncode
            if (code == 0) != (case["result"] == "valid"):
                return "ecdsa tc %s is %s and exited %s" % (
                    case["tcId"], case["result"], code)
    if checked < least_ecdsa:
        return "ran %s ecdsa cases" % checked
    data = load("ecdh_brainpoolP%dr1_test.json" % bits)
    cases = [case for group in data["testGroups"] for case in group["tests"]]
    # A public key is a SubjectPublicKeyInfo. The library takes the point, so
    # only those whose wrapping is the curve's own reach it.
    prefix = cases[0]["public"][:-4 * size - 2]
    checked = 0
    for case in cases:
        public = case["public"]
        if public[:-4 * size - 2] != prefix or \
                len(public) != len(cases[0]["public"]):
            if case["result"] == "valid":
                return "ecdh tc %s is valid and wrapped differently" % (
                    case["tcId"])
            continue
        checked += 1
        scalar = int(case["private"], 16).to_bytes(size, "big").hex()
        code, text = library_ecdh_p256(ecdh, scalar, public[-4 * size - 2:])
        if case["result"] == "valid":
            if code != 0 or not compare.hex_equal(text.strip(),
                    case["shared"].rjust(2 * size, "0")):
                return "ecdh tc %s exited %s or differed" % (case["tcId"], code)
        elif case["result"] == "invalid" and code == 0:
            return "ecdh tc %s was accepted" % case["tcId"]
    if checked < least_ecdh:
        return "ran %s ecdh cases" % checked
    print("brainpoolp%dr1 wycheproof, %s ecdh" % (bits, checked))
    return None


CURVE448_ROUNDS = 16


def curve448_round(binary, scratch, round_number):
    """Fresh Ed448 and X448 keys, each side judging the other. An error
    string, or None."""
    def run(argv):
        return subprocess.run(oracle_env.command("openssl", argv,
            scratch=scratch), capture_output=True)

    def path(what):
        return os.path.join(scratch, "%s-%s" % (what, round_number))

    def library(*args):
        proc = subprocess.run([binary] + list(args), capture_output=True,
            text=True)
        return proc.returncode, proc.stdout.strip()

    def key(algorithm, who):
        name = path(who + ".pem")
        if run(["openssl", "genpkey", "-algorithm", algorithm, "-out",
                name]).returncode:
            raise OSError("openssl genpkey %s failed" % algorithm)
        text = run(["openssl", "pkey", "-in", name, "-noout",
            "-text"]).stdout.decode("utf-8", "replace")
        return (name, openssl_text_block(text, "priv").hex(),
            openssl_text_block(text, "pub").hex())

    key_a, priv_a, pub_a = key("X448", "xa")
    key_b, priv_b, pub_b = key("X448", "xb")
    other, secret = path("xb.pub"), path("secret")
    if run(["openssl", "pkey", "-in", key_b, "-pubout", "-out",
            other]).returncode or run(["openssl", "pkeyutl", "-derive",
            "-inkey", key_a, "-peerkey", other, "-out", secret]).returncode:
        return "openssl x448 derive failed"
    with open(secret, "rb") as handle:
        want = handle.read().hex()
    for mine, theirs in ((priv_a, pub_b), (priv_b, pub_a)):
        code, out = library("x", mine, theirs)
        if code != 0 or not compare.hex_equal(out, want):
            return "x448 exited %s or differed" % code
    code, out = library("x-public", priv_a)
    if code != 0 or not compare.hex_equal(out, pub_a):
        return "x448 public key differed"
    key_e, seed, pub = key("ED448", "ed")
    code, out = library("ed-public", seed)
    if code != 0 or not compare.hex_equal(out, pub):
        return "ed448 public key differed"
    message = os.urandom(1 + round_number * 19)
    with open(path("message"), "wb") as handle:
        handle.write(message)
    if run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key_e, "-in",
            path("message"), "-out", path("sig")]).returncode:
        return "openssl ed448 sign failed"
    with open(path("sig"), "rb") as handle:
        theirs = handle.read()
    # Ed448 is deterministic, so the two signatures are one.
    code, out = library("ed-sign", seed, message.hex(), "-")
    if code != 0 or not compare.hex_equal(out, theirs.hex()):
        return "ed448 signature differed"
    code, _ = library("ed-verify", pub, message.hex(), "-", theirs.hex())
    if code != 0:
        return "we refused OpenSSL's ed448 signature"
    changed = bytearray(theirs)
    changed[(round_number * 11) % len(changed)] ^= 1
    code, _ = library("ed-verify", pub, message.hex(), "-",
        bytes(changed).hex())
    if code != 1:
        return "a changed ed448 signature exited %s" % code
    return None


def diff_curve448():
    saw("ed448", "x448")
    binary = os.environ.get("GSEC_CURVE448_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_CURVE448_BIN is not set\n")
        return 1
    scratch = tempfile.mkdtemp(prefix="gsec-448-")
    try:
        for round_number in range(CURVE448_ROUNDS):
            error = curve448_round(binary, scratch, round_number)
            if error:
                sys.stderr.write("curve448 openssl round %s: %s\n" % (
                    round_number, error))
                return 1
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    print("ed448 and x448 openssl both ways: %s rounds" % CURVE448_ROUNDS)
    return finish()


def diff_brainpool():
    for bits, least_ecdsa, least_ecdh in BRAINPOOL_WYCHEPROOF:
        saw("ecdsa_brainpoolp%dr1" % bits)
        saw("ecdh_brainpoolp%dr1" % bits)
        error = brainpool_wycheproof(bits, least_ecdsa, least_ecdh)
        if error:
            sys.stderr.write("brainpoolp%dr1 %s\n" % (bits, error))
            return 1
    return diff_curve448()


def der_integer(raw):
    body = raw.lstrip(b"\0") or b"\0"
    return der(0x02, (b"\0" if body[0] & 0x80 else b"") + body)


def der_signature_parts(data, size):
    """r || s, each of size bytes, from an ECDSA-Sig-Value."""
    def take(at, tag):
        if data[at] != tag:
            raise ValueError("not the DER tag expected")
        n = data[at + 1]
        at += 2
        if n & 0x80:
            width = n & 0x7f
            n = int.from_bytes(data[at:at + width], "big")
            at += width
        return data[at:at + n], at + n

    body, _ = take(0, 0x30)
    data = body
    r, after = take(0, 0x02)
    s, _ = take(after, 0x02)
    return b"".join(int.from_bytes(v, "big").to_bytes(size, "big")
        for v in (r, s))


def ec_openssl_round(curve, scratch, round_number):
    """Key generation, signing and key agreement, each way. Returns an error
    string, or None."""
    name, group, digest, size, ecdsa, ecdh = curve
    ecdsa = os.environ[ecdsa]
    ecdh = os.environ[ecdh]

    def run(argv):
        return subprocess.run(oracle_env.command("openssl", argv,
            scratch=scratch), capture_output=True)

    def path(what):
        return os.path.join(scratch, "%s-%s-%s" % (name, what, round_number))

    def library(binary, *args):
        proc = subprocess.run([binary] + list(args), capture_output=True,
            text=True)
        return proc.returncode, proc.stdout.strip()

    keys = []
    for who in ("a", "b"):
        key = path(who + ".pem")
        if run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                "ec_paramgen_curve:" + group, "-out", key]).returncode:
            return "openssl genpkey failed"
        shown = run(["openssl", "pkey", "-in", key, "-noout", "-text"])
        text = shown.stdout.decode("utf-8", "replace")
        priv = openssl_text_block(text, "priv")
        pub = openssl_text_block(text, "pub")
        if shown.returncode or priv is None or pub is None or \
                len(pub) != 2 * size + 1:
            return "openssl did not print a %s key" % group
        priv = int.from_bytes(priv, "big").to_bytes(size, "big")
        keys.append((key, priv.hex(), pub.hex()))
    (key_a, priv_a, pub_a), (key_b, priv_b, pub_b) = keys
    # The ECDSA example prints x || y, and the ECDH one the tagged point.
    for binary, want in ((ecdsa, pub_a[2:]), (ecdh, pub_a)):
        code, out = library(binary, "public", priv_a)
        if code != 0 or not compare.hex_equal(out, want):
            return "public key of an OpenSSL scalar exited %s or differed" % code
    # Key agreement: the library on each side, against OpenSSL's.
    other = path("b.pub")
    secret = path("secret")
    if run(["openssl", "pkey", "-in", key_b, "-pubout", "-out",
            other]).returncode:
        return "openssl pkey -pubout failed"
    if run(["openssl", "pkeyutl", "-derive", "-inkey", key_a, "-peerkey",
            other, "-out", secret]).returncode:
        return "openssl -derive failed"
    with open(secret, "rb") as handle:
        want = handle.read().hex()
    for mine, theirs in ((priv_a, pub_b), (priv_b, pub_a)):
        code, out = library(ecdh, mine, theirs[2:])
        if code != 0 or not compare.hex_equal(out, want):
            return "ECDH exited %s or differed" % code
    message = os.urandom(1 + round_number * 7)
    message_path = path("message")
    with open(message_path, "wb") as handle:
        handle.write(message)
    pub_path = path("a.pub")
    if run(["openssl", "pkey", "-in", key_a, "-pubout", "-out",
            pub_path]).returncode:
        return "openssl pkey -pubout failed"
    # The library signs, OpenSSL verifies.
    code, out = library(ecdsa, "sign", priv_a, message.hex())
    if code != 0 or len(out) != 4 * size:
        return "sign exited %s" % code
    raw = bytes.fromhex(out)
    sig_path = path("sig")
    with open(sig_path, "wb") as handle:
        handle.write(der(0x30, der_integer(raw[:size]) +
            der_integer(raw[size:])))
    checked = run(["openssl", "dgst", "-" + digest, "-verify", pub_path,
        "-signature", sig_path, message_path])
    if checked.returncode != 0:
        return "OpenSSL refused our signature"
    # OpenSSL signs, the library verifies, and refuses a changed one.
    if run(["openssl", "dgst", "-" + digest, "-sign", key_a, "-out", sig_path,
            message_path]).returncode:
        return "openssl dgst -sign failed"
    with open(sig_path, "rb") as handle:
        theirs = der_signature_parts(handle.read(), size)
    code, _ = library(ecdsa, "verify", pub_a, message.hex(), theirs.hex())
    if code != 0:
        return "we refused OpenSSL's signature (%s)" % code
    changed = bytearray(theirs)
    changed[(round_number * 11) % len(changed)] ^= 1
    code, _ = library(ecdsa, "verify", pub_a, message.hex(),
        bytes(changed).hex())
    if code != 1:
        return "a changed signature exited %s" % code
    return None


def diff_ec_random():
    for curve in EC_CURVES:
        scratch = tempfile.mkdtemp(prefix="gsec-ec-")
        try:
            for round_number in range(EC_ROUNDS):
                error = ec_openssl_round(curve, scratch, round_number)
                if error:
                    sys.stderr.write("%s openssl round %s: %s\n" %
                        (curve[0], round_number, error))
                    return 1
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        print("%s openssl both ways: %s rounds of key generation, ECDH, "
            "signing and verification" % (curve[0], EC_ROUNDS))
    return diff_rsa()


def diff_ecdsa_p384():
    saw("ecdsa_p384")
    binary = os.environ.get("GSEC_ECDSA_P384_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_ECDSA_P384_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_ECDSA_P384]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write(
            "wycheproof ecdsa_secp384r1_sha384_p1363_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        if group.get("sha") != "SHA-384":
            sys.stderr.write("ecdsa-p384 group hash is %s\n" % group.get("sha"))
            return 1
        pub = group["publicKey"]["uncompressed"]
        for case in group["tests"]:
            checked += 1
            code = library_ecdsa_p384(binary, pub, case["msg"], case["sig"])
            if case["result"] == "valid":
                if code != 0:
                    sys.stderr.write(
                        "ecdsa-p384 tc %s exited %s\n" % (case["tcId"], code))
                    return 1
                continue
            if case["result"] == "invalid":
                if code == 0:
                    sys.stderr.write(
                        "ecdsa-p384 tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            sys.stderr.write(
                "ecdsa-p384 tc %s has result %s\n" % (case["tcId"], case["result"]))
            return 1
    if checked < 280:
        sys.stderr.write("ecdsa-p384 checked %s wycheproof cases\n" % checked)
        return 1
    print("ecdsa-p384 wycheproof %s" % checked)
    return diff_ecdsa_p521()


def diff_ecdsa_p521():
    saw("ecdsa_p521")
    binary = os.environ.get("GSEC_ECDSA_P521_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_ECDSA_P521_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_ECDSA_P521]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write(
            "wycheproof ecdsa_secp521r1_sha384_p1363_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        if group.get("sha") != "SHA-512":
            sys.stderr.write("ecdsa-p521 group hash is %s\n" % group.get("sha"))
            return 1
        pub = group["publicKey"]["uncompressed"]
        for case in group["tests"]:
            checked += 1
            code = library_ecdsa_p521(binary, pub, case["msg"], case["sig"])
            if case["result"] == "valid":
                if code != 0:
                    sys.stderr.write(
                        "ecdsa-p521 tc %s exited %s\n" % (case["tcId"], code))
                    return 1
                continue
            if case["result"] == "invalid":
                if code == 0:
                    sys.stderr.write(
                        "ecdsa-p521 tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            sys.stderr.write(
                "ecdsa-p521 tc %s has result %s\n" % (case["tcId"], case["result"]))
            return 1
    if checked < 318:
        sys.stderr.write("ecdsa-p521 checked %s wycheproof cases\n" % checked)
        return 1
    print("ecdsa-p521 wycheproof %s" % checked)
    return diff_ec_random()


HASH_NAME = {
    "SHA-1": "sha1",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
    "MD5": "md5",
    "SHA-224": "sha224",
    "SHA3-224": "sha3_224",
    "SHA3-256": "sha3_256",
    "SHA3-384": "sha3_384",
    "SHA3-512": "sha3_512",
    "SHAKE128": "shake128",
    "SHAKE256": "shake256",
}

PKCS1_FILES = (
    ("rsa_signature_2048_sha256_test.json", 259),
    ("rsa_signature_2048_sha384_test.json", 258),
    ("rsa_signature_2048_sha512_test.json", 259),
    ("rsa_signature_3072_sha256_test.json", 259),
    ("rsa_signature_3072_sha384_test.json", 259),
    ("rsa_signature_3072_sha512_test.json", 260),
    ("rsa_signature_4096_sha256_test.json", 258),
    ("rsa_signature_4096_sha512_test.json", 259),
    ("rsa_signature_2048_sha224_test.json", 258),
    ("rsa_signature_2048_sha3_224_test.json", 258),
    ("rsa_signature_2048_sha3_256_test.json", 257),
    ("rsa_signature_2048_sha3_384_test.json", 258),
    ("rsa_signature_2048_sha3_512_test.json", 258),
)

PSS_FILES = (
    ("rsa_pss_2048_sha256_mgf1_32_test.json", 108),
    ("rsa_pss_2048_sha256_mgf1_0_test.json", 103),
    ("rsa_pss_2048_sha384_mgf1_48_test.json", 141),
    ("rsa_pss_2048_sha1_mgf1_20_test.json", 88),
    ("rsa_pss_2048_sha256_mgf1sha1_20_test.json", 108),
    ("rsa_pss_3072_sha256_mgf1_32_test.json", 108),
    ("rsa_pss_4096_sha256_mgf1_32_test.json", 108),
    ("rsa_pss_4096_sha512_mgf1_64_test.json", 179),
    ("rsa_pss_2048_shake128_test.json", 114),
    ("rsa_pss_2048_shake256_test.json", 184),
    ("rsa_pss_3072_shake128_test.json", 114),
    ("rsa_pss_3072_shake256_test.json", 184),
    ("rsa_pss_4096_shake256_test.json", 184),
)


def library_rsa_pkcs1(binary, hash_name, n_hex, e_hex, msg_hex, sig_hex):
    message = msg_hex if msg_hex else "-"
    proc = subprocess.run(
        [binary, "pkcs1", hash_name, n_hex, e_hex, message, sig_hex],
        capture_output=True)
    return proc.returncode


def library_rsa_pss(binary, hash_name, mgf_name, salt, n_hex, e_hex, msg_hex,
        sig_hex):
    message = msg_hex if msg_hex else "-"
    proc = subprocess.run(
        [binary, "pss", hash_name, mgf_name, str(salt), n_hex, e_hex, message,
         sig_hex],
        capture_output=True)
    return proc.returncode


def load_wycheproof(name):
    path = "/opt/wycheproof/testvectors_v1/" + name
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", path]), capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return None
    try:
        return json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write("wycheproof %s: %s\n" % (name, error))
        return None


def diff_rsa():
    saw("rsa_pkcs1_v15_verify", "rsa_pss")
    binary = os.environ.get("GSEC_RSA_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_RSA_BIN is not set\n")
        return 1
    for name, minimum in PKCS1_FILES:
        data = load_wycheproof(name)
        if data is None:
            return 1
        checked = 0
        for group in data["testGroups"]:
            hash_name = HASH_NAME.get(group["sha"])
            if hash_name is None:
                sys.stderr.write("%s has hash %s\n" % (name, group["sha"]))
                return 1
            n_hex = group["publicKey"]["modulus"]
            e_hex = group["publicKey"]["publicExponent"]
            for case in group["tests"]:
                checked += 1
                code = library_rsa_pkcs1(
                    binary, hash_name, n_hex, e_hex, case["msg"], case["sig"])
                if case["result"] == "valid":
                    if code != 0:
                        sys.stderr.write(
                            "rsa-pkcs1 %s tc %s exited %s\n"
                            % (name, case["tcId"], code))
                        return 1
                    continue
                if case["result"] == "invalid" or case["result"] == "acceptable":
                    if code == 0:
                        sys.stderr.write(
                            "rsa-pkcs1 %s tc %s was accepted\n"
                            % (name, case["tcId"]))
                        return 1
                    continue
                sys.stderr.write(
                    "rsa-pkcs1 %s tc %s has result %s\n"
                    % (name, case["tcId"], case["result"]))
                return 1
        if checked < minimum:
            sys.stderr.write("rsa-pkcs1 %s checked %s\n" % (name, checked))
            return 1
        print("rsa-pkcs1 %s %s" % (name, checked))
    for name, minimum in PSS_FILES:
        data = load_wycheproof(name)
        if data is None:
            return 1
        checked = 0
        for group in data["testGroups"]:
            hash_name = HASH_NAME.get(group["sha"])
            # A SHAKE is its own mask function, and the files name it "mgf".
            mgf_name = HASH_NAME.get(group["mgfSha"] or group["mgf"])
            if hash_name is None or mgf_name is None:
                sys.stderr.write("%s has hash %s mgf %s\n"
                    % (name, group.get("sha"), group.get("mgfSha")))
                return 1
            n_hex = group["publicKey"]["modulus"]
            e_hex = group["publicKey"]["publicExponent"]
            salt = group["sLen"]
            for case in group["tests"]:
                checked += 1
                code = library_rsa_pss(
                    binary, hash_name, mgf_name, salt, n_hex, e_hex,
                    case["msg"], case["sig"])
                if case["result"] == "valid":
                    if code != 0:
                        sys.stderr.write(
                            "rsa-pss %s tc %s exited %s\n"
                            % (name, case["tcId"], code))
                        return 1
                    continue
                if case["result"] == "invalid" or case["result"] == "acceptable":
                    if code == 0:
                        sys.stderr.write(
                            "rsa-pss %s tc %s was accepted\n" % (name, case["tcId"]))
                        return 1
                    continue
                sys.stderr.write(
                    "rsa-pss %s tc %s has result %s\n"
                    % (name, case["tcId"], case["result"]))
                return 1
        if checked < minimum:
            sys.stderr.write("rsa-pss %s checked %s\n" % (name, checked))
            return 1
        print("rsa-pss %s %s" % (name, checked))
    return diff_rsa_sign()


def rsa_text_block(text, label):
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith(label):
            continue
        rest = line.split(":", 1)[1].strip()
        if "0x" in rest:
            found = re.search(r"0x([0-9a-fA-F]+)", rest)
            if found is None:
                return None
            hex_text = found.group(1)
        else:
            chunks = []
            cursor = index + 1
            while cursor < len(lines) and (lines[cursor].startswith(" ")
                    or lines[cursor].startswith("\t")):
                chunks.append(lines[cursor].strip().replace(":", ""))
                cursor += 1
            hex_text = "".join(chunks)
        if len(hex_text) % 2:
            hex_text = "0" + hex_text
        if not hex_text:
            return None
        return hex_text
    return None


def diff_rsa_sign():
    saw("rsa_private")
    """Sign with this library and ask the pinned OpenSSL to verify.

    A round trip through our own verifier would share a bug. The key is
    generated in the image, so the signature is not one of the known answers.
    """
    binary = os.environ.get("GSEC_RSA_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_RSA_BIN is not set\n")
        return 1
    scratch = tempfile.mkdtemp(prefix="gsec-rsa-sign-")
    try:
        key = os.path.join(scratch, "key.pem")
        msg_path = os.path.join(scratch, "msg")
        sig_path = os.path.join(scratch, "sig")
        with open(msg_path, "wb") as handle:
            handle.write(b"sample")
        made = subprocess.run(oracle_env.command("openssl", [
            "openssl", "genpkey", "-algorithm", "RSA",
            "-pkeyopt", "rsa_keygen_bits:2048", "-out", key,
        ], scratch=scratch), capture_output=True)
        if made.returncode != 0:
            sys.stderr.write(made.stderr.decode("utf-8", "replace"))
            return 1
        shown = subprocess.run(oracle_env.command("openssl", [
            "openssl", "pkey", "-in", key, "-noout", "-text",
        ], scratch=scratch), capture_output=True)
        if shown.returncode != 0:
            sys.stderr.write(shown.stderr.decode("utf-8", "replace"))
            return 1
        text = shown.stdout.decode("utf-8", "replace")
        modulus = rsa_text_block(text, "modulus")
        public = rsa_text_block(text, "publicExponent")
        private = rsa_text_block(text, "privateExponent")
        if modulus is None or public is None or private is None:
            sys.stderr.write("openssl did not print an RSA key\n")
            return 1
        message = "73616d706c65"
        signed = subprocess.run(
            [binary, "sign-pkcs1", "sha256", modulus, public, private, message],
            capture_output=True, text=True)
        if signed.returncode != 0 or not signed.stdout.strip():
            sys.stderr.write("rsa sign-pkcs1 exited %s\n" % signed.returncode)
            return 1
        with open(sig_path, "wb") as handle:
            handle.write(bytes.fromhex(signed.stdout.strip()))
        checked = subprocess.run(oracle_env.command("openssl", [
            "openssl", "dgst", "-sha256", "-verify", key,
            "-signature", sig_path, msg_path,
        ], scratch=scratch), capture_output=True, text=True)
        if checked.returncode != 0:
            sys.stderr.write(checked.stderr)
            sys.stderr.write("openssl rejected the PKCS#1 signature\n")
            return 1
        salt = "11" * 32
        signed = subprocess.run(
            [binary, "sign-pss", "sha256", "sha256", salt, modulus, public,
             private, message],
            capture_output=True, text=True)
        if signed.returncode != 0 or not signed.stdout.strip():
            sys.stderr.write("rsa sign-pss exited %s\n" % signed.returncode)
            return 1
        with open(sig_path, "wb") as handle:
            handle.write(bytes.fromhex(signed.stdout.strip()))
        checked = subprocess.run(oracle_env.command("openssl", [
            "openssl", "pkeyutl", "-verify", "-inkey", key, "-in", msg_path,
            "-rawin", "-digest", "sha256", "-sigfile", sig_path,
            "-pkeyopt", "rsa_padding_mode:pss",
            "-pkeyopt", "rsa_pss_saltlen:32",
        ], scratch=scratch), capture_output=True, text=True)
        if checked.returncode != 0:
            sys.stderr.write(checked.stderr)
            sys.stderr.write("openssl rejected the PSS signature\n")
            return 1
        # The other hashes PKCS#1 v1.5 and PSS take that OpenSSL can sign with.
        for name, flag, size in (("sha224", "sha224", 28),
                ("sha3_224", "sha3-224", 28), ("sha3_256", "sha3-256", 32),
                ("sha3_384", "sha3-384", 48), ("sha3_512", "sha3-512", 64)):
            for scheme in ("pkcs1", "pss"):
                if scheme == "pkcs1":
                    args = ["sign-pkcs1", name]
                    options = []
                else:
                    args = ["sign-pss", name, name, "11" * size]
                    options = ["-pkeyopt", "rsa_padding_mode:pss",
                        "-pkeyopt", "rsa_pss_saltlen:%d" % size]
                signed = subprocess.run(
                    [binary] + args + [modulus, public, private, message],
                    capture_output=True, text=True)
                if signed.returncode != 0 or not signed.stdout.strip():
                    sys.stderr.write("rsa %s %s exited %s\n" % (
                        args[0], name, signed.returncode))
                    return 1
                with open(sig_path, "wb") as handle:
                    handle.write(bytes.fromhex(signed.stdout.strip()))
                checked = subprocess.run(oracle_env.command("openssl", [
                    "openssl", "pkeyutl", "-verify", "-inkey", key, "-in",
                    msg_path, "-rawin", "-digest", flag, "-sigfile", sig_path,
                ] + options, scratch=scratch), capture_output=True, text=True)
                if checked.returncode != 0:
                    sys.stderr.write(checked.stderr)
                    sys.stderr.write("openssl rejected the %s %s signature\n"
                        % (scheme, name))
                    return 1
                print("rsa-sign %s %s" % (scheme, name))
        print("rsa-sign pkcs1 sha256")
        print("rsa-sign pss sha256")
        status = diff_rsa_keys()
        if status != 0:
            return status
        status = diff_rsa_keygen()
        if status != 0:
            return status
        return diff_cbc()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def diff_rsa_keys():
    """The key objects, against keys the pinned OpenSSL makes.

    OpenSSL prints every number of the key, so this is the Chinese remainder
    path: it signs, OpenSSL verifies; OpenSSL encrypts, this library decrypts.
    OpenSSL's own signature is verified with the public key object through
    the verify command, which the one-shot function and the key share.
    """
    binary = os.environ.get("GSEC_RSA_BIN", "")
    crypt = os.environ.get("GSEC_RSA_CRYPT_BIN", "")
    if not binary or not crypt:
        sys.stderr.write("GSEC_RSA_BIN or GSEC_RSA_CRYPT_BIN is not set\n")
        return 1
    labels = ("modulus", "publicExponent", "privateExponent", "prime1",
              "prime2", "exponent1", "exponent2", "coefficient")
    for bits, hash_name in (("2048", "sha256"), ("3072", "sha384"),
                            ("4096", "sha512")):
        scratch = tempfile.mkdtemp(prefix="gsec-rsa-key-")
        try:
            def openssl(*args):
                proc = subprocess.run(oracle_env.command(
                    "openssl", ["openssl"] + list(args), scratch=scratch),
                    capture_output=True)
                if proc.returncode != 0:
                    sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
                    sys.stderr.write("openssl %s failed\n" % args[0])
                    raise SystemExit(1)
                return proc.stdout

            def library(program, *args):
                proc = subprocess.run([program] + list(args),
                                      capture_output=True, text=True)
                if proc.returncode != 0:
                    sys.stderr.write("rsa %s %s exited %s\n"
                                     % (args[0], bits, proc.returncode))
                    raise SystemExit(1)
                return proc.stdout.strip()

            key = os.path.join(scratch, "key.pem")
            msg_path = os.path.join(scratch, "msg")
            sig_path = os.path.join(scratch, "sig")
            cipher_path = os.path.join(scratch, "cipher")
            with open(msg_path, "wb") as handle:
                handle.write(b"sample")
            openssl("genpkey", "-algorithm", "RSA", "-pkeyopt",
                    "rsa_keygen_bits:" + bits, "-out", key)
            text = openssl("pkey", "-in", key, "-noout", "-text").decode(
                "utf-8", "replace")
            numbers = [rsa_text_block(text, label) for label in labels]
            if any(number is None for number in numbers):
                sys.stderr.write("openssl did not print an RSA key\n")
                return 1
            message = "73616d706c65"
            pkcs1 = bytes.fromhex(library(
                binary, "key-sign-pkcs1", hash_name, *numbers, message))
            want = openssl("dgst", "-" + hash_name, "-sign", key, msg_path)
            if pkcs1 != want:
                sys.stderr.write("rsa-%s PKCS#1 signature differs\n" % bits)
                return 1
            with open(sig_path, "wb") as handle:
                handle.write(bytes.fromhex(library(
                    binary, "key-sign-pss", hash_name, hash_name, "11" * 32,
                    *numbers, message)))
            openssl("pkeyutl", "-verify", "-inkey", key, "-in", msg_path,
                    "-rawin", "-digest", hash_name, "-sigfile", sig_path,
                    "-pkeyopt", "rsa_padding_mode:pss",
                    "-pkeyopt", "rsa_pss_saltlen:32")
            # The digest forms, against OpenSSL handed the same digest.
            digest = hashlib.new(hash_name, b"sample").digest()
            digest_path = os.path.join(scratch, "digest")
            with open(digest_path, "wb") as handle:
                handle.write(digest)
            n_hex, e_hex, d_hex = numbers[0], numbers[1], numbers[2]
            for got in (
                    library(binary, "key-sign-pkcs1-digest", hash_name,
                            *numbers, digest.hex()),
                    library(binary, "sign-pkcs1-digest", hash_name, n_hex,
                            e_hex, d_hex, digest.hex())):
                if bytes.fromhex(got) != openssl(
                        "pkeyutl", "-sign", "-inkey", key, "-in", digest_path,
                        "-pkeyopt", "digest:" + hash_name):
                    sys.stderr.write("rsa-%s PKCS#1 digest signature differs\n"
                                     % bits)
                    return 1
            library(binary, "pkcs1-digest", hash_name, n_hex, e_hex,
                    digest.hex(), want.hex())
            for got in (
                    library(binary, "key-sign-pss-digest", hash_name, hash_name,
                            "11" * 32, *numbers, digest.hex()),
                    library(binary, "sign-pss-digest", hash_name, hash_name,
                            "11" * 32, n_hex, e_hex, d_hex, digest.hex())):
                with open(sig_path, "wb") as handle:
                    handle.write(bytes.fromhex(got))
                openssl("pkeyutl", "-verify", "-inkey", key, "-in",
                        digest_path, "-sigfile", sig_path,
                        "-pkeyopt", "digest:" + hash_name,
                        "-pkeyopt", "rsa_padding_mode:pss",
                        "-pkeyopt", "rsa_pss_saltlen:32")
            theirs = openssl(
                "pkeyutl", "-sign", "-inkey", key, "-in", digest_path,
                "-pkeyopt", "digest:" + hash_name,
                "-pkeyopt", "rsa_padding_mode:pss",
                "-pkeyopt", "rsa_pss_saltlen:32")
            library(binary, "pss-digest", hash_name, hash_name, "32", n_hex,
                    e_hex, digest.hex(), theirs.hex())
            print("rsa-key %s digest sign verify" % bits)
            for mode, options in (
                    ("oaep", ["-pkeyopt", "rsa_padding_mode:oaep",
                              "-pkeyopt", "rsa_oaep_md:" + hash_name,
                              "-pkeyopt", "rsa_mgf1_md:sha1"]),
                    ("pkcs1", ["-pkeyopt", "rsa_padding_mode:pkcs1"])):
                openssl("pkeyutl", "-encrypt", "-inkey", key, "-in", msg_path,
                        "-out", cipher_path, *options)
                with open(cipher_path, "rb") as handle:
                    cipher = handle.read().hex()
                if mode == "oaep":
                    got = library(crypt, "key-decrypt-oaep", hash_name,
                                  "sha1", *numbers, "-", cipher)
                else:
                    got = library(crypt, "key-decrypt-pkcs1", *numbers,
                                  cipher)
                if got != message:
                    sys.stderr.write("rsa-%s %s decryption differs\n"
                                     % (bits, mode))
                    return 1
            print("rsa-key %s sign decrypt" % bits)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    saw("rsa_public_key")
    return 0


def der(tag, body):
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def rsa_private_key_der(numbers):
    """RFC 8017 appendix A.1.2, version 0."""
    body = b"".join(
        der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))
        for value in [0] + numbers)
    return der(0x30, body)


def diff_rsa_keygen():
    """A key generated here, judged by OpenSSL's check of a private key and its
    primality test, with d held to the inverse of e modulo lcm(p - 1, q - 1),
    and used by both: each verifies what the other signs. A key with one
    number changed has to be refused, or the check says nothing."""
    binary = os.environ.get("GSEC_RSA_KEYGEN_BIN", "")
    signer = os.environ.get("GSEC_RSA_BIN", "")
    if not binary or not signer:
        sys.stderr.write("GSEC_RSA_KEYGEN_BIN or GSEC_RSA_BIN is not set\n")
        return 1
    names = ("n", "e", "d", "p", "q", "dp", "dq", "qinv")
    for bits, hash_name, given in (
            (2048, "sha256", []), (3072, "sha384", ["010003"]),
            (4096, "sha512", ["ffffffffffffffc5"])):
        scratch = tempfile.mkdtemp(prefix="gsec-rsa-keygen-")
        try:
            def openssl(*args):
                return subprocess.run(oracle_env.command(
                    "openssl", ["openssl"] + list(args), scratch=scratch),
                    capture_output=True)

            made = subprocess.run([binary, str(bits)] + given,
                                  capture_output=True, text=True)
            if made.returncode != 0:
                sys.stderr.write(made.stderr)
                return 1
            text = dict(line.split("=") for line in made.stdout.split())
            if sorted(text) != sorted(names):
                sys.stderr.write("rsa_keygen did not print a key\n")
                return 1
            number = {name: int(text[name], 16) for name in names}
            p, q, e = number["p"], number["q"], number["e"]
            if (number["n"].bit_length() != bits
                    or e != int(given[0] if given else "010001", 16)
                    or number["d"] != pow(e, -1, math.lcm(p - 1, q - 1))):
                sys.stderr.write("rsa-keygen %d: n, e or d is wrong\n" % bits)
                return 1
            key = os.path.join(scratch, "key.der")
            for wrong in (False, True):
                values = [number[name] for name in names]
                if wrong:
                    values[-1] ^= 1
                with open(key, "wb") as handle:
                    handle.write(rsa_private_key_der(values))
                checked = openssl("pkey", "-inform", "DER", "-in", key,
                                  "-check", "-noout")
                valid = (checked.returncode == 0
                         and b"Key is valid" in checked.stdout)
                if valid == wrong:
                    sys.stderr.write(checked.stderr.decode("utf-8", "replace"))
                    sys.stderr.write("openssl %s key %d\n" % (
                        "accepted a changed" if wrong else "refused our", bits))
                    return 1
            for name in ("p", "q"):
                prime = openssl("prime", "-hex", text[name])
                if b"is not prime" in prime.stdout or \
                        b"is prime" not in prime.stdout:
                    sys.stderr.write("rsa-keygen %d: %s is not prime to "
                                     "openssl\n" % (bits, name))
                    return 1
            with open(key, "wb") as handle:
                handle.write(rsa_private_key_der(
                    [number[name] for name in names]))
            msg_path = os.path.join(scratch, "msg")
            with open(msg_path, "wb") as handle:
                handle.write(b"sample")
            theirs = openssl("dgst", "-" + hash_name, "-sign", key,
                             "-keyform", "DER", msg_path)
            ours = subprocess.run(
                [signer, "key-sign-pkcs1", hash_name]
                + [text[name] for name in ("n", "e", "d", "p", "q", "dp",
                                           "dq", "qinv")]
                + ["73616d706c65"], capture_output=True, text=True)
            if (theirs.returncode != 0 or ours.returncode != 0
                    or theirs.stdout.hex() != ours.stdout.strip()):
                sys.stderr.write("rsa-keygen %d: signatures differ\n" % bits)
                return 1
            print("rsa-keygen %d checked" % bits)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    saw("rsa_keygen")
    return 0


def openssl_aes_cbc(bits, key_hex, iv_hex, message, decrypt):
    command = [
        "openssl", "enc", "-aes-%s-cbc" % bits, "-K", key_hex, "-iv", iv_hex,
        "-nopad", "-nosalt"]
    if decrypt:
        command.append("-d")
    proc = subprocess.run(
        oracle_env.command("openssl", command),
        input=message, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    return proc.stdout.hex()


def library_aes_cbc(binary, direction, bits, key_hex, iv_hex, message_hex):
    proc = subprocess.run(
        [binary, direction, bits, key_hex, iv_hex, message_hex],
        capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        sys.stderr.write("aes-cbc helper exited %s\n" % proc.returncode)
        raise SystemExit(1)
    return proc.stdout.strip()


def diff_cbc():
    saw("aes_cbc")
    binary = os.environ["GSEC_AES_CBC_BIN"]
    cases = [
        ("128", "000102030405060708090a0b0c0d0e0f",
         "00000000000000000000000000000001",
         bytes.fromhex("68656c6c6f20636263206d6f64652121")),
        ("256",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "0f0e0d0c0b0a09080706050403020100",
         bytes.fromhex("61" * 32)),
        ("128", "00" * 16, "00" * 16, b""),
    ]
    for bits, key, iv, message in cases:
        want = openssl_aes_cbc(bits, key, iv, message, False)
        got = library_aes_cbc(binary, "encrypt", bits, key, iv, message.hex())
        # A zero-length message is a zero-length ciphertext. hex_equal
        # refuses two empty strings, which is the right refusal for a tag.
        if message == b"":
            encrypt_ok = got == "" and want == ""
        else:
            encrypt_ok = compare.hex_equal(got, want)
        if not encrypt_ok:
            sys.stderr.write("aes-cbc %s encrypt is %s, openssl says %s\n"
                % (bits, got, want))
            return 1
        back = library_aes_cbc(binary, "decrypt", bits, key, iv, got)
        if message == b"":
            decrypt_ok = back == ""
        else:
            decrypt_ok = compare.hex_equal(back, message.hex())
        if not decrypt_ok:
            sys.stderr.write("aes-cbc %s decrypt is %s\n" % (bits, back))
            return 1
        print("aes-cbc %s %s" % (bits, want if want else "(empty)"))
    if AES_ONLY:
        return finish_aes()
    return diff_des()


def finish_aes():
    missing = [name for name in AES_SECTIONS if name not in SEEN]
    if missing:
        sys.stderr.write("aes oracle sections not reached: %s\n" % missing)
        return 1
    print("aes sections %s" % " ".join(AES_SECTIONS))
    return 0


def openssl_des(mode, key_hex, iv_hex, message):
    flag = {
        "ecb": "-des-ecb",
        "cbc": "-des-cbc",
        "ede3": "-des-ede3",
        "ede3-cbc": "-des-ede3-cbc",
        "ede2": "-des-ede",
        "ede2-cbc": "-des-ede-cbc",
    }[mode]
    command = [
        "openssl", "enc", "-provider", "legacy", "-provider", "default",
        flag, "-K", key_hex, "-nopad", "-nosalt"]
    if iv_hex is not None:
        command.extend(["-iv", iv_hex])
    proc = subprocess.run(
        oracle_env.command("openssl", command),
        input=message, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    return proc.stdout.hex()


def library_des(binary, mode, direction, key_hex, iv_hex, message_hex):
    proc = subprocess.run(
        [binary, mode, direction, key_hex, iv_hex, message_hex],
        capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        sys.stderr.write("des helper exited %s\n" % proc.returncode)
        raise SystemExit(1)
    return proc.stdout.strip()


def diff_des():
    saw("des")
    binary = os.environ["GSEC_DES_BIN"]
    path = os.path.join(oracle_env.ROOT, "tests", "data", "vectors", "des.vec")
    cases = load_cases(path)
    if len(cases) < 4:
        sys.stderr.write("des.vec has %s cases\n" % len(cases))
        return 1
    for case in cases:
        mode = case["mode"]
        iv = case["iv"]
        message = bytes.fromhex(case["pt"])
        iv_arg = None if iv == "-" else iv
        want = openssl_des(mode, case["key"], iv_arg, message)
        got = library_des(binary, mode, "encrypt", case["key"], iv, case["pt"])
        if not compare.hex_equal(got, want) or not compare.hex_equal(want, case["ct"]):
            sys.stderr.write("des %s is %s, openssl says %s, file says %s\n" % (
                case["name"], got, want, case["ct"]))
            return 1
        print("des %s %s" % (case["name"], want))
    return diff_rc2()


def openssl_rc4(key_hex, message):
    command = [
        "openssl", "enc", "-provider", "legacy", "-provider", "default",
        "-rc4", "-K", key_hex, "-nopad", "-nosalt"]
    proc = subprocess.run(
        oracle_env.command("openssl", command),
        input=message, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(1)
    return proc.stdout.hex()


def library_rc4(binary, key_hex, message_hex):
    proc = subprocess.run(
        [binary, key_hex, message_hex], capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(1)
    return proc.stdout.strip()


def diff_rc4():
    saw("rc4")
    binary = os.environ["GSEC_RC4_BIN"]
    message = bytes.fromhex("61" * 16)
    key = "0102030405060708090a0b0c0d0e0f10"
    want = openssl_rc4(key, message)
    got = library_rc4(binary, key, message.hex())
    if not compare.hex_equal(got, want):
        sys.stderr.write("rc4 is %s, openssl says %s\n" % (got, want))
        return 1
    evp = subprocess.run(oracle_env.command("openssl", [
        "rc4-evp", key, message.hex()]), capture_output=True, text=True)
    if evp.returncode != 0 or not compare.hex_equal(evp.stdout.strip(), want):
        sys.stderr.write("rc4-evp is %s, openssl enc says %s\n" % (
            evp.stdout.strip(), want))
        return 1
    if diff_rc4_vec(binary) != 0:
        return 1
    print("rc4 %s" % want)
    return diff_scrypt()


def openssl_scrypt(password, salt, n, r, p, dk_len):
    command = [
        "openssl", "kdf", "-keylen", str(dk_len),
        "-kdfopt", "pass:%s" % password,
        "-kdfopt", "salt:%s" % salt,
        "-kdfopt", "n:%s" % n,
        "-kdfopt", "r:%s" % r,
        "-kdfopt", "p:%s" % p,
        "SCRYPT"]
    proc = subprocess.run(
        oracle_env.command("openssl", command), capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(1)
    return proc.stdout.strip().replace(":", "").lower()


def library_scrypt(binary, password_hex, salt_hex, n, r, p, dk_len):
    proc = subprocess.run(
        [binary, password_hex, salt_hex, str(n), str(r), str(p), str(dk_len)],
        capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(1)
    return proc.stdout.strip()


def diff_scrypt():
    saw("scrypt")
    binary = os.environ["GSEC_SCRYPT_BIN"]
    want = openssl_scrypt("password", "NaCl", 1024, 8, 16, 64)
    got = library_scrypt(binary, "70617373776f7264", "4e61436c", 1024, 8, 16, 64)
    if not compare.hex_equal(got, want):
        sys.stderr.write("scrypt is %s, openssl says %s\n" % (got, want))
        return 1
    print("scrypt %s" % want)
    return diff_argon2()


def diff_argon2():
    saw("argon2")
    binary = os.environ["GSEC_ARGON2_BIN"]
    names = {0: ("d", "ARGON2D"), 1: ("i", "ARGON2I"), 2: ("id", "ARGON2ID")}
    path = os.path.join(oracle_env.ROOT, "tests", "data", "vectors", "argon2.vec")
    cases = load_cases(path)
    if len(cases) < 6:
        sys.stderr.write("argon2.vec has %s cases\n" % len(cases))
        return 1
    for case in cases:
        version = int(case.get("version", "13"), 16)
        kind, openssl_name = names[int(case["type"])]
        prefix = "v10" if version == 0x10 else "v13"
        command = [
            "openssl", "kdf", "-keylen", str(len(case["tag"]) // 2),
            "-kdfopt", "hexpass:" + case["password"],
            "-kdfopt", "hexsalt:" + case["salt"],
            "-kdfopt", "hexsecret:" + case["secret"],
            "-kdfopt", "hexad:" + case["ad"],
            "-kdfopt", "iter:" + case["passes"],
            "-kdfopt", "memcost:" + case["memory"],
            "-kdfopt", "lanes:" + case["lanes"],
            "-kdfopt", "threads:1",
            "-kdfopt", "version:" + str(version),
            openssl_name]
        proc = subprocess.run(
            oracle_env.command("openssl", command), capture_output=True, text=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return 1
        want = proc.stdout.strip().replace(":", "").lower()
        got = subprocess.run([
            binary, prefix, kind, case["password"], case["salt"],
            case["memory"], case["passes"], case["lanes"],
            str(len(case["tag"]) // 2), case["secret"], case["ad"]],
            capture_output=True, text=True)
        if got.returncode != 0 or not compare.hex_equal(got.stdout.strip(), want) \
                or not compare.hex_equal(want, case["tag"]):
            sys.stderr.write("argon2 %s is %s, openssl says %s, file says %s\n" % (
                case["name"], got.stdout.strip(), want, case["tag"]))
            return 1
        print("argon2 %s %s" % (case["name"], want))
    return diff_bcrypt()


BCRYPT_ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def bcrypt_encode(raw):
    out = []
    index = 0
    size = len(raw)
    while index < size:
        first = raw[index]
        second = raw[index + 1] if index + 1 < size else 0
        third = raw[index + 2] if index + 2 < size else 0
        out.append(BCRYPT_ALPHABET[first >> 2])
        out.append(BCRYPT_ALPHABET[((first & 0x03) << 4) | (second >> 4)])
        if index + 1 >= size:
            break
        out.append(BCRYPT_ALPHABET[((second & 0x0f) << 2) | (third >> 6)])
        if index + 2 >= size:
            break
        out.append(BCRYPT_ALPHABET[third & 0x3f])
        index += 3
    return "".join(out)


def bcrypt_decode(text, nbytes):
    index = {char: pos for pos, char in enumerate(BCRYPT_ALPHABET)}
    raw = bytearray()
    cursor = 0
    while len(raw) < nbytes:
        first = index[text[cursor]]
        cursor += 1
        second = index[text[cursor]]
        cursor += 1
        raw.append((first << 2) | ((second & 0x30) >> 4))
        if len(raw) >= nbytes:
            break
        third = index[text[cursor]]
        cursor += 1
        raw.append(((second & 0x0f) << 4) | ((third & 0x3c) >> 2))
        if len(raw) >= nbytes:
            break
        fourth = index[text[cursor]]
        cursor += 1
        raw.append(((third & 0x03) << 6) | fourth)
    return bytes(raw)


def diff_bcrypt():
    saw("bcrypt")
    """Compare the first 23 ciphertext bytes with libxcrypt.

    A modular-crypt string stores 23 of the 24 bytes. The function
    column is what the example runs. The prefix column is what libxcrypt
    is asked. $2y$ is the $2b$ function.
    """
    binary = os.environ["GSEC_BCRYPT_BIN"]
    stars = bytes.fromhex("1041" * 8)
    high = bytes.fromhex("05030085d5ed4c176b2ac3cbee47291c")
    cases = (
        ("2b", "2b", "-", stars, 5),
        ("2a", "2a", "-", stars, 5),
        ("2b", "2y", "-", stars, 5),
        ("2b", "2b", "552a552a", stars, 5),
        ("2a", "2a", "552a552a", stars, 5),
        ("2x", "2x", "552a552a", stars, 5),
        ("2b", "2b", "ffffa3", high, 5),
        ("2a", "2a", "ffffa3", high, 5),
        ("2x", "2x", "ffffa3", high, 5),
        ("2b", "2y", "ffffa3", high, 5),
        ("2b", "2b", "80", high, 5),
        ("2x", "2x", "80", high, 5),
    )
    for function, prefix, password, salt, cost in cases:
        setting = "$%s$%02d$%s" % (prefix, cost, bcrypt_encode(salt))
        proc = subprocess.run(oracle_env.command("openssl", [
            "crypt-bcrypt", password, setting]), capture_output=True, text=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return 1
        text = proc.stdout.strip()
        if not text.startswith(setting) or len(text) != len(setting) + 31:
            sys.stderr.write("libcrypt returned %s\n" % text)
            return 1
        want = bcrypt_decode(text[len(setting):], 23).hex()
        got = subprocess.run(
            [binary, function, password, salt.hex(), str(cost)],
            capture_output=True, text=True)
        if got.returncode != 0 or not got.stdout.strip().startswith(want):
            sys.stderr.write("bcrypt %s/%s is %s, libcrypt says %s\n" % (
                function, prefix, got.stdout.strip(), want))
            return 1
        if len(got.stdout.strip()) != 48:
            sys.stderr.write("bcrypt wrote %s\n" % got.stdout.strip())
            return 1
        print("bcrypt %s/%s %s" % (function, prefix, want))
    return diff_oaep()


def diff_ecdh_p384():
    saw("ecdh_p384")
    binary = os.environ.get("GSEC_ECDH_P384_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_ECDH_P384_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_ECDH_P384]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write("wycheproof ecdh_secp384r1_ecpoint_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        for case in group["tests"]:
            checked += 1
            code, text = library_ecdh_p256(binary, case["private"], case["public"])
            shared = text.strip()
            if case["result"] == "valid":
                if code != 0 or not compare.hex_equal(shared, case["shared"]):
                    sys.stderr.write(
                        "ecdh-p384 tc %s exited %s\n" % (case["tcId"], code))
                    return 1
                continue
            if case["result"] in ("invalid", "acceptable"):
                if code == 0:
                    sys.stderr.write(
                        "ecdh-p384 tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            sys.stderr.write(
                "ecdh-p384 tc %s has result %s\n" % (case["tcId"], case["result"]))
            return 1
    if checked < 790:
        sys.stderr.write("ecdh-p384 checked %s wycheproof cases\n" % checked)
        return 1
    print("ecdh-p384 wycheproof %s" % checked)
    return diff_ecdh_p521()


def diff_ecdh_p521():
    saw("ecdh_p521")
    binary = os.environ.get("GSEC_ECDH_P521_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_ECDH_P521_BIN is not set\n")
        return 1
    proc = subprocess.run(
        oracle_env.command("wycheproof", ["cat", WYCHEPROOF_ECDH_P521]),
        capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        return 1
    try:
        data = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as error:
        sys.stderr.write("wycheproof ecdh_secp521r1_ecpoint_test.json: %s\n" % error)
        return 1
    checked = 0
    for group in data["testGroups"]:
        for case in group["tests"]:
            checked += 1
            code, text = library_ecdh_p256(binary, case["private"], case["public"])
            shared = text.strip()
            if case["result"] == "valid":
                if code != 0 or not compare.hex_equal(shared, case["shared"]):
                    sys.stderr.write(
                        "ecdh-p521 tc %s exited %s\n" % (case["tcId"], code))
                    return 1
                continue
            if case["result"] in ("invalid", "acceptable"):
                if code == 0:
                    sys.stderr.write(
                        "ecdh-p521 tc %s was accepted\n" % case["tcId"])
                    return 1
                continue
            sys.stderr.write(
                "ecdh-p521 tc %s has result %s\n" % (case["tcId"], case["result"]))
            return 1
    if checked < 661:
        sys.stderr.write("ecdh-p521 checked %s wycheproof cases\n" % checked)
        return 1
    print("ecdh-p521 wycheproof %s" % checked)
    return diff_ecdsa_p256()


def library_oaep(binary, hash_name, mgf_name, private, label, cipher):
    proc = subprocess.run([
        binary, "decrypt-oaep", hash_name, mgf_name, private["modulus"],
        private["publicExponent"], private["privateExponent"],
        label if label else "-", cipher], capture_output=True, text=True)
    return proc.returncode, proc.stdout.strip()


def diff_oaep():
    saw("rsa_oaep")
    binary = os.environ.get("GSEC_RSA_CRYPT_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_RSA_CRYPT_BIN is not set\n")
        return 1
    checked = 0
    for filename in OAEP_FILES:
        proc = subprocess.run(oracle_env.command("wycheproof", [
            "cat", "/opt/wycheproof/testvectors_v1/" + filename]),
            capture_output=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
            return 1
        try:
            data = json.loads(proc.stdout.decode("utf-8"))
        except json.JSONDecodeError as error:
            sys.stderr.write("wycheproof %s: %s\n" % (filename, error))
            return 1
        for group in data["testGroups"]:
            hash_name = HASH_NAME.get(group["sha"])
            mgf_name = HASH_NAME.get(group["mgfSha"])
            if hash_name is None or mgf_name is None:
                sys.stderr.write("oaep %s has hash %s mgf %s\n" % (
                    filename, group.get("sha"), group.get("mgfSha")))
                return 1
            private = group["privateKey"]
            for case in group["tests"]:
                checked += 1
                code, text = library_oaep(
                    binary, hash_name, mgf_name, private, case["label"], case["ct"])
                if case["result"] == "valid":
                    if code != 0 or text.lower() != case["msg"].lower():
                        sys.stderr.write(
                            "oaep %s tc %s exited %s\n" % (filename, case["tcId"], code))
                        return 1
                    if text == "" and case["msg"] != "":
                        return 1
                    continue
                if case["result"] == "invalid":
                    if code == 0:
                        sys.stderr.write(
                            "oaep %s tc %s was accepted\n" % (filename, case["tcId"]))
                        return 1
                    continue
                sys.stderr.write(
                    "oaep %s tc %s has result %s\n" % (
                        filename, case["tcId"], case["result"]))
                return 1
    if checked < 502:
        sys.stderr.write("oaep checked %s wycheproof cases\n" % checked)
        return 1
    print("oaep wycheproof %s" % checked)
    return diff_rsaes()


def diff_rsaes():
    saw("rsa_pkcs1_v15")
    """Encrypt with OpenSSL and decrypt here. PKCS#1 v1.5 has no Wycheproof cases."""
    binary = os.environ["GSEC_RSA_CRYPT_BIN"]
    scratch = tempfile.mkdtemp(prefix="gsec-rsaes-")
    try:
        key = os.path.join(scratch, "key.pem")
        msg_path = os.path.join(scratch, "msg")
        ct_path = os.path.join(scratch, "ct")
        made = subprocess.run(oracle_env.command("openssl", [
            "openssl", "genpkey", "-algorithm", "RSA",
            "-pkeyopt", "rsa_keygen_bits:2048", "-out", key,
        ], scratch=scratch), capture_output=True)
        if made.returncode != 0:
            sys.stderr.write(made.stderr.decode("utf-8", "replace"))
            return 1
        shown = subprocess.run(oracle_env.command("openssl", [
            "openssl", "pkey", "-in", key, "-noout", "-text",
        ], scratch=scratch), capture_output=True)
        if shown.returncode != 0:
            sys.stderr.write(shown.stderr.decode("utf-8", "replace"))
            return 1
        text = shown.stdout.decode("utf-8", "replace")
        modulus = rsa_text_block(text, "modulus")
        public = rsa_text_block(text, "publicExponent")
        private = rsa_text_block(text, "privateExponent")
        if modulus is None or public is None or private is None:
            sys.stderr.write("openssl did not print an RSA key\n")
            return 1
        for label, padding, message in (
                ("pkcs1", ["-pkeyopt", "rsa_padding_mode:pkcs1"], b"oracle-pkcs1"),
                ("oaep", [
                    "-pkeyopt", "rsa_padding_mode:oaep",
                    "-pkeyopt", "rsa_oaep_md:sha256",
                    "-pkeyopt", "rsa_mgf1_md:sha256"], b"oracle-oaep")):
            with open(msg_path, "wb") as handle:
                handle.write(message)
            enc = subprocess.run(oracle_env.command("openssl", [
                "openssl", "pkeyutl", "-encrypt", "-inkey", key,
                "-in", msg_path, "-out", ct_path] + padding,
                scratch=scratch), capture_output=True)
            if enc.returncode != 0:
                sys.stderr.write(enc.stderr.decode("utf-8", "replace"))
                return 1
            cipher = open(ct_path, "rb").read().hex()
            if label == "pkcs1":
                command = [binary, "decrypt-pkcs1", modulus, public, private, cipher]
            else:
                command = [
                    binary, "decrypt-oaep", "sha256", "sha256", modulus, public,
                    private, "-", cipher]
            got = subprocess.run(command, capture_output=True, text=True)
            if got.returncode != 0 or got.stdout.strip() != message.hex():
                sys.stderr.write("rsaes %s decrypted %s\n" % (label, got.stdout.strip()))
                return 1
            print("rsaes %s %s" % (label, message.hex()))
            if label != "pkcs1":
                continue
            # A bad padding has a message too, and OpenSSL derives it the same
            # way, so the substitute is compared as well as the real one.
            for at in (0, 1, 64, 200, 255):
                bad = bytearray.fromhex(cipher)
                bad[at] ^= 1
                if bytes(bad).hex() >= modulus.lstrip("0"):
                    continue
                with open(ct_path, "wb") as handle:
                    handle.write(bytes(bad))
                dec = subprocess.run(oracle_env.command("openssl", [
                    "openssl", "pkeyutl", "-decrypt", "-inkey", key,
                    "-in", ct_path, "-pkeyopt", "rsa_padding_mode:pkcs1"],
                    scratch=scratch), capture_output=True)
                got = subprocess.run([binary, "decrypt-pkcs1", modulus, public,
                    private, bytes(bad).hex()], capture_output=True, text=True)
                if (dec.returncode != 0 or got.returncode != 0 or
                        got.stdout.strip() != dec.stdout.hex()):
                    sys.stderr.write("rsaes substitute at %d is %s, openssl "
                        "says %s\n" % (at, got.stdout.strip(),
                        dec.stdout.hex()))
                    return 1
                print("rsaes substitute %d %s" % (at, dec.stdout.hex()))
    finally:
        shutil.rmtree(scratch)
    return diff_rc4_done()


def diff_rc4_vec(binary):
    path = os.path.join(oracle_env.ROOT, "tests", "data", "vectors", "rc4.vec")
    current = {}
    cases = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            key, value = line.split(None, 1)
            if key == "case":
                if current:
                    cases.append(current)
                current = {"name": value}
            elif key in ("key", "pt", "ct"):
                current[key] = value
    if current:
        cases.append(current)
    if len(cases) < 2:
        sys.stderr.write("rc4.vec has %s cases\n" % len(cases))
        return 1
    for case in cases:
        evp = subprocess.run(oracle_env.command("openssl", [
            "rc4-evp", case["key"], case["pt"]]), capture_output=True, text=True)
        got = library_rc4(binary, case["key"], case["pt"])
        want = evp.stdout.strip()
        if evp.returncode != 0 or not compare.hex_equal(got, want) \
                or not compare.hex_equal(want, case["ct"]):
            sys.stderr.write("rc4 %s is %s, openssl says %s, file says %s\n" % (
                case["name"], got, want, case["ct"]))
            return 1
        print("rc4 %s %s" % (case["name"], want))
    return 0


def diff_rc4_done():
    return diff_wycheproof_macs()


def enough(name, checked, minimum):
    if checked < minimum:
        sys.stderr.write("%s checked %s of %s\n" % (name, checked, minimum))
        return False
    print("%s %s" % (name, checked))
    return True


def diff_wycheproof_macs():
    """HMAC, HKDF, and PBKDF2 against the pinned files.

    An invalid HMAC case is a tag that is wrong, so the computed tag must not
    be it. An invalid HKDF case asks for too much, so there is no output.
    """
    hmac = os.environ["GSEC_HMAC_BIN"]
    for name, alg, minimum in HMAC_FILES:
        data = load_wycheproof(name)
        if data is None:
            return 1
        checked = 0
        digest = {"sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96,
            "sha512": 128, "sha3_224": 56, "sha3_256": 64, "sha3_384": 96,
            "sha3_512": 128}[alg]
        for group in data["testGroups"]:
            for case in group["tests"]:
                checked += 1
                got = library_hmac(hmac, alg, case["key"] or "-",
                    bytes.fromhex(case["msg"]), None, digest)
                same = got[:len(case["tag"])] == case["tag"]
                if same != (case["result"] == "valid"):
                    sys.stderr.write("hmac %s tc %s is %s\n" % (
                        name, case["tcId"], got))
                    return 1
        if not enough(name, checked, minimum):
            return 1
    hkdf = os.environ["GSEC_HKDF_BIN"]
    for name, alg, minimum in HKDF_FILES:
        data = load_wycheproof(name)
        if data is None:
            return 1
        checked = 0
        refused = 0
        for group in data["testGroups"]:
            for case in group["tests"]:
                checked += 1
                if case["result"] != "valid":
                    proc = subprocess.run([hkdf, alg, case["ikm"],
                        case["salt"] or "-", case["info"] or "-",
                        str(case["size"])], capture_output=True)
                    if proc.returncode == 0 or proc.stdout.strip():
                        sys.stderr.write("hkdf %s tc %s was accepted\n" % (
                            name, case["tcId"]))
                        return 1
                    refused += 1
                    continue
                got = library_hkdf(hkdf, alg, case["ikm"] or "-",
                    case["salt"], case["info"], case["size"])
                if got != case["okm"]:
                    sys.stderr.write("hkdf %s tc %s is %s\n" % (
                        name, case["tcId"], got))
                    return 1
        if refused == 0:
            sys.stderr.write("hkdf %s refused nothing\n" % name)
            return 1
        if not enough(name, checked, minimum):
            return 1
    pbkdf2 = os.environ["GSEC_PBKDF2_BIN"]
    for name, alg, minimum in PBKDF2_FILES:
        data = load_wycheproof(name)
        if data is None:
            return 1
        checked = 0
        for group in data["testGroups"]:
            for case in group["tests"]:
                checked += 1
                got = library_pbkdf2(pbkdf2, alg, case["password"],
                    case["salt"], case["iterationCount"], case["dkLen"])
                if case["result"] != "valid" or got != case["dk"]:
                    sys.stderr.write("pbkdf2 %s tc %s is %s\n" % (
                        name, case["tcId"], got))
                    return 1
        if not enough(name, checked, minimum):
            return 1
    return diff_wycheproof_rsaes()


def diff_wycheproof_rsaes():
    """PKCS#1 v1.5 decryption, where a bad padding is the subject.

    A valid case must give its message. An invalid one has a substitute
    message, and OpenSSL's is the same construction, so the two must agree.
    """
    binary = os.environ["GSEC_RSA_CRYPT_BIN"]
    scratch = tempfile.mkdtemp(prefix="gsec-rsaes-")
    substituted = 0
    refused_length = 0
    try:
        key_path = os.path.join(scratch, "key.der")
        ct_path = os.path.join(scratch, "ct")
        for name, minimum in RSAES_FILES:
            data = load_wycheproof(name)
            if data is None:
                return 1
            checked = 0
            for group in data["testGroups"]:
                private = group["privateKey"]
                with open(key_path, "wb") as handle:
                    handle.write(bytes.fromhex(group["privateKeyPkcs8"]))
                for case in group["tests"]:
                    checked += 1
                    got = subprocess.run([binary, "decrypt-pkcs1",
                        private["modulus"], private["publicExponent"],
                        private["privateExponent"], case["ct"]],
                        capture_output=True, text=True)
                    if case["result"] == "valid":
                        if got.returncode != 0 or \
                                got.stdout.strip() != case["msg"]:
                            sys.stderr.write("rsaes %s tc %s is %s\n" % (
                                name, case["tcId"], got.stdout.strip()))
                            return 1
                        continue
                    modulus_len = len(private["modulus"].lstrip("0")) + 1 >> 1
                    if len(case["ct"]) // 2 != modulus_len:
                        # RFC 8017 7.2.2 step 1: a ciphertext that is not the
                        # modulus length is a decryption error, and the length
                        # is public. OpenSSL pads it on the left and answers
                        # with a substitute instead, so it is not the judge.
                        if got.returncode == 0:
                            sys.stderr.write("rsaes %s tc %s, %s bytes, was "
                                "decrypted\n" % (name, case["tcId"],
                                len(case["ct"]) // 2))
                            return 1
                        refused_length += 1
                        continue
                    with open(ct_path, "wb") as handle:
                        handle.write(bytes.fromhex(case["ct"]))
                    ref = subprocess.run(oracle_env.command("openssl", [
                        "openssl", "pkeyutl", "-decrypt", "-keyform", "DER",
                        "-inkey", key_path, "-in", ct_path, "-pkeyopt",
                        "rsa_padding_mode:pkcs1"], scratch=scratch),
                        capture_output=True)
                    if (ref.returncode == 0) != (got.returncode == 0) or (
                            ref.returncode == 0 and
                            got.stdout.strip() != ref.stdout.hex()):
                        sys.stderr.write(
                            "rsaes %s tc %s is %s %s, openssl says %s %s\n" % (
                            name, case["tcId"], got.returncode,
                            got.stdout.strip(), ref.returncode,
                            ref.stdout.hex()))
                        return 1
                    substituted += 1 if ref.returncode == 0 else 0
            if not enough(name, checked, minimum):
                return 1
    finally:
        shutil.rmtree(scratch)
    if substituted < 20:
        sys.stderr.write("rsaes compared %s substitutes\n" % substituted)
        return 1
    if refused_length == 0:
        sys.stderr.write("rsaes refused no ciphertext of the wrong length\n")
        return 1
    print("rsaes substitutes %s, wrong lengths refused %s" % (substituted,
        refused_length))
    return diff_wycheproof_ecdsa_digest()


def diff_wycheproof_ecdsa_digest():
    for name, variable, length, minimum in ECDSA_DIGEST_FILES:
        binary = os.environ[variable]
        data = load_wycheproof(name)
        if data is None:
            return 1
        checked = 0
        for group in data["testGroups"]:
            if group["sha"] != "SHA-512":
                sys.stderr.write("%s group hash is %s\n" % (name, group["sha"]))
                return 1
            for case in group["tests"]:
                checked += 1
                proc = subprocess.run([binary, "verify-sha512",
                    group["publicKey"]["uncompressed"], case["msg"] or "-",
                    case["sig"] or "-"], capture_output=True)
                if (proc.returncode == 0) != (case["result"] == "valid"):
                    sys.stderr.write("ecdsa %s tc %s exited %s\n" % (
                        name, case["tcId"], proc.returncode))
                    return 1
        if not enough(name, checked, minimum):
            return 1
    return diff_mlkem()


def diff_ed25519_file(binary):
    """Ask OpenSSL to accept the committed RFC 8032 signatures.

    Wycheproof's file is pure Ed25519. The context and prehash cases
    live in ed25519.vec. `ed25519-evp` is the judge because
    `openssl pkeyutl -rawin` refuses a zero-length message.
    """
    path = os.path.join(oracle_env.ROOT, "tests", "data", "vectors", "ed25519.vec")
    cases = load_cases(path)
    saw_mode = set()
    for case in cases:
        mode = case.get("mode", "pure")
        saw_mode.add(mode)
        context = case.get("context", "-")
        message = "-" if case["msg"] == "-" else case["msg"]
        if mode == "pure":
            command = [binary, "verify", case["public"], case["sig"], message]
        elif mode in ("ctx", "ph"):
            command = [binary, "verify-" + mode, case["public"], case["sig"],
                context, message]
        else:
            sys.stderr.write("ed25519 %s has mode %s\n" % (case["name"], mode))
            return 1
        checked = subprocess.run(oracle_env.command("openssl", [
            "ed25519-evp", mode, case["public"], case["sig"], context, message,
        ]), capture_output=True)
        library = subprocess.run(command, capture_output=True)
        if checked.returncode != 0 or library.returncode != 0:
            sys.stderr.write("ed25519 %s openssl %s library %s\n" % (
                case["name"], checked.returncode, library.returncode))
            sys.stderr.write(checked.stderr.decode("utf-8", "replace"))
            return 1
        print("ed25519 %s" % case["name"])
    if saw_mode != {"pure", "ctx", "ph"}:
        sys.stderr.write("ed25519.vec modes are %s\n" % sorted(saw_mode))
        return 1
    return 0


def diff_rc2():
    saw("rc2")
    binary = os.environ["GSEC_RC2_BIN"]
    path = os.path.join(oracle_env.ROOT, "tests", "data", "vectors", "rc2.vec")
    cases = load_cases(path)
    if len(cases) < 7:
        sys.stderr.write("rc2.vec has %s cases\n" % len(cases))
        return 1
    for case in cases:
        reference = subprocess.run(oracle_env.command("openssl", [
            "rc2-evp", "ecb", case["effective"], case["key"], "-", case["pt"],
        ]), capture_output=True, text=True)
        got = subprocess.run([
            binary, "ecb", case["effective"], case["key"], "-", case["pt"]],
            capture_output=True, text=True)
        want = reference.stdout.strip()
        if reference.returncode != 0 or got.returncode != 0 \
                or not compare.hex_equal(got.stdout.strip(), want) \
                or not compare.hex_equal(want, case["ct"]):
            sys.stderr.write("rc2 %s is %s, openssl says %s, file says %s\n" % (
                case["name"], got.stdout.strip(), want, case["ct"]))
            return 1
        print("rc2 %s %s" % (case["name"], want))
    return diff_rc4()


# ML-KEM-512, ML-KEM-768 and ML-KEM-1024. Each set's four Wycheproof files run through
# the library, by way of tools/oracle/mlkem_main.c, which adds FIPS 203's
# deterministic forms to the example program (the key-generation cases give d
# and z, and the encapsulation cases m). Then OpenSSL and this library exchange
# keys both ways: a key either one generated is encapsulated to by the other
# and decapsulated by the one that made it. A case this library cannot be
# asked, a seed of the wrong length (it takes no seed), is counted, said, and
# kept in the denominator.
#
# Each row: the set, the lengths of ek, dk and c, where c2 starts in c, the
# last byte of the OID, and the pinned counts: seeds not asked, and the least
# each file may hold.
MlkemSet = collections.namedtuple("MlkemSet", "n ek_len dk_len ct_len c2 "
    "oid_byte not_asked keygen_cases test_cases encaps_cases decaps_cases")
MLKEM_SETS = (
    MlkemSet("512", 800, 1632, 768, 640, 0x01, 20, 100, 200, 261, 9),
    MlkemSet("768", 1184, 2400, 1088, 960, 0x02, 20, 100, 201, 265, 9),
    MlkemSet("1024", 1568, 3168, 1568, 1408, 0x03, 20, 100, 202, 269, 9),
)


def mlkem_files(n):
    return tuple("mlkem_%s_%s.json" % (n, part) for part in
        ("keygen_seed_test", "test", "encaps_test",
         "semi_expanded_decaps_test"))


def der(tag, value):
    n = len(value)
    if n < 128:
        head = bytes([n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + head + value


def mlkem_oid(kem):
    """id-alg-ml-kem-512, -768 or -1024, 2.16.840.1.101.3.4.4.1, .2 or .3,
    in DER."""
    return bytes.fromhex("06096086480165030404") + bytes([kem.oid_byte])


def mlkem_spki(kem, ek):
    """SubjectPublicKeyInfo for a raw ML-KEM key (RFC 5280 framing, the
    algorithm identifier with no parameters)."""
    return der(0x30, der(0x30, mlkem_oid(kem)) + der(0x03, b"\0" + ek))


def mlkem_pkcs8(kem, dk):
    """PKCS#8 for a raw decapsulation key, in its expandedKey form."""
    return der(0x30, der(0x02, b"\0") + der(0x30, mlkem_oid(kem))
        + der(0x04, der(0x04, dk)))


def openssl_text_block(text, label):
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != label + ":":
            continue
        chunks = []
        cursor = index + 1
        while cursor < len(lines) and lines[cursor].startswith(" "):
            chunks.append(lines[cursor].strip().replace(":", ""))
            cursor += 1
        return bytes.fromhex("".join(chunks))
    return None


def mlkem_run(binary, kem, *args):
    proc = subprocess.run([binary, kem.n] + list(args), capture_output=True,
        text=True)
    return proc.returncode, proc.stdout.split()


def mlkem_wycheproof(binary, kem):
    counts = {}
    passed = {}
    not_asked = 0
    keygen_file, test_file, encaps_file, _ = mlkem_files(kem.n)
    for name in mlkem_files(kem.n):
        if check_wycheproof_file("/opt/wycheproof/testvectors_v1/" + name,
                "testvectors_v1/" + name):
            return None
        data = load_wycheproof(name)
        if data is None:
            return None
        checked = 0
        agreed = 0
        for group in data["testGroups"]:
            if group.get("parameterSet") != "ML-KEM-" + kem.n:
                sys.stderr.write("%s group is %s\n" % (
                    name, group.get("parameterSet")))
                return None
            for case in group["tests"]:
                checked += 1
                where = "%s tc %s" % (name, case["tcId"])
                valid = case["result"] == "valid"
                if case["result"] not in ("valid", "invalid"):
                    sys.stderr.write("%s has result %s\n" % (
                        where, case["result"]))
                    return None
                if name == keygen_file:
                    code, out = mlkem_run(binary, kem, "keygen-seed", case["seed"])
                    if not valid or code != 0 or len(out) != 2 or \
                            not compare.hex_equal(out[0], case["ek"]) or \
                            not compare.hex_equal(out[1], case["dk"]):
                        sys.stderr.write("%s exited %s\n" % (where, code))
                        return None
                elif name == test_file:
                    if len(case["seed"]) != 128:
                        if valid:
                            sys.stderr.write("%s: a valid seed of %s bytes\n"
                                % (where, len(case["seed"]) // 2))
                            return None
                        not_asked += 1
                        continue
                    code, keys = mlkem_run(binary, kem, "keygen-seed", case["seed"])
                    if code != 0 or len(keys) != 2 or \
                            not compare.hex_equal(keys[0], case["ek"]):
                        sys.stderr.write("%s keygen exited %s\n" % (
                            where, code))
                        return None
                    code, out = mlkem_run(binary, kem, "decaps", keys[1],
                        case["c"] or "-")
                    if valid:
                        if code != 0 or len(out) != 1 or \
                                not compare.hex_equal(out[0], case["K"]):
                            sys.stderr.write("%s decaps exited %s\n" % (
                                where, code))
                            return None
                    elif code != 1 or len(case["c"]) == 2 * kem.ct_len:
                        sys.stderr.write(
                            "%s: an invalid case exited %s\n" % (where, code))
                        return None
                elif name == encaps_file:
                    code, out = mlkem_run(binary, kem, "encaps-m", case["ek"] or "-",
                        case["m"])
                    if valid:
                        if code != 0 or len(out) != 2 or \
                                not compare.hex_equal(out[0], case["c"]) or \
                                not compare.hex_equal(out[1], case["K"]):
                            sys.stderr.write("%s exited %s\n" % (where, code))
                            return None
                    else:
                        want = 1 if len(case["ek"]) != 2 * kem.ek_len else 4
                        if code != want:
                            sys.stderr.write("%s exited %s, not %s\n" % (
                                where, code, want))
                            return None
                        # The public call must refuse it the same way.
                        public, _ = mlkem_run(binary, kem, "encaps",
                            case["ek"] or "-")
                        if public != want:
                            sys.stderr.write("%s: encaps exited %s\n" % (
                                where, public))
                            return None
                else:
                    code, out = mlkem_run(binary, kem, "decaps", case["dk"] or "-",
                        case["c"] or "-")
                    if valid:
                        if code != 0 or len(out) != 1 or \
                                not compare.hex_equal(out[0], case["K"]):
                            sys.stderr.write("%s exited %s\n" % (where, code))
                            return None
                    else:
                        flags = case.get("flags", [])
                        want = 4 if "InvalidDecapsulationKey" in flags else 1
                        if code != want:
                            sys.stderr.write("%s exited %s, not %s\n" % (
                                where, code, want))
                            return None
                agreed += 1
        counts[name] = checked
        passed[name] = agreed
    return counts, passed, not_asked


def mlkem_flips(kem):
    """Each end of c, its middle, and either side of where c2 begins."""
    return (0, 1, kem.ct_len // 2, kem.c2 - 1, kem.c2, kem.ct_len - 1)


def mlkem_reject_both(binary, kem, run, ct, dk, key_args, honest, scratch, label):
    """Flip one bit of ct at each byte of mlkem_flips and decapsulate the
    result here and with OpenSSL: both must give the same key, and not the
    honest one (implicit rejection, FIPS 203 algorithm 18). Returns an error
    string, or None."""
    path = os.path.join(scratch, "flip-" + label)
    out_path = os.path.join(scratch, "flipss-" + label)
    for at in mlkem_flips(kem):
        changed = bytearray(ct)
        changed[at] ^= 1 << (at % 8)
        with open(path, "wb") as handle:
            handle.write(bytes(changed))
        opened = run(["openssl", "pkeyutl", "-decap"] + key_args +
            ["-in", path, "-secret", out_path])
        if opened.returncode != 0:
            return "%s: openssl -decap of a changed ciphertext: %s" % (
                label, opened.stderr.decode("utf-8", "replace"))
        with open(out_path, "rb") as handle:
            theirs = handle.read().hex()
        code, out = mlkem_run(binary, kem, "decaps", dk.hex(), changed.hex())
        if code != 0 or len(out) != 1:
            return "%s: decaps of a changed ciphertext exited %s" % (
                label, code)
        if not compare.hex_equal(out[0], theirs):
            return "%s: byte %s changed, OpenSSL rejected to another key" % (
                label, at)
        if compare.hex_equal(out[0], honest.hex()):
            return "%s: byte %s changed and the honest key came back" % (
                label, at)
    return None


def mlkem_openssl_round(binary, kem, scratch, round_number):
    """One exchange each way. Returns an error string, or None."""
    def run(argv):
        return subprocess.run(oracle_env.command("openssl", argv,
            scratch=scratch), capture_output=True)

    key = os.path.join(scratch, "key%s.pem" % round_number)
    pub = os.path.join(scratch, "pub%s.pem" % round_number)
    ct_path = os.path.join(scratch, "ct%s" % round_number)
    ss_path = os.path.join(scratch, "ss%s" % round_number)
    made = run(["openssl", "genpkey", "-algorithm", "ML-KEM-" + kem.n,
        "-out", key])
    if made.returncode != 0:
        return "openssl genpkey: " + made.stderr.decode("utf-8", "replace")
    shown = run(["openssl", "pkey", "-in", key, "-noout", "-text"])
    if shown.returncode != 0:
        return "openssl pkey -text failed"
    text = shown.stdout.decode("utf-8", "replace")
    dk = openssl_text_block(text, "dk")
    ek = openssl_text_block(text, "ek")
    if dk is None or ek is None or len(dk) != kem.dk_len \
            or len(ek) != kem.ek_len:
        return "openssl did not print an ML-KEM-%s key" % kem.n
    # This library encapsulates to OpenSSL's key; OpenSSL decapsulates.
    code, out = mlkem_run(binary, kem, "encaps", ek.hex())
    if code != 0 or len(out) != 2:
        return "encaps to an OpenSSL key exited %s" % code
    with open(ct_path, "wb") as handle:
        handle.write(bytes.fromhex(out[0]))
    opened = run(["openssl", "pkeyutl", "-decap", "-inkey", key,
        "-in", ct_path, "-secret", ss_path])
    if opened.returncode != 0:
        return "openssl -decap: " + opened.stderr.decode("utf-8", "replace")
    with open(ss_path, "rb") as handle:
        if not compare.hex_equal(handle.read().hex(), out[1]):
            return "OpenSSL decapsulated another secret from our ciphertext"
    # OpenSSL encapsulates to its own key; this library decapsulates.
    if run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub]).returncode:
        return "openssl pkey -pubout failed"
    sealed = run(["openssl", "pkeyutl", "-encap", "-pubin", "-inkey", pub,
        "-out", ct_path, "-secret", ss_path])
    if sealed.returncode != 0:
        return "openssl -encap: " + sealed.stderr.decode("utf-8", "replace")
    with open(ct_path, "rb") as handle:
        ct = handle.read()
    with open(ss_path, "rb") as handle:
        ss = handle.read()
    code, out = mlkem_run(binary, kem, "decaps", dk.hex(), ct.hex())
    if code != 0 or len(out) != 1 or not compare.hex_equal(out[0], ss.hex()):
        return "decaps of OpenSSL's ciphertext exited %s or differed" % code
    error = mlkem_reject_both(binary, kem, run, ct, dk, ["-inkey", key], ss,
        scratch, "openssl-key%s" % round_number)
    if error:
        return error
    # This library generates; OpenSSL reads both keys, encapsulates to the
    # public one and decapsulates what this library encapsulated.
    code, keys = mlkem_run(binary, kem, "keygen")
    if code != 0 or len(keys) != 2:
        return "keygen exited %s" % code
    ours_ek = bytes.fromhex(keys[0])
    ours_dk = bytes.fromhex(keys[1])
    spki = os.path.join(scratch, "ours%s.spki" % round_number)
    pk8 = os.path.join(scratch, "ours%s.pk8" % round_number)
    with open(spki, "wb") as handle:
        handle.write(mlkem_spki(kem, ours_ek))
    with open(pk8, "wb") as handle:
        handle.write(mlkem_pkcs8(kem, ours_dk))
    shown = run(["openssl", "pkey", "-inform", "DER", "-in", pk8, "-noout",
        "-text"])
    if shown.returncode != 0:
        return "openssl refused our decapsulation key: " + \
            shown.stderr.decode("utf-8", "replace")
    seen_ek = openssl_text_block(shown.stdout.decode("utf-8", "replace"), "ek")
    if seen_ek != ours_ek:
        return "OpenSSL reads another encapsulation key in our dk"
    sealed = run(["openssl", "pkeyutl", "-encap", "-pubin", "-keyform", "DER",
        "-inkey", spki, "-out", ct_path, "-secret", ss_path])
    if sealed.returncode != 0:
        return "openssl -encap to our key: " + \
            sealed.stderr.decode("utf-8", "replace")
    with open(ct_path, "rb") as handle:
        ct = handle.read()
    with open(ss_path, "rb") as handle:
        ss = handle.read()
    code, out = mlkem_run(binary, kem, "decaps", ours_dk.hex(), ct.hex())
    if code != 0 or len(out) != 1 or not compare.hex_equal(out[0], ss.hex()):
        return "decaps of OpenSSL's ciphertext to our key exited %s" % code
    code, out = mlkem_run(binary, kem, "encaps", ours_ek.hex())
    if code != 0 or len(out) != 2:
        return "encaps to our own key exited %s" % code
    with open(ct_path, "wb") as handle:
        handle.write(bytes.fromhex(out[0]))
    opened = run(["openssl", "pkeyutl", "-decap", "-keyform", "DER",
        "-inkey", pk8, "-in", ct_path, "-secret", ss_path])
    if opened.returncode != 0:
        return "openssl -decap with our key: " + \
            opened.stderr.decode("utf-8", "replace")
    with open(ss_path, "rb") as handle:
        if not compare.hex_equal(handle.read().hex(), out[1]):
            return "OpenSSL decapsulated another secret with our key"
    return mlkem_reject_both(binary, kem, run, bytes.fromhex(out[0]),
        ours_dk,
        ["-keyform", "DER", "-inkey", pk8], bytes.fromhex(out[1]), scratch,
        "our-key%s" % round_number)


def diff_mlkem():
    binary = os.environ.get("GSEC_MLKEM_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_MLKEM_BIN is not set\n")
        return 1
    for kem in MLKEM_SETS:
        saw("mlkem" + kem.n)
        if diff_mlkem_set(binary, kem):
            return 1
    return diff_mldsa()


def diff_mlkem_set(binary, kem):
    label = "mlkem" + kem.n
    result = mlkem_wycheproof(binary, kem)
    if result is None:
        return 1
    counts, passed, not_asked = result
    keygen_file, test_file, encaps_file, decaps_file = mlkem_files(kem.n)
    for name in mlkem_files(kem.n):
        asked = counts[name] - (not_asked if name == test_file else 0)
        print("%s wycheproof %s: %s cases, %s asked, %s passed" % (
            label, name, counts[name], asked, passed[name]))
        if passed[name] != asked:
            sys.stderr.write("%s wycheproof %s: %s asked, %s passed\n"
                % (label, name, asked, passed[name]))
            return 1
    # The test file's seeds of other than 64 bytes are for an API that takes
    # a seed; this one takes none. Pinned, so a new file that moves more
    # cases out of reach is seen.
    print("%s wycheproof seeds of another length, not asked (the library "
        "takes no seed): %s" % (label, not_asked))
    if not_asked != kem.not_asked:
        sys.stderr.write("%s wycheproof: %s not asked, pinned at %s\n"
            % (label, not_asked, kem.not_asked))
        return 1
    minimums = {
        keygen_file: kem.keygen_cases,
        test_file: kem.test_cases,
        encaps_file: kem.encaps_cases,
        decaps_file: kem.decaps_cases,
    }
    for name, minimum in minimums.items():
        if not enough(name, counts[name], minimum):
            return 1
    scratch = tempfile.mkdtemp(prefix="gsec-mlkem-")
    try:
        for round_number in range(3):
            error = mlkem_openssl_round(binary, kem, scratch, round_number)
            if error:
                sys.stderr.write("%s openssl: %s\n" % (label, error))
                return 1
        print("%s openssl both ways, 3 key pairs each, and %s changed "
            "ciphertexts per key, each rejected to the same key by both"
            % (label, len(mlkem_flips(kem))))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


# ML-DSA, the three parameter sets. Wycheproof's nine files run through the
# library, by way of tools/oracle/mldsa_main.c, which adds signing with given
# randomness and of a message representative to the example program; the
# public keys and seed-form private keys those files give in DER are also
# held to the RFC 9881 framing this script builds. Then OpenSSL and this
# library work from each other's keys: the same key pair from the same seed,
# the same deterministic signature, and each verifying the other's hedged one.
MLDSA_SETS = (
    # set, arc under 2.16.840.1.101.3.4.3, pk, sk, sig
    (44, 17, 1312, 2560, 2420),
    (65, 18, 1952, 4032, 3309),
    (87, 19, 2592, 4896, 4627),
)
MLDSA_KINDS = ("verify", "sign_seed", "sign_noseed")
MLDSA_MINIMUMS = {
    (44, "verify"): 180, (44, "sign_seed"): 86, (44, "sign_noseed"): 73,
    (65, "verify"): 210, (65, "sign_seed"): 105, (65, "sign_noseed"): 78,
    (87, "verify"): 241, (87, "sign_seed"): 96, (87, "sign_noseed"): 69,
}
MLDSA_ROUNDS = 3


def mldsa_algorithm(arc):
    return der(0x30, bytes.fromhex("06096086480165030403") + bytes([arc]))


def mldsa_spki(arc, pk):
    """SubjectPublicKeyInfo (RFC 9881 section 4): the raw public key, no
    parameters."""
    return der(0x30, mldsa_algorithm(arc) + der(0x03, b"\0" + pk))


def mldsa_pkcs8(arc, form):
    """PKCS#8 around one of RFC 9881 section 6's three private key forms,
    already encoded."""
    return der(0x30, der(0x02, b"\0") + mldsa_algorithm(arc)
        + der(0x04, form))


def mldsa_run(binary, *args):
    proc = subprocess.run([binary] + [str(a) if a != "" else "-"
        for a in args], capture_output=True, text=True)
    return proc.returncode, proc.stdout.split()


def mldsa_wycheproof_case(binary, bits, kind, group, case):
    """One case. Returns an error string, or None."""
    valid = case["result"] == "valid"
    flags = case.get("flags", [])
    if case["result"] not in ("valid", "invalid"):
        return "result %s" % case["result"]
    ctx = case.get("ctx", "")
    if kind == "verify":
        code, out = mldsa_run(binary, bits, "verify", group["publicKey"],
            case["msg"], case["sig"], ctx)
        if valid:
            return None if code == 0 and out == ["verified"] \
                else "a valid signature exited %s" % code
        if set(flags) & {"IncorrectPublicKeyLength",
                "IncorrectSignatureLength", "InvalidContext"}:
            want = (1,)
        elif "InvalidHintsEncoding" in flags:
            want = (4,)
        elif "InfinityNormViolation" in flags:
            want = (5,)
        else:
            want = (4, 5)
        return None if code in want else "exited %s, not %s" % (code, want)
    if kind == "sign_seed":
        if len(group["privateSeed"]) != 64:
            # A group of its own for each wrong length; there is no key.
            if valid:
                return "a valid seed of %s bytes" % (
                    len(group["privateSeed"]) // 2)
            code, keys = mldsa_run(binary, bits, "seed", group["privateSeed"])
            return None if code == 1 and not keys \
                else "a seed of a wrong length exited %s" % code
        code, keys = mldsa_run(binary, bits, "seed", group["privateSeed"])
        if code != 0 or len(keys) != 2 or \
                not compare.hex_equal(keys[0], group["publicKey"]):
            return "the seed's key pair exited %s or differs" % code
        sk = keys[1]
    else:
        sk = group["privateKey"] if "privateKey" in group \
            else case["privateKey"]
    if "Internal" in flags:
        code, out = mldsa_run(binary, bits, "sign-mu", sk, case["mu"],
            case.get("rnd", "00" * 32))
    elif "Randomized" in flags:
        code, out = mldsa_run(binary, bits, "sign-rnd", sk, case["msg"], ctx,
            case["rnd"])
    else:
        code, out = mldsa_run(binary, bits, "sign-det", sk, case["msg"], ctx)
    if not valid:
        want = 4 if "InvalidPrivateKey" in flags else 1
        return None if code == want else "exited %s, not %s" % (code, want)
    if code != 0 or len(out) != 1 or \
            not compare.hex_equal(out[0], case["sig"]):
        return "signing exited %s or gave another signature" % code
    return None


def mldsa_wycheproof(binary):
    for bits, arc, pk_len, _, _ in MLDSA_SETS:
        for kind in MLDSA_KINDS:
            name = "mldsa_%s_%s_test.json" % (bits, kind)
            if check_wycheproof_file("/opt/wycheproof/testvectors_v1/" + name,
                    "testvectors_v1/" + name):
                return 1
            data = load_wycheproof(name)
            if data is None:
                return 1
            checked = 0
            for group in data["testGroups"]:
                framed = group.get("publicKeyDer")
                if framed and len(group["publicKey"]) == 2 * pk_len and \
                        bytes.fromhex(framed) != mldsa_spki(arc,
                            bytes.fromhex(group["publicKey"])):
                    sys.stderr.write("%s: publicKeyDer is framed another "
                        "way\n" % name)
                    return 1
                framed = group.get("privateKeyPkcs8")
                if framed and bytes.fromhex(framed) != mldsa_pkcs8(arc,
                        der(0x80, bytes.fromhex(group["privateSeed"]))):
                    sys.stderr.write("%s: privateKeyPkcs8 is framed another "
                        "way\n" % name)
                    return 1
                for case in group["tests"]:
                    error = mldsa_wycheproof_case(binary, bits, kind, group,
                        case)
                    if error:
                        sys.stderr.write("mldsa%s %s tc %s: %s\n" % (
                            bits, name, case["tcId"], error))
                        return 1
                    checked += 1
            print("mldsa%s wycheproof %s: %s cases, all passed" % (
                bits, name, checked))
            if not enough(name, checked, MLDSA_MINIMUMS[(bits, kind)]):
                return 1
    return 0


def mldsa_openssl_round(binary, scratch, sizes, round_number):
    """One key pair from each side. Returns an error string, or None."""
    bits, arc, pk_len, sk_len, sig_len = sizes

    def run(argv):
        return subprocess.run(oracle_env.command("openssl", argv,
            scratch=scratch), capture_output=True)

    def path(name):
        return os.path.join(scratch, "%s-%s-%s" % (name, bits, round_number))

    def write(name, data):
        with open(path(name), "wb") as handle:
            handle.write(data)
        return path(name)

    def read(name):
        with open(path(name), "rb") as handle:
            return handle.read()

    message = os.urandom(1 + 997 * round_number)
    context = ("", "ghoti", "c" * 255)[round_number % 3]
    message_path = write("msg", message)
    context_opt = ["-pkeyopt", "context-string:" + context] if context else []

    # OpenSSL generates; this library makes the same pair from its seed.
    made = run(["openssl", "genpkey", "-algorithm", "ML-DSA-%s" % bits,
        "-out", path("key")])
    if made.returncode != 0:
        return "openssl genpkey: " + made.stderr.decode("utf-8", "replace")
    shown = run(["openssl", "pkey", "-in", path("key"), "-noout", "-text"])
    if shown.returncode != 0:
        return "openssl pkey -text failed"
    text = shown.stdout.decode("utf-8", "replace")
    seed = openssl_text_block(text, "seed")
    pk = openssl_text_block(text, "pub")
    sk = openssl_text_block(text, "priv")
    if seed is None or pk is None or sk is None or len(seed) != 32 or \
            len(pk) != pk_len or len(sk) != sk_len:
        return "openssl did not print an ML-DSA-%s key" % bits
    code, keys = mldsa_run(binary, bits, "seed", seed.hex())
    if code != 0 or len(keys) != 2 or \
            not compare.hex_equal(keys[0], pk.hex()) or \
            not compare.hex_equal(keys[1], sk.hex()):
        return "OpenSSL's seed gives another key pair here (%s)" % code
    code, out = mldsa_run(binary, bits, "public", sk.hex())
    if code != 0 or len(out) != 1 or not compare.hex_equal(out[0], pk.hex()):
        return "the public key recovered from OpenSSL's sk differs (%s)" % code
    # OpenSSL signs, hedged; this library verifies.
    signed = run(["openssl", "pkeyutl", "-sign", "-inkey", path("key"),
        "-rawin", "-in", message_path, "-out", path("sig")] + context_opt)
    if signed.returncode != 0:
        return "openssl sign: " + signed.stderr.decode("utf-8", "replace")
    theirs = read("sig")
    code, out = mldsa_run(binary, bits, "verify", pk.hex(), message.hex(),
        theirs.hex(), context.encode().hex())
    if code != 0:
        return "OpenSSL's signature does not verify here (%s)" % code
    changed = bytearray(theirs)
    changed[len(changed) // 2] ^= 1
    code, out = mldsa_run(binary, bits, "verify", pk.hex(), message.hex(),
        bytes(changed).hex(), context.encode().hex())
    if code not in (4, 5):
        return "a changed signature of OpenSSL's exited %s" % code
    # The deterministic signatures are the same bytes.
    signed = run(["openssl", "pkeyutl", "-sign", "-inkey", path("key"),
        "-rawin", "-in", message_path, "-out", path("det"),
        "-pkeyopt", "deterministic:1"] + context_opt)
    if signed.returncode != 0:
        return "openssl sign: " + signed.stderr.decode("utf-8", "replace")
    code, out = mldsa_run(binary, bits, "sign-det", sk.hex(), message.hex(),
        context.encode().hex())
    if code != 0 or len(out) != 1 or \
            not compare.hex_equal(out[0], read("det").hex()):
        return "the deterministic signatures differ (%s)" % code
    # This library generates and signs; OpenSSL reads and verifies.
    code, ours = mldsa_run(binary, bits, "keygen")
    if code != 0 or len(ours) != 3:
        return "keygen exited %s" % code
    seed, pk, sk = (bytes.fromhex(x) for x in ours)
    spki = write("spki", mldsa_spki(arc, pk))
    forms = (
        ("seed", der(0x80, seed)),
        ("expandedKey", der(0x04, sk)),
        ("both", der(0x30, der(0x04, seed) + der(0x04, sk))),
    )
    code, out = mldsa_run(binary, bits, "sign", sk.hex(), message.hex(),
        context.encode().hex())
    if code != 0 or len(out) != 1:
        return "sign exited %s" % code
    write("ours", bytes.fromhex(out[0]))
    verify = ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
        "-inkey", spki, "-rawin", "-sigfile", path("ours")] + context_opt
    if run(verify + ["-in", message_path]).returncode != 0:
        return "OpenSSL refuses our signature"
    if run(verify + ["-in", write("other", message + b"x")]).returncode == 0:
        return "OpenSSL accepts our signature over another message"
    for name, form in forms:
        key = write("pk8-" + name, mldsa_pkcs8(arc, form))
        shown = run(["openssl", "pkey", "-inform", "DER", "-in", key,
            "-noout", "-text"])
        if shown.returncode != 0:
            return "openssl refuses our %s key: %s" % (
                name, shown.stderr.decode("utf-8", "replace"))
        text = shown.stdout.decode("utf-8", "replace")
        if openssl_text_block(text, "pub") != pk or \
                openssl_text_block(text, "priv") != sk:
            return "OpenSSL reads another key pair from our %s form" % name
        signed = run(["openssl", "pkeyutl", "-sign", "-keyform", "DER",
            "-inkey", key, "-rawin", "-in", message_path, "-out",
            path("det-" + name), "-pkeyopt", "deterministic:1"]
            + context_opt)
        if signed.returncode != 0:
            return "openssl sign with our %s key failed" % name
        code, out = mldsa_run(binary, bits, "sign-det", sk.hex(),
            message.hex(), context.encode().hex())
        if code != 0 or len(out) != 1 or not compare.hex_equal(out[0],
                read("det-" + name).hex()):
            return "the deterministic signatures differ for our key"
    return None


def diff_mldsa():
    saw("mldsa44", "mldsa65", "mldsa87")
    binary = os.environ.get("GSEC_MLDSA_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_MLDSA_BIN is not set\n")
        return 1
    if mldsa_wycheproof(binary):
        return 1
    scratch = tempfile.mkdtemp(prefix="gsec-mldsa-")
    try:
        for sizes in MLDSA_SETS:
            for round_number in range(MLDSA_ROUNDS):
                error = mldsa_openssl_round(binary, scratch, sizes,
                    round_number)
                if error:
                    sys.stderr.write("mldsa%s openssl: %s\n" % (
                        sizes[0], error))
                    return 1
            print("mldsa%s openssl both ways, %s key pairs each way"
                % (sizes[0], MLDSA_ROUNDS))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return diff_slhdsa()


# SLH-DSA, the twelve parameter sets. Wycheproof has no SLH-DSA files. OpenSSL
# and this library work from each other's keys and signatures, in the RFC 9909
# encodings: the raw public key in the SubjectPublicKeyInfo and the raw
# private key in PKCS#8. HashSLH-DSA goes both ways too: OpenSSL is given M',
# built here from algorithm 23, and told to sign it as it stands.
SLHDSA_SETS = tuple(
    # name here, OpenSSL's name, object identifier arc, n, signature length
    ("%s-%s%s" % (family, bits, shape),
        "SLH-DSA-%s-%s%s" % (family.upper(), bits, shape),
        20 + 6 * f + 2 * b + s, bits // 8,
        {"128s": 7856, "128f": 17088, "192s": 16224, "192f": 35664,
         "256s": 29792, "256f": 49856}["%s%s" % (bits, shape)])
    for f, family in enumerate(("sha2", "shake"))
    for b, bits in enumerate((128, 192, 256))
    for s, shape in enumerate("sf"))
# name, last byte of the object identifier, largest n it is allowed for, and
# the digest.
SLHDSA_PREHASHES = (
    ("sha256", 0x01, 16, lambda m: hashlib.sha256(m).digest()),
    ("sha512", 0x03, 32, lambda m: hashlib.sha512(m).digest()),
    ("shake128", 0x0b, 16, lambda m: hashlib.shake_128(m).digest(32)),
    ("shake256", 0x0c, 32, lambda m: hashlib.shake_256(m).digest(64)),
)


def slhdsa_openssl_set(binary, scratch, sizes, index):
    """One key pair from each side. Returns an error string, or None."""
    name, theirs_name, arc, n, sig_len = sizes

    def run(argv):
        return subprocess.run(oracle_env.command("openssl", argv,
            scratch=scratch), capture_output=True)

    def ours(*args):
        return mldsa_run(binary, name, *args)

    def path(label):
        return os.path.join(scratch, "%s-%s" % (label, name))

    def write(label, data):
        with open(path(label), "wb") as handle:
            handle.write(data)
        return path(label)

    def read(label):
        with open(path(label), "rb") as handle:
            return handle.read()

    def sign(key, data, out, options, form=()):
        done = run(["openssl", "pkeyutl", "-sign"] + list(form) + ["-inkey",
            key, "-rawin", "-in", data, "-out", path(out)] + options)
        return read(out) if done.returncode == 0 else None

    def verifies(data, signature, options):
        return run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform",
            "DER", "-inkey", path("spki"), "-rawin", "-in", data, "-sigfile",
            write("given", signature)] + options).returncode == 0

    def one_line(*args):
        code, out = ours(*args)
        return bytes.fromhex(out[0]) if code == 0 and len(out) == 1 else None

    message = os.urandom(1 + 97 * index)
    context = ("", "ghoti", "c" * 255)[index % 3]
    ctx = context.encode()
    message_path = write("msg", message)
    other_path = write("other", message + b"x")
    context_opt = ["-pkeyopt", "context-string:" + context] if context else []
    det_opt = ["-pkeyopt", "deterministic:1"] + context_opt

    # OpenSSL generates; this library reads the key.
    made = run(["openssl", "genpkey", "-algorithm", theirs_name, "-out",
        path("key")])
    if made.returncode != 0:
        return "openssl genpkey: " + made.stderr.decode("utf-8", "replace")
    shown = run(["openssl", "pkey", "-in", path("key"), "-noout", "-text"])
    text = shown.stdout.decode("utf-8", "replace")
    pk = openssl_text_block(text, "pub")
    sk = openssl_text_block(text, "priv")
    if pk is None or sk is None or len(pk) != 2 * n or len(sk) != 4 * n:
        return "openssl did not print an %s key" % theirs_name
    if one_line("public", sk.hex()) != pk:
        return "the public key recovered from OpenSSL's key differs"
    code, keys = ours("seed", sk[:3 * n].hex())
    if code != 0 or keys != [pk.hex(), sk.hex()]:
        return "the key pair of OpenSSL's seed differs here (%s)" % code
    # OpenSSL signs, hedged; this library verifies.
    signed = sign(path("key"), message_path, "sig", context_opt)
    if signed is None or len(signed) != sig_len:
        return "openssl sign failed"
    code, out = ours("verify", pk.hex(), message.hex(), signed.hex(),
        ctx.hex())
    if code != 0:
        return "OpenSSL's signature does not verify here (%s)" % code
    changed = bytearray(signed)
    changed[len(changed) // 2] ^= 1
    code, out = ours("verify", pk.hex(), message.hex(), bytes(changed).hex(),
        ctx.hex())
    if code != 5:
        return "a changed signature of OpenSSL's exited %s" % code
    # The deterministic signatures are the same bytes.
    signed = sign(path("key"), message_path, "det", det_opt)
    if signed is None or one_line("sign-det", sk.hex(), message.hex(),
            ctx.hex()) != signed:
        return "the deterministic signatures differ"

    # This library generates and signs; OpenSSL reads and verifies.
    code, keys = ours("keygen")
    if code != 0 or len(keys) != 2:
        return "keygen exited %s" % code
    pk, sk = (bytes.fromhex(x) for x in keys)
    write("spki", mldsa_spki(arc, pk))
    pkcs8 = write("pk8", mldsa_pkcs8(arc, sk))
    der_form = ["-keyform", "DER"]
    shown = run(["openssl", "pkey", "-inform", "DER", "-in", pkcs8, "-noout",
        "-text"])
    text = shown.stdout.decode("utf-8", "replace")
    if shown.returncode != 0 or openssl_text_block(text, "pub") != pk or \
            openssl_text_block(text, "priv") != sk:
        return "OpenSSL reads another key pair from our PKCS#8"
    mine = one_line("sign", sk.hex(), message.hex(), ctx.hex())
    if mine is None or not verifies(message_path, mine, context_opt):
        return "OpenSSL refuses our signature"
    if verifies(other_path, mine, context_opt):
        return "OpenSSL accepts our signature over another message"
    signed = sign(pkcs8, message_path, "det-ours", det_opt, der_form)
    if signed is None or one_line("sign-det", sk.hex(), message.hex(),
            ctx.hex()) != signed:
        return "the deterministic signatures differ for our key"

    # HashSLH-DSA. An `s` set takes seconds a signature, so each takes one of
    # its pre-hashes, in turn; an `f` set takes all of them.
    allowed = [entry for entry in SLHDSA_PREHASHES if n <= entry[2]]
    for entry in SLHDSA_PREHASHES:
        if entry not in allowed:
            code, out = ours("--prehash", entry[0], "sign-det", sk.hex(),
                message.hex(), ctx.hex())
            if code != 1:
                return "%s with n of %s exited %s" % (entry[0], n, code)
    if name.endswith("s"):
        allowed = [allowed[(index // 2) % len(allowed)]]
    raw_opt = ["-pkeyopt", "message-encoding:0"]
    for hash_name, last, _, digest in allowed:
        oid = bytes.fromhex("06096086480165030402") + bytes([last])
        framed = write("framed", bytes([1, len(ctx)]) + ctx + oid
            + digest(message))
        signed = sign(pkcs8, framed, "pre", ["-pkeyopt", "deterministic:1"]
            + raw_opt, der_form)
        mine = one_line("--prehash", hash_name, "sign-det", sk.hex(),
            message.hex(), ctx.hex())
        if signed is None or mine != signed:
            return "the deterministic %s signatures differ" % hash_name
        signed = sign(pkcs8, framed, "pre-hedged", raw_opt, der_form)
        if signed is None:
            return "openssl sign of M' failed"
        code, out = ours("--prehash", hash_name, "verify", pk.hex(),
            message.hex(), signed.hex(), ctx.hex())
        if code != 0:
            return "OpenSSL's %s signature exited %s" % (hash_name, code)
        code, out = ours("verify", pk.hex(), message.hex(), signed.hex(),
            ctx.hex())
        if code != 5:
            return "a %s signature verified as a pure one" % hash_name
        mine = one_line("--prehash", hash_name, "sign", sk.hex(),
            message.hex(), ctx.hex())
        if mine is None or not verifies(framed, mine, raw_opt):
            return "OpenSSL refuses our %s signature" % hash_name
    return None


def diff_slhdsa():
    saw("slhdsa")
    binary = os.environ.get("GSEC_SLHDSA_BIN", "")
    if not binary:
        sys.stderr.write("GSEC_SLHDSA_BIN is not set\n")
        return 1
    scratch = tempfile.mkdtemp(prefix="gsec-slhdsa-")
    try:
        for index, sizes in enumerate(SLHDSA_SETS):
            error = slhdsa_openssl_set(binary, scratch, sizes, index)
            if error:
                sys.stderr.write("slhdsa %s openssl: %s\n" % (
                    sizes[0], error))
                return 1
            print("slhdsa %s openssl both ways, pure and HashSLH-DSA"
                % sizes[0])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return diff_aes_kw()

if __name__ == "__main__":
    sys.exit(main())
