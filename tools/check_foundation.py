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
"""The pins agree with each other, and the public API agrees with the registry.

No container. `make check-oracle` is the run that asks the image. This is the
run that fails when two files that are supposed to name one pin have drifted,
or when a primitive was declared without a row saying who judges it.

The classifier is run on a planted declaration before it is trusted on the
tree. A planted `gsec_dsa` is excluded and must be reported. If it is
not, this program is not a gate.
"""

import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "oracle"))
import compare
import openssl_kat

ROOT = Path(__file__).resolve().parents[1]
INCLUDE = ROOT / "include"
REGISTRY = ROOT / "tools" / "oracle" / "primitives.txt"
MANIFEST = ROOT / "tests" / "data" / "vectors" / "MANIFEST"
IMAGES = ROOT / "tools" / "oracle" / "containers" / "IMAGES"
CORPUS = ROOT / "tools" / "oracle" / "containers" / "CORPUS"
CONTAINERFILE = ROOT / "tools" / "oracle" / "containers" / "openssl" / "Containerfile"

DEBIAN_DIGEST = (
    "sha256:7792b1f7702a86946cd518db72b6a407302c3e9bc1635634368b878189e8221c")
OPENSSL_APT = "openssl=3.5.7-1~deb13u2"
SNAPSHOT = "ARG SNAPSHOT=20260918T000000Z"
WYCHEPROOF = "3fa63dd0344abb611f1fb1d77e119938603ea230"
IMAGE = "localhost/ghoti-security-oracle-openssl:3.5.7"

FOUNDATION = {
    "gsec_allocator_default",
    "gsec_limits_default",
    "gsec_poison",
    "gsec_private_stack_disable",
    "gsec_private_stack_prepare",
    "gsec_registers_clear",
    "gsec_result_string",
    "gsec_selftest",
    "gsec_unpoison",
    "gsec_version_number",
    "gsec_version_string",
}

DECL = re.compile(r"GSEC_API\b.*\b(gsec_[a-z0-9_]+)\s*\(")


def fail(message):
    print("check-foundation: %s" % message, file=sys.stderr)
    sys.exit(1)


def parse_registry(text):
    rows = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            fail("primitives.txt: not four tab-separated fields: %r" % line)
        ident, status, judge, vectors = parts
        if status not in ("implemented", "pending", "excluded"):
            fail("primitives.txt: bad status %r" % status)
        rows.append({
            "id": ident,
            "status": status,
            "judge": judge,
            "vectors": vectors,
        })
    return rows


def matches(function, ident):
    prefix = "gsec_" + ident
    return function == prefix or function.startswith(prefix + "_")


def belongs(function, ident, rows):
    """Whether ident is the row that owns function: the longest id it matches.

    sha512 is a prefix of sha512_256, so matching alone would let either
    hash's functions stand in for a missing sha512.
    """
    owners = [row["id"] for row in rows if matches(function, row["id"])]
    return bool(owners) and max(owners, key=len) == ident


def classify(functions, rows):
    problems = []
    claimed = set()
    for row in rows:
        hit = sorted(fn for fn in functions if belongs(fn, row["id"], rows))
        if row["status"] == "implemented":
            if not hit:
                problems.append(
                    "%s is implemented and no gsec_%s function is declared"
                    % (row["id"], row["id"]))
            claimed.update(hit)
            if row["judge"] in (
                    "openssl", "nist", "rfc", "wycheproof", "libcrypt") \
                    and row["vectors"] == "-":
                problems.append(
                    "%s is judged by %s and has no vector file"
                    % (row["id"], row["judge"]))
        elif hit:
            problems.append(
                "%s is %s but declares %s"
                % (row["id"], row["status"], ", ".join(hit)))
    for function in sorted(functions):
        if function in FOUNDATION or function in claimed:
            continue
        problems.append(
            "%s is declared and is neither foundation nor an implemented "
            "primitive" % function)
    return problems


def declarations():
    found = set()
    for path in INCLUDE.rglob("*.h"):
        for line in path.read_text(encoding="utf-8").splitlines():
            match = DECL.search(line)
            if match:
                found.add(match.group(1))
    return found


# Primitives gsec_selftest does not exercise, each with the reason. A
# power-on self test answers "is this build computing what it was built to
# compute"; a parser with no writer cannot answer that without a fixture
# compiled into the library, and a PFX is 1.5 KB of one. Those are covered by
# the vector corpus instead, which is where a parser's known answers belong.
#
# The list is here and not in the registry because it is a statement about
# this function rather than about the primitive. Adding a row to it is a
# decision; leaving a primitive out silently was what design.md's claim of "a
# known answer for each implemented primitive" had quietly become.
SELFTEST_EXCLUDED = {
    "rsa_pss": "verification's known answer is rsa_pss.vec, as design.md says",
    "rsa_pkcs1_v15_verify": "same, rsa_pkcs1.vec",
    "rsa_keygen": "a generation takes a variable part of a second; every key "
        "it makes passes the pairwise consistency test, and its known answers "
        "are rsa_keygen_acvp.vec",
}


def check_selftest(rows):
    """Every implemented primitive is exercised by gsec_selftest or excused.

    The claim that the self-test covers each implemented primitive was made in
    design.md and enforced nowhere, and it had stopped being true: ECDSA P-384
    signing, the AEAD and CBC decrypt directions, and every encoding but DER
    were absent. The oracle probe's coverage is checked exactly this way a few
    lines above; this is the same check for the other set.
    """
    source = (ROOT / "src" / "core" / "selftest.c").read_text(encoding="utf-8")
    called = set(re.findall(r"\b(gsec_[a-z0-9_]+)\s*\(", source))
    problems = []
    for row in rows:
        if row["status"] != "implemented":
            continue
        ident = row["id"]
        if ident in SELFTEST_EXCLUDED:
            if any(belongs(fn, ident, rows) for fn in called):
                problems.append(
                    "%s is in SELFTEST_EXCLUDED and gsec_selftest calls it; "
                    "drop the exclusion" % ident)
            continue
        if not any(belongs(fn, ident, rows) for fn in called):
            problems.append(
                "gsec_selftest calls nothing matching %s: add a known answer, "
                "or add it to SELFTEST_EXCLUDED with the reason" % ident)
    for ident in sorted(SELFTEST_EXCLUDED):
        if not any(row["id"] == ident for row in rows):
            problems.append("SELFTEST_EXCLUDED names %s, which is not a "
                            "registry row" % ident)
    return problems


def check_manifest():
    if not MANIFEST.is_file():
        fail("no %s" % MANIFEST.relative_to(ROOT))
    seen = []
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            fail("MANIFEST: expected digest and path: %r" % line)
        digest, rel = parts
        path = ROOT / rel
        if not path.is_file():
            fail("MANIFEST names a missing file: %s" % rel)
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if not compare.hex_equal(got, digest):
            fail("%s sha256 is %s, MANIFEST says %s" % (rel, got, digest))
        seen.append(rel)
    if not seen:
        fail("MANIFEST is empty")
    return seen


def main():
    compare.self_test()
    rows = parse_registry(REGISTRY.read_text(encoding="utf-8"))
    # The implemented set alone must be clean. Adding one pending primitive
    # must be reported. A classifier that only runs on the tree cannot tell
    # those apart: both look like whatever the headers happen to say.
    present = {
        "gsec_equal", "gsec_wipe", "gsec_random_bytes",
        "gsec_hmac", "gsec_hmac_init", "gsec_hmac_update",
        "gsec_hmac_final", "gsec_hmac_verify",
        "gsec_hkdf", "gsec_hkdf_extract", "gsec_hkdf_expand",
        "gsec_pbkdf2", "gsec_x963kdf",
        "gsec_aes_kw_wrap", "gsec_aes_kw_unwrap",
        "gsec_aes_kwp_wrap", "gsec_aes_kwp_unwrap",
        "gsec_md5", "gsec_md5_init", "gsec_md5_update", "gsec_md5_final",
        "gsec_sha1", "gsec_sha1_init", "gsec_sha1_update",
        "gsec_sha1_final",
        "gsec_sha3_224", "gsec_sha3_224_final",
        "gsec_sha3_224_init", "gsec_sha3_224_update",
        "gsec_sha3_256", "gsec_sha3_256_final",
        "gsec_sha3_256_init", "gsec_sha3_256_update",
        "gsec_sha3_384", "gsec_sha3_384_final",
        "gsec_sha3_384_init", "gsec_sha3_384_update",
        "gsec_sha3_512", "gsec_sha3_512_final",
        "gsec_sha3_512_init", "gsec_sha3_512_update",
        "gsec_shake128", "gsec_shake128_final",
        "gsec_shake128_init", "gsec_shake128_squeeze",
        "gsec_shake128_update", "gsec_shake256",
        "gsec_shake256_final", "gsec_shake256_init",
        "gsec_shake256_squeeze", "gsec_shake256_update",
        "gsec_sha224", "gsec_sha224_init", "gsec_sha224_update",
        "gsec_sha224_final",
        "gsec_sha256", "gsec_sha256_init", "gsec_sha256_update",
        "gsec_sha256_final",
        "gsec_sha384", "gsec_sha384_init", "gsec_sha384_update",
        "gsec_sha384_final",
        "gsec_sha512", "gsec_sha512_init", "gsec_sha512_update",
        "gsec_sha512_final",
        "gsec_sha512_256", "gsec_sha512_256_init", "gsec_sha512_256_update",
        "gsec_sha512_256_final",
        "gsec_aes_encrypt", "gsec_aes_encrypt_init", "gsec_aes_encrypt_block",
        "gsec_aes_encrypt_wipe",
        "gsec_aes_decrypt", "gsec_aes_decrypt_block",
        "gsec_aes_ctr", "gsec_aes_ctr_init", "gsec_aes_ctr_update",
        "gsec_aes_ctr_wipe",
        "gsec_aes_cbc_encrypt", "gsec_aes_cbc_decrypt",
        "gsec_aes_gcm_encrypt", "gsec_aes_gcm_decrypt",
        "gsec_chacha20_poly1305_encrypt", "gsec_chacha20_poly1305_decrypt",
        "gsec_x25519", "gsec_x25519_public",
        "gsec_mlkem512_keygen", "gsec_mlkem512_encaps", "gsec_mlkem512_decaps",
        "gsec_mlkem768_keygen", "gsec_mlkem768_encaps", "gsec_mlkem768_decaps",
        "gsec_mlkem1024_keygen", "gsec_mlkem1024_encaps",
        "gsec_mlkem1024_decaps",
        "gsec_mldsa44_keygen",
        "gsec_mldsa44_keygen_from_seed",
        "gsec_mldsa44_public",
        "gsec_mldsa44_sign",
        "gsec_mldsa44_sign_deterministic",
        "gsec_mldsa44_verify",
        "gsec_mldsa65_keygen",
        "gsec_mldsa65_keygen_from_seed",
        "gsec_mldsa65_public",
        "gsec_mldsa65_sign",
        "gsec_mldsa65_sign_deterministic",
        "gsec_mldsa65_verify",
        "gsec_mldsa87_keygen",
        "gsec_mldsa87_keygen_from_seed",
        "gsec_mldsa87_public",
        "gsec_mldsa87_sign",
        "gsec_mldsa87_sign_deterministic",
        "gsec_mldsa87_verify",
        "gsec_slhdsa_keygen",
        "gsec_slhdsa_keygen_from_seed",
        "gsec_slhdsa_private_key_len",
        "gsec_slhdsa_public",
        "gsec_slhdsa_public_key_len",
        "gsec_slhdsa_seed_len",
        "gsec_slhdsa_sign",
        "gsec_slhdsa_sign_deterministic",
        "gsec_slhdsa_sign_prehash",
        "gsec_slhdsa_sign_prehash_deterministic",
        "gsec_slhdsa_signature_len",
        "gsec_slhdsa_verify",
        "gsec_slhdsa_verify_prehash",
        "gsec_ed25519_public", "gsec_ed25519_sign", "gsec_ed25519_verify",
        "gsec_ed25519_ctx_sign", "gsec_ed25519_ctx_verify",
        "gsec_ed25519_ph_sign", "gsec_ed25519_ph_verify",
        "gsec_ecdh_p256", "gsec_ecdh_p256_public",
        "gsec_ecdh_brainpoolp256r1",
        "gsec_ecdh_brainpoolp256r1_public",
        "gsec_ecdh_brainpoolp256r1_keygen",
        "gsec_ecdsa_brainpoolp256r1_public",
        "gsec_ecdsa_brainpoolp256r1_keygen",
        "gsec_ecdsa_brainpoolp256r1_sign",
        "gsec_ecdsa_brainpoolp256r1_sign_digest",
        "gsec_ecdsa_brainpoolp256r1_verify",
        "gsec_ecdsa_brainpoolp256r1_verify_digest",
        "gsec_ecdh_brainpoolp384r1",
        "gsec_ecdh_brainpoolp384r1_public",
        "gsec_ecdh_brainpoolp384r1_keygen",
        "gsec_ecdsa_brainpoolp384r1_public",
        "gsec_ecdsa_brainpoolp384r1_keygen",
        "gsec_ecdsa_brainpoolp384r1_sign",
        "gsec_ecdsa_brainpoolp384r1_sign_digest",
        "gsec_ecdsa_brainpoolp384r1_verify",
        "gsec_ecdsa_brainpoolp384r1_verify_digest",
        "gsec_ecdh_brainpoolp512r1",
        "gsec_ecdh_brainpoolp512r1_public",
        "gsec_ecdh_brainpoolp512r1_keygen",
        "gsec_ecdsa_brainpoolp512r1_public",
        "gsec_ecdsa_brainpoolp512r1_keygen",
        "gsec_ecdsa_brainpoolp512r1_sign",
        "gsec_ecdsa_brainpoolp512r1_sign_digest",
        "gsec_ecdsa_brainpoolp512r1_verify",
        "gsec_ecdsa_brainpoolp512r1_verify_digest",
        "gsec_ed448_public",
        "gsec_ed448_keygen",
        "gsec_ed448_sign",
        "gsec_ed448_verify",
        "gsec_ed448_ctx_sign",
        "gsec_ed448_ctx_verify",
        "gsec_ed448_ph_sign",
        "gsec_ed448_ph_verify",
        "gsec_x448",
        "gsec_x448_public",
        "gsec_x448_keygen",
        "gsec_ecdh_p384", "gsec_ecdh_p384_public",
        "gsec_ecdh_p521", "gsec_ecdh_p521_public",
        "gsec_des_encrypt", "gsec_des_decrypt",
        "gsec_des_ede3_encrypt", "gsec_des_ede3_decrypt",
        "gsec_des_cbc_encrypt", "gsec_des_cbc_decrypt",
        "gsec_des_ede3_cbc_encrypt", "gsec_des_ede3_cbc_decrypt",
        "gsec_des_ede2_encrypt", "gsec_des_ede2_decrypt",
        "gsec_des_ede2_cbc_encrypt", "gsec_des_ede2_cbc_decrypt",
        "gsec_ecdsa_p256_public", "gsec_ecdsa_p256_sign",
        "gsec_ecdsa_p256_verify",
        "gsec_ecdsa_p384_public", "gsec_ecdsa_p384_sign",
        "gsec_ecdsa_p384_verify",
        "gsec_ecdsa_p521_public", "gsec_ecdsa_p521_sign",
        "gsec_ecdsa_p521_verify",
        "gsec_rc2_encrypt", "gsec_rc2_decrypt",
        "gsec_rc2_cbc_encrypt", "gsec_rc2_cbc_decrypt",
        "gsec_rc4",
        "gsec_scrypt",
        "gsec_argon2", "gsec_argon2_version",
        "gsec_argon2_phc", "gsec_argon2_phc_verify",
        "gsec_bcrypt",
        "gsec_rsa_pkcs1_v15_verify", "gsec_rsa_pss_verify",
        "gsec_rsa_pkcs1_v15_encrypt", "gsec_rsa_pkcs1_v15_decrypt",
        "gsec_rsa_oaep_encrypt", "gsec_rsa_oaep_decrypt",
        "gsec_rsa_oaep_mgf_encrypt", "gsec_rsa_oaep_mgf_decrypt",
        "gsec_rsa_private_pkcs1_v15_sign", "gsec_rsa_private_pss_sign",
        "gsec_rsa_private_key_new", "gsec_rsa_public_key_new",
        "gsec_rsa_private_key_export", "gsec_rsa_keygen",
    }
    clean = classify(present, rows)
    if clean:
        fail("the implemented set was rejected: %r" % clean)
    planted = classify(present | {"gsec_dsa"}, rows)
    if not any("dsa " in item and "excluded" in item for item in planted):
        fail("a planted gsec_dsa was not rejected: %r" % planted)
    only = {fn for fn in present
            if fn.startswith("gsec_sha512_256")
            or not fn.startswith("gsec_sha512")}
    if not any(item.startswith("sha512 is implemented and no")
               for item in classify(only, rows)):
        fail("SHA-512/256's functions were taken for a missing SHA-512")

    functions = declarations()
    missing = sorted(FOUNDATION - functions)
    if missing:
        fail("foundation functions missing from the headers: %s"
            % ", ".join(missing))
    problems = classify(functions, rows)
    if problems:
        for problem in problems:
            print("check-foundation: " + problem, file=sys.stderr)
        return 1

    outside = [
        row["id"] for row in rows
        if row["status"] == "implemented" and row["judge"] not in ("self", "none")]
    if set(outside) != set(openssl_kat.COVERED):
        missing = sorted(set(outside) - set(openssl_kat.COVERED))
        extra = sorted(set(openssl_kat.COVERED) - set(outside))
        fail("oracle coverage missing %s extra %s" % (missing, extra))

    problems = check_selftest(rows)
    if problems:
        for problem in problems:
            print("check-foundation: " + problem, file=sys.stderr)
        return 1

    listed = check_manifest()
    for row in rows:
        if row["vectors"] == "-":
            continue
        path = ROOT / row["vectors"]
        if not path.is_file():
            fail("%s names a missing vector file %s" % (row["id"], row["vectors"]))
        if row["vectors"] not in listed:
            fail("%s is not in the vector MANIFEST" % row["vectors"])

    text = CONTAINERFILE.read_text(encoding="utf-8")
    for needle in (DEBIAN_DIGEST, OPENSSL_APT, SNAPSHOT, WYCHEPROOF, "LANG=C.UTF-8",
            "trixie-security", "libcrypt-dev=1:4.4.38-1",
            "libssl-dev=3.5.7-1~deb13u2", "libc6-dev=2.41-12+deb13u4",
            "gcc=4:14.2.0-1", "rc2-evp", "ed25519-evp"):
        if needle not in text:
            fail("Containerfile does not pin %s" % needle)
    images = IMAGES.read_text(encoding="utf-8")
    if IMAGE not in images or "OpenSSL 3.5.7" not in images \
            or WYCHEPROOF not in images or "1:4.4.38-1" not in images:
        fail("IMAGES does not name the openssl image, its version, and the "
             "wycheproof commit")
    corpus = CORPUS.read_text(encoding="utf-8")
    if "testvectors_v1/aes_gcm_test.json" not in corpus:
        fail("CORPUS does not name aes_gcm_test.json")
    if "testvectors_v1/chacha20_poly1305_test.json" not in corpus:
        fail("CORPUS does not name chacha20_poly1305_test.json")
    if "testvectors_v1/x25519_test.json" not in corpus:
        fail("CORPUS does not name x25519_test.json")
    if "testvectors_v1/ed25519_test.json" not in corpus:
        fail("CORPUS does not name ed25519_test.json")
    if "testvectors_v1/ecdh_secp256r1_ecpoint_test.json" not in corpus:
        fail("CORPUS does not name ecdh_secp256r1_ecpoint_test.json")
    if "testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json" not in corpus:
        fail("CORPUS does not name ecdsa_secp256r1_sha256_p1363_test.json")
    if "testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json" not in corpus:
        fail("CORPUS does not name ecdsa_secp384r1_sha384_p1363_test.json")
    if "testvectors_v1/rsa_signature_2048_sha256_test.json" not in corpus:
        fail("CORPUS does not name rsa_signature_2048_sha256_test.json")
    if "testvectors_v1/rsa_pss_2048_sha256_mgf1_32_test.json" not in corpus:
        fail("CORPUS does not name rsa_pss_2048_sha256_mgf1_32_test.json")
    for name in (
            "ecdh_secp384r1_ecpoint_test.json",
            "ecdh_secp521r1_ecpoint_test.json",
            "ecdsa_secp521r1_sha512_p1363_test.json",
            "rsa_oaep_2048_sha1_mgf1sha1_test.json",
            "rsa_oaep_2048_sha256_mgf1sha256_test.json",
            "rsa_oaep_2048_sha384_mgf1sha384_test.json",
            "rsa_oaep_2048_sha512_mgf1sha512_test.json",
            "rsa_oaep_3072_sha256_mgf1sha256_test.json",
            "rsa_oaep_3072_sha512_mgf1sha512_test.json",
            "rsa_oaep_4096_sha256_mgf1sha256_test.json",
            "rsa_oaep_4096_sha512_mgf1sha512_test.json",
            "rsa_oaep_2048_sha256_mgf1sha1_test.json",
            "rsa_oaep_2048_sha384_mgf1sha1_test.json",
            "rsa_oaep_2048_sha512_mgf1sha1_test.json",
            "rsa_oaep_3072_sha256_mgf1sha1_test.json",
            "rsa_oaep_3072_sha512_mgf1sha1_test.json",
            "rsa_oaep_4096_sha256_mgf1sha1_test.json",
            "rsa_oaep_4096_sha512_mgf1sha1_test.json",
            "mlkem_512_test.json",
            "mlkem_512_encaps_test.json",
            "mlkem_512_keygen_seed_test.json",
            "mlkem_512_semi_expanded_decaps_test.json",
            "mlkem_768_test.json",
            "mlkem_768_encaps_test.json",
            "mlkem_768_keygen_seed_test.json",
            "mlkem_768_semi_expanded_decaps_test.json",
            "mlkem_1024_test.json",
            "mlkem_1024_encaps_test.json",
            "mlkem_1024_keygen_seed_test.json",
            "mlkem_1024_semi_expanded_decaps_test.json",
            "mldsa_44_verify_test.json",
            "mldsa_44_sign_seed_test.json",
            "mldsa_44_sign_noseed_test.json",
            "mldsa_65_verify_test.json",
            "mldsa_65_sign_seed_test.json",
            "mldsa_65_sign_noseed_test.json",
            "mldsa_87_verify_test.json",
            "mldsa_87_sign_seed_test.json",
            "mldsa_87_sign_noseed_test.json"):
        if "testvectors_v1/" + name not in corpus:
            fail("CORPUS does not name %s" % name)
    digest = None
    for line in corpus.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        digest = line.split()[0]
    if digest is None or len(digest) != 64:
        fail("CORPUS digest is not 64 hex digits")
    print("check-foundation: registry, manifest, and oracle pins agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
