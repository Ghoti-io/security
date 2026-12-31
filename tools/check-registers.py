#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""Every public function is either held to clearing the registers, by a call in
tests/unit/test_registers.cpp, or listed here with why it holds no secret.

A function added to a header and to neither fails this, so the register test
cannot fall behind the library.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

NO_SECRET = {
    "takes no input": [
        "gsec_sha1_init", "gsec_sha3_224_init", "gsec_sha3_256_init", "gsec_sha3_384_init", "gsec_sha3_512_init", 
        "gsec_shake128_init", "gsec_shake256_init", "gsec_sha224_init",
        "gsec_sha256_init", "gsec_sha384_init",
        "gsec_sha512_init", "gsec_sha512_256_init", "gsec_md5_init",
        "gsec_allocator_default", "gsec_limits_default",
        "gsec_result_string", "gsec_version_string", "gsec_version_number",
        "gsec_random_open", "gsec_private_stack_prepare",
        "gsec_private_stack_disable",
    ],
    "writes zeros and reads nothing": [
        "gsec_wipe", "gsec_aes_encrypt_wipe", "gsec_aes_ctr_wipe",
        "gsec_aes_gcm_wipe", "gsec_rsa_private_key_free",
        "gsec_rsa_public_key_free",
    ],
    "marks memory for a checker and reads none of it": [
        "gsec_poison", "gsec_unpoison",
    ],
    "every input is public": [
        "gsec_ecdsa_p256_verify", "gsec_ecdsa_p256_verify_digest",
        "gsec_ecdsa_p384_verify", "gsec_ecdsa_p384_verify_digest",
        "gsec_ecdsa_p521_verify", "gsec_ecdsa_p521_verify_digest",
        "gsec_ecdsa_brainpoolp256r1_verify",
        "gsec_ecdsa_brainpoolp256r1_verify_digest",
        "gsec_ecdsa_brainpoolp384r1_verify",
        "gsec_ecdsa_brainpoolp384r1_verify_digest",
        "gsec_ecdsa_brainpoolp512r1_verify",
        "gsec_ecdsa_brainpoolp512r1_verify_digest",
        "gsec_ed25519_verify", "gsec_ed25519_ctx_verify",
        "gsec_ed25519_ph_verify",
        "gsec_ed448_verify", "gsec_ed448_ctx_verify",
        "gsec_ed448_ph_verify",
        "gsec_mldsa44_verify", "gsec_mldsa65_verify", "gsec_mldsa87_verify",
        "gsec_slhdsa_verify", "gsec_slhdsa_verify_prehash",
        "gsec_slhdsa_public_key_len", "gsec_slhdsa_private_key_len",
        "gsec_slhdsa_seed_len", "gsec_slhdsa_signature_len",
        "gsec_rsa_public_key_new", "gsec_rsa_public_key_size",
        "gsec_rsa_private_key_size",
        "gsec_rsa_pkcs1_v15_verify", "gsec_rsa_pss_verify",
        "gsec_rsa_public_key_pkcs1_v15_verify",
        "gsec_rsa_public_key_pss_verify",
        "gsec_rsa_pkcs1_v15_verify_digest", "gsec_rsa_pss_verify_digest",
        "gsec_rsa_public_key_pkcs1_v15_verify_digest",
        "gsec_rsa_public_key_pss_verify_digest",
    ],
    "known answers, which are published": [
        "gsec_selftest",
    ],
}


def declarations():
    """The functions the public headers declare, with and without GSEC_API."""
    marked, every = set(), set()
    for header in sorted((ROOT / "include").rglob("*.h")):
        text = re.sub(r"/\*.*?\*/|//[^\n]*", " ", header.read_text(), flags=re.S)
        # No preprocessor line declares a function, and no typedef or body
        # does.
        text = re.sub(r"^[ \t]*#(?:[^\n]*\\\n)*[^\n]*", " ", text, flags=re.M)
        text = re.sub(r"\bextern\s+\"C\"\s*\{", " ", text)
        while True:
            text, bodies = re.subn(r"\{[^{}]*\}", ";", text)
            if not bodies:
                break
        for statement in text.split(";"):
            found = re.search(r"\b(gsec_\w+)\s*\(", statement)
            if not found or re.search(r"\btypedef\b|\bstatic\b", statement):
                continue
            every.add(found.group(1))
            if re.search(r"\bGSEC_API\b", statement):
                marked.add(found.group(1))
    return marked, every


def tested():
    """The functions test_registers.cpp calls with arguments of their own. A
    call with every argument zero (NULLS) reaches only the first refusal, so
    it does not hold a function by itself."""
    text = (ROOT / "tests/unit/test_registers.cpp").read_text()
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    names = set(re.findall(r"\b(?:CALL|REFUSE)\((gsec_\w+)\s*[,)]", text))
    # Names written with the parameter set or the curve pasted in.
    for pattern in re.findall(r"\b(?:CALL|REFUSE)\((gsec_\w+?##\w+?(?:##\w*)?)\s*[,)]", text):
        head, _, tail = pattern.partition("##")
        hole, _, rest = tail.partition("##")
        values = {"C": ["256", "384", "521"],
            "B": ["256", "384", "512"]}.get(hole)
        if head.endswith("mlkem"):
            values = ["512", "768", "1024"]
        elif head.endswith("mldsa"):
            values = ["44", "65", "87"]
        names.update(head + v + rest for v in values or [])
    # STREAM(type, prefix) calls prefix_update and prefix_final.
    for prefix in re.findall(r"\bSTREAM\(\w+,\s*(gsec_\w+)\)", text):
        names.update((prefix + "_update", prefix + "_final"))
    return names


def unwrapped(names):
    """The held functions whose definition is not one return through
    registers_clear_then. The shape matters and not only the call: anything the
    function does besides runs before or after the clear."""
    sources = "".join(p.read_text() for p in sorted((ROOT / "src").rglob("*.c")))
    bad = []
    for name in sorted(names):
        if not re.search(
                r"^GSEC_Result %s\([^;{}]*\)\s*\{\s*return registers_clear_then\("
                r"[^;{}]*\);\s*\}" % name, sources, flags=re.M):
            bad.append(name)
    return bad


# The public-key sources, whose functions clear below a body of their own
# (src/ec/burn.h, src/rsa/rsa_key.h) and are held to it by name in
# tests/unit/test_burn_depth.cpp.
PUBLIC_KEY = ("brainpool/", "ecdh_", "ecdsa_", "ed25519", "x25519",
    "ed448", "x448", "mlkem", "mldsa",
    "slhdsa", "rsa/rsa_key.c", "rsa/rsa_keygen.c",
    "rsa/rsa_sign.c")

# Held to clearing registers, with nothing on the stack to clear: it compares
# in place, the kernel writes the random bytes into the caller's buffer, and
# gsec_registers_clear does nothing else.
NO_STACK_COPY = {"gsec_equal", "gsec_random_bytes", "gsec_registers_clear"}


def uncleared():
    """The symmetric functions, and RSA encryption, that do not clear the stack
    on their way out."""
    bad = []
    for path in sorted((ROOT / "src").rglob("*.c")):
        where = path.relative_to(ROOT / "src").as_posix()
        if where.startswith(PUBLIC_KEY):
            continue
        for name, returned in re.findall(
                r"^GSEC_Result (gsec_\w+)\([^;{}]*\)\s*\{\s*return "
                r"registers_clear_then\(([^;{}]*)\);", path.read_text(),
                flags=re.M):
            private = where == "rsa/rsa_crypt.c" and "decrypt" in name
            if (name not in NO_STACK_COPY and not private
                    and not re.match(r"\s*stack_clear_\w+_then\(", returned)):
                bad.append(name)
    return bad


def main():
    public, every = declarations()
    covered = tested()
    exempt = {name for names in NO_SECRET.values() for name in names}
    problems = []
    if len(public) < 100:
        problems.append("only %d public functions were read from include/"
                        % len(public))
    for name in sorted(every - public):
        problems.append("%s is declared in a public header without GSEC_API"
                        % name)
    for name in sorted(public - covered - exempt):
        problems.append("%s is public and is neither called by "
                        "test_registers.cpp nor listed as holding no secret"
                        % name)
    for name in unwrapped(public - exempt):
        problems.append("%s handles a secret and is not a single return "
                        "through registers_clear_then" % name)
    for name in uncleared():
        problems.append("%s handles a secret and does not clear the stack" % name)
    for name in sorted(covered & exempt):
        problems.append("%s is both called and exempt" % name)
    for name in sorted(exempt - public):
        problems.append("%s is exempt and is not a public function" % name)
    for problem in problems:
        print("check-registers: " + problem, file=sys.stderr)
    if not problems:
        print("check-registers: %d public functions, %d held to clearing, "
              "%d with no secret" % (len(public), len(public & covered),
                                     len(exempt)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
