/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Security.
 *
 * Ghoti.io Security is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Security is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 */

/**
 * @file
 *
 * SLH-DSA on the command line. The first argument names the parameter set:
 * sha2-128s, sha2-128f, sha2-192s, sha2-192f, sha2-256s, sha2-256f, or the
 * same six with shake.
 *
 * `slhdsa SET keygen` prints the public key and the private key, one hex line
 * each. `slhdsa SET seed <hexseed>` prints the keys of a seed. `slhdsa SET
 * public <hexsk>` checks a private key and prints its public key. `slhdsa SET
 * sign <hexsk> <hexmsg> <hexctx>` prints a hedged signature, and `sign-det`
 * the deterministic one. `slhdsa SET verify <hexpk> <hexmsg> <hexsig>
 * <hexctx>` prints "verified". `sign`, `sign-det` and `verify` become their
 * HashSLH-DSA forms when `--prehash` and one of sha256, sha512, shake128 or
 * shake256 follow SET. A hex argument of "-" is empty. The exit status is 0
 * on success, 1 for GSEC_ERR_INVALID (a wrong length, a context too long, or
 * a pre-hash the set is not allowed), 4 for GSEC_ERR_CORRUPT (a private key
 * whose root is not the one its seeds give), 5 for GSEC_ERR_MISMATCH, 3 for
 * any other failure, and 2 for a usage error.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/slhdsa.h>

#include <stdio.h>
#include <string.h>

#define ARG_CAP 65536u

static const char * const sets[GSEC_SLHDSA_SET_COUNT] = {"sha2-128s",
    "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
    "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s",
    "shake-256f"};

static const char * const prehashes[GSEC_SLHDSA_PREHASH_COUNT] = {"sha256",
    "sha512", "shake128", "shake256"};

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

static int parse_hex(const char * text, unsigned char * out, size_t * n) {
  size_t len;
  size_t i;

  if (strcmp(text, "-") == 0) {
    *n = 0;
    return 1;
  }
  len = strlen(text);
  if ((len % 2u) != 0 || len / 2u > ARG_CAP) {
    return 0;
  }
  *n = len / 2u;
  for (i = 0; i < *n; i++) {
    int hi = hex_nibble(text[i * 2u]);
    int lo = hex_nibble(text[i * 2u + 1u]);
    if (hi < 0 || lo < 0) {
      return 0;
    }
    out[i] = (unsigned char)((hi << 4) | lo);
  }
  return 1;
}

static int write_hex(const unsigned char * p, size_t n) {
  static const char hex[] = "0123456789abcdef";
  size_t i;

  for (i = 0; i < n; i++) {
    char pair[2];
    pair[0] = hex[p[i] >> 4];
    pair[1] = hex[p[i] & 0x0fu];
    if (fwrite(pair, 1, 2, stdout) != 2) {
      return 0;
    }
  }
  return fputc('\n', stdout) != EOF;
}

static int status(GSEC_Result result) {
  switch (result) {
  case GSEC_OK:
    return 0;
  case GSEC_ERR_INVALID:
    return 1;
  case GSEC_ERR_CORRUPT:
    return 4;
  case GSEC_ERR_MISMATCH:
    return 5;
  default:
    return 3;
  }
}

static int usage(void) {
  fprintf(stderr, "usage: slhdsa SET [--prehash HASH] keygen | seed hexseed"
      " | public hexsk | sign hexsk hexmsg hexctx"
      " | sign-det hexsk hexmsg hexctx | verify hexpk hexmsg hexsig hexctx\n");
  return 2;
}

/* The id of a name in a list whose ids start at 1, or 0. */
static uint32_t lookup(const char * name, const char * const * names,
    uint32_t count) {
  uint32_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(name, names[i]) == 0) {
      return i + 1u;
    }
  }
  return 0;
}

int main(int argc, char ** argv) {
  static unsigned char a[ARG_CAP];
  static unsigned char b[ARG_CAP];
  static unsigned char c[ARG_CAP];
  static unsigned char d[ARG_CAP];
  static unsigned char sig[GSEC_SLHDSA_SIGNATURE_MAX];
  unsigned char pk[GSEC_SLHDSA_PUBLIC_KEY_MAX];
  unsigned char sk[GSEC_SLHDSA_PRIVATE_KEY_MAX];
  uint32_t set;
  uint32_t prehash = 0;
  size_t pk_len;
  size_t sk_len;
  size_t sig_len;
  size_t a_len = 0;
  size_t b_len = 0;
  size_t c_len = 0;
  size_t d_len = 0;
  const char * what;
  char ** rest;
  int n;
  GSEC_Result result;
  int ok = 1;

  if (argc < 3 ||
      (set = lookup(argv[1], sets, GSEC_SLHDSA_SET_COUNT)) == 0) {
    return usage();
  }
  rest = argv + 2;
  n = argc - 2;
  if (strcmp(rest[0], "--prehash") == 0) {
    if (n < 3 || (prehash = lookup(rest[1], prehashes,
        GSEC_SLHDSA_PREHASH_COUNT)) == 0) {
      return usage();
    }
    rest += 2;
    n -= 2;
  }
  what = rest[0];
  pk_len = gsec_slhdsa_public_key_len(set);
  sk_len = gsec_slhdsa_private_key_len(set);
  sig_len = gsec_slhdsa_signature_len(set);

  if (prehash == 0 && n == 1 && strcmp(what, "keygen") == 0) {
    result = gsec_slhdsa_keygen(set, pk, pk_len, sk, sk_len);
    if (result == GSEC_OK) {
      ok = write_hex(pk, pk_len) && write_hex(sk, sk_len);
    }
    gsec_wipe(sk, sizeof sk);
    return ok ? status(result) : 3;
  }
  if (prehash == 0 && n == 2 && strcmp(what, "seed") == 0) {
    if (!parse_hex(rest[1], a, &a_len)) {
      return 2;
    }
    result = gsec_slhdsa_keygen_from_seed(set, a, a_len, pk, pk_len, sk,
        sk_len);
    gsec_wipe(a, sizeof a);
    if (result == GSEC_OK) {
      ok = write_hex(pk, pk_len) && write_hex(sk, sk_len);
    }
    gsec_wipe(sk, sizeof sk);
    return ok ? status(result) : 3;
  }
  if (prehash == 0 && n == 2 && strcmp(what, "public") == 0) {
    if (!parse_hex(rest[1], a, &a_len)) {
      return 2;
    }
    result = gsec_slhdsa_public(set, a, a_len, pk, pk_len);
    gsec_wipe(a, sizeof a);
    if (result == GSEC_OK) {
      ok = write_hex(pk, pk_len);
    }
    return ok ? status(result) : 3;
  }
  if (n == 4 && (strcmp(what, "sign") == 0 || strcmp(what, "sign-det") == 0)) {
    int det = strcmp(what, "sign-det") == 0;

    if (!parse_hex(rest[1], a, &a_len) || !parse_hex(rest[2], b, &b_len) ||
        !parse_hex(rest[3], c, &c_len)) {
      gsec_wipe(a, sizeof a);
      return 2;
    }
    if (prehash != 0) {
      result = (det ? gsec_slhdsa_sign_prehash_deterministic
          : gsec_slhdsa_sign_prehash)(set, prehash, a, a_len, b, b_len, c,
          c_len, sig, sig_len);
    }
    else {
      result = (det ? gsec_slhdsa_sign_deterministic : gsec_slhdsa_sign)(set,
          a, a_len, b, b_len, c, c_len, sig, sig_len);
    }
    gsec_wipe(a, sizeof a);
    if (result == GSEC_OK) {
      ok = write_hex(sig, sig_len);
    }
    return ok ? status(result) : 3;
  }
  if (n == 5 && strcmp(what, "verify") == 0) {
    if (!parse_hex(rest[1], a, &a_len) || !parse_hex(rest[2], b, &b_len) ||
        !parse_hex(rest[3], c, &c_len) || !parse_hex(rest[4], d, &d_len)) {
      return 2;
    }
    result = prehash != 0
        ? gsec_slhdsa_verify_prehash(set, prehash, a, a_len, b, b_len, c,
              c_len, d, d_len)
        : gsec_slhdsa_verify(set, a, a_len, b, b_len, c, c_len, d, d_len);
    if (result == GSEC_OK) {
      ok = puts("verified") != EOF;
    }
    return ok ? status(result) : 3;
  }
  return usage();
}
