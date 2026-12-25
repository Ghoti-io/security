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
 * ML-DSA on the command line. The first argument names the parameter set, 44,
 * 65 or 87.
 *
 * `mldsa SET keygen` prints the seed, the public key and the private key, one
 * hex line each. `mldsa SET seed <hexseed>` prints the public and private
 * keys of a seed. `mldsa SET public <hexsk>` checks a private key and prints
 * its public key. `mldsa SET sign <hexsk> <hexmsg> <hexctx>` prints a hedged
 * signature, and `sign-det` the deterministic one. `mldsa SET verify <hexpk>
 * <hexmsg> <hexsig> <hexctx>` prints "verified". A hex argument of "-" is
 * empty. The exit status is 0 on success, 1 for GSEC_ERR_INVALID (a wrong
 * length, or a context too long), 4 for GSEC_ERR_CORRUPT (a private key or a
 * hint that is not a valid encoding), 5 for GSEC_ERR_MISMATCH, 3 for any
 * other failure, and 2 for a usage error.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/mldsa.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <string.h>

#define ARG_CAP 65536u

typedef struct {
  const char * name;
  size_t pk_len;
  size_t sk_len;
  size_t sig_len;
  GSEC_Result (*keygen)(void *, void *, void *);
  GSEC_Result (*from_seed)(const void *, void *, void *);
  GSEC_Result (*public_key)(const void *, size_t, void *);
  GSEC_Result (*sign)(const void *, size_t, const void *, size_t,
      const void *, size_t, void *);
  GSEC_Result (*sign_det)(const void *, size_t, const void *, size_t,
      const void *, size_t, void *);
  GSEC_Result (*verify)(const void *, size_t, const void *, size_t,
      const void *, size_t, const void *, size_t);
} Set;

static const Set sets[] = {
  {"44", GSEC_MLDSA44_PK_LEN, GSEC_MLDSA44_SK_LEN, GSEC_MLDSA44_SIG_LEN,
      gsec_mldsa44_keygen, gsec_mldsa44_keygen_from_seed, gsec_mldsa44_public,
      gsec_mldsa44_sign, gsec_mldsa44_sign_deterministic, gsec_mldsa44_verify},
  {"65", GSEC_MLDSA65_PK_LEN, GSEC_MLDSA65_SK_LEN, GSEC_MLDSA65_SIG_LEN,
      gsec_mldsa65_keygen, gsec_mldsa65_keygen_from_seed, gsec_mldsa65_public,
      gsec_mldsa65_sign, gsec_mldsa65_sign_deterministic, gsec_mldsa65_verify},
  {"87", GSEC_MLDSA87_PK_LEN, GSEC_MLDSA87_SK_LEN, GSEC_MLDSA87_SIG_LEN,
      gsec_mldsa87_keygen, gsec_mldsa87_keygen_from_seed, gsec_mldsa87_public,
      gsec_mldsa87_sign, gsec_mldsa87_sign_deterministic, gsec_mldsa87_verify},
};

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
  fprintf(stderr, "usage: mldsa 44|65|87 keygen | seed hexseed | public hexsk"
      " | sign hexsk hexmsg hexctx | sign-det hexsk hexmsg hexctx"
      " | verify hexpk hexmsg hexsig hexctx\n");
  return 2;
}

int main(int argc, char ** argv) {
  static unsigned char a[ARG_CAP];
  static unsigned char b[ARG_CAP];
  static unsigned char c[ARG_CAP];
  static unsigned char d[ARG_CAP];
  static unsigned char pk[GSEC_MLDSA87_PK_LEN];
  static unsigned char sk[GSEC_MLDSA87_SK_LEN];
  static unsigned char sig[GSEC_MLDSA87_SIG_LEN];
  unsigned char seed[GSEC_MLDSA_SEED_LEN];
  const Set * set = NULL;
  size_t a_len = 0;
  size_t b_len = 0;
  size_t c_len = 0;
  size_t d_len = 0;
  GSEC_Result result;
  int ok = 1;
  size_t i;

  for (i = 0; argc >= 3 && i < sizeof sets / sizeof sets[0]; i++) {
    if (strcmp(argv[1], sets[i].name) == 0) {
      set = &sets[i];
    }
  }
  if (set == NULL) {
    return usage();
  }
  if (argc == 3 && strcmp(argv[2], "keygen") == 0) {
    result = set->keygen(seed, pk, sk);
    if (result == GSEC_OK) {
      ok = write_hex(seed, sizeof seed) && write_hex(pk, set->pk_len) &&
          write_hex(sk, set->sk_len);
    }
    gsec_wipe(seed, sizeof seed);
    gsec_wipe(sk, sizeof sk);
    return ok ? status(result) : 3;
  }
  if (argc == 4 && strcmp(argv[2], "seed") == 0) {
    if (!parse_hex(argv[3], a, &a_len)) {
      return 2;
    }
    result = a_len != sizeof seed ? GSEC_ERR_INVALID
        : set->from_seed(a, pk, sk);
    gsec_wipe(a, sizeof a);
    if (result == GSEC_OK) {
      ok = write_hex(pk, set->pk_len) && write_hex(sk, set->sk_len);
    }
    gsec_wipe(sk, sizeof sk);
    return ok ? status(result) : 3;
  }
  if (argc == 4 && strcmp(argv[2], "public") == 0) {
    if (!parse_hex(argv[3], a, &a_len)) {
      return 2;
    }
    result = set->public_key(a, a_len, pk);
    gsec_wipe(a, sizeof a);
    if (result == GSEC_OK) {
      ok = write_hex(pk, set->pk_len);
    }
    return ok ? status(result) : 3;
  }
  if (argc == 6 && (strcmp(argv[2], "sign") == 0 ||
      strcmp(argv[2], "sign-det") == 0)) {
    if (!parse_hex(argv[3], a, &a_len) || !parse_hex(argv[4], b, &b_len) ||
        !parse_hex(argv[5], c, &c_len)) {
      gsec_wipe(a, sizeof a);
      return 2;
    }
    result = (strcmp(argv[2], "sign") == 0 ? set->sign : set->sign_det)(a,
        a_len, b, b_len, c, c_len, sig);
    gsec_wipe(a, sizeof a);
    if (result == GSEC_OK) {
      ok = write_hex(sig, set->sig_len);
    }
    return ok ? status(result) : 3;
  }
  if (argc == 7 && strcmp(argv[2], "verify") == 0) {
    if (!parse_hex(argv[3], a, &a_len) || !parse_hex(argv[4], b, &b_len) ||
        !parse_hex(argv[5], c, &c_len) || !parse_hex(argv[6], d, &d_len)) {
      return 2;
    }
    result = set->verify(a, a_len, b, b_len, c, c_len, d, d_len);
    if (result == GSEC_OK) {
      ok = puts("verified") != EOF;
    }
    return ok ? status(result) : 3;
  }
  return usage();
}
