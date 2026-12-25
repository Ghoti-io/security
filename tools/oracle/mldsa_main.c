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
 * The example program with the two forms of FIPS 204 that the public calls do
 * not have, for the Wycheproof cases that need them: `mldsa SET sign-rnd
 * <hexsk> <hexmsg> <hexctx> <hexrnd>` signs with the given randomness, and
 * `mldsa SET sign-mu <hexsk> <hexmu> <hexrnd>` signs a message representative
 * (algorithm 7). Everything else is the example's main, built as
 * example_main.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/mldsa.h>
#include <ghoti.io/security/secret.h>

#include "../../src/mldsa/mldsa.h"

#include <stdio.h>
#include <string.h>

int example_main(int argc, char ** argv);

static int nibble(char c) {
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

/* At most cap bytes of hex, their count in *n, or 0. "-" is empty. */
static int hex(const char * text, unsigned char * out, size_t cap,
    size_t * n) {
  size_t i;

  if (strcmp(text, "-") == 0) {
    *n = 0;
    return 1;
  }
  if (strlen(text) % 2u != 0 || strlen(text) / 2u > cap) {
    return 0;
  }
  *n = strlen(text) / 2u;
  for (i = 0; i < *n; i++) {
    int hi = nibble(text[2u * i]);
    int lo = nibble(text[2u * i + 1u]);

    if (hi < 0 || lo < 0) {
      return 0;
    }
    out[i] = (unsigned char)((hi << 4) | lo);
  }
  return 1;
}

int main(int argc, char ** argv) {
  static unsigned char sk[GSEC_MLDSA87_SK_LEN];
  static unsigned char msg[65536];
  static unsigned char pre[2u + GSEC_MLDSA_CONTEXT_MAX];
  static unsigned char sig[GSEC_MLDSA87_SIG_LEN];
  unsigned char mu[MLDSA_MU_LEN];
  unsigned char rnd[MLDSA_RND_LEN];
  const MldsaParams * p;
  size_t sk_len = 0;
  size_t n = 0;
  size_t ctx_len = 0;
  size_t rnd_len = 0;
  size_t i;
  int internal;
  GSEC_Result result;

  if (argc < 3 || (strcmp(argv[2], "sign-rnd") != 0 &&
      strcmp(argv[2], "sign-mu") != 0)) {
    return example_main(argc, argv);
  }
  internal = strcmp(argv[2], "sign-mu") == 0;
  p = strcmp(argv[1], "44") == 0 ? &mldsa44_params
      : strcmp(argv[1], "65") == 0 ? &mldsa65_params : &mldsa87_params;
  if (argc != (internal ? 6 : 7) || !hex(argv[3], sk, sizeof sk, &sk_len) ||
      !hex(argv[argc - 1], rnd, sizeof rnd, &rnd_len) ||
      rnd_len != sizeof rnd) {
    return 2;
  }
  if (sk_len != p->sk_len) {
    return 1;
  }
  if (internal) {
    if (!hex(argv[4], mu, sizeof mu, &n) || n != sizeof mu) {
      return 2;
    }
    result = mldsa_sign_mu(p, gsec_allocator_default(), sk, mu, rnd, sig);
  }
  else {
    if (!hex(argv[4], msg, sizeof msg, &n) ||
        !hex(argv[5], pre + 2, GSEC_MLDSA_CONTEXT_MAX, &ctx_len)) {
      return 2;
    }
    pre[0] = 0;
    pre[1] = (unsigned char)ctx_len;
    result = mldsa_sign_internal(p, gsec_allocator_default(), sk, pre,
        2u + ctx_len, msg, n, rnd, sig);
  }
  gsec_wipe(sk, sizeof sk);
  if (result != GSEC_OK) {
    return result == GSEC_ERR_CORRUPT ? 4 : 3;
  }
  for (i = 0; i < p->sig_len; i++) {
    printf("%02x", sig[i]);
  }
  printf("\n");
  return 0;
}
