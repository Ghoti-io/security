/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * The ML-KEM-768 example program, with the deterministic forms of FIPS 203
 * section 6 added.
 *
 * `make check-oracle` compiles examples/mlkem768.c with its main renamed to
 * example_main and links it with this file and the static archive, where the
 * internal functions are reachable. Wycheproof's key-generation cases give d
 * and z and its encapsulation cases give m, so those two need the
 * deterministic forms; everything else goes to the example as it is.
 *
 * `keygen-seed <hex d||z>` prints ek and dk. `encaps-m <hexek> <hexm>` runs
 * the section 7.2 checks as the public call does, then prints the ciphertext
 * and the key for that m. Exit statuses are the example's.
 */

#include <stdio.h>
#include <string.h>

#include <ghoti.io/security/mlkem768.h>
#include <ghoti.io/security/secret.h>

#include "../../src/mlkem/mlkem.h"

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

/* Exactly n bytes of hex, or 0. */
static int exact_hex(const char * text, unsigned char * out, size_t n) {
  size_t i;

  if (strlen(text) != 2u * n) {
    return 0;
  }
  for (i = 0; i < n; i++) {
    int hi = nibble(text[2u * i]);
    int lo = nibble(text[2u * i + 1u]);

    if (hi < 0 || lo < 0) {
      return 0;
    }
    out[i] = (unsigned char)((hi << 4) | lo);
  }
  return 1;
}

static void put_hex(const unsigned char * p, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    printf("%02x", p[i]);
  }
  printf("\n");
}

int main(int argc, char ** argv) {
  static unsigned char ek[GSEC_MLKEM768_EK_LEN];
  static unsigned char dk[GSEC_MLKEM768_DK_LEN];
  static unsigned char ct[GSEC_MLKEM768_CT_LEN];
  unsigned char seed[64];
  unsigned char m[32];
  unsigned char key[GSEC_MLKEM768_SS_LEN];

  if (argc == 3 && strcmp(argv[1], "keygen-seed") == 0) {
    if (!exact_hex(argv[2], seed, sizeof seed)) {
      return 1;
    }
    mlkem_keygen_internal(&mlkem768_params, seed, seed + 32, ek, dk);
    put_hex(ek, sizeof ek);
    put_hex(dk, sizeof dk);
    gsec_wipe(seed, sizeof seed);
    gsec_wipe(dk, sizeof dk);
    return 0;
  }
  if (argc == 4 && strcmp(argv[1], "encaps-m") == 0) {
    if (!exact_hex(argv[3], m, sizeof m)) {
      return 2;
    }
    if (!exact_hex(argv[2], ek, sizeof ek)) {
      /* A length other than 1184 is the public call's GSEC_ERR_INVALID. */
      return strspn(argv[2], "0123456789abcdefABCDEF") == strlen(argv[2]) &&
          strlen(argv[2]) % 2u == 0 ? 1 : 2;
    }
    if (!mlkem_check_ek(&mlkem768_params, ek)) {
      return 4;
    }
    mlkem_encaps_internal(&mlkem768_params, ek, m, key, ct);
    put_hex(ct, sizeof ct);
    put_hex(key, sizeof key);
    gsec_wipe(key, sizeof key);
    return 0;
  }
  return example_main(argc, argv);
}
