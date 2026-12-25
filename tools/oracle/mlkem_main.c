/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * The ML-KEM example program, with the deterministic forms of FIPS 203
 * section 6 added.
 *
 * `make check-oracle` compiles examples/mlkem.c with its main renamed to
 * example_main and links it with this file and the static archive, where the
 * internal functions are reachable. Wycheproof's key-generation cases give d
 * and z and its encapsulation cases give m, so those two need the
 * deterministic forms; everything else goes to the example as it is.
 *
 * `512|768|1024 keygen-seed <hex d||z>` prints ek and dk.
 * `512|768|1024 encaps-m <hexek> <hexm>` runs the section 7.2 checks as the
 * public call does, then prints the ciphertext and the key for that m. Exit
 * statuses are the example's.
 */

#include <stdio.h>
#include <string.h>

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
  static unsigned char ek[MLKEM_MAX_EK_LEN];
  static unsigned char dk[MLKEM_MAX_DK_LEN];
  static unsigned char ct[MLKEM_MAX_CT_LEN];
  unsigned char seed[64];
  unsigned char m[32];
  unsigned char key[MLKEM_SS_LEN];
  const MlkemParams * p = NULL;

  if (argc > 1 && strcmp(argv[1], "512") == 0) {
    p = &mlkem512_params;
  } else if (argc > 1 && strcmp(argv[1], "768") == 0) {
    p = &mlkem768_params;
  } else if (argc > 1 && strcmp(argv[1], "1024") == 0) {
    p = &mlkem1024_params;
  }
  if (p != NULL && argc == 4 && strcmp(argv[2], "keygen-seed") == 0) {
    if (!exact_hex(argv[3], seed, sizeof seed)) {
      return 1;
    }
    mlkem_keygen_internal(p, seed, seed + 32, ek, dk);
    put_hex(ek, p->ek_len);
    put_hex(dk, p->dk_len);
    gsec_wipe(seed, sizeof seed);
    gsec_wipe(dk, sizeof dk);
    return 0;
  }
  if (p != NULL && argc == 5 && strcmp(argv[2], "encaps-m") == 0) {
    if (!exact_hex(argv[4], m, sizeof m)) {
      return 2;
    }
    if (!exact_hex(argv[3], ek, p->ek_len)) {
      /* A wrong length is the public call's GSEC_ERR_INVALID. */
      return strspn(argv[3], "0123456789abcdefABCDEF") == strlen(argv[3]) &&
          strlen(argv[3]) % 2u == 0 ? 1 : 2;
    }
    if (!mlkem_check_ek(p, ek)) {
      return 4;
    }
    mlkem_encaps_internal(p, ek, m, key, ct);
    put_hex(ct, p->ct_len);
    put_hex(key, sizeof key);
    gsec_wipe(key, sizeof key);
    return 0;
  }
  return example_main(argc, argv);
}
