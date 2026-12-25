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
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * ML-KEM-512, ML-KEM-768 and ML-KEM-1024 on the command line.
 *
 * `mlkem 768 keygen` (or `mlkem 1024 keygen`) prints the encapsulation key
 * and the decapsulation key, one hex line each. `mlkem 768 encaps <hexek>` prints the ciphertext and the
 * shared secret. `mlkem 768 decaps <hexdk> <hexct>` prints the shared secret.
 * A hex argument of "-" is empty. The exit status is 0 on success, 1 for
 * GSEC_ERR_INVALID (a wrong length), 4 for GSEC_ERR_CORRUPT (a key that
 * fails its check), 3 for any other failure, and 2 for a usage error.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/mlkem1024.h>
#include <ghoti.io/security/mlkem512.h>
#include <ghoti.io/security/mlkem768.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <string.h>

#define ARG_CAP 4096u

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

static int parse_hex(const char * text, unsigned char * out, size_t cap,
    size_t * n) {
  size_t len;
  size_t i;

  if (strcmp(text, "-") == 0) {
    *n = 0;
    return 1;
  }
  len = strlen(text);
  if ((len % 2u) != 0 || len / 2u > cap) {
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
  default:
    return 3;
  }
}

/* The sizes and calls of one parameter set. */
typedef struct {
  const char * name;
  size_t ek_len;
  size_t dk_len;
  size_t ct_len;
  GSEC_Result (*keygen)(void * ek, void * dk);
  GSEC_Result (*encaps)(const void * ek, size_t ek_len, void * ct, void * ss);
  GSEC_Result (*decaps)(const void * dk, size_t dk_len, const void * ct,
      size_t ct_len, void * ss);
} Set;

static const Set SETS[] = {
  {"512", GSEC_MLKEM512_EK_LEN, GSEC_MLKEM512_DK_LEN, GSEC_MLKEM512_CT_LEN,
      gsec_mlkem512_keygen, gsec_mlkem512_encaps, gsec_mlkem512_decaps},
  {"768", GSEC_MLKEM768_EK_LEN, GSEC_MLKEM768_DK_LEN, GSEC_MLKEM768_CT_LEN,
      gsec_mlkem768_keygen, gsec_mlkem768_encaps, gsec_mlkem768_decaps},
  {"1024", GSEC_MLKEM1024_EK_LEN, GSEC_MLKEM1024_DK_LEN,
      GSEC_MLKEM1024_CT_LEN, gsec_mlkem1024_keygen, gsec_mlkem1024_encaps,
      gsec_mlkem1024_decaps},
};

int main(int argc, char ** argv) {
  static unsigned char a[ARG_CAP];
  static unsigned char b[ARG_CAP];
  static unsigned char ek[GSEC_MLKEM1024_EK_LEN];
  static unsigned char dk[GSEC_MLKEM1024_DK_LEN];
  static unsigned char ct[GSEC_MLKEM1024_CT_LEN];
  unsigned char ss[GSEC_MLKEM768_SS_LEN];
  const Set * set = NULL;
  size_t a_len = 0;
  size_t b_len = 0;
  size_t i;
  GSEC_Result result;
  int ok = 1;

  for (i = 0; argc > 1 && i < sizeof SETS / sizeof SETS[0]; i++) {
    if (strcmp(argv[1], SETS[i].name) == 0) {
      set = &SETS[i];
    }
  }
  if (set != NULL && argc == 3 && strcmp(argv[2], "keygen") == 0) {
    result = set->keygen(ek, dk);
    if (result == GSEC_OK) {
      ok = write_hex(ek, set->ek_len) && write_hex(dk, set->dk_len);
    }
    gsec_wipe(dk, sizeof dk);
    return ok ? status(result) : 3;
  }
  if (set != NULL && argc == 4 && strcmp(argv[2], "encaps") == 0) {
    if (!parse_hex(argv[3], a, sizeof a, &a_len)) {
      return 2;
    }
    result = set->encaps(a, a_len, ct, ss);
    if (result == GSEC_OK) {
      ok = write_hex(ct, set->ct_len) && write_hex(ss, sizeof ss);
    }
    gsec_wipe(ss, sizeof ss);
    return ok ? status(result) : 3;
  }
  if (set != NULL && argc == 5 && strcmp(argv[2], "decaps") == 0) {
    if (!parse_hex(argv[3], a, sizeof a, &a_len) ||
        !parse_hex(argv[4], b, sizeof b, &b_len)) {
      gsec_wipe(a, sizeof a);
      return 2;
    }
    result = set->decaps(a, a_len, b, b_len, ss);
    gsec_wipe(a, sizeof a);
    if (result == GSEC_OK) {
      ok = write_hex(ss, sizeof ss);
    }
    gsec_wipe(ss, sizeof ss);
    return ok ? status(result) : 3;
  }
  fprintf(stderr, "usage: mlkem 512|768|1024 keygen\n"
      "       mlkem 512|768|1024 encaps hexek\n"
      "       mlkem 512|768|1024 decaps hexdk hexct\n");
  return 2;
}
