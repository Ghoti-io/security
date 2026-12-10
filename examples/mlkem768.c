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
 * ML-KEM-768 on the command line.
 *
 * `mlkem768 keygen` prints the encapsulation key and the decapsulation key,
 * one hex line each. `mlkem768 encaps <hexek>` prints the ciphertext and the
 * shared secret. `mlkem768 decaps <hexdk> <hexct>` prints the shared secret.
 * A hex argument of "-" is empty. The exit status is 0 on success, 1 for
 * GSEC_ERR_INVALID (a wrong length), 4 for GSEC_ERR_CORRUPT (a key that
 * fails its check), 3 for any other failure, and 2 for a usage error.
 */

#include <ghoti.io/security/macros.h>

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

int main(int argc, char ** argv) {
  static unsigned char a[ARG_CAP];
  static unsigned char b[ARG_CAP];
  static unsigned char ek[GSEC_MLKEM768_EK_LEN];
  static unsigned char dk[GSEC_MLKEM768_DK_LEN];
  static unsigned char ct[GSEC_MLKEM768_CT_LEN];
  unsigned char ss[GSEC_MLKEM768_SS_LEN];
  size_t a_len = 0;
  size_t b_len = 0;
  GSEC_Result result;
  int ok = 1;

  if (argc == 2 && strcmp(argv[1], "keygen") == 0) {
    result = gsec_mlkem768_keygen(ek, dk);
    if (result == GSEC_OK) {
      ok = write_hex(ek, sizeof ek) && write_hex(dk, sizeof dk);
    }
    gsec_wipe(dk, sizeof dk);
    return ok ? status(result) : 3;
  }
  if (argc == 3 && strcmp(argv[1], "encaps") == 0) {
    if (!parse_hex(argv[2], a, sizeof a, &a_len)) {
      return 2;
    }
    result = gsec_mlkem768_encaps(a, a_len, ct, ss);
    if (result == GSEC_OK) {
      ok = write_hex(ct, sizeof ct) && write_hex(ss, sizeof ss);
    }
    gsec_wipe(ss, sizeof ss);
    return ok ? status(result) : 3;
  }
  if (argc == 4 && strcmp(argv[1], "decaps") == 0) {
    if (!parse_hex(argv[2], a, sizeof a, &a_len) ||
        !parse_hex(argv[3], b, sizeof b, &b_len)) {
      gsec_wipe(a, sizeof a);
      return 2;
    }
    result = gsec_mlkem768_decaps(a, a_len, b, b_len, ss);
    gsec_wipe(a, sizeof a);
    if (result == GSEC_OK) {
      ok = write_hex(ss, sizeof ss);
    }
    gsec_wipe(ss, sizeof ss);
    return ok ? status(result) : 3;
  }
  fprintf(stderr, "usage: mlkem768 keygen | mlkem768 encaps hexek | "
      "mlkem768 decaps hexdk hexct\n");
  return 2;
}
