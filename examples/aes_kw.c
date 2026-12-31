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
 * Wrap or unwrap a key with AES-KW or AES-KWP and print it in hex.
 *
 * `aes_kw kw-wrap|kw-unwrap|kwp-wrap|kwp-unwrap <hexkek> <hexdata>`. A field
 * of `-` is empty. Exit status 1 is a refusal. `make check-oracle` runs this
 * against the Wycheproof files.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/aes_kw.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <string.h>

#define MAX_DATA 8192u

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

static int parse_field(const char * text, unsigned char * out, size_t cap,
    size_t * n_out) {
  size_t len = strlen(text);
  size_t i;

  if (strcmp(text, "-") == 0) {
    *n_out = 0;
    return 1;
  }
  if (len % 2 != 0 || len / 2 > cap) {
    return 0;
  }
  for (i = 0; i < len; i += 2) {
    int hi = hex_nibble(text[i]);
    int lo = hex_nibble(text[i + 1]);

    if (hi < 0 || lo < 0) {
      return 0;
    }
    out[i / 2] = (unsigned char)((hi << 4) | lo);
  }
  *n_out = len / 2;
  return 1;
}

int main(int argc, char ** argv) {
  unsigned char kek[64];
  unsigned char in[MAX_DATA];
  unsigned char out[MAX_DATA + 16u];
  size_t kek_len = 0;
  size_t in_len = 0;
  size_t out_len = 0;
  size_t i;
  GSEC_Result result;

  if (argc != 4 || !parse_field(argv[2], kek, sizeof kek, &kek_len) ||
      !parse_field(argv[3], in, sizeof in, &in_len)) {
    fprintf(stderr,
        "usage: aes_kw kw-wrap|kw-unwrap|kwp-wrap|kwp-unwrap hexkek hexdata\n");
    return 2;
  }
  if (strcmp(argv[1], "kw-wrap") == 0) {
    out_len = in_len + GSEC_AES_KW_BLOCK_LEN;
    result = gsec_aes_kw_wrap(kek, kek_len, in, in_len, out, out_len);
  } else if (strcmp(argv[1], "kw-unwrap") == 0) {
    out_len = in_len >= GSEC_AES_KW_BLOCK_LEN
        ? in_len - GSEC_AES_KW_BLOCK_LEN : 0;
    result = gsec_aes_kw_unwrap(kek, kek_len, in, in_len, out, out_len);
  } else if (strcmp(argv[1], "kwp-wrap") == 0) {
    out_len = GSEC_AES_KWP_WRAPPED_LEN(in_len);
    result = gsec_aes_kwp_wrap(kek, kek_len, in, in_len, out, out_len);
  } else if (strcmp(argv[1], "kwp-unwrap") == 0) {
    result = gsec_aes_kwp_unwrap(
        kek, kek_len, in, in_len, out, sizeof out, &out_len);
  } else {
    return 2;
  }
  gsec_wipe(kek, sizeof kek);
  gsec_wipe(in, sizeof in);
  if (result == GSEC_OK) {
    for (i = 0; i < out_len; i++) {
      printf("%02x", out[i]);
    }
    printf("\n");
  }
  gsec_wipe(out, sizeof out);
  return result == GSEC_OK ? 0 : 1;
}
