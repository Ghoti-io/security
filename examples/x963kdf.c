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
 * Derive a key with the ANSI X9.63 KDF and print it in hex.
 *
 * `x963kdf sha256 <hexz> <hexinfo> <outlen>`. A field of `-` is
 * empty. `make check-oracle` runs this against the pinned OpenSSL.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/x963kdf.h>
#include <ghoti.io/security/secret.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FIELD 1024
#define MAX_OUT (255u * 64u)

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

static int parse_field(const char * text, unsigned char * out, size_t * n_out) {
  size_t len;
  size_t i;

  if (strcmp(text, "-") == 0) {
    *n_out = 0;
    return 1;
  }
  len = strlen(text);
  if (len % 2 != 0 || len / 2 > MAX_FIELD) {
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

static uint32_t hash_id(const char * name) {
  if (strcmp(name, "sha1") == 0) {
    return GSEC_X963KDF_SHA1;
  }
  if (strcmp(name, "sha256") == 0) {
    return GSEC_X963KDF_SHA256;
  }
  if (strcmp(name, "sha384") == 0) {
    return GSEC_X963KDF_SHA384;
  }
  if (strcmp(name, "sha512") == 0) {
    return GSEC_X963KDF_SHA512;
  }
  if (strcmp(name, "sha224") == 0) {
    return GSEC_X963KDF_SHA224;
  }
  return 0;
}

int main(int argc, char ** argv) {
  unsigned char z[MAX_FIELD];
  unsigned char info[MAX_FIELD];
  unsigned char out[MAX_OUT];
  size_t z_len = 0;
  size_t info_len = 0;
  size_t out_len = 0;
  uint32_t hash;
  char * end = NULL;
  unsigned long value;
  size_t i;
  GSEC_Result result;

  if (argc != 5) {
    fprintf(stderr,
        "usage: x963kdf sha1|sha224|sha256|sha384|sha512 hexz hexinfo "
        "outlen\n");
    return 2;
  }
  hash = hash_id(argv[1]);
  if (hash == 0 || !parse_field(argv[2], z, &z_len) ||
      !parse_field(argv[3], info, &info_len)) {
    return 2;
  }
  errno = 0;
  value = strtoul(argv[4], &end, 10);
  if (errno != 0 || end == argv[4] || *end != '\0' || value > MAX_OUT) {
    return 2;
  }
  out_len = (size_t)value;
  result = gsec_x963kdf(hash, z_len == 0 ? NULL : z, z_len,
      info_len == 0 ? NULL : info, info_len, out_len == 0 ? NULL : out,
      out_len);
  gsec_wipe(z, sizeof z);
  gsec_wipe(info, sizeof info);
  if (result != GSEC_OK) {
    gsec_wipe(out, sizeof out);
    return 1;
  }
  for (i = 0; i < out_len; i++) {
    printf("%02x", out[i]);
  }
  printf("\n");
  gsec_wipe(out, sizeof out);
  return 0;
}
