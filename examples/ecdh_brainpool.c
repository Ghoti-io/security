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
 * ECDH on the Brainpool curves on the command line. The length of the scalar
 * picks the curve: 32, 48 or 64 bytes.
 *
 * `ecdh_brainpool public <hexscalar>` prints 04 followed by the public key.
 * `ecdh_brainpool <hexscalar> <hexpeer>` prints the shared x coordinate. The
 * peer is x then y, with or without 04 before it. A wrong length or a bad
 * point exits 1, bad hex exits 2.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/ecdh_brainpoolp256r1.h>
#include <ghoti.io/security/ecdh_brainpoolp384r1.h>
#include <ghoti.io/security/ecdh_brainpoolp512r1.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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


typedef struct {
  size_t len;
  GSEC_Result (*pub)(const void *, void *);
  GSEC_Result (*shared)(const void *, const void *, void *);
} Curve;

static const Curve CURVES[] = {
    {32u, gsec_ecdh_brainpoolp256r1_public,
        gsec_ecdh_brainpoolp256r1},
    {48u, gsec_ecdh_brainpoolp384r1_public,
        gsec_ecdh_brainpoolp384r1},
    {64u, gsec_ecdh_brainpoolp512r1_public,
        gsec_ecdh_brainpoolp512r1},
};

/* The curve whose numbers are n bytes, or NULL. */
static const Curve * curve_of(size_t n) {
  size_t i;

  for (i = 0; i < sizeof CURVES / sizeof CURVES[0]; i++) {
    if (CURVES[i].len == n) {
      return &CURVES[i];
    }
  }
  return NULL;
}

/* x then y, with or without the 04 before it. */
static const unsigned char * point_of(
    const unsigned char * raw, size_t n, size_t len) {
  if (n == 2 * len + 1 && raw[0] == 0x04) {
    return raw + 1;
  }
  return n == 2 * len ? raw : NULL;
}

int main(int argc, char ** argv) {
  unsigned char scalar[64];
  unsigned char raw[129];
  unsigned char out[129];
  const unsigned char * peer;
  const Curve * curve;
  size_t n = 0;
  size_t pn = 0;
  int public_key;
  int status = 1;

  if (argc != 3) {
    fprintf(stderr,
        "usage: ecdh_brainpool hexscalar hexpeer | public hexscalar\n");
    return 2;
  }
  public_key = strcmp(argv[1], "public") == 0;
  if (!parse_hex(argv[public_key ? 2 : 1], scalar, sizeof scalar, &n) ||
      (!public_key && !parse_hex(argv[2], raw, sizeof raw, &pn))) {
    gsec_wipe(scalar, sizeof scalar);
    return 2;
  }
  curve = curve_of(n);
  if (curve != NULL && public_key) {
    out[0] = 0x04;
    if (curve->pub(scalar, out + 1) == GSEC_OK &&
        write_hex(out, 2 * curve->len + 1)) {
      status = 0;
    }
  } else if (curve != NULL) {
    peer = point_of(raw, pn, curve->len);
    if (peer != NULL && curve->shared(scalar, peer, out) == GSEC_OK &&
        write_hex(out, curve->len)) {
      status = 0;
    }
  }
  gsec_wipe(scalar, sizeof scalar);
  gsec_wipe(out, sizeof out);
  return status;
}
