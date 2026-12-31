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
 * ECDSA on the Brainpool curves on the command line. The length of the key
 * picks the curve: 32, 48 or 64 bytes.
 *
 * `ecdsa_brainpool public <hexscalar>` prints x then y. `ecdsa_brainpool sign
 * <hexscalar> [hexmsg|-]` prints r then s. `ecdsa_brainpool verify <hexpub>
 * <hexmsg|-> <hexsig>` exits 0 when the signature is accepted. The public key
 * is x then y, with or without 04 before it. A wrong length exits 1, bad hex
 * exits 2.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/ecdsa_brainpoolp256r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp384r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp512r1.h>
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

/* 0 is success, 1 is a length past the cap, 2 is bad hex. `-` is empty. */
static int parse_message(const char * text, unsigned char ** out, size_t * n) {
  size_t len;
  size_t i;
  unsigned char * buf;

  if (text == NULL || strcmp(text, "-") == 0) {
    *out = NULL;
    *n = 0;
    return 0;
  }
  len = strlen(text);
  if ((len % 2u) != 0) {
    return 2;
  }
  if (len / 2u > (1u << 20)) {
    return 1;
  }
  *n = len / 2u;
  if (*n == 0) {
    *out = NULL;
    return 0;
  }
  buf = malloc(*n);
  if (buf == NULL) {
    return 1;
  }
  for (i = 0; i < *n; i++) {
    int hi = hex_nibble(text[i * 2u]);
    int lo = hex_nibble(text[i * 2u + 1u]);
    if (hi < 0 || lo < 0) {
      free(buf);
      return 2;
    }
    buf[i] = (unsigned char)((hi << 4) | lo);
  }
  *out = buf;
  return 0;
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
  GSEC_Result (*sign)(const void *, const void *, size_t, void *);
  GSEC_Result (*verify)(const void *, const void *, size_t, const void *);
} Curve;

static const Curve CURVES[] = {
    {32u, gsec_ecdsa_brainpoolp256r1_public,
        gsec_ecdsa_brainpoolp256r1_sign, gsec_ecdsa_brainpoolp256r1_verify},
    {48u, gsec_ecdsa_brainpoolp384r1_public,
        gsec_ecdsa_brainpoolp384r1_sign, gsec_ecdsa_brainpoolp384r1_verify},
    {64u, gsec_ecdsa_brainpoolp512r1_public,
        gsec_ecdsa_brainpoolp512r1_sign, gsec_ecdsa_brainpoolp512r1_verify},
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

static int usage(void) {
  fprintf(stderr,
      "usage: ecdsa_brainpool public hexscalar | sign hexscalar [hexmsg|-] | "
      "verify hexpub hexmsg|- hexsig\n");
  return 2;
}

int main(int argc, char ** argv) {
  unsigned char raw[129];
  unsigned char sig[128];
  unsigned char * message = NULL;
  const unsigned char * pub;
  const Curve * curve;
  size_t n = 0;
  size_t sn = 0;
  size_t mn = 0;
  int status = 1;
  int message_rc;

  if (argc < 3) {
    return usage();
  }
  if (!parse_hex(argv[2], raw, sizeof raw, &n)) {
    return 2;
  }
  if (strcmp(argv[1], "public") == 0 && argc == 3) {
    curve = curve_of(n);
    if (curve != NULL && curve->pub(raw, sig) == GSEC_OK &&
        write_hex(sig, 2 * curve->len)) {
      status = 0;
    }
  } else if (strcmp(argv[1], "sign") == 0 && (argc == 3 || argc == 4)) {
    message_rc = parse_message(argc == 4 ? argv[3] : NULL, &message, &mn);
    if (message_rc != 0) {
      gsec_wipe(raw, sizeof raw);
      return message_rc;
    }
    curve = curve_of(n);
    if (curve != NULL && curve->sign(raw, message, mn, sig) == GSEC_OK &&
        write_hex(sig, 2 * curve->len)) {
      status = 0;
    }
  } else if (strcmp(argv[1], "verify") == 0 && argc == 5) {
    if (!parse_hex(argv[4], sig, sizeof sig, &sn)) {
      return 2;
    }
    message_rc = parse_message(argv[3], &message, &mn);
    if (message_rc != 0) {
      return message_rc;
    }
    curve = curve_of(sn / 2u);
    pub = curve == NULL ? NULL : point_of(raw, n, curve->len);
    if (pub != NULL && sn == 2 * curve->len &&
        curve->verify(pub, message, mn, sig) == GSEC_OK) {
      status = 0;
    }
  } else {
    return usage();
  }
  gsec_wipe(raw, sizeof raw);
  gsec_wipe(sig, sizeof sig);
  if (message != NULL) {
    gsec_wipe(message, mn);
    free(message);
  }
  return status;
}
