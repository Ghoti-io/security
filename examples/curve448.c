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
 * Ed448 and X448 on the command line.
 *
 * `curve448 ed-public <hexseed>`, `curve448 ed-sign <hexseed> <hexmsg|->
 * <hexctx|->` (and `edph-sign`), `curve448 ed-verify <hexpub> <hexmsg|->
 * <hexctx|-> <hexsig>` (and `edph-verify`), `curve448 x-public <hexscalar>`
 * and `curve448 x <hexscalar> <hexpeer>`. A refusal exits 1, bad hex or usage
 * exits 2.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/ed448.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/x448.h>

#include <stdio.h>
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

/* `-` is empty. */
static int parse(const char * text, unsigned char * out, size_t cap,
    size_t * n) {
  if (strcmp(text, "-") == 0) {
    *n = 0;
    return 1;
  }
  return parse_hex(text, out, cap, n);
}

int main(int argc, char ** argv) {
  static unsigned char msg[1u << 16];
  unsigned char key[128];
  unsigned char ctx[256];
  unsigned char sig[128];
  unsigned char out[128];
  size_t kn = 0;
  size_t mn = 0;
  size_t cn = 0;
  size_t sn = 0;
  const char * command;
  int ph;
  int status = 1;

  if (argc < 3) {
    fprintf(stderr, "usage: curve448 command key [...]\n");
    return 2;
  }
  command = argv[1];
  ph = strncmp(command, "edph-", 5) == 0;
  if (!parse(argv[2], key, sizeof key, &kn)) {
    return 2;
  }
  if (strcmp(command, "ed-public") == 0 && argc == 3) {
    if (kn == GSEC_ED448_LEN && gsec_ed448_public(key, out) == GSEC_OK &&
        write_hex(out, GSEC_ED448_LEN)) {
      status = 0;
    }
  } else if (strcmp(command, "x-public") == 0 && argc == 3) {
    if (kn == GSEC_X448_LEN && gsec_x448_public(key, out) == GSEC_OK &&
        write_hex(out, GSEC_X448_LEN)) {
      status = 0;
    }
  } else if (strcmp(command, "x") == 0 && argc == 4) {
    if (!parse(argv[3], sig, sizeof sig, &sn)) {
      status = 2;
    } else if (kn == GSEC_X448_LEN && sn == GSEC_X448_LEN &&
        gsec_x448(key, sig, out) == GSEC_OK && write_hex(out, GSEC_X448_LEN)) {
      status = 0;
    }
  } else if ((strcmp(command, "ed-sign") == 0 ||
                 strcmp(command, "edph-sign") == 0) && argc == 5) {
    if (!parse(argv[3], msg, sizeof msg, &mn) ||
        !parse(argv[4], ctx, sizeof ctx, &cn)) {
      status = 2;
    } else if (kn == GSEC_ED448_LEN &&
        (ph ? gsec_ed448_ph_sign : gsec_ed448_ctx_sign)(
            key, msg, mn, ctx, cn, out) == GSEC_OK &&
        write_hex(out, GSEC_ED448_SIG_LEN)) {
      status = 0;
    }
  } else if ((strcmp(command, "ed-verify") == 0 ||
                 strcmp(command, "edph-verify") == 0) && argc == 6) {
    if (!parse(argv[3], msg, sizeof msg, &mn) ||
        !parse(argv[4], ctx, sizeof ctx, &cn) ||
        !parse(argv[5], sig, sizeof sig, &sn)) {
      status = 2;
    } else if (kn == GSEC_ED448_LEN && sn == GSEC_ED448_SIG_LEN &&
        (ph ? gsec_ed448_ph_verify : gsec_ed448_ctx_verify)(
            key, msg, mn, sig, ctx, cn) == GSEC_OK) {
      status = 0;
    }
  } else {
    status = 2;
  }
  gsec_wipe(key, sizeof key);
  gsec_wipe(out, sizeof out);
  return status;
}
