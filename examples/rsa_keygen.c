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
 * Generate an RSA key on the command line.
 *
 * `rsa_keygen <bits> [<hexe>]` prints the eight numbers of a new private key,
 * one `name=hex` line each, in the order of RFC 8017's RSAPrivateKey. bits is
 * 2048, 3072 or 4096, and e is 65537 unless given. The output is the private
 * key: send it nowhere it should not be. A refusal exits 1, and bad hex
 * exits 2.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/rsa.h>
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
  size_t len = strlen(text);
  size_t i;

  if (len == 0 || (len % 2u) != 0 || len / 2u > cap) {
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

static void print_number(const char * name, const void * number, size_t len) {
  const unsigned char * p = (const unsigned char *)number;
  size_t i;

  printf("%s=", name);
  for (i = 0; i < len; i++) {
    printf("%02x", p[i]);
  }
  printf("\n");
}

int main(int argc, char ** argv) {
  unsigned char e[GSEC_RSA_EXPONENT_MAX];
  unsigned char numbers[GSEC_RSA_PRIVATE_KEY_EXPORT_MAX];
  size_t e_len = 0;
  GSEC_RsaPrivateKey * key = NULL;
  GSEC_RsaPrivateParts parts;
  GSEC_Result result;

  if (argc < 2 || argc > 3) {
    fprintf(stderr, "usage: %s <bits> [<hexe>]\n", argv[0]);
    return 2;
  }
  if (argc == 3 && !parse_hex(argv[2], e, sizeof e, &e_len)) {
    return 2;
  }
  result = gsec_rsa_keygen((size_t)strtoul(argv[1], NULL, 10),
      argc == 3 ? e : NULL, e_len, &key);
  if (result == GSEC_OK) {
    result = gsec_rsa_private_key_export(key, numbers, sizeof numbers, &parts);
  }
  gsec_rsa_private_key_free(key);
  if (result != GSEC_OK) {
    fprintf(stderr, "%s\n", gsec_result_string(result));
    return 1;
  }
  print_number("n", parts.n, parts.n_len);
  print_number("e", parts.e, parts.e_len);
  print_number("d", parts.d, parts.d_len);
  print_number("p", parts.p, parts.p_len);
  print_number("q", parts.q, parts.q_len);
  print_number("dp", parts.dp, parts.dp_len);
  print_number("dq", parts.dq, parts.dq_len);
  print_number("qinv", parts.qinv, parts.qinv_len);
  gsec_wipe(numbers, sizeof numbers);
  return 0;
}
