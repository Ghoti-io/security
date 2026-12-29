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
 * RSA verification and signing on the command line.
 *
 * `rsa_verify pkcs1 <hash> <hexn> <hexe> <hexmsg|-> <hexsig>` and
 * `rsa_verify pss <hash> <mgf> <salt> <hexn> <hexe> <hexmsg|-> <hexsig>`
 * exit 0 when the signature is accepted. Signing is
 * `rsa_verify sign-pkcs1 <hash> <hexn> <hexe> <hexd> <hexmsg|->` and
 * `rsa_verify sign-pss <hash> <mgf> <hexsalt|-> <hexn> <hexe> <hexd>
 * <hexmsg|->`, and the signature is hex on stdout. hash and mgf are md5,
 * sha1, sha256, sha384, or sha512. `key-sign-pkcs1` and `key-sign-pss` sign
 * with a key object made from n, e, d, p, q, dP, dQ and qInv. Any of these
 * words with `-digest` after it takes the digest of the message, in hex, where
 * the message goes. A modulus or signature past 520 bytes,
 * and a message past 1 MiB, exit 1 and print nothing. Bad hex exits 2.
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

/* 0 is success, 1 is past the cap, 2 is bad hex. */
static int parse_hex(const char * text, unsigned char * out, size_t cap,
    size_t * n) {
  size_t len;
  size_t i;

  len = strlen(text);
  if ((len % 2u) != 0) {
    return 2;
  }
  if (len / 2u > cap) {
    return 1;
  }
  *n = len / 2u;
  for (i = 0; i < *n; i++) {
    int hi = hex_nibble(text[i * 2u]);
    int lo = hex_nibble(text[i * 2u + 1u]);
    if (hi < 0 || lo < 0) {
      return 2;
    }
    out[i] = (unsigned char)((hi << 4) | lo);
  }
  return 0;
}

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

static int hash_id(const char * name, uint32_t * id) {
  if (strcmp(name, "md5") == 0) {
    *id = GSEC_RSA_MD5;
  } else if (strcmp(name, "sha1") == 0) {
    *id = GSEC_RSA_SHA1;
  } else if (strcmp(name, "sha256") == 0) {
    *id = GSEC_RSA_SHA256;
  } else if (strcmp(name, "sha384") == 0) {
    *id = GSEC_RSA_SHA384;
  } else if (strcmp(name, "sha512") == 0) {
    *id = GSEC_RSA_SHA512;
  } else if (strcmp(name, "sha224") == 0) {
    *id = GSEC_RSA_SHA224;
  } else if (strcmp(name, "sha3_224") == 0) {
    *id = GSEC_RSA_SHA3_224;
  } else if (strcmp(name, "sha3_256") == 0) {
    *id = GSEC_RSA_SHA3_256;
  } else if (strcmp(name, "sha3_384") == 0) {
    *id = GSEC_RSA_SHA3_384;
  } else if (strcmp(name, "sha3_512") == 0) {
    *id = GSEC_RSA_SHA3_512;
  } else if (strcmp(name, "shake128") == 0) {
    *id = GSEC_RSA_SHAKE128;
  } else if (strcmp(name, "shake256") == 0) {
    *id = GSEC_RSA_SHAKE256;
  } else {
    return 0;
  }
  return 1;
}

static void print_hex(const unsigned char * p, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    printf("%02x", p[i]);
  }
  printf("\n");
}

static void drop_zeros(unsigned char * p, size_t * n) {
  size_t i = 0;

  while (i < *n && p[i] == 0) {
    i++;
  }
  if (i == 0) {
    return;
  }
  memmove(p, p + i, *n - i);
  *n -= i;
}

/* The eight numbers of a private key from eight arguments, and the key object
 * they make. 0, or what to exit with. */
static int load_key(char ** argv, GSEC_RsaPrivateKey ** key) {
  static unsigned char buf[8][520];
  size_t len[8];
  GSEC_RsaPrivateParts parts;
  GSEC_Result result;
  int i;
  int rc;

  for (i = 0; i < 8; i++) {
    rc = parse_hex(argv[i], buf[i], sizeof buf[i], &len[i]);
    if (rc != 0) {
      gsec_wipe(buf, sizeof buf);
      return rc;
    }
  }
  parts.n = buf[0];
  parts.n_len = len[0];
  parts.e = buf[1];
  parts.e_len = len[1];
  parts.d = buf[2];
  parts.d_len = len[2];
  parts.p = buf[3];
  parts.p_len = len[3];
  parts.q = buf[4];
  parts.q_len = len[4];
  parts.dp = buf[5];
  parts.dp_len = len[5];
  parts.dq = buf[6];
  parts.dq_len = len[6];
  parts.qinv = buf[7];
  parts.qinv_len = len[7];
  result = gsec_rsa_private_key_new(&parts, key);
  gsec_wipe(buf, sizeof buf);
  return result == GSEC_OK ? 0 : 1;
}

/* `key-sign-pkcs1 <hash> n e d p q dp dq qinv msg` and `key-sign-pss <hash>
 * <mgf> <hexsalt|-> n e d p q dp dq qinv msg`. */
static int key_sign(int argc, char ** argv, int pss, int digest) {
  unsigned char sig[GSEC_RSA_MODULUS_MAX];
  unsigned char saltbuf[520];
  unsigned char * message = NULL;
  GSEC_RsaPrivateKey * key = NULL;
  size_t mn = 0;
  size_t saltn = 0;
  size_t k;
  uint32_t hash = 0;
  uint32_t mgf = 0;
  int at = pss ? 5 : 3;
  int rc;
  GSEC_Result result;

  if (argc != at + 9 || !hash_id(argv[2], &hash) ||
      (pss && !hash_id(argv[3], &mgf))) {
    return 2;
  }
  if (pss && strcmp(argv[4], "-") != 0) {
    rc = parse_hex(argv[4], saltbuf, sizeof saltbuf, &saltn);
    if (rc != 0) {
      return rc;
    }
  }
  rc = load_key(argv + at, &key);
  if (rc == 0) {
    rc = parse_message(argv[at + 8], &message, &mn);
  }
  if (rc != 0) {
    gsec_rsa_private_key_free(key);
    return rc;
  }
  k = gsec_rsa_private_key_size(key);
  if (pss && digest) {
    result = gsec_rsa_private_key_pss_sign_digest(key, hash, mgf, message, mn,
        sig, k, saltn == 0 ? NULL : saltbuf, saltn);
  } else if (pss) {
    result = gsec_rsa_private_key_pss_sign(key, hash, mgf, message, mn, sig, k,
        saltn == 0 ? NULL : saltbuf, saltn);
  } else if (digest) {
    result = gsec_rsa_private_key_pkcs1_v15_sign_digest(key, hash, message, mn,
        sig, k);
  } else {
    result = gsec_rsa_private_key_pkcs1_v15_sign(key, hash, message, mn, sig,
        k);
  }
  if (result == GSEC_OK) {
    print_hex(sig, k);
  }
  gsec_rsa_private_key_free(key);
  gsec_wipe(sig, sizeof sig);
  gsec_wipe(saltbuf, sizeof saltbuf);
  gsec_wipe(message, mn);
  free(message);
  return result == GSEC_OK ? 0 : 1;
}

int main(int argc, char ** argv) {
  unsigned char nbuf[520];
  unsigned char ebuf[520];
  unsigned char dbuf[520];
  unsigned char sbuf[520];
  unsigned char saltbuf[520];
  unsigned char * message = NULL;
  size_t nn = 0;
  size_t en = 0;
  size_t dn = 0;
  size_t sn = 0;
  size_t mn = 0;
  size_t saltn = 0;
  uint32_t hash = 0;
  uint32_t mgf = 0;
  unsigned long salt = 0;
  int rc;
  int pss;
  int digest;
  int sign_pkcs;
  int sign_pss;
  GSEC_Result result;
  char * end = NULL;

  if (argc < 2) {
    fprintf(stderr,
        "usage: rsa_verify pkcs1|sign-pkcs1 ... | rsa_verify pss|sign-pss ...\n");
    return 2;
  }
  /* A mode ending in -digest takes the digest of the message where the others
   * take the message. */
  digest = strlen(argv[1]) > 7u &&
      strcmp(argv[1] + strlen(argv[1]) - 7u, "-digest") == 0;
  if (digest) {
    argv[1][strlen(argv[1]) - 7u] = '\0';
  }
  if (strcmp(argv[1], "key-sign-pkcs1") == 0) {
    return key_sign(argc, argv, 0, digest);
  }
  if (strcmp(argv[1], "key-sign-pss") == 0) {
    return key_sign(argc, argv, 1, digest);
  }
  sign_pkcs = strcmp(argv[1], "sign-pkcs1") == 0;
  sign_pss = strcmp(argv[1], "sign-pss") == 0;
  if (sign_pkcs || sign_pss) {
    if (sign_pss) {
      if (argc != 9 || !hash_id(argv[2], &hash) || !hash_id(argv[3], &mgf)) {
        return 2;
      }
      if (strcmp(argv[4], "-") != 0) {
        rc = parse_hex(argv[4], saltbuf, sizeof saltbuf, &saltn);
        if (rc != 0) {
          return rc;
        }
      }
      rc = parse_hex(argv[5], nbuf, sizeof nbuf, &nn);
      if (rc != 0) {
        return rc;
      }
      rc = parse_hex(argv[6], ebuf, sizeof ebuf, &en);
      if (rc != 0) {
        return rc;
      }
      rc = parse_hex(argv[7], dbuf, sizeof dbuf, &dn);
      if (rc != 0) {
        return rc;
      }
      rc = parse_message(argv[8], &message, &mn);
    } else {
      if (argc != 7 || !hash_id(argv[2], &hash)) {
        return 2;
      }
      rc = parse_hex(argv[3], nbuf, sizeof nbuf, &nn);
      if (rc != 0) {
        return rc;
      }
      rc = parse_hex(argv[4], ebuf, sizeof ebuf, &en);
      if (rc != 0) {
        return rc;
      }
      rc = parse_hex(argv[5], dbuf, sizeof dbuf, &dn);
      if (rc != 0) {
        return rc;
      }
      rc = parse_message(argv[6], &message, &mn);
    }
    if (rc != 0) {
      return rc;
    }
    drop_zeros(nbuf, &nn);
    if (sign_pss && digest) {
      result = gsec_rsa_private_pss_sign_digest(hash, mgf, nbuf, nn, ebuf, en,
          dbuf, dn, message, mn, sbuf, nn, saltn == 0 ? NULL : saltbuf, saltn);
    } else if (sign_pss) {
      result = gsec_rsa_private_pss_sign(hash, mgf, nbuf, nn, ebuf, en, dbuf,
          dn, message, mn, sbuf, nn, saltn == 0 ? NULL : saltbuf, saltn);
    } else if (digest) {
      result = gsec_rsa_private_pkcs1_v15_sign_digest(hash, nbuf, nn, ebuf, en,
          dbuf, dn, message, mn, sbuf, nn);
    } else {
      result = gsec_rsa_private_pkcs1_v15_sign(hash, nbuf, nn, ebuf, en, dbuf,
          dn, message, mn, sbuf, nn);
    }
    if (result == GSEC_OK) {
      print_hex(sbuf, nn);
    }
    gsec_wipe(nbuf, sizeof nbuf);
    gsec_wipe(ebuf, sizeof ebuf);
    gsec_wipe(dbuf, sizeof dbuf);
    gsec_wipe(sbuf, sizeof sbuf);
    gsec_wipe(saltbuf, sizeof saltbuf);
    gsec_wipe(message, mn);
    free(message);
    return result == GSEC_OK ? 0 : 1;
  }
  pss = strcmp(argv[1], "pss") == 0;
  if (!pss && strcmp(argv[1], "pkcs1") != 0) {
    fprintf(stderr,
        "usage: rsa_verify pkcs1 hash hexn hexe hexmsg|- hexsig | rsa_verify pss hash mgf salt hexn hexe hexmsg|- hexsig\n");
    return 2;
  }
  if (pss) {
    if (argc != 9 || !hash_id(argv[2], &hash) || !hash_id(argv[3], &mgf)) {
      return 2;
    }
    salt = strtoul(argv[4], &end, 10);
    if (end == argv[4] || *end != '\0') {
      return 2;
    }
    rc = parse_hex(argv[5], nbuf, sizeof nbuf, &nn);
    if (rc != 0) {
      return rc;
    }
    rc = parse_hex(argv[6], ebuf, sizeof ebuf, &en);
    if (rc != 0) {
      return rc;
    }
    rc = parse_message(argv[7], &message, &mn);
    if (rc != 0) {
      return rc;
    }
    rc = parse_hex(argv[8], sbuf, sizeof sbuf, &sn);
    if (rc != 0) {
      gsec_wipe(message, mn);
      free(message);
      return rc;
    }
    result = digest
        ? gsec_rsa_pss_verify_digest(hash, mgf, nbuf, nn, ebuf, en, message,
              mn, sbuf, sn, (size_t)salt)
        : gsec_rsa_pss_verify(hash, mgf, nbuf, nn, ebuf, en, message, mn, sbuf,
              sn, (size_t)salt);
  } else {
    if (argc != 7 || !hash_id(argv[2], &hash)) {
      return 2;
    }
    rc = parse_hex(argv[3], nbuf, sizeof nbuf, &nn);
    if (rc != 0) {
      return rc;
    }
    rc = parse_hex(argv[4], ebuf, sizeof ebuf, &en);
    if (rc != 0) {
      return rc;
    }
    rc = parse_message(argv[5], &message, &mn);
    if (rc != 0) {
      return rc;
    }
    rc = parse_hex(argv[6], sbuf, sizeof sbuf, &sn);
    if (rc != 0) {
      gsec_wipe(message, mn);
      free(message);
      return rc;
    }
    result = digest
        ? gsec_rsa_pkcs1_v15_verify_digest(hash, nbuf, nn, ebuf, en, message,
              mn, sbuf, sn)
        : gsec_rsa_pkcs1_v15_verify(hash, nbuf, nn, ebuf, en, message, mn,
              sbuf, sn);
  }
  gsec_wipe(nbuf, sizeof nbuf);
  gsec_wipe(ebuf, sizeof ebuf);
  gsec_wipe(sbuf, sizeof sbuf);
  gsec_wipe(message, mn);
  free(message);
  return result == GSEC_OK ? 0 : 1;
}
