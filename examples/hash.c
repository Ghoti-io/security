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
 * Hash stdin and print the digest in hex.
 *
 * `hash md5`, `sha1`, `sha224`, `sha384`, `sha512`, `sha512_256`, `sha3_224`,
 * `sha3_256`, `sha3_384`, `sha3_512`, `shake128`, or `shake256`; the SHAKEs
 * write their RFC 8702 lengths, 32 and 64 bytes. `--chunk N` absorbs stdin N
 * bytes at a time. The message is capped at 1 MiB. `make check-oracle` runs
 * both forms against the pinned OpenSSL.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/md5.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha224.h>
#include <ghoti.io/security/sha3.h>
#include <ghoti.io/security/shake.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/sha512_256.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

#define MAX_MESSAGE (1u << 20)
#define MAX_DIGEST GSEC_SHA512_DIGEST_LEN

/* One context for whichever hash was asked for. */
typedef union {
  GSEC_Md5 md5;
  GSEC_Sha1 sha1;
  GSEC_Sha224 sha224;
  GSEC_Sha384 sha384;
  GSEC_Sha512 sha512;
  GSEC_Sha512_256 sha512_256;
  GSEC_Sha3_224 sha3_224;
  GSEC_Sha3_256 sha3_256;
  GSEC_Sha3_384 sha3_384;
  GSEC_Sha3_512 sha3_512;
  GSEC_Shake128 shake128;
  GSEC_Shake256 shake256;
} Context;

typedef struct {
  const char * name;
  size_t digest_len;
  GSEC_Result (*init)(Context * ctx);
  GSEC_Result (*update)(Context * ctx, const void * data, size_t n);
  GSEC_Result (*final)(Context * ctx, unsigned char * out);
  GSEC_Result (*oneshot)(const void * data, size_t n, unsigned char * out);
} Hash;

#define ADAPT(NAME)                                                           \
  static GSEC_Result NAME##_init(Context * ctx) {                             \
    return gsec_##NAME##_init(&ctx->NAME);                                    \
  }                                                                           \
  static GSEC_Result NAME##_update(                                           \
      Context * ctx, const void * data, size_t n) {                           \
    return gsec_##NAME##_update(&ctx->NAME, data, n);                         \
  }                                                                           \
  static GSEC_Result NAME##_final(Context * ctx, unsigned char * out) {       \
    return gsec_##NAME##_final(&ctx->NAME, out);                              \
  }

ADAPT(md5)
ADAPT(sha1)
ADAPT(sha224)
ADAPT(sha384)
ADAPT(sha512)
ADAPT(sha512_256)
ADAPT(sha3_224)
ADAPT(sha3_256)
ADAPT(sha3_384)
ADAPT(sha3_512)

static GSEC_Result shake128_init(Context * ctx) {
  return gsec_shake128_init(&ctx->shake128);
}

static GSEC_Result shake128_update(
    Context * ctx, const void * data, size_t n) {
  return gsec_shake128_update(&ctx->shake128, data, n);
}

static GSEC_Result shake128_final(Context * ctx, unsigned char * out) {
  return gsec_shake128_final(
      &ctx->shake128, out, GSEC_SHAKE128_DIGEST_LEN);
}

static GSEC_Result shake128_oneshot(
    const void * data, size_t n, unsigned char * out) {
  return gsec_shake128(data, n, out, GSEC_SHAKE128_DIGEST_LEN);
}

static GSEC_Result shake256_init(Context * ctx) {
  return gsec_shake256_init(&ctx->shake256);
}

static GSEC_Result shake256_update(
    Context * ctx, const void * data, size_t n) {
  return gsec_shake256_update(&ctx->shake256, data, n);
}

static GSEC_Result shake256_final(Context * ctx, unsigned char * out) {
  return gsec_shake256_final(
      &ctx->shake256, out, GSEC_SHAKE256_DIGEST_LEN);
}

static GSEC_Result shake256_oneshot(
    const void * data, size_t n, unsigned char * out) {
  return gsec_shake256(data, n, out, GSEC_SHAKE256_DIGEST_LEN);
}

#define ROW(NAME, LEN)                                                        \
  { #NAME, LEN, NAME##_init, NAME##_update, NAME##_final, gsec_##NAME }

static const Hash hashes[] = {
  ROW(md5, GSEC_MD5_DIGEST_LEN),
  ROW(sha1, GSEC_SHA1_DIGEST_LEN),
  ROW(sha224, GSEC_SHA224_DIGEST_LEN),
  ROW(sha384, GSEC_SHA384_DIGEST_LEN),
  ROW(sha512, GSEC_SHA512_DIGEST_LEN),
  ROW(sha512_256, GSEC_SHA512_256_DIGEST_LEN),
  ROW(sha3_224, GSEC_SHA3_224_DIGEST_LEN),
  ROW(sha3_256, GSEC_SHA3_256_DIGEST_LEN),
  ROW(sha3_384, GSEC_SHA3_384_DIGEST_LEN),
  ROW(sha3_512, GSEC_SHA3_512_DIGEST_LEN),
  { "shake128", GSEC_SHAKE128_DIGEST_LEN, shake128_init, shake128_update,
    shake128_final, shake128_oneshot },
  { "shake256", GSEC_SHAKE256_DIGEST_LEN, shake256_init, shake256_update,
    shake256_final, shake256_oneshot },
};

static const Hash * find(const char * name) {
  size_t i;

  for (i = 0; i < sizeof hashes / sizeof hashes[0]; i++) {
    if (strcmp(hashes[i].name, name) == 0) {
      return &hashes[i];
    }
  }
  return NULL;
}

static int print_digest(const unsigned char * digest, size_t n) {
  static const char hex[] = "0123456789abcdef";
  char text[MAX_DIGEST * 2u + 1u];
  size_t i;

  if (n > MAX_DIGEST) {
    return 1;
  }
  for (i = 0; i < n; i++) {
    text[i * 2u] = hex[digest[i] >> 4];
    text[i * 2u + 1u] = hex[digest[i] & 0x0fu];
  }
  text[n * 2u] = '\n';
  if (fwrite(text, 1, n * 2u + 1u, stdout) != n * 2u + 1u) {
    return 1;
  }
  return 0;
}

static int hash_oneshot(const Hash * hash) {
  unsigned char * buf;
  unsigned char digest[MAX_DIGEST];
  size_t n = 0;
  GSEC_Result result;
  int rc;

  buf = malloc(MAX_MESSAGE);
  if (buf == NULL) {
    return 2;
  }
  while (n < MAX_MESSAGE) {
    size_t got = fread(buf + n, 1, MAX_MESSAGE - n, stdin);
    n += got;
    if (got == 0) {
      break;
    }
  }
  if (ferror(stdin) || !feof(stdin)) {
    gsec_wipe(buf, MAX_MESSAGE);
    free(buf);
    return 2;
  }
  result = hash->oneshot(n == 0 ? NULL : buf, n, digest);
  gsec_wipe(buf, MAX_MESSAGE);
  free(buf);
  if (result != GSEC_OK) {
    return 1;
  }
  rc = print_digest(digest, hash->digest_len);
  gsec_wipe(digest, sizeof digest);
  return rc;
}

static int hash_chunks(const Hash * hash, size_t chunk) {
  unsigned char * buf;
  unsigned char digest[MAX_DIGEST];
  Context ctx;
  size_t total = 0;
  int rc;

  if (chunk == 0 || chunk > MAX_MESSAGE) {
    return 2;
  }
  if (hash->init(&ctx) != GSEC_OK) {
    return 1;
  }
  buf = malloc(chunk);
  if (buf == NULL) {
    gsec_wipe(&ctx, sizeof ctx);
    return 2;
  }
  for (;;) {
    size_t got = fread(buf, 1, chunk, stdin);
    if (got > 0) {
      GSEC_Result result;

      if (total > MAX_MESSAGE - got) {
        gsec_wipe(buf, chunk);
        free(buf);
        gsec_wipe(&ctx, sizeof ctx);
        return 2;
      }
      total += got;
      result = hash->update(&ctx, buf, got);
      gsec_wipe(buf, chunk);
      if (result != GSEC_OK) {
        free(buf);
        gsec_wipe(&ctx, sizeof ctx);
        return 1;
      }
    }
    if (got < chunk) {
      break;
    }
  }
  free(buf);
  if (ferror(stdin)) {
    gsec_wipe(&ctx, sizeof ctx);
    return 2;
  }
  if (hash->final(&ctx, digest) != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
    return 1;
  }
  rc = print_digest(digest, hash->digest_len);
  gsec_wipe(digest, sizeof digest);
  return rc;
}

int main(int argc, char ** argv) {
#if defined(_WIN32)
  /* Read stdin as it is: text mode rewrites CR LF and ends at 0x1A. */
  if (_setmode(_fileno(stdin), _O_BINARY) == -1) {
    return 1;
  }
#endif
  const Hash * hash = argc >= 2 ? find(argv[1]) : NULL;

  if (hash != NULL && argc == 2) {
    return hash_oneshot(hash);
  }
  if (hash != NULL && argc == 4 && strcmp(argv[2], "--chunk") == 0) {
    char * end = NULL;
    unsigned long chunk;

    errno = 0;
    chunk = strtoul(argv[3], &end, 10);
    if (errno != 0 || end == argv[3] || *end != '\0') {
      return 2;
    }
    return hash_chunks(hash, (size_t)chunk);
  }
  fprintf(stderr,
      "usage: hash NAME [--chunk N] < message\n");
  return 2;
}
