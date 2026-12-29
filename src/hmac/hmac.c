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
 * HMAC is H((K' xor opad) || H((K' xor ipad) || message)). Which hash, and
 * therefore which block length, is the caller's choice and is public. The
 * bytes of the key are not a branch condition and not a table index.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/secret.h>

#include "../core/unwrapped.h"
#include "../core/registers.h"
#include "../core/stack_clear.h"

#define GSEC_HMAC_MAGIC 0x484d4143u

/* The longest block here is SHA3-224's rate, and the longest digest 64. */
#define GSEC_HMAC_BLOCK_MAX GSEC_SHA3_224_BLOCK_LEN

typedef GSEC_Result (*init_fn)(void * ctx);
typedef GSEC_Result (*update_fn)(void * ctx, const void * data, size_t n);
typedef GSEC_Result (*final_fn)(void * ctx, unsigned char * out);
typedef GSEC_Result (*oneshot_fn)(const void * data, size_t n,
    unsigned char * out);

struct alg {
  uint32_t id;
  size_t digest_len;
  size_t block_len;
  init_fn init;
  update_fn update;
  final_fn final;
  oneshot_fn oneshot;
};

static GSEC_Result sha1_init(void * ctx) {
  return gsec_sha1_init((GSEC_Sha1 *)ctx);
}

static GSEC_Result sha1_update(void * ctx, const void * data, size_t n) {
  return sha1_update_body((GSEC_Sha1 *)ctx, data, n);
}

static GSEC_Result sha1_final(void * ctx, unsigned char * out) {
  return sha1_final_body((GSEC_Sha1 *)ctx, out);
}

static GSEC_Result sha256_init(void * ctx) {
  return gsec_sha256_init((GSEC_Sha256 *)ctx);
}

static GSEC_Result sha256_update(void * ctx, const void * data, size_t n) {
  return sha256_update_body((GSEC_Sha256 *)ctx, data, n);
}

static GSEC_Result sha256_final(void * ctx, unsigned char * out) {
  return sha256_final_body((GSEC_Sha256 *)ctx, out);
}

static GSEC_Result sha384_init(void * ctx) {
  return gsec_sha384_init((GSEC_Sha384 *)ctx);
}

static GSEC_Result sha384_update(void * ctx, const void * data, size_t n) {
  return sha384_update_body((GSEC_Sha384 *)ctx, data, n);
}

static GSEC_Result sha384_final(void * ctx, unsigned char * out) {
  return sha384_final_body((GSEC_Sha384 *)ctx, out);
}

static GSEC_Result sha512_init(void * ctx) {
  return gsec_sha512_init((GSEC_Sha512 *)ctx);
}

static GSEC_Result sha512_update(void * ctx, const void * data, size_t n) {
  return sha512_update_body((GSEC_Sha512 *)ctx, data, n);
}

static GSEC_Result sha512_final(void * ctx, unsigned char * out) {
  return sha512_final_body((GSEC_Sha512 *)ctx, out);
}

static GSEC_Result sha224_init(void * ctx) {
  return gsec_sha224_init((GSEC_Sha224 *)ctx);
}

static GSEC_Result sha224_update(void * ctx, const void * data, size_t n) {
  return sha224_update_body((GSEC_Sha224 *)ctx, data, n);
}

static GSEC_Result sha224_final(void * ctx, unsigned char * out) {
  return sha224_final_body((GSEC_Sha224 *)ctx, out);
}

static GSEC_Result sha3_224_init(void * ctx) {
  return gsec_sha3_224_init((GSEC_Sha3_224 *)ctx);
}

static GSEC_Result sha3_224_update(void * ctx, const void * data, size_t n) {
  return sha3_224_update_body((GSEC_Sha3_224 *)ctx, data, n);
}

static GSEC_Result sha3_224_final(void * ctx, unsigned char * out) {
  return sha3_224_final_body((GSEC_Sha3_224 *)ctx, out);
}

static GSEC_Result sha3_256_init(void * ctx) {
  return gsec_sha3_256_init((GSEC_Sha3_256 *)ctx);
}

static GSEC_Result sha3_256_update(void * ctx, const void * data, size_t n) {
  return sha3_256_update_body((GSEC_Sha3_256 *)ctx, data, n);
}

static GSEC_Result sha3_256_final(void * ctx, unsigned char * out) {
  return sha3_256_final_body((GSEC_Sha3_256 *)ctx, out);
}

static GSEC_Result sha3_384_init(void * ctx) {
  return gsec_sha3_384_init((GSEC_Sha3_384 *)ctx);
}

static GSEC_Result sha3_384_update(void * ctx, const void * data, size_t n) {
  return sha3_384_update_body((GSEC_Sha3_384 *)ctx, data, n);
}

static GSEC_Result sha3_384_final(void * ctx, unsigned char * out) {
  return sha3_384_final_body((GSEC_Sha3_384 *)ctx, out);
}

static GSEC_Result sha3_512_init(void * ctx) {
  return gsec_sha3_512_init((GSEC_Sha3_512 *)ctx);
}

static GSEC_Result sha3_512_update(void * ctx, const void * data, size_t n) {
  return sha3_512_update_body((GSEC_Sha3_512 *)ctx, data, n);
}

static GSEC_Result sha3_512_final(void * ctx, unsigned char * out) {
  return sha3_512_final_body((GSEC_Sha3_512 *)ctx, out);
}

static const struct alg * find_alg(uint32_t hash) {
  static const struct alg algs[] = {
    { GSEC_HMAC_SHA1, GSEC_SHA1_DIGEST_LEN, GSEC_SHA1_BLOCK_LEN,
      sha1_init, sha1_update, sha1_final, sha1_body },
    { GSEC_HMAC_SHA256, GSEC_SHA256_DIGEST_LEN, GSEC_SHA256_BLOCK_LEN,
      sha256_init, sha256_update, sha256_final, sha256_body },
    { GSEC_HMAC_SHA384, GSEC_SHA384_DIGEST_LEN, GSEC_SHA384_BLOCK_LEN,
      sha384_init, sha384_update, sha384_final, sha384_body },
    { GSEC_HMAC_SHA512, GSEC_SHA512_DIGEST_LEN, GSEC_SHA512_BLOCK_LEN,
      sha512_init, sha512_update, sha512_final, sha512_body },
    { GSEC_HMAC_SHA224, GSEC_SHA224_DIGEST_LEN, GSEC_SHA224_BLOCK_LEN,
      sha224_init, sha224_update, sha224_final, sha224_body },
    { GSEC_HMAC_SHA3_224, GSEC_SHA3_224_DIGEST_LEN, GSEC_SHA3_224_BLOCK_LEN,
      sha3_224_init, sha3_224_update, sha3_224_final, sha3_224_body },
    { GSEC_HMAC_SHA3_256, GSEC_SHA3_256_DIGEST_LEN, GSEC_SHA3_256_BLOCK_LEN,
      sha3_256_init, sha3_256_update, sha3_256_final, sha3_256_body },
    { GSEC_HMAC_SHA3_384, GSEC_SHA3_384_DIGEST_LEN, GSEC_SHA3_384_BLOCK_LEN,
      sha3_384_init, sha3_384_update, sha3_384_final, sha3_384_body },
    { GSEC_HMAC_SHA3_512, GSEC_SHA3_512_DIGEST_LEN, GSEC_SHA3_512_BLOCK_LEN,
      sha3_512_init, sha3_512_update, sha3_512_final, sha3_512_body }
  };
  size_t i;

  for (i = 0; i < sizeof algs / sizeof algs[0]; i++) {
    if (algs[i].id == hash) {
      return &algs[i];
    }
  }
  return NULL;
}

static void * inner_of(GSEC_Hmac * ctx) {
  switch (ctx->hash) {
    case GSEC_HMAC_SHA1:
      return &ctx->inner.sha1;
    case GSEC_HMAC_SHA256:
      return &ctx->inner.sha256;
    case GSEC_HMAC_SHA384:
      return &ctx->inner.sha384;
    case GSEC_HMAC_SHA224:
      return &ctx->inner.sha224;
    case GSEC_HMAC_SHA3_224:
      return &ctx->inner.h3_224;
    case GSEC_HMAC_SHA3_256:
      return &ctx->inner.h3_256;
    case GSEC_HMAC_SHA3_384:
      return &ctx->inner.h3_384;
    case GSEC_HMAC_SHA3_512:
      return &ctx->inner.h3_512;
    default:
      return &ctx->inner.sha512;
  }
}

static void * outer_of(GSEC_Hmac * ctx) {
  switch (ctx->hash) {
    case GSEC_HMAC_SHA1:
      return &ctx->outer.sha1;
    case GSEC_HMAC_SHA256:
      return &ctx->outer.sha256;
    case GSEC_HMAC_SHA384:
      return &ctx->outer.sha384;
    case GSEC_HMAC_SHA224:
      return &ctx->outer.sha224;
    case GSEC_HMAC_SHA3_224:
      return &ctx->outer.h3_224;
    case GSEC_HMAC_SHA3_256:
      return &ctx->outer.h3_256;
    case GSEC_HMAC_SHA3_384:
      return &ctx->outer.h3_384;
    case GSEC_HMAC_SHA3_512:
      return &ctx->outer.h3_512;
    default:
      return &ctx->outer.sha512;
  }
}

static int live(const GSEC_Hmac * ctx) {
  return ctx->magic == GSEC_HMAC_MAGIC;
}

GSEC_OUT_OF_LINE GSEC_Result hmac_init_body(
    GSEC_Hmac * ctx, uint32_t hash, const void * key, size_t key_len) {
  const struct alg * alg;
  unsigned char ipad[GSEC_HMAC_BLOCK_MAX];
  unsigned char opad[GSEC_HMAC_BLOCK_MAX];
  unsigned char hashed[GSEC_SHA512_DIGEST_LEN];
  const unsigned char * material;
  size_t material_len;
  size_t i;
  GSEC_Result result;

  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  alg = find_alg(hash);
  if (alg == NULL || (key == NULL && key_len > 0)) {
    return GSEC_ERR_INVALID;
  }

  gsec_wipe(ipad, sizeof ipad);
  gsec_wipe(opad, sizeof opad);
  gsec_wipe(hashed, sizeof hashed);
  if (key_len > alg->block_len) {
    result = alg->oneshot(key, key_len, hashed);
    if (result != GSEC_OK) {
      gsec_wipe(hashed, sizeof hashed);
      return result;
    }
    material = hashed;
    material_len = alg->digest_len;
  } else {
    material = (const unsigned char *)key;
    material_len = key_len;
  }

  for (i = 0; i < alg->block_len; i++) {
    unsigned char byte = 0;

    if (i < material_len) {
      byte = material[i];
    }
    ipad[i] = (unsigned char)(byte ^ 0x36u);
    opad[i] = (unsigned char)(byte ^ 0x5cu);
  }
  gsec_wipe(hashed, sizeof hashed);

  /* Both pads are absorbed here, so a copy of the context is the key. That is
   * what lets PBKDF2 and HKDF pay for the key once. */
  ctx->hash = hash;
  ctx->digest_len = alg->digest_len;
  ctx->magic = GSEC_HMAC_MAGIC;
  result = alg->init(inner_of(ctx));
  if (result == GSEC_OK) {
    result = alg->update(inner_of(ctx), ipad, alg->block_len);
  }
  if (result == GSEC_OK) {
    result = alg->init(outer_of(ctx));
  }
  if (result == GSEC_OK) {
    result = alg->update(outer_of(ctx), opad, alg->block_len);
  }
  gsec_wipe(ipad, sizeof ipad);
  gsec_wipe(opad, sizeof opad);
  if (result != GSEC_OK) {
    gsec_wipe(ctx, sizeof *ctx);
  }
  return result;
}

GSEC_Result gsec_hmac_init(
    GSEC_Hmac * ctx, uint32_t hash, const void * key, size_t key_len) {
  return registers_clear_then(
      stack_clear_mac_then(hmac_init_body(ctx, hash, key, key_len)));
}

GSEC_OUT_OF_LINE GSEC_Result hmac_update_body(
    GSEC_Hmac * ctx, const void * data, size_t n) {
  const struct alg * alg;

  if (ctx == NULL || !live(ctx)) {
    return GSEC_ERR_INVALID;
  }
  alg = find_alg(ctx->hash);
  if (alg == NULL) {
    return GSEC_ERR_INVALID;
  }
  return alg->update(inner_of(ctx), data, n);
}

/* Whether this update only copies into the inner hash's block. */
static inline int hmac_buffers(const GSEC_Hmac * ctx, size_t n) {
  if (ctx == NULL || !live(ctx)) {
    return 0;
  }
  switch (ctx->hash) {
    case GSEC_HMAC_SHA1:
      return stack_clear_buffers(
          ctx->inner.sha1.block_len, GSEC_SHA1_BLOCK_LEN, n);
    case GSEC_HMAC_SHA256:
      return stack_clear_buffers(
          ctx->inner.sha256.block_len, GSEC_SHA256_BLOCK_LEN, n);
    case GSEC_HMAC_SHA384:
      return stack_clear_buffers(
          ctx->inner.sha384.block_len, GSEC_SHA384_BLOCK_LEN, n);
    case GSEC_HMAC_SHA512:
      return stack_clear_buffers(
          ctx->inner.sha512.block_len, GSEC_SHA512_BLOCK_LEN, n);
    case GSEC_HMAC_SHA224:
      return stack_clear_buffers(ctx->inner.sha224.sha256.block_len,
          GSEC_SHA224_BLOCK_LEN, n);
    case GSEC_HMAC_SHA3_224:
      return stack_clear_buffers(
          ctx->inner.h3_224.sponge.pos, GSEC_SHA3_224_BLOCK_LEN, n);
    case GSEC_HMAC_SHA3_256:
      return stack_clear_buffers(
          ctx->inner.h3_256.sponge.pos, GSEC_SHA3_256_BLOCK_LEN, n);
    case GSEC_HMAC_SHA3_384:
      return stack_clear_buffers(
          ctx->inner.h3_384.sponge.pos, GSEC_SHA3_384_BLOCK_LEN, n);
    case GSEC_HMAC_SHA3_512:
      return stack_clear_buffers(
          ctx->inner.h3_512.sponge.pos, GSEC_SHA3_512_BLOCK_LEN, n);
    default:
      return 0;
  }
}

GSEC_Result gsec_hmac_update(GSEC_Hmac * ctx, const void * data, size_t n) {
  return registers_clear_then(stack_clear_mac_update_then(
      hmac_buffers(ctx, n), hmac_update_body(ctx, data, n)));
}

GSEC_OUT_OF_LINE GSEC_Result hmac_final_body(
    GSEC_Hmac * ctx, unsigned char * out) {
  const struct alg * alg;
  unsigned char digest[GSEC_SHA512_DIGEST_LEN];
  GSEC_Result result;

  if (ctx == NULL || !live(ctx)) {
    return GSEC_ERR_INVALID;
  }
  if (out == NULL) {
    return GSEC_ERR_INVALID;
  }
  alg = find_alg(ctx->hash);
  if (alg == NULL) {
    gsec_wipe(ctx, sizeof *ctx);
    return GSEC_ERR_INVALID;
  }
  result = alg->final(inner_of(ctx), digest);
  if (result == GSEC_OK) {
    result = alg->update(outer_of(ctx), digest, alg->digest_len);
  }
  if (result == GSEC_OK) {
    result = alg->final(outer_of(ctx), out);
  }
  gsec_wipe(digest, sizeof digest);
  gsec_wipe(ctx, sizeof *ctx);
  return result;
}

GSEC_Result gsec_hmac_final(GSEC_Hmac * ctx, unsigned char * out) {
  return registers_clear_then(
      stack_clear_mac_then(hmac_final_body(ctx, out)));
}

GSEC_OUT_OF_LINE GSEC_Result hmac_body(uint32_t hash, const void * key,
    size_t key_len, const void * data, size_t n, unsigned char * out) {
  GSEC_Hmac ctx;
  GSEC_Result result;

  result = hmac_init_body(&ctx, hash, key, key_len);
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
    return result;
  }
  result = hmac_update_body(&ctx, data, n);
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
    return result;
  }
  result = hmac_final_body(&ctx, out);
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
  }
  return result;
}

GSEC_Result gsec_hmac(uint32_t hash, const void * key, size_t key_len,
    const void * data, size_t n, unsigned char * out) {
  return registers_clear_then(
      stack_clear_mac_then(hmac_body(hash, key, key_len, data, n, out)));
}

GSEC_OUT_OF_LINE static GSEC_Result hmac_verify_body(uint32_t hash,
    const void * key, size_t key_len, const void * data, size_t n,
    const void * mac, size_t mac_len) {
  const struct alg * alg;
  unsigned char got[GSEC_SHA512_DIGEST_LEN];
  GSEC_Result result;

  alg = find_alg(hash);
  if (alg == NULL || mac == NULL || mac_len != alg->digest_len) {
    return GSEC_ERR_INVALID;
  }
  result = hmac_body(hash, key, key_len, data, n, got);
  if (result != GSEC_OK) {
    gsec_wipe(got, sizeof got);
    return result;
  }
  result = gsec_equal(got, mac, mac_len);
  gsec_wipe(got, sizeof got);
  return result;
}

GSEC_Result gsec_hmac_verify(uint32_t hash, const void * key, size_t key_len,
    const void * data, size_t n, const void * mac, size_t mac_len) {
  return registers_clear_then(
      stack_clear_mac_then(
          hmac_verify_body(hash, key, key_len, data, n, mac, mac_len)));
}
