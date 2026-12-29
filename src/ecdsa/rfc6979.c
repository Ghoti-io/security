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
 * RFC 6979. The hash id, the lengths, and the number of candidates tried are
 * public. The state is not.
 */

#include "rfc6979.h"

#include <ghoti.io/security/secret.h>

#include "../core/unwrapped.h"

#include <string.h>

size_t rfc6979_digest_len(uint32_t hash) {
  if (hash == GSEC_HMAC_SHA256) {
    return GSEC_SHA256_DIGEST_LEN;
  }
  if (hash == GSEC_HMAC_SHA384) {
    return GSEC_SHA384_DIGEST_LEN;
  }
  if (hash == GSEC_HMAC_SHA512) {
    return GSEC_SHA512_DIGEST_LEN;
  }
  if (hash == GSEC_HMAC_SHA224) {
    return GSEC_SHA224_DIGEST_LEN;
  }
  if (hash == GSEC_HMAC_SHA3_224) {
    return GSEC_SHA3_224_DIGEST_LEN;
  }
  if (hash == GSEC_HMAC_SHA3_256) {
    return GSEC_SHA3_256_DIGEST_LEN;
  }
  if (hash == GSEC_HMAC_SHA3_384) {
    return GSEC_SHA3_384_DIGEST_LEN;
  }
  if (hash == GSEC_HMAC_SHA3_512) {
    return GSEC_SHA3_512_DIGEST_LEN;
  }
  return 0;
}

/* The bytes read as an integer, shifted right by shift, which is below 8. */
static void shift_right(unsigned char * x, size_t len, unsigned shift) {
  size_t i;

  if (shift == 0) {
    return;
  }
  for (i = len; i-- > 1;) {
    x[i] = (unsigned char)((x[i] >> shift) | (x[i - 1] << (8u - shift)));
  }
  x[0] = (unsigned char)(x[0] >> shift);
}

void rfc6979_bits2int(unsigned char * out, unsigned order_bits,
    const unsigned char * digest, size_t digest_len) {
  size_t order_len = (order_bits + 7u) / 8u;

  if (digest_len >= order_len) {
    memcpy(out, digest, order_len);
    shift_right(out, order_len, (unsigned)(8u * order_len - order_bits));
    return;
  }
  memset(out, 0, order_len - digest_len);
  memcpy(out + (order_len - digest_len), digest, digest_len);
}

/* K = HMAC(K, V || tag || extra), V = HMAC(K, V). */
static GSEC_Result stir(Rfc6979 * g, unsigned char tag,
    const unsigned char * a, const unsigned char * b) {
  GSEC_Hmac ctx;
  GSEC_Result result;

  result = hmac_init_body(&ctx, g->hash, g->k, g->hash_len);
  if (result == GSEC_OK) {
    result = hmac_update_body(&ctx, g->v, g->hash_len);
  }
  if (result == GSEC_OK) {
    result = hmac_update_body(&ctx, &tag, 1);
  }
  if (result == GSEC_OK && a != NULL) {
    result = hmac_update_body(&ctx, a, g->order_len);
  }
  if (result == GSEC_OK && b != NULL) {
    result = hmac_update_body(&ctx, b, g->order_len);
  }
  if (result == GSEC_OK) {
    result = hmac_final_body(&ctx, g->k);
  }
  gsec_wipe(&ctx, sizeof ctx);
  if (result == GSEC_OK) {
    result = hmac_body(g->hash, g->k, g->hash_len, g->v, g->hash_len, g->v);
  }
  return result;
}

GSEC_Result rfc6979_init(Rfc6979 * g, uint32_t hash, unsigned order_bits,
    const unsigned char * key, const unsigned char * reduced) {
  GSEC_Result result;

  memset(g, 0, sizeof *g);
  g->hash = hash;
  g->hash_len = rfc6979_digest_len(hash);
  g->order_len = (order_bits + 7u) / 8u;
  g->excess = (unsigned)(8u * g->order_len - order_bits);
  if (g->hash_len == 0 || g->order_len > RFC6979_ORDER_MAX) {
    return GSEC_ERR_INVALID;
  }
  memset(g->v, 0x01, g->hash_len);
  result = stir(g, 0x00, key, reduced);
  if (result == GSEC_OK) {
    result = stir(g, 0x01, key, reduced);
  }
  return result;
}

GSEC_Result rfc6979_next(Rfc6979 * g, unsigned char * out) {
  size_t off;

  for (off = 0; off < g->order_len; off += g->hash_len) {
    size_t take = g->order_len - off;
    GSEC_Result result = hmac_body(g->hash, g->k, g->hash_len, g->v,
        g->hash_len, g->v);

    if (result != GSEC_OK) {
      return result;
    }
    if (take > g->hash_len) {
      take = g->hash_len;
    }
    memcpy(out + off, g->v, take);
  }
  shift_right(out, g->order_len, g->excess);
  return GSEC_OK;
}

GSEC_Result rfc6979_reject(Rfc6979 * g) {
  return stir(g, 0x00, NULL, NULL);
}
