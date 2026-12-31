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
 * The ANSI X9.63 key derivation function (SEC 1 section 3.6.1).
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha224.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/x963kdf.h>

#include "../core/registers.h"
#include "../core/stack_clear.h"
#include "../core/unwrapped.h"

#include <string.h>

typedef union {
  GSEC_Sha1 sha1;
  GSEC_Sha224 sha224;
  GSEC_Sha256 sha256;
  GSEC_Sha384 sha384;
  GSEC_Sha512 sha512;
} hash_ctx;

static size_t digest_len(uint32_t hash) {
  if (hash == GSEC_X963KDF_SHA1) {
    return GSEC_SHA1_DIGEST_LEN;
  }
  if (hash == GSEC_X963KDF_SHA224) {
    return GSEC_SHA224_DIGEST_LEN;
  }
  if (hash == GSEC_X963KDF_SHA256) {
    return GSEC_SHA256_DIGEST_LEN;
  }
  if (hash == GSEC_X963KDF_SHA384) {
    return GSEC_SHA384_DIGEST_LEN;
  }
  if (hash == GSEC_X963KDF_SHA512) {
    return GSEC_SHA512_DIGEST_LEN;
  }
  return 0;
}

/* One block: Hash(z || counter || info). */
static GSEC_Result block_of(uint32_t hash, const void * z, size_t z_len,
    const unsigned char counter[4], const void * info, size_t info_len,
    unsigned char * out) {
  hash_ctx ctx;
  GSEC_Result result = GSEC_ERR_INTERNAL;

#define ABSORB(member, name) \
  result = gsec_##name##_init(&ctx.member); \
  if (result == GSEC_OK) { \
    result = name##_update_body(&ctx.member, z, z_len); \
  } \
  if (result == GSEC_OK) { \
    result = name##_update_body(&ctx.member, counter, 4); \
  } \
  if (result == GSEC_OK && info_len > 0) { \
    result = name##_update_body(&ctx.member, info, info_len); \
  } \
  if (result == GSEC_OK) { \
    result = name##_final_body(&ctx.member, out); \
  }

  if (hash == GSEC_X963KDF_SHA1) {
    ABSORB(sha1, sha1)
  } else if (hash == GSEC_X963KDF_SHA224) {
    ABSORB(sha224, sha224)
  } else if (hash == GSEC_X963KDF_SHA256) {
    ABSORB(sha256, sha256)
  } else if (hash == GSEC_X963KDF_SHA384) {
    ABSORB(sha384, sha384)
  } else if (hash == GSEC_X963KDF_SHA512) {
    ABSORB(sha512, sha512)
  }
#undef ABSORB
  gsec_wipe(&ctx, sizeof ctx);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result x963kdf_body(uint32_t hash,
    const void * z, size_t z_len, const void * shared_info,
    size_t shared_info_len, unsigned char * out, size_t out_len) {
  unsigned char block[GSEC_SHA512_DIGEST_LEN];
  unsigned char be[4];
  size_t dig = digest_len(hash);
  size_t filled = 0;
  uint32_t counter = 1;
  GSEC_Result result = GSEC_OK;

  if (dig == 0 || z == NULL || z_len == 0 ||
      (shared_info == NULL && shared_info_len > 0) ||
      (out == NULL && out_len > 0)) {
    return GSEC_ERR_INVALID;
  }
  if ((uint64_t)out_len > (uint64_t)dig * UINT64_C(0xffffffff)) {
    return GSEC_ERR_LIMIT;
  }
  while (filled < out_len) {
    size_t take = out_len - filled;

    if (take > dig) {
      take = dig;
    }
    be[0] = (unsigned char)(counter >> 24);
    be[1] = (unsigned char)(counter >> 16);
    be[2] = (unsigned char)(counter >> 8);
    be[3] = (unsigned char)counter;
    result = block_of(hash, z, z_len, be, shared_info, shared_info_len, block);
    if (result != GSEC_OK) {
      gsec_wipe(out, out_len);
      break;
    }
    memcpy(out + filled, block, take);
    filled += take;
    counter++;
  }
  gsec_wipe(block, sizeof block);
  return result;
}

GSEC_Result gsec_x963kdf(uint32_t hash, const void * z, size_t z_len,
    const void * shared_info, size_t shared_info_len, unsigned char * out,
    size_t out_len) {
  return registers_clear_then(
      stack_clear_mac_then(x963kdf_body(
          hash, z, z_len, shared_info, shared_info_len, out, out_len)));
}
