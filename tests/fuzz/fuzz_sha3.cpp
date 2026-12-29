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
 * SHA-3 and SHAKE through the public calls: one call, and the same bytes
 * absorbed and squeezed in pieces the input chooses, give the same answer.
 */

#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha3.h>
#include <ghoti.io/security/shake.h>

#include <stddef.h>
#include <stdint.h>

static size_t piece(const uint8_t * data, size_t size, size_t at) {
  return size == 0 ? 1u : 1u + data[at % size];
}

static void check_sha3_224(const uint8_t * data, size_t size) {
  unsigned char one[GSEC_SHA3_224_DIGEST_LEN];
  unsigned char streamed[GSEC_SHA3_224_DIGEST_LEN];
  GSEC_Sha3_224 ctx;
  size_t at = 0;
  size_t i = 0;

  if (gsec_sha3_224(size == 0 ? nullptr : data, size, one) != GSEC_OK ||
      gsec_sha3_224_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  while (at < size) {
    size_t n = piece(data, size, i++);

    n = n < size - at ? n : size - at;
    if (gsec_sha3_224_update(&ctx, data + at, n) != GSEC_OK) {
      __builtin_trap();
    }
    at += n;
  }
  if (gsec_sha3_224_final(&ctx, streamed) != GSEC_OK ||
      gsec_equal(one, streamed, sizeof one) != GSEC_OK) {
    __builtin_trap();
  }
}

static void check_sha3_256(const uint8_t * data, size_t size) {
  unsigned char one[GSEC_SHA3_256_DIGEST_LEN];
  unsigned char streamed[GSEC_SHA3_256_DIGEST_LEN];
  GSEC_Sha3_256 ctx;
  size_t at = 0;
  size_t i = 0;

  if (gsec_sha3_256(size == 0 ? nullptr : data, size, one) != GSEC_OK ||
      gsec_sha3_256_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  while (at < size) {
    size_t n = piece(data, size, i++);

    n = n < size - at ? n : size - at;
    if (gsec_sha3_256_update(&ctx, data + at, n) != GSEC_OK) {
      __builtin_trap();
    }
    at += n;
  }
  if (gsec_sha3_256_final(&ctx, streamed) != GSEC_OK ||
      gsec_equal(one, streamed, sizeof one) != GSEC_OK) {
    __builtin_trap();
  }
}

static void check_sha3_384(const uint8_t * data, size_t size) {
  unsigned char one[GSEC_SHA3_384_DIGEST_LEN];
  unsigned char streamed[GSEC_SHA3_384_DIGEST_LEN];
  GSEC_Sha3_384 ctx;
  size_t at = 0;
  size_t i = 0;

  if (gsec_sha3_384(size == 0 ? nullptr : data, size, one) != GSEC_OK ||
      gsec_sha3_384_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  while (at < size) {
    size_t n = piece(data, size, i++);

    n = n < size - at ? n : size - at;
    if (gsec_sha3_384_update(&ctx, data + at, n) != GSEC_OK) {
      __builtin_trap();
    }
    at += n;
  }
  if (gsec_sha3_384_final(&ctx, streamed) != GSEC_OK ||
      gsec_equal(one, streamed, sizeof one) != GSEC_OK) {
    __builtin_trap();
  }
}

static void check_sha3_512(const uint8_t * data, size_t size) {
  unsigned char one[GSEC_SHA3_512_DIGEST_LEN];
  unsigned char streamed[GSEC_SHA3_512_DIGEST_LEN];
  GSEC_Sha3_512 ctx;
  size_t at = 0;
  size_t i = 0;

  if (gsec_sha3_512(size == 0 ? nullptr : data, size, one) != GSEC_OK ||
      gsec_sha3_512_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  while (at < size) {
    size_t n = piece(data, size, i++);

    n = n < size - at ? n : size - at;
    if (gsec_sha3_512_update(&ctx, data + at, n) != GSEC_OK) {
      __builtin_trap();
    }
    at += n;
  }
  if (gsec_sha3_512_final(&ctx, streamed) != GSEC_OK ||
      gsec_equal(one, streamed, sizeof one) != GSEC_OK) {
    __builtin_trap();
  }
}

static void check_shake128(const uint8_t * data, size_t size) {
  unsigned char one[600];
  unsigned char streamed[600];
  const size_t want = size == 0 ? 1u : (size_t)data[0] * 2u + 1u;
  GSEC_Shake128 ctx;
  size_t at = 0;
  size_t i = 0;

  if (gsec_shake128(size == 0 ? nullptr : data, size, one, want) != GSEC_OK ||
      gsec_shake128_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  while (at < size) {
    size_t n = piece(data, size, i++);

    n = n < size - at ? n : size - at;
    if (gsec_shake128_update(&ctx, data + at, n) != GSEC_OK) {
      __builtin_trap();
    }
    at += n;
  }
  at = 0;
  while (at < want) {
    size_t n = piece(data, size, i++);

    n = n < want - at ? n : want - at;
    if (gsec_shake128_squeeze(&ctx, streamed + at, n) != GSEC_OK) {
      __builtin_trap();
    }
    at += n;
  }
  if (gsec_shake128_update(&ctx, data, 0) != GSEC_ERR_INVALID ||
      gsec_shake128_final(&ctx, nullptr, 0) != GSEC_OK ||
      gsec_equal(one, streamed, want) != GSEC_OK) {
    __builtin_trap();
  }
}

static void check_shake256(const uint8_t * data, size_t size) {
  unsigned char one[600];
  unsigned char streamed[600];
  const size_t want = size == 0 ? 1u : (size_t)data[0] * 2u + 1u;
  GSEC_Shake256 ctx;
  size_t at = 0;
  size_t i = 0;

  if (gsec_shake256(size == 0 ? nullptr : data, size, one, want) != GSEC_OK ||
      gsec_shake256_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  while (at < size) {
    size_t n = piece(data, size, i++);

    n = n < size - at ? n : size - at;
    if (gsec_shake256_update(&ctx, data + at, n) != GSEC_OK) {
      __builtin_trap();
    }
    at += n;
  }
  at = 0;
  while (at < want) {
    size_t n = piece(data, size, i++);

    n = n < want - at ? n : want - at;
    if (gsec_shake256_squeeze(&ctx, streamed + at, n) != GSEC_OK) {
      __builtin_trap();
    }
    at += n;
  }
  if (gsec_shake256_update(&ctx, data, 0) != GSEC_ERR_INVALID ||
      gsec_shake256_final(&ctx, nullptr, 0) != GSEC_OK ||
      gsec_equal(one, streamed, want) != GSEC_OK) {
    __builtin_trap();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  check_sha3_224(data, size);
  check_sha3_256(data, size);
  check_sha3_384(data, size);
  check_sha3_512(data, size);
  check_shake128(data, size);
  check_shake256(data, size);
  return 0;
}
