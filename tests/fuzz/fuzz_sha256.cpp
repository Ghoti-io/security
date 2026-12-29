/**
 * @file
 *
 * libFuzzer harness for SHA-256.
 *
 * One-shot and two streaming cuts of the same bytes must agree. A
 * disagreement is a padding or length bug. An over-read is an ASan report.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>

#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha224.h>
#include <ghoti.io/security/sha256.h>

static int same(const unsigned char * a, const unsigned char * b, size_t n) {
  return gsec_equal(a, b, n) == GSEC_OK;
}

static void check_sha256(const uint8_t * data, size_t size) {
  unsigned char one[GSEC_SHA256_DIGEST_LEN];
  unsigned char streamed[GSEC_SHA256_DIGEST_LEN];
  GSEC_Sha256 ctx;
  size_t cut;
  size_t i;

  if (gsec_sha256(size == 0 ? nullptr : data, size, one) != GSEC_OK) {
    __builtin_trap();
  }
  if (gsec_sha256_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  cut = size == 0 ? 0 : (size_t)data[0];
  if (cut > size) {
    cut = size;
  }
  if (cut > 0 && gsec_sha256_update(&ctx, data, cut) != GSEC_OK) {
    __builtin_trap();
  }
  if (size > cut &&
      gsec_sha256_update(&ctx, data + cut, size - cut) != GSEC_OK) {
    __builtin_trap();
  }
  if (gsec_sha256_final(&ctx, streamed) != GSEC_OK ||
      !same(one, streamed, sizeof one)) {
    __builtin_trap();
  }

  if (gsec_sha256_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  for (i = 0; i < size; i++) {
    if (gsec_sha256_update(&ctx, data + i, 1) != GSEC_OK) {
      __builtin_trap();
    }
  }
  if (gsec_sha256_final(&ctx, streamed) != GSEC_OK ||
      !same(one, streamed, sizeof one)) {
    __builtin_trap();
  }
  gsec_wipe(one, sizeof one);
  gsec_wipe(streamed, sizeof streamed);
}

static void check_sha224(const uint8_t * data, size_t size) {
  unsigned char one[GSEC_SHA224_DIGEST_LEN];
  unsigned char streamed[GSEC_SHA224_DIGEST_LEN];
  GSEC_Sha224 ctx;
  size_t cut;
  size_t i;

  if (gsec_sha224(size == 0 ? nullptr : data, size, one) != GSEC_OK) {
    __builtin_trap();
  }
  if (gsec_sha224_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  cut = size == 0 ? 0 : (size_t)data[0];
  if (cut > size) {
    cut = size;
  }
  if (cut > 0 && gsec_sha224_update(&ctx, data, cut) != GSEC_OK) {
    __builtin_trap();
  }
  if (size > cut &&
      gsec_sha224_update(&ctx, data + cut, size - cut) != GSEC_OK) {
    __builtin_trap();
  }
  if (gsec_sha224_final(&ctx, streamed) != GSEC_OK ||
      !same(one, streamed, sizeof one)) {
    __builtin_trap();
  }

  if (gsec_sha224_init(&ctx) != GSEC_OK) {
    __builtin_trap();
  }
  for (i = 0; i < size; i++) {
    if (gsec_sha224_update(&ctx, data + i, 1) != GSEC_OK) {
      __builtin_trap();
    }
  }
  if (gsec_sha224_final(&ctx, streamed) != GSEC_OK ||
      !same(one, streamed, sizeof one)) {
    __builtin_trap();
  }
  gsec_wipe(one, sizeof one);
  gsec_wipe(streamed, sizeof streamed);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  check_sha256(data, size);
  check_sha224(data, size);
  return 0;
}
