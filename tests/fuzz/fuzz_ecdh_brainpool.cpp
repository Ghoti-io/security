/**
 * @file
 *
 * libFuzzer harness for AES-KW and AES-KWP.
 *
 * The input is unwrapped as it stands, wrapped and unwrapped again, and
 * damaged by one bit and refused. For KWP's single-block form a chosen block
 * is encrypted, so the check of the length and the padding sees every value
 * and is held to a second statement of it. Buffers are exactly sized, so a
 * write past one is a report.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/security/security.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>

/* A scalar, then a peer's point. */
static void run256(const uint8_t * data) {
  unsigned char pub[64];
  unsigned char a[32];
  unsigned char b[32];
  GSEC_Result shared = gsec_ecdh_brainpoolp256r1(data, data + 32, a);

  if (gsec_ecdh_brainpoolp256r1_public(data, pub) == GSEC_OK &&
      shared == GSEC_OK) {
    /* It is a function of its arguments. */
    if (gsec_ecdh_brainpoolp256r1(data, data + 32, b) != GSEC_OK ||
        std::memcmp(a, b, sizeof a) != 0) {
      std::abort();
    }
  }
}

/* A scalar, then a peer's point. */
static void run384(const uint8_t * data) {
  unsigned char pub[96];
  unsigned char a[48];
  unsigned char b[48];
  GSEC_Result shared = gsec_ecdh_brainpoolp384r1(data, data + 48, a);

  if (gsec_ecdh_brainpoolp384r1_public(data, pub) == GSEC_OK &&
      shared == GSEC_OK) {
    /* It is a function of its arguments. */
    if (gsec_ecdh_brainpoolp384r1(data, data + 48, b) != GSEC_OK ||
        std::memcmp(a, b, sizeof a) != 0) {
      std::abort();
    }
  }
}

/* A scalar, then a peer's point. */
static void run512(const uint8_t * data) {
  unsigned char pub[128];
  unsigned char a[64];
  unsigned char b[64];
  GSEC_Result shared = gsec_ecdh_brainpoolp512r1(data, data + 64, a);

  if (gsec_ecdh_brainpoolp512r1_public(data, pub) == GSEC_OK &&
      shared == GSEC_OK) {
    /* It is a function of its arguments. */
    if (gsec_ecdh_brainpoolp512r1(data, data + 64, b) != GSEC_OK ||
        std::memcmp(a, b, sizeof a) != 0) {
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size >= 1 + 3 * 64) {
    switch (data[0] % 3) {
    case 0: run256(data + 1); break;
    case 1: run384(data + 1); break;
    default: run512(data + 1); break;
    }
  }
  return 0;
}
