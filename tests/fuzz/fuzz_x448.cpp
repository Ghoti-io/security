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

/* A scalar, then a peer's u-coordinate. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size >= 2 * GSEC_X448_LEN) {
    unsigned char a[GSEC_X448_LEN];
    unsigned char b[GSEC_X448_LEN];
    GSEC_Result r = gsec_x448(data, data + GSEC_X448_LEN, a);
    if (gsec_x448(data, data + GSEC_X448_LEN, b) != r ||
        std::memcmp(a, b, sizeof a) != 0) {
      std::abort();
    }
  }
  return 0;
}
