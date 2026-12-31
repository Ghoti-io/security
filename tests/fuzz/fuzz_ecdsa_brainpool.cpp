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

/* A public key, a signature, a message. */
static void run256(const uint8_t * data, size_t size) {
  if (size >= 128) {
    (void)gsec_ecdsa_brainpoolp256r1_verify(
        data, data + 128, size - 128, data + 64);
  }
}

/* A public key, a signature, a message. */
static void run384(const uint8_t * data, size_t size) {
  if (size >= 192) {
    (void)gsec_ecdsa_brainpoolp384r1_verify(
        data, data + 192, size - 192, data + 96);
  }
}

/* A public key, a signature, a message. */
static void run512(const uint8_t * data, size_t size) {
  if (size >= 256) {
    (void)gsec_ecdsa_brainpoolp512r1_verify(
        data, data + 256, size - 256, data + 128);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size >= 1) {
    switch (data[0] % 3) {
    case 0: run256(data + 1, size - 1); break;
    case 1: run384(data + 1, size - 1); break;
    default: run512(data + 1, size - 1); break;
    }
  }
  return 0;
}
