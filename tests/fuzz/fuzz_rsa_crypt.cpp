/**
 * @file
 *
 * libFuzzer harness for RSA decryption.
 *
 * A 512-bit key decrypts the input when it is a ciphertext length. Anything
 * else is rejected before the exponentiation. A run does not crash, and a
 * padding failure wipes the first output byte.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <ghoti.io/security/rsa.h>

namespace {

const unsigned char kN[64] = {
  0xc8, 0x8a, 0xe1, 0x14, 0xb3, 0xe5, 0x6a, 0x6f,
  0x5e, 0xc5, 0x24, 0xd3, 0x3d, 0x15, 0xe5, 0x48,
  0xaf, 0x33, 0xb2, 0xcb, 0xc0, 0xcc, 0x0b, 0xaf,
  0x87, 0x2f, 0x53, 0xe5, 0x5a, 0x25, 0x53, 0xb2,
  0x26, 0x05, 0xc2, 0x31, 0x85, 0x8e, 0xe4, 0x73,
  0x03, 0xeb, 0xfd, 0x9d, 0x47, 0xe1, 0x8e, 0x1e,
  0x7b, 0x3c, 0xd4, 0x92, 0xe6, 0xd0, 0x9a, 0xc0,
  0xd2, 0x73, 0x3a, 0x4a, 0x45, 0x94, 0x83, 0x21
};
const unsigned char kE[3] = {0x01, 0x00, 0x01};
const unsigned char kD[64] = {
  0xaf, 0xa3, 0x22, 0x9a, 0x75, 0x2c, 0x3a, 0x59,
  0xac, 0x10, 0xd1, 0xbd, 0xc8, 0x44, 0x42, 0xf9,
  0xb3, 0xa8, 0x7d, 0xb1, 0x81, 0xfb, 0xb3, 0x48,
  0x5a, 0x07, 0x93, 0x5c, 0xcd, 0xe4, 0xdf, 0x35,
  0x1a, 0xb5, 0x1b, 0xb6, 0x93, 0x92, 0x59, 0x2b,
  0xa0, 0x32, 0xf1, 0x36, 0xd3, 0x98, 0x28, 0xbf,
  0xda, 0xc4, 0x9a, 0xc3, 0x24, 0xd9, 0x71, 0xe9,
  0xbc, 0x31, 0x11, 0x7c, 0xa7, 0x33, 0x89, 0xd9
};

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  unsigned char ct[64];
  unsigned char msg[64];
  size_t msg_len = 0;
  GSEC_Result result;
  size_t i;

  if (size != sizeof ct) {
    result = gsec_rsa_pkcs1_v15_decrypt(kN, sizeof kN, kE, sizeof kE, kD,
        sizeof kD, data, size, msg, sizeof msg, &msg_len);
    if (result != GSEC_ERR_MISMATCH && result != GSEC_ERR_INVALID) {
      __builtin_trap();
    }
    return 0;
  }
  for (i = 0; i < sizeof ct; i++) {
    ct[i] = data[i];
  }
  std::memset(msg, 0xa5, sizeof msg);
  result = gsec_rsa_pkcs1_v15_decrypt(kN, sizeof kN, kE, sizeof kE, kD,
      sizeof kD, ct, sizeof ct, msg, sizeof msg, &msg_len);
  /* A bad padding is not an error. The only errors left are what the peer can
   * see: a ciphertext that is not below the modulus. */
  if (result != GSEC_OK && result != GSEC_ERR_INVALID &&
      result != GSEC_ERR_INTERNAL && result != GSEC_ERR_IO) {
    __builtin_trap();
  }
  if (result == GSEC_OK && msg_len > sizeof msg - 11u) {
    __builtin_trap();
  }
  {
    unsigned char again[64];
    unsigned char fixed[16];
    size_t again_len = 0;
    bool same;

    if (result == GSEC_OK && (gsec_rsa_pkcs1_v15_decrypt(kN, sizeof kN, kE,
            sizeof kE, kD, sizeof kD, ct, sizeof ct, again, sizeof again,
            &again_len) != GSEC_OK || again_len != msg_len ||
            std::memcmp(again, msg, msg_len) != 0)) {
      __builtin_trap();
    }
    /* Implicit rejection answers whenever the variable form does, and the
     * same way twice. */
    if (result == GSEC_OK) {
      unsigned char one[16];
      unsigned char two[16];

      if (gsec_rsa_pkcs1_v15_decrypt_implicit(kN, sizeof kN, kE, sizeof kE, kD,
              sizeof kD, ct, sizeof ct, one, sizeof one) != GSEC_OK ||
          gsec_rsa_pkcs1_v15_decrypt_implicit(kN, sizeof kN, kE, sizeof kE, kD,
              sizeof kD, ct, sizeof ct, two, sizeof two) != GSEC_OK ||
          std::memcmp(one, two, sizeof one) != 0) {
        __builtin_trap();
      }
      /* Where the fixed form takes the message, so does this one. It took it
       * when two different fillings came out alike. */
      unsigned char kept[16];

      std::memset(two, 0xa5, sizeof two);
      std::memset(kept, 0x5a, sizeof kept);
      if (gsec_rsa_pkcs1_v15_decrypt_fixed(kN, sizeof kN, kE, sizeof kE, kD,
              sizeof kD, ct, sizeof ct, two, sizeof two) == GSEC_OK &&
          gsec_rsa_pkcs1_v15_decrypt_fixed(kN, sizeof kN, kE, sizeof kE, kD,
              sizeof kD, ct, sizeof ct, kept, sizeof kept) == GSEC_OK &&
          std::memcmp(two, kept, sizeof two) == 0 &&
          std::memcmp(one, two, sizeof one) != 0) {
        __builtin_trap();
      }
    }
    std::memset(fixed, 0xa5, sizeof fixed);
    result = gsec_rsa_pkcs1_v15_decrypt_fixed(kN, sizeof kN, kE, sizeof kE, kD,
        sizeof kD, ct, sizeof ct, fixed, sizeof fixed);
    same = true;
    for (i = 0; i < sizeof fixed; i++) {
      same = same && fixed[i] == 0xa5;
    }
    /* Kept whole, or replaced with the message. */
    if (result == GSEC_OK && !same && (msg_len != sizeof fixed ||
            std::memcmp(fixed, msg, sizeof fixed) != 0)) {
      __builtin_trap();
    }
  }
  return 0;
}
