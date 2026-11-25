/**
 * @file
 *
 * libFuzzer harness for RC2.
 *
 * The first two bytes choose the key length and the effective length. Encrypt
 * then decrypt returns the block, and CBC of two blocks returns them. A length
 * RFC 2268 does not allow is invalid and not a crash.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>

#include <ghoti.io/security/rc2.h>
#include <ghoti.io/security/secret.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  unsigned char key[160] = {0};
  unsigned char iv[8] = {0};
  unsigned char block[16] = {0};
  unsigned char ct[16];
  unsigned char back[16];
  size_t key_len;
  uint32_t bits;
  size_t i;
  GSEC_Result result;

  if (size < 2) {
    return 0;
  }
  key_len = data[0] % (sizeof key + 1u);
  bits = static_cast<uint32_t>(data[1]) * 8u + (key_len % 8u);
  for (i = 0; i < sizeof key && i + 2u < size; i++) {
    key[i] = data[i + 2u];
  }
  for (i = 0; i < sizeof block; i++) {
    block[i] = data[i % size];
  }
  result = gsec_rc2_encrypt(key, key_len, bits, block, ct);
  if (result == GSEC_OK) {
    if (key_len == 0 || key_len > 128u || bits == 0 || bits > 1024u ||
        gsec_rc2_decrypt(key, key_len, bits, ct, back) != GSEC_OK ||
        gsec_equal(back, block, 8) != GSEC_OK) {
      __builtin_trap();
    }
    if (gsec_rc2_cbc_encrypt(key, key_len, bits, iv, block, sizeof block, ct)
            != GSEC_OK ||
        gsec_rc2_cbc_decrypt(key, key_len, bits, iv, ct, sizeof ct, back)
            != GSEC_OK ||
        gsec_equal(back, block, sizeof block) != GSEC_OK) {
      __builtin_trap();
    }
  } else if (result != GSEC_ERR_INVALID ||
      gsec_rc2_decrypt(key, key_len, bits, block, back) != GSEC_ERR_INVALID) {
    __builtin_trap();
  }
  gsec_wipe(key, sizeof key);
  return 0;
}
