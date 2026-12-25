/**
 * @file
 *
 * libFuzzer harness for ML-DSA verification, all three parameter sets.
 *
 * The input is the set (byte 0, modulo 3), the context length (byte 1), then
 * the public key, the signature, the context and the message, in that order,
 * each as far as the input goes. The properties are decided here, apart from
 * the library:
 *
 * - A public key or signature of another length, or a context cut short of
 *   its declared length, which is passed as too long, is GSEC_ERR_INVALID.
 * - A hint that algorithm 21 does not decode is GSEC_ERR_CORRUPT.
 * - Otherwise, a coefficient of z of magnitude gamma1 - beta or more is
 *   GSEC_ERR_MISMATCH.
 * - Otherwise GSEC_OK or GSEC_ERR_MISMATCH, and a signature that verified
 *   does not verify over the message with a byte added.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <ghoti.io/security/mldsa.h>

namespace {

struct MldsaVerifyShape {
  size_t pk, sig, ctilde, l, k;
  unsigned gamma1_bits;
  uint32_t beta;
  size_t omega;
  GSEC_Result (*verify)(const void *, size_t, const void *, size_t,
      const void *, size_t, const void *, size_t);
};

const MldsaVerifyShape mldsa_verify_shapes[3] = {
  {GSEC_MLDSA44_PK_LEN, GSEC_MLDSA44_SIG_LEN, 32, 4, 4, 17, 78, 80,
      gsec_mldsa44_verify},
  {GSEC_MLDSA65_PK_LEN, GSEC_MLDSA65_SIG_LEN, 48, 5, 6, 19, 196, 55,
      gsec_mldsa65_verify},
  {GSEC_MLDSA87_PK_LEN, GSEC_MLDSA87_SIG_LEN, 64, 7, 8, 19, 120, 75,
      gsec_mldsa87_verify},
};

/* Every z field v stands for gamma1 - v, so its magnitude is below
 * gamma1 - beta exactly when beta < v < 2 gamma1 - beta. */
bool mldsa_z_in_bounds(const MldsaVerifyShape & s, const unsigned char * z) {
  unsigned bits = s.gamma1_bits + 1;
  uint64_t acc = 0;
  unsigned held = 0;
  for (size_t n = 0; n < s.l * 256; n++) {
    while (held < bits) {
      acc |= static_cast<uint64_t>(*z++) << held;
      held += 8;
    }
    uint32_t v = static_cast<uint32_t>(acc) & ((1u << bits) - 1);
    acc >>= bits;
    held -= bits;
    if (v <= s.beta || v >= (2u << s.gamma1_bits) - s.beta) {
      return false;
    }
  }
  return true;
}

/* Algorithm 21: k counts that do not fall and do not pass omega, positions
 * that rise within each polynomial, and zeros after the last. */
bool mldsa_hint_decodes(const MldsaVerifyShape & s, const unsigned char * h) {
  size_t at = 0;
  for (size_t i = 0; i < s.k; i++) {
    size_t end = h[s.omega + i];
    if (end < at || end > s.omega) {
      return false;
    }
    for (size_t j = at + 1; j < end; j++) {
      if (h[j] <= h[j - 1]) {
        return false;
      }
    }
    at = end;
  }
  for (; at < s.omega; at++) {
    if (h[at] != 0) {
      return false;
    }
  }
  return true;
}

}  /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 2) {
    return 0;
  }
  const MldsaVerifyShape & s = mldsa_verify_shapes[data[0] % 3];
  size_t ctx_len = data[1];
  const uint8_t * at = data + 2;
  size_t left = size - 2;
  auto take = [&](size_t n) {
    size_t got = n < left ? n : left;
    /* A copy of its own size, so a read past it is one a sanitizer sees. */
    std::vector<uint8_t> out(at, at + got);
    at += got;
    left -= got;
    return out;
  };
  std::vector<uint8_t> pk = take(s.pk);
  std::vector<uint8_t> sig = take(s.sig);
  std::vector<uint8_t> ctx = take(ctx_len);
  std::vector<uint8_t> msg = take(left);
  bool short_ctx = ctx.size() != ctx_len;
  GSEC_Result result = s.verify(pk.data(), pk.size(), msg.data(), msg.size(),
      sig.data(), sig.size(), ctx.data(),
      short_ctx ? GSEC_MLDSA_CONTEXT_MAX + 1u : ctx.size());
  if (pk.size() != s.pk || sig.size() != s.sig || short_ctx) {
    if (result != GSEC_ERR_INVALID) {
      __builtin_trap();
    }
    return 0;
  }
  if (!mldsa_hint_decodes(s, sig.data() + s.sig - s.omega - s.k)) {
    if (result != GSEC_ERR_CORRUPT) {
      __builtin_trap();
    }
    return 0;
  }
  if (!mldsa_z_in_bounds(s, sig.data() + s.ctilde)) {
    if (result != GSEC_ERR_MISMATCH) {
      __builtin_trap();
    }
    return 0;
  }
  if (result != GSEC_OK && result != GSEC_ERR_MISMATCH) {
    __builtin_trap();
  }
  if (result == GSEC_OK) {
    msg.push_back(0);
    if (s.verify(pk.data(), pk.size(), msg.data(), msg.size(), sig.data(),
            sig.size(), ctx.data(), ctx.size()) != GSEC_ERR_MISMATCH) {
      __builtin_trap();
    }
  }
  return 0;
}
