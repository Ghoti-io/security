/**
 * @file
 *
 * libFuzzer harness for SLH-DSA verification, all twelve parameter sets.
 *
 * The input is the set (byte 0, modulo 12, plus 1), the form (byte 1, modulo
 * 5: 0 for pure SLH-DSA, else the pre-hash id), the context length (byte 2),
 * then the public key, the signature, the context and the message, in that
 * order, each as far as the input goes. The properties are decided here, apart
 * from the library:
 *
 * - A public key or signature of another length, a context cut short of its
 *   declared length, which is passed as too long, or a pre-hash the set is not
 *   allowed, is GSEC_ERR_INVALID.
 * - Otherwise GSEC_OK or GSEC_ERR_MISMATCH, and a signature that verified
 *   does not verify over the message with a byte added.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <vector>

#include <ghoti.io/security/slhdsa.h>

namespace {

struct SlhdsaShape {
  size_t n, sig;
};

/* Table 2 of FIPS 205, the SHA2 sets and then the SHAKE sets. */
const SlhdsaShape slhdsa_shapes[12] = {
  {16, 7856}, {16, 17088}, {24, 16224}, {24, 35664}, {32, 29792},
  {32, 49856}, {16, 7856}, {16, 17088}, {24, 16224}, {24, 35664},
  {32, 29792}, {32, 49856},
};

}  /* namespace */

/* What the first verification of the last input returned, for the replay test
 * to see that its seeds still verify. */
GSEC_Result fuzz_slhdsa_verify_result;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 3) {
    return 0;
  }
  uint32_t set = data[0] % 12u + 1u;
  uint32_t form = data[1] % 5u;
  size_t ctx_len = data[2];
  const SlhdsaShape & s = slhdsa_shapes[set - 1u];
  const uint8_t * at = data + 3;
  size_t left = size - 3;
  auto take = [&](size_t n) {
    size_t got = n < left ? n : left;
    /* A copy of its own size, so a read past it is one a sanitizer sees. */
    std::vector<uint8_t> out(at, at + got);
    at += got;
    left -= got;
    return out;
  };
  std::vector<uint8_t> pk = take(2 * s.n);
  std::vector<uint8_t> sig = take(s.sig);
  std::vector<uint8_t> ctx = take(ctx_len);
  std::vector<uint8_t> msg = take(left);
  bool short_ctx = ctx.size() != ctx_len;
  auto verify = [&]() {
    size_t c = short_ctx ? GSEC_SLHDSA_CONTEXT_MAX + 1u : ctx.size();
    return form == 0
        ? gsec_slhdsa_verify(set, pk.data(), pk.size(), msg.data(),
              msg.size(), sig.data(), sig.size(), ctx.data(), c)
        : gsec_slhdsa_verify_prehash(set, form, pk.data(), pk.size(),
              msg.data(), msg.size(), sig.data(), sig.size(), ctx.data(), c);
  };
  GSEC_Result result = verify();
  fuzz_slhdsa_verify_result = result;
  /* SHA-256 and SHAKE128 give 128 bits, too few past n of 16. */
  bool weak = s.n > 16 && (form == GSEC_SLHDSA_PREHASH_SHA256 ||
      form == GSEC_SLHDSA_PREHASH_SHAKE128);
  if (pk.size() != 2 * s.n || sig.size() != s.sig || short_ctx || weak) {
    if (result != GSEC_ERR_INVALID) {
      __builtin_trap();
    }
    return 0;
  }
  if (result != GSEC_OK && result != GSEC_ERR_MISMATCH) {
    __builtin_trap();
  }
  if (result == GSEC_OK) {
    msg.push_back(0);
    if (verify() != GSEC_ERR_MISMATCH) {
      __builtin_trap();
    }
  }
  return 0;
}
