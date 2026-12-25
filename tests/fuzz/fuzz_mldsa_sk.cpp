/**
 * @file
 *
 * libFuzzer harness for reading an ML-DSA private key, all three parameter
 * sets.
 *
 * The input is the set (byte 0, modulo 3), then a private key of whatever
 * length is left. The range of s1 and s2 is decided here, apart from the
 * library:
 *
 * - A length other than the set's is GSEC_ERR_INVALID from both calls.
 * - A coefficient of s1 or s2 outside [-eta, eta] is GSEC_ERR_CORRUPT from
 *   both, with the outputs wiped.
 * - Otherwise the public key is recovered or the key is GSEC_ERR_CORRUPT. A
 *   recovered public key verifies what the private key signs. A refused key
 *   signs, or runs its loop out (GSEC_ERR_INTERNAL), which a t0 that does not
 *   belong to the key can make happen.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <vector>

#include <ghoti.io/security/mldsa.h>

namespace {

struct MldsaSkShape {
  size_t pk, sk, sig, polys;
  unsigned eta, bits;
  GSEC_Result (*public_key)(const void *, size_t, void *);
  GSEC_Result (*sign)(const void *, size_t, const void *, size_t,
      const void *, size_t, void *);
  GSEC_Result (*verify)(const void *, size_t, const void *, size_t,
      const void *, size_t, const void *, size_t);
};

const MldsaSkShape mldsa_sk_shapes[3] = {
  {GSEC_MLDSA44_PK_LEN, GSEC_MLDSA44_SK_LEN, GSEC_MLDSA44_SIG_LEN, 8, 2, 3,
      gsec_mldsa44_public, gsec_mldsa44_sign_deterministic,
      gsec_mldsa44_verify},
  {GSEC_MLDSA65_PK_LEN, GSEC_MLDSA65_SK_LEN, GSEC_MLDSA65_SIG_LEN, 11, 4, 4,
      gsec_mldsa65_public, gsec_mldsa65_sign_deterministic,
      gsec_mldsa65_verify},
  {GSEC_MLDSA87_PK_LEN, GSEC_MLDSA87_SK_LEN, GSEC_MLDSA87_SIG_LEN, 15, 2, 3,
      gsec_mldsa87_public, gsec_mldsa87_sign_deterministic,
      gsec_mldsa87_verify},
};

bool mldsa_sk_in_range(const MldsaSkShape & s, const unsigned char * sk) {
  /* s1 and s2 follow rho, K and tr. */
  for (size_t n = 0; n < s.polys * 256; n++) {
    size_t bit = 128 * 8 + n * s.bits;
    unsigned v = 0;
    for (unsigned b = 0; b < s.bits; b++) {
      v |= ((sk[(bit + b) / 8] >> ((bit + b) % 8)) & 1u) << b;
    }
    if (v > 2 * s.eta) {
      return false;
    }
  }
  return true;
}

/* For a length that is wrong the input is taken to span the set's length, so
 * an output that the allocator happened to put inside that span is left
 * alone; any other is wiped. */
bool mldsa_sk_near(const std::vector<uint8_t> & out,
    const std::vector<uint8_t> & sk, size_t set_len) {
  uintptr_t o = reinterpret_cast<uintptr_t>(out.data());
  uintptr_t in = reinterpret_cast<uintptr_t>(sk.data());
  size_t span = sk.size() > set_len ? sk.size() : set_len;
  return in != 0 && o < in + span && in < o + out.size();
}

bool mldsa_sk_zero(const std::vector<uint8_t> & v) {
  unsigned char acc = 0;
  for (uint8_t b : v) {
    acc = static_cast<unsigned char>(acc | b);
  }
  return acc == 0;
}

}  /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const MldsaSkShape & s = mldsa_sk_shapes[data[0] % 3];
  std::vector<uint8_t> sk(data + 1, data + size);
  std::vector<uint8_t> pk(s.pk, 0xa5);
  std::vector<uint8_t> sig(s.sig, 0xa5);
  static const uint8_t message[1] = {0x5a};
  GSEC_Result read = s.public_key(sk.data(), sk.size(), pk.data());
  GSEC_Result made = s.sign(sk.data(), sk.size(), message, sizeof message,
      nullptr, 0, sig.data());

  if (read != GSEC_OK && !mldsa_sk_near(pk, sk, s.sk) && !mldsa_sk_zero(pk)) {
    __builtin_trap();
  }
  if (made != GSEC_OK && !mldsa_sk_near(sig, sk, s.sk) &&
      !mldsa_sk_zero(sig)) {
    __builtin_trap();
  }
  if (sk.size() != s.sk) {
    if (read != GSEC_ERR_INVALID || made != GSEC_ERR_INVALID) {
      __builtin_trap();
    }
    return 0;
  }
  if (!mldsa_sk_in_range(s, sk.data())) {
    if (read != GSEC_ERR_CORRUPT || made != GSEC_ERR_CORRUPT) {
      __builtin_trap();
    }
    return 0;
  }
  if (read == GSEC_OK) {
    if (made != GSEC_OK || s.verify(pk.data(), pk.size(), message,
            sizeof message, sig.data(), sig.size(), nullptr, 0) != GSEC_OK) {
      __builtin_trap();
    }
  }
  else if (read != GSEC_ERR_CORRUPT ||
      (made != GSEC_OK && made != GSEC_ERR_INTERNAL)) {
    __builtin_trap();
  }
  return 0;
}
