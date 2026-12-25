/**
 * @file
 *
 * libFuzzer harness for reading an SLH-DSA private key, the six `f` parameter
 * sets (signing with an `s` set is too slow to fuzz, and reads a key the same
 * way).
 *
 * The input is the set (byte 0, modulo 6), then a private key of whatever
 * length is left.
 *
 * - A length other than the set's is GSEC_ERR_INVALID from both calls.
 * - Otherwise the public key is recovered and signing succeeds with a
 *   signature it verifies, or both calls are GSEC_ERR_CORRUPT with their
 *   outputs wiped.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <vector>

#include <ghoti.io/security/slhdsa.h>

namespace {

/* For a length that is wrong the input is taken to span the set's length, so
 * an output that the allocator happened to put inside that span is left
 * alone; any other is wiped. */
bool slhdsa_sk_near(const std::vector<uint8_t> & out,
    const std::vector<uint8_t> & sk, size_t set_len) {
  uintptr_t o = reinterpret_cast<uintptr_t>(out.data());
  uintptr_t in = reinterpret_cast<uintptr_t>(sk.data());
  size_t span = sk.size() > set_len ? sk.size() : set_len;
  return in != 0 && o < in + span && in < o + out.size();
}

bool slhdsa_sk_zero(const std::vector<uint8_t> & v) {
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
  /* The ids of the f sets are the even ones. */
  uint32_t set = (data[0] % 6u + 1u) * 2u;
  size_t sk_len = gsec_slhdsa_private_key_len(set);
  std::vector<uint8_t> sk(data + 1, data + size);
  std::vector<uint8_t> pk(gsec_slhdsa_public_key_len(set), 0xa5);
  std::vector<uint8_t> sig(gsec_slhdsa_signature_len(set), 0xa5);
  static const uint8_t message[1] = {0x5a};
  GSEC_Result read = gsec_slhdsa_public(set, sk.data(), sk.size(), pk.data(),
      pk.size());
  GSEC_Result made = gsec_slhdsa_sign_deterministic(set, sk.data(), sk.size(),
      message, sizeof message, nullptr, 0, sig.data(), sig.size());

  if (read != GSEC_OK && !slhdsa_sk_near(pk, sk, sk_len) &&
      !slhdsa_sk_zero(pk)) {
    __builtin_trap();
  }
  if (made != GSEC_OK && !slhdsa_sk_near(sig, sk, sk_len) &&
      !slhdsa_sk_zero(sig)) {
    __builtin_trap();
  }
  if (sk.size() != sk_len) {
    if (read != GSEC_ERR_INVALID || made != GSEC_ERR_INVALID) {
      __builtin_trap();
    }
    return 0;
  }
  if (read == GSEC_OK) {
    if (made != GSEC_OK || gsec_slhdsa_verify(set, pk.data(), pk.size(),
            message, sizeof message, sig.data(), sig.size(), nullptr,
            0) != GSEC_OK) {
      __builtin_trap();
    }
  }
  else if (read != GSEC_ERR_CORRUPT || made != GSEC_ERR_CORRUPT) {
    __builtin_trap();
  }
  return 0;
}
