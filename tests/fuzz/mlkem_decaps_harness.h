/**
 * @file
 *
 * The body of the ML-KEM decapsulation fuzz harnesses, one parameter set
 * each: fuzz_mlkem768_decaps.cpp and fuzz_mlkem1024_decaps.cpp.
 *
 * The input is d, z and m (32 bytes each, zero-filled when short), then a
 * difference of whatever length is left. The key pair is made from d and z
 * through the deterministic key generation, so each input names its own key,
 * and the honest ciphertext for m is encapsulated to it. The ciphertext asked
 * about is the honest one XORed with the difference, so all zeros is the
 * honest ciphertext and anything else is a changed one, under the current key
 * and m whatever a mutation did to them.
 *
 * - The honest ciphertext decapsulates to the key encapsulation gave.
 * - The ciphertext asked about, at the difference's length, is
 *   GSEC_ERR_INVALID with the output wiped unless it is the set's ciphertext
 *   length; at that length it is GSEC_OK, twice the same, the honest key when
 *   the difference is zero, and otherwise never the honest key (encryption is
 *   deterministic in m, so another ciphertext cannot carry it) and J(z || c),
 *   computed here from SHAKE256. A changed ciphertext that was itself the
 *   encryption of the message it decrypts to would decapsulate to that
 *   message's key, not J(z || c), and this harness would trap on a correct
 *   answer; a mutation lands on one with negligible probability, and such a
 *   trap is told apart by hand, by encapsulating the decrypted message.
 * - The same key with one byte of its encapsulation key changed fails the
 *   hash check, GSEC_ERR_CORRUPT, with the output wiped.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GSEC_FUZZ_MLKEM_DECAPS_HARNESS_H
#define GHOTI_IO_GSEC_FUZZ_MLKEM_DECAPS_HARNESS_H

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <ghoti.io/security/mlkem1024.h>
#include <ghoti.io/security/mlkem512.h>
#include <ghoti.io/security/mlkem768.h>
#include <ghoti.io/security/secret.h>

extern "C" {
#include "../../src/mlkem/mlkem.h"
#include "../../src/sha3/sha3.h"
}

namespace {

bool mlkem_decaps_zero(const unsigned char * p, size_t n) {
  unsigned char acc = 0;
  for (size_t i = 0; i < n; i++) {
    acc = static_cast<unsigned char>(acc | p[i]);
  }
  return acc == 0;
}

bool mlkem_decaps_same(const unsigned char * a, const unsigned char * b,
    size_t n) {
  return gsec_equal(a, b, n) == GSEC_OK;
}

}  /* namespace */

namespace {

int mlkem_decaps_one(const MlkemParams * p,
    GSEC_Result (*decaps)(const void *, size_t, const void *, size_t, void *),
    const uint8_t * data, size_t size) {
  static unsigned char ek[MLKEM_MAX_EK_LEN];
  static unsigned char dk[MLKEM_MAX_DK_LEN];
  static unsigned char honest[MLKEM_MAX_CT_LEN];
  static unsigned char asked[MLKEM_MAX_CT_LEN + 64];
  unsigned char seeds[96];
  unsigned char key[MLKEM_SS_LEN];
  unsigned char got[MLKEM_SS_LEN];
  unsigned char again[MLKEM_SS_LEN];
  unsigned char reject[MLKEM_SS_LEN];
  const unsigned char * diff = data + (size < 96 ? size : 96);
  size_t ct_len = size < 96 ? 0 : size - 96;
  unsigned char changed = 0;
  Sha3 j;

  std::memset(seeds, 0, sizeof seeds);
  std::memcpy(seeds, data, size < 96 ? size : 96);
  mlkem_keygen_internal(p, seeds, seeds + 32, ek, dk);
  mlkem_encaps_internal(p, ek, seeds + 64, key, honest);
  if (decaps(dk, p->dk_len, honest, p->ct_len, got) !=
      GSEC_OK || !mlkem_decaps_same(got, key, sizeof key)) {
    __builtin_trap();
  }

  if (ct_len > p->ct_len + 64) {
    ct_len = p->ct_len + 64;
  }
  for (size_t i = 0; i < ct_len; i++) {
    asked[i] = static_cast<unsigned char>(
        (i < p->ct_len ? honest[i] : 0) ^ diff[i]);
    changed = static_cast<unsigned char>(changed | diff[i]);
  }
  const unsigned char * ct = asked;
  std::memset(got, 0xa5, sizeof got);
  GSEC_Result result = decaps(dk, p->dk_len, ct, ct_len, got);
  if (ct_len != p->ct_len) {
    if (result != GSEC_ERR_INVALID || !mlkem_decaps_zero(got, sizeof got)) {
      __builtin_trap();
    }
  } else {
    if (result != GSEC_OK ||
        decaps(dk, p->dk_len, ct, ct_len, again) != GSEC_OK ||
        !mlkem_decaps_same(got, again, sizeof got)) {
      __builtin_trap();
    }
    sha3_init(&j, SHAKE256_RATE, SHAKE_DOMAIN);
    sha3_absorb(&j, dk + p->dk_len - 32, 32);
    sha3_absorb(&j, ct, ct_len);
    sha3_finish(&j);
    sha3_squeeze(&j, reject, sizeof reject);
    if (changed == 0 ? !mlkem_decaps_same(got, key, sizeof got)
        : mlkem_decaps_same(got, key, sizeof got) ||
          !mlkem_decaps_same(got, reject, sizeof got)) {
      __builtin_trap();
    }
  }

  /* The byte of ek inside dk that the input's first byte names. */
  dk[384u * p->k + (size > 0 ? data[0] : 0) * 4u % p->ek_len] ^= 0x01;
  std::memset(got, 0xa5, sizeof got);
  if (decaps(dk, p->dk_len, honest, p->ct_len, got) !=
      GSEC_ERR_CORRUPT || !mlkem_decaps_zero(got, sizeof got)) {
    __builtin_trap();
  }
  gsec_wipe(dk, sizeof dk);
  gsec_wipe(seeds, sizeof seeds);
  gsec_wipe(key, sizeof key);
  gsec_wipe(got, sizeof got);
  gsec_wipe(again, sizeof again);
  return 0;
}

}  /* namespace */

#endif /* GHOTI_IO_GSEC_FUZZ_MLKEM_DECAPS_HARNESS_H */
