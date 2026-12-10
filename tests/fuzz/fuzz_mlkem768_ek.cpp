/**
 * @file
 *
 * libFuzzer harness for ML-KEM-768's encapsulation-key check.
 *
 * The input is an encapsulation key of whatever length it has. Its
 * coefficients are decoded here, twelve bits at a time, and the modulus check
 * of FIPS 203 section 7.2 is decided here independently:
 *
 * - A length other than 1184 is GSEC_ERR_INVALID with both outputs wiped.
 * - At 1184, a coefficient of q or more is GSEC_ERR_CORRUPT with both outputs
 *   wiped; otherwise GSEC_OK, and the internal check agrees.
 * - A key that passes encapsulates to a ciphertext that, with the same m,
 *   the deterministic encapsulation gives again.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <ghoti.io/security/mlkem768.h>
#include <ghoti.io/security/secret.h>

extern "C" {
#include "../../src/mlkem/mlkem.h"
}

namespace {

bool mlkem_ek_zero(const unsigned char * p, size_t n) {
  unsigned char acc = 0;
  for (size_t i = 0; i < n; i++) {
    acc = static_cast<unsigned char>(acc | p[i]);
  }
  return acc == 0;
}

/* Every coefficient of the 1152 bytes below q, decoded the way section 4.2.1
 * lays them out: two per three bytes, low nibble first. */
bool mlkem_ek_in_range(const unsigned char * ek) {
  for (size_t at = 0; at < 1152; at += 3) {
    unsigned a = ek[at] | ((ek[at + 1] & 15u) << 8);
    unsigned b = (ek[at + 1] >> 4) | (static_cast<unsigned>(ek[at + 2]) << 4);
    if (a >= 3329 || b >= 3329) {
      return false;
    }
  }
  return true;
}

}  /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  static unsigned char ct[GSEC_MLKEM768_CT_LEN];
  static unsigned char again[GSEC_MLKEM768_CT_LEN];
  unsigned char ss[GSEC_MLKEM768_SS_LEN];
  unsigned char key[GSEC_MLKEM768_SS_LEN];
  unsigned char m[32];

  std::memset(ct, 0xa5, sizeof ct);
  std::memset(ss, 0xa5, sizeof ss);
  GSEC_Result result = gsec_mlkem768_encaps(data, size, ct, ss);
  if (size != GSEC_MLKEM768_EK_LEN) {
    if (result != GSEC_ERR_INVALID || !mlkem_ek_zero(ct, sizeof ct) ||
        !mlkem_ek_zero(ss, sizeof ss)) {
      __builtin_trap();
    }
    return 0;
  }
  bool ok = mlkem_ek_in_range(data);
  if (mlkem768_check_ek(data) != (ok ? 1 : 0)) {
    __builtin_trap();
  }
  if (!ok) {
    if (result != GSEC_ERR_CORRUPT || !mlkem_ek_zero(ct, sizeof ct) ||
        !mlkem_ek_zero(ss, sizeof ss)) {
      __builtin_trap();
    }
    return 0;
  }
  if (result != GSEC_OK) {
    __builtin_trap();
  }
  for (size_t i = 0; i < sizeof m; i++) {
    m[i] = data[i];
  }
  mlkem768_encaps_internal(data, m, ss, ct);
  mlkem768_encaps_internal(data, m, key, again);
  if (gsec_equal(ct, again, sizeof ct) != GSEC_OK ||
      gsec_equal(ss, key, sizeof ss) != GSEC_OK) {
    __builtin_trap();
  }
  gsec_wipe(ss, sizeof ss);
  gsec_wipe(key, sizeof key);
  return 0;
}
