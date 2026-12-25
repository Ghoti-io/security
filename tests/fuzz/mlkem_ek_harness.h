/**
 * @file
 *
 * The body of the harnesses for ML-KEM encapsulation and its key check, one
 * parameter set each: fuzz_mlkem512_ek.cpp, fuzz_mlkem768_ek.cpp and
 * fuzz_mlkem1024_ek.cpp.
 *
 * The input is m (32 bytes, zero-filled when short), then an encapsulation
 * key of whatever length is left. The draw of m that encapsulation makes is
 * answered with the input's m, through the getrandom this file defines (the
 * library's objects are linked into the program, so its call reaches this
 * definition), and the key's coefficients are decoded here, twelve bits at a
 * time, so the modulus check of FIPS 203 section 7.2 is decided here
 * independently:
 *
 * - A key length other than the set's is GSEC_ERR_INVALID with both outputs
 *   wiped.
 * - At that length, a coefficient of q or more is GSEC_ERR_CORRUPT with both
 *   outputs wiped, and the internal check agrees.
 * - Otherwise GSEC_OK, and the ciphertext and shared secret the public call
 *   gave are the ones the deterministic encapsulation gives for this key and
 *   m, so the public call is the algorithm and not merely something that
 *   returns GSEC_OK.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GSEC_FUZZ_MLKEM_EK_HARNESS_H
#define GHOTI_IO_GSEC_FUZZ_MLKEM_EK_HARNESS_H

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <ghoti.io/security/mlkem1024.h>
#include <ghoti.io/security/mlkem512.h>
#include <ghoti.io/security/mlkem768.h>
#include <ghoti.io/security/secret.h>

#if defined(__linux__)
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#endif

extern "C" {
#include "../../src/mlkem/mlkem.h"
}

namespace {

/* The bytes the next draw returns; empty means the kernel's. */
const unsigned char * mlkem_ek_draw = nullptr;
size_t mlkem_ek_draw_left = 0;

bool mlkem_ek_zero(const unsigned char * p, size_t n) {
  unsigned char acc = 0;
  for (size_t i = 0; i < n; i++) {
    acc = static_cast<unsigned char>(acc | p[i]);
  }
  return acc == 0;
}

/* Every coefficient of the 384k bytes below q, decoded the way section 4.2.1
 * lays them out: two per three bytes, low nibble first. */
bool mlkem_ek_in_range(const unsigned char * ek, size_t n) {
  for (size_t at = 0; at < n; at += 3) {
    unsigned a = ek[at] | ((ek[at + 1] & 15u) << 8);
    unsigned b = (ek[at + 1] >> 4) | (static_cast<unsigned>(ek[at + 2]) << 4);
    if (a >= 3329 || b >= 3329) {
      return false;
    }
  }
  return true;
}

}  /* namespace */

#if defined(__linux__)
extern "C" ssize_t getrandom(void * buf, size_t n, unsigned flags) {
  if (mlkem_ek_draw != nullptr) {
    size_t k = n < mlkem_ek_draw_left ? n : mlkem_ek_draw_left;
    std::memcpy(buf, mlkem_ek_draw, k);
    mlkem_ek_draw += k;
    mlkem_ek_draw_left -= k;
    if (mlkem_ek_draw_left == 0) {
      mlkem_ek_draw = nullptr;
    }
    return static_cast<ssize_t>(k);
  }
  return static_cast<ssize_t>(syscall(SYS_getrandom, buf, n, flags));
}
#endif

namespace {

int mlkem_ek_one(const MlkemParams * p,
    GSEC_Result (*encaps)(const void *, size_t, void *, void *),
    const uint8_t * data, size_t size) {
  static unsigned char ct[MLKEM_MAX_CT_LEN];
  static unsigned char want_ct[MLKEM_MAX_CT_LEN];
  unsigned char ss[MLKEM_SS_LEN];
  unsigned char want_ss[MLKEM_SS_LEN];
  unsigned char m[32];
  const unsigned char * ek = data + (size < 32 ? size : 32);
  size_t ek_len = size < 32 ? 0 : size - 32;

  std::memset(m, 0, sizeof m);
  std::memcpy(m, data, size < 32 ? size : 32);
  std::memset(ct, 0xa5, sizeof ct);
  std::memset(ss, 0xa5, sizeof ss);
  mlkem_ek_draw = m;
  mlkem_ek_draw_left = sizeof m;
  GSEC_Result result = encaps(ek, ek_len, ct, ss);
  bool drew = mlkem_ek_draw == nullptr;
  mlkem_ek_draw = nullptr;
  if (ek_len != p->ek_len) {
    if (result != GSEC_ERR_INVALID || !mlkem_ek_zero(ct, p->ct_len) ||
        !mlkem_ek_zero(ss, sizeof ss)) {
      __builtin_trap();
    }
    return 0;
  }
  bool ok = mlkem_ek_in_range(ek, 384u * p->k);
  if (mlkem_check_ek(p, ek) != (ok ? 1 : 0)) {
    __builtin_trap();
  }
  if (!ok) {
    if (result != GSEC_ERR_CORRUPT || !mlkem_ek_zero(ct, p->ct_len) ||
        !mlkem_ek_zero(ss, sizeof ss)) {
      __builtin_trap();
    }
    return 0;
  }
  if (result != GSEC_OK) {
    __builtin_trap();
  }
#if defined(__linux__)
  /* The draw was answered with m, so the output is determined. */
  if (!drew) {
    __builtin_trap();
  }
  mlkem_encaps_internal(p, ek, m, want_ss, want_ct);
  if (gsec_equal(ct, want_ct, p->ct_len) != GSEC_OK ||
      gsec_equal(ss, want_ss, sizeof ss) != GSEC_OK) {
    __builtin_trap();
  }
#else
  (void)drew;
  (void)want_ct;
  (void)want_ss;
#endif
  gsec_wipe(ss, sizeof ss);
  gsec_wipe(want_ss, sizeof want_ss);
  gsec_wipe(m, sizeof m);
  return 0;
}

}  /* namespace */

#endif /* GHOTI_IO_GSEC_FUZZ_MLKEM_EK_HARNESS_H */
