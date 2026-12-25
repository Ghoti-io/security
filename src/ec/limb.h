/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Security.
 *
 * Ghoti.io Security is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Security is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * Carries and products of 64-bit limbs. A compiler with a 128-bit type is
 * given it; the others get the same three operations from 32-bit halves. Both
 * forms of each are always here, so a test can hold one against the other.
 *
 * No carry is a comparison: a comparison of two wide values is a branch on
 * some 32-bit targets.
 */

#ifndef GHOTI_IO_GSEC_EC_LIMB_H
#define GHOTI_IO_GSEC_EC_LIMB_H

#include <ghoti.io/security/macros.h>

#include <stdint.h>

#if defined(__SIZEOF_INT128__) && !defined(GSEC_NO_INT128)
#define GSEC_LIMB_INT128 1
#else
#define GSEC_LIMB_INT128 0
#endif

#if defined(__GNUC__)
#define GSEC_INLINE static inline __attribute__((always_inline))
#else
#define GSEC_INLINE static inline
#endif

/** a + b + *carry. *carry is 0 or 1 going in and coming out. */
GSEC_INLINE uint64_t gsec_adc_portable(uint64_t a, uint64_t b,
    uint64_t * carry) {
  uint64_t s = a + b + *carry;

  *carry = ((a & b) | ((a | b) & ~s)) >> 63;
  return s;
}

/** a - b - *borrow. *borrow is 0 or 1 going in and coming out. */
GSEC_INLINE uint64_t gsec_sbb_portable(uint64_t a, uint64_t b,
    uint64_t * borrow) {
  uint64_t d = a - b - *borrow;

  *borrow = ((~a & b) | ((~a | b) & d)) >> 63;
  return d;
}

/** t + a * b + *carry, which does not overflow 128 bits. The low half is
 *  returned and the high half is left in *carry. */
GSEC_INLINE uint64_t gsec_mac_portable(uint64_t t, uint64_t a, uint64_t b,
    uint64_t * carry) {
  uint32_t al = (uint32_t)a;
  uint32_t ah = (uint32_t)(a >> 32);
  uint32_t bl = (uint32_t)b;
  uint32_t bh = (uint32_t)(b >> 32);
  uint64_t p0 = (uint64_t)al * bl;
  uint64_t p1 = (uint64_t)al * bh;
  uint64_t p2 = (uint64_t)ah * bl;
  uint64_t p3 = (uint64_t)ah * bh;
  uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
  uint64_t lo = (mid << 32) | (uint32_t)p0;
  uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
  uint64_t c = 0;

  lo = gsec_adc_portable(lo, t, &c);
  hi += c;
  c = 0;
  lo = gsec_adc_portable(lo, *carry, &c);
  *carry = hi + c;
  return lo;
}

#if GSEC_LIMB_INT128

__extension__ typedef unsigned __int128 gsec_u128;

GSEC_INLINE uint64_t gsec_adc_wide(uint64_t a, uint64_t b, uint64_t * carry) {
  gsec_u128 s = (gsec_u128)a + b + *carry;

  *carry = (uint64_t)(s >> 64);
  return (uint64_t)s;
}

GSEC_INLINE uint64_t gsec_sbb_wide(uint64_t a, uint64_t b, uint64_t * borrow) {
  gsec_u128 d = (gsec_u128)a - b - *borrow;

  *borrow = (uint64_t)(d >> 64) & 1u;
  return (uint64_t)d;
}

GSEC_INLINE uint64_t gsec_mac_wide(uint64_t t, uint64_t a, uint64_t b,
    uint64_t * carry) {
  gsec_u128 r = (gsec_u128)a * b + t + *carry;

  *carry = (uint64_t)(r >> 64);
  return (uint64_t)r;
}

#define gsec_adc gsec_adc_wide
#define gsec_sbb gsec_sbb_wide
#define gsec_mac gsec_mac_wide

#else

#define gsec_adc gsec_adc_portable
#define gsec_sbb gsec_sbb_portable
#define gsec_mac gsec_mac_portable

#endif

#endif /* GHOTI_IO_GSEC_EC_LIMB_H */
