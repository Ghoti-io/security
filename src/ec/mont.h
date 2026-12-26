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
 * Arithmetic modulo an odd number of n 64-bit limbs, least significant first,
 * in Montgomery form: with R = 2^(64 n), an element a is held as a R mod m,
 * and the product of two is a b R^-1 mod m. The P-256 and P-384 primes and
 * the P-256, P-384 and P-521 group orders use these, with n a constant, so each gets its own
 * unrolled copy with its modulus folded in.
 *
 * Multiplication is the coarsely integrated operand scanning of Koc, Acar and
 * Kaliski ("Analyzing and Comparing Montgomery Multiplication Algorithms",
 * IEEE Micro 16(3), 1996), and squaring is their separated operand scanning
 * with each cross product taken once. For operands below m, the value left
 * before the last step is below 2 m, so one masked subtraction finishes it.
 *
 * Nothing here branches on an operand or uses one as an index. Exponents are
 * public.
 */

#ifndef GHOTI_IO_GSEC_EC_MONT_H
#define GHOTI_IO_GSEC_EC_MONT_H

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>

#include "../core/mask.h"
#include "limb.h"

#include <stdint.h>
#include <string.h>

/** The longest modulus, in limbs. */
#define GSEC_MONT_LIMBS 9u

#if defined(__GNUC__)
#define GSEC_UNROLL _Pragma("GCC unroll 12")
#else
#define GSEC_UNROLL
#endif

/** Tells the compiler that a limb count fits the arrays, which every caller's
 *  constant does. It can lose sight of that once each inlined function also
 *  calls a hook (-finstrument-functions), and then reports an index past them,
 *  which -Werror makes a failed build. */
#if defined(__GNUC__)
#define GSEC_MONT_BOUND(n) \
  do { \
    if ((n) > GSEC_MONT_LIMBS) { \
      __builtin_unreachable(); \
    } \
  } while (0)
#else
#define GSEC_MONT_BOUND(n) ((void)0)
#endif

/** A modulus and the constants of its Montgomery form. */
typedef struct {
  uint64_t m[GSEC_MONT_LIMBS];
  uint64_t n0;                    /**< -m^-1 mod 2^64. */
  uint64_t rr[GSEC_MONT_LIMBS];   /**< R^2 mod m. */
  uint64_t one[GSEC_MONT_LIMBS];  /**< R mod m: the number 1. */
} gsec_mont;

/** o = (high : t) - m when that is not negative, and t otherwise, for a value
 *  below 2 m whose limb above the top is high. */
GSEC_INLINE void gsec_mont_reduce_once(uint64_t * o, const uint64_t * t,
    uint64_t high, const uint64_t * m, unsigned n) {
  uint64_t d[GSEC_MONT_LIMBS] = {0};
  uint64_t borrow = 0;
  uint64_t mask;
  unsigned i;

  GSEC_MONT_BOUND(n);

  GSEC_UNROLL
  for (i = 0; i < n; i++) {
    d[i] = gsec_sbb(t[i], m[i], &borrow);
  }
  (void)gsec_sbb(high, 0, &borrow);
  mask = gsec_mask64(borrow);
  GSEC_UNROLL
  for (i = 0; i < n; i++) {
    o[i] = d[i] ^ (mask & (d[i] ^ t[i]));
  }
}

GSEC_INLINE void gsec_mont_add(uint64_t * o, const uint64_t * a,
    const uint64_t * b, const gsec_mont * mod, unsigned n) {
  uint64_t s[GSEC_MONT_LIMBS] = {0};
  uint64_t carry = 0;
  unsigned i;

  GSEC_MONT_BOUND(n);

  GSEC_UNROLL
  for (i = 0; i < n; i++) {
    s[i] = gsec_adc(a[i], b[i], &carry);
  }
  gsec_mont_reduce_once(o, s, carry, mod->m, n);
}

GSEC_INLINE void gsec_mont_sub(uint64_t * o, const uint64_t * a,
    const uint64_t * b, const gsec_mont * mod, unsigned n) {
  uint64_t d[GSEC_MONT_LIMBS] = {0};
  uint64_t borrow = 0;
  uint64_t carry = 0;
  uint64_t mask;
  unsigned i;

  GSEC_MONT_BOUND(n);

  GSEC_UNROLL
  for (i = 0; i < n; i++) {
    d[i] = gsec_sbb(a[i], b[i], &borrow);
  }
  mask = gsec_mask64(borrow);
  GSEC_UNROLL
  for (i = 0; i < n; i++) {
    o[i] = gsec_adc(d[i], mod->m[i] & mask, &carry);
  }
}

/** o = a b R^-1 mod m. o may be a or b. */
GSEC_INLINE void gsec_mont_mul(uint64_t * o, const uint64_t * a,
    const uint64_t * b, const gsec_mont * mod, unsigned n) {
  uint64_t t[GSEC_MONT_LIMBS + 1] = {0};
  unsigned i;
  unsigned j;

  GSEC_MONT_BOUND(n);

  GSEC_UNROLL
  for (i = 0; i < n; i++) {
    uint64_t c = 0;
    uint64_t top = 0;
    uint64_t over = 0;
    uint64_t q;

    GSEC_UNROLL
    for (j = 0; j < n; j++) {
      t[j] = gsec_mac(t[j], a[j], b[i], &c);
    }
    t[n] = gsec_adc(t[n], c, &top);
    /* Add q m, which clears the low limb, and shift that limb out. */
    q = t[0] * mod->n0;
    c = 0;
    (void)gsec_mac(t[0], q, mod->m[0], &c);
    GSEC_UNROLL
    for (j = 1; j < n; j++) {
      t[j - 1] = gsec_mac(t[j], q, mod->m[j], &c);
    }
    t[n - 1] = gsec_adc(t[n], c, &over);
    t[n] = top + over;
  }
  gsec_mont_reduce_once(o, t, t[n], mod->m, n);
}

/** o = a a R^-1 mod m. o may be a. */
GSEC_INLINE void gsec_mont_sqr(uint64_t * o, const uint64_t * a,
    const gsec_mont * mod, unsigned n) {
  uint64_t t[2 * GSEC_MONT_LIMBS] = {0};
  uint64_t carry = 0;
  unsigned i;
  unsigned j;

  GSEC_MONT_BOUND(n);

  /* The products of two different limbs, once each, */
  GSEC_UNROLL
  for (i = 0; i + 1 < n; i++) {
    uint64_t c = 0;

    GSEC_UNROLL
    for (j = i + 1; j < n; j++) {
      t[i + j] = gsec_mac(t[i + j], a[i], a[j], &c);
    }
    t[i + n] = c;
  }
  /* doubled, */
  for (i = 2 * n - 1; i > 0; i--) {
    t[i] = (t[i] << 1) | (t[i - 1] >> 63);
  }
  t[0] <<= 1;
  /* and the squares added. */
  GSEC_UNROLL
  for (i = 0; i < n; i++) {
    uint64_t high = 0;
    uint64_t low = gsec_mac(0, a[i], a[i], &high);

    t[2 * i] = gsec_adc(t[2 * i], low, &carry);
    t[2 * i + 1] = gsec_adc(t[2 * i + 1], high, &carry);
  }
  /* Then n limbs are cleared from the bottom. */
  carry = 0;
  GSEC_UNROLL
  for (i = 0; i < n; i++) {
    uint64_t q = t[i] * mod->n0;
    uint64_t c = 0;

    GSEC_UNROLL
    for (j = 0; j < n; j++) {
      t[i + j] = gsec_mac(t[i + j], q, mod->m[j], &c);
    }
    t[i + n] = gsec_adc(t[i + n], c, &carry);
  }
  gsec_mont_reduce_once(o, t + n, carry, mod->m, n);
}

/** o = a R mod m, for a below m. */
GSEC_INLINE void gsec_mont_to(uint64_t * o, const uint64_t * a,
    const gsec_mont * mod, unsigned n) {
  gsec_mont_mul(o, a, mod->rr, mod, n);
}

/** o = a R^-1 mod m. */
GSEC_INLINE void gsec_mont_from(uint64_t * o, const uint64_t * a,
    const gsec_mont * mod, unsigned n) {
  uint64_t unit[GSEC_MONT_LIMBS] = {1};

  gsec_mont_mul(o, a, unit, mod, n);
}

/** o = a^e, both a and o in Montgomery form. e is public, n limbs, read four
 *  bits at a time. 0^e is 0 for every e used here. */
GSEC_INLINE void gsec_mont_pow(uint64_t * o, const uint64_t * a,
    const uint64_t * e, const gsec_mont * mod, unsigned n) {
  uint64_t power[16][GSEC_MONT_LIMBS] = {{0}};
  uint64_t r[GSEC_MONT_LIMBS] = {0};
  unsigned i;
  unsigned bit;

  GSEC_MONT_BOUND(n);

  memcpy(power[0], mod->one, n * sizeof(uint64_t));
  for (i = 1; i < 16; i++) {
    gsec_mont_mul(power[i], power[i - 1], a, mod, n);
  }
  memcpy(r, mod->one, n * sizeof(uint64_t));
  for (bit = 64 * n; bit > 0;) {
    unsigned digit;

    bit -= 4;
    for (i = 0; i < 4; i++) {
      gsec_mont_sqr(r, r, mod, n);
    }
    digit = (unsigned)(e[bit / 64] >> (bit % 64)) & 15u;
    if (digit != 0) {
      gsec_mont_mul(r, r, power[digit], mod, n);
    }
  }
  memcpy(o, r, n * sizeof(uint64_t));
  gsec_wipe(power, sizeof power);
  gsec_wipe(r, sizeof r);
}

/** Read 8 n big-endian bytes. */
GSEC_INLINE void gsec_limbs_load(uint64_t * o, const unsigned char * s,
    unsigned n) {
  unsigned i;
  unsigned j;

  for (i = 0; i < n; i++) {
    const unsigned char * p = s + (n - 1 - i) * 8;
    uint64_t v = 0;

    for (j = 0; j < 8; j++) {
      v = (v << 8) | p[j];
    }
    o[i] = v;
  }
}

/** Write 8 n big-endian bytes. */
GSEC_INLINE void gsec_limbs_store(unsigned char * out, const uint64_t * a,
    unsigned n) {
  unsigned i;
  unsigned j;

  for (i = 0; i < n; i++) {
    unsigned char * p = out + (n - 1 - i) * 8;

    for (j = 0; j < 8; j++) {
      p[j] = (unsigned char)(a[i] >> (56 - 8 * j));
    }
  }
}

/** Read len big-endian bytes into n limbs, with len at most 8 n. */
GSEC_INLINE void gsec_bytes_load(uint64_t * o, const unsigned char * s,
    unsigned len, unsigned n) {
  unsigned i;

  memset(o, 0, n * sizeof(uint64_t));
  for (i = 0; i < len; i++) {
    o[i / 8] |= (uint64_t)s[len - 1 - i] << (8 * (i % 8));
  }
}

/** Write the low len bytes of the limbs, big-endian. */
GSEC_INLINE void gsec_bytes_store(unsigned char * out, const uint64_t * a,
    unsigned len) {
  unsigned i;

  for (i = 0; i < len; i++) {
    out[len - 1 - i] = (unsigned char)(a[i / 8] >> (8 * (i % 8)));
  }
}

/** 1 when a is below b, without a branch. */
GSEC_INLINE uint64_t gsec_limbs_below(const uint64_t * a, const uint64_t * b,
    unsigned n) {
  uint64_t borrow = 0;
  unsigned i;

  for (i = 0; i < n; i++) {
    (void)gsec_sbb(a[i], b[i], &borrow);
  }
  return borrow;
}

GSEC_INLINE void gsec_limbs_cmov(uint64_t * o, const uint64_t * a,
    uint64_t bit, unsigned n) {
  uint64_t mask = gsec_mask64(bit);
  unsigned i;

  for (i = 0; i < n; i++) {
    o[i] ^= mask & (o[i] ^ a[i]);
  }
}

#endif /* GHOTI_IO_GSEC_EC_MONT_H */
