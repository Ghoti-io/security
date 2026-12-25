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
 * Montgomery arithmetic (P. L. Montgomery, "Modular multiplication without
 * trial division", 1985) modulo an odd modulus, with one subtraction selected
 * by a mask to finish each result. Every product is built from one kernel that
 * adds a multiple of a number into another. A multiplication interleaves the
 * product and the reduction; a squaring takes each cross product once, doubles
 * it, adds the squares, and reduces the double-width result.
 *
 * bn_modexp walks a public exponent from the high bit and skips the leading
 * zeros. bn_modexp_ct walks the modulus width four bits at a time: four
 * squarings and one multiplication for every window, whatever the bits are,
 * and the multiplier is picked by reading the whole table through masks.
 *
 * bn_modinv_ct is the constant-time greatest common divisor of D. J.
 * Bernstein and B.-Y. Yang, "Fast constant-time gcd computation and modular
 * inversion" (2019): a fixed number of division steps, taken in batches that
 * work on the low limb alone and are then applied to the whole numbers.
 */

#include "bn.h"

#include <ghoti.io/security/secret.h>

#include "../core/mask.h"

#include <string.h>

#if defined(GSEC_CT_TEST)
#include <valgrind/memcheck.h>
#endif

#define WINDOW_BITS 4
#define WINDOW_SIZE (1 << WINDOW_BITS)

/* Room for a double-width value and the carry limbs above it. */
#define SCRATCH (2 * BN_LIMBS + 2)

/* log2 of BN_LIMB_BITS. */
#if BN_LIMB_BITS == 64
#define BN_LIMB_LOG 6
#else
#define BN_LIMB_LOG 5
#endif

int bn_limbs_for(size_t nbytes) {
  return (int)((nbytes + BN_LIMB_BYTES - 1u) / BN_LIMB_BYTES);
}

int bn_from_be(bn * o, const unsigned char * p, size_t n) {
  size_t i;

  if (bn_limbs_for(n) > BN_LIMBS) {
    return 0;
  }
  memset(o, 0, sizeof *o);
  o->n = bn_limbs_for(n);
  if (o->n == 0) {
    o->n = 1;
  }
  for (i = 0; i < n; i++) {
    size_t from_end = n - 1u - i;

    o->v[from_end / BN_LIMB_BYTES] |=
        (bn_limb)p[i] << ((from_end % BN_LIMB_BYTES) * 8u);
  }
  return 1;
}

void bn_to_be(unsigned char * out, size_t n, const bn * a) {
  size_t i;

  for (i = 0; i < n; i++) {
    size_t from_end = n - 1u - i;

    out[i] = (unsigned char)(a->v[from_end / BN_LIMB_BYTES] >>
        ((from_end % BN_LIMB_BYTES) * 8u));
  }
}

int bn_cmp(const bn * a, const bn * b) {
  int i;

  for (i = a->n - 1; i >= 0; i--) {
    if (a->v[i] != b->v[i]) {
      return a->v[i] > b->v[i] ? 1 : -1;
    }
  }
  return 0;
}

uint32_t bn_fold(bn_limb a) {
  /* The top bit of a | -a is set exactly when a is not zero. */
  return (uint32_t)((a | (bn_limb)(0u - a)) >> (BN_LIMB_BITS - 1));
}

/* All ones when bit is 1. */
static bn_limb mask_of(uint32_t bit) {
#if BN_LIMB_BITS == 64
  return gsec_mask64(bit & 1u);
#else
  return gsec_mask32(bit & 1u);
#endif
}

static void cmov(bn_limb * o, const bn_limb * a, int n, uint32_t bit) {
  bn_limb mask = mask_of(bit);
  int i;

  for (i = 0; i < n; i++) {
    o[i] ^= mask & (o[i] ^ a[i]);
  }
}

/* r = a - b, and the borrow. */
static uint32_t sub_n(bn_limb * r, const bn_limb * a, const bn_limb * b,
    int n) {
  bn_limb borrow = 0;
  int i;

  for (i = 0; i < n; i++) {
    bn_wide t = (bn_wide)a[i] - b[i] - borrow;

    r[i] = (bn_limb)t;
    borrow = (bn_limb)(t >> BN_LIMB_BITS) & 1u;
  }
  return (uint32_t)borrow;
}

/* r += b & mask, and the carry. */
static bn_limb add_masked(bn_limb * r, const bn_limb * b, int n,
    bn_limb mask) {
  bn_limb carry = 0;
  int i;

  for (i = 0; i < n; i++) {
    bn_wide t = (bn_wide)r[i] + (b[i] & mask) + carry;

    r[i] = (bn_limb)t;
    carry = (bn_limb)(t >> BN_LIMB_BITS);
  }
  return carry;
}

/* One limb of r += a * b. The sum of the product, the limb, and the carry
 * fits in a double limb. */
#define ADDMUL_STEP(k) \
  do { \
    bn_wide z = (bn_wide)a[(k)] * b + r[(k)] + carry; \
    r[(k)] = (bn_limb)z; \
    carry = (bn_limb)(z >> BN_LIMB_BITS); \
  } while (0)

/* r[0..n) += a[0..n) * b, and the limb that overflows. */
static inline bn_limb addmul_1(bn_limb * __restrict__ r, const bn_limb * a, int n,
    bn_limb b) {
  bn_limb carry = 0;
  int i;

  for (i = 0; i + 4 <= n; i += 4) {
    ADDMUL_STEP(i);
    ADDMUL_STEP(i + 1);
    ADDMUL_STEP(i + 2);
    ADDMUL_STEP(i + 3);
  }
  for (; i < n; i++) {
    ADDMUL_STEP(i);
  }
  return carry;
}

/* out = t - mod when top is set or t is at least mod, and t otherwise. t is
 * below 2 * mod, with top its bit above the width. out may not be t. */
static void reduce_once(bn_limb * out, const bn_limb * t, bn_limb top,
    const bn_limb * mod, int len) {
  uint32_t borrow = sub_n(out, t, mod, len);

  cmov(out, t, len, (bn_fold(top) ^ 1u) & borrow);
}

/* r = a * b / R mod m. r may be a or b. a * b is below m * R. */
static void mont_mul(bn_limb * r, const bn_limb * a, const bn_limb * b,
    const bn_mont * ctx, bn_limb * t) {
  const bn_limb * mod = ctx->mod.v;
  int len = ctx->mod.n;
  int i;

  memset(t, 0, sizeof t[0] * (size_t)(2 * len + 2));
  for (i = 0; i < len; i++) {
    bn_limb c = addmul_1(t + i, b, len, a[i]);
    bn_wide z = (bn_wide)t[i + len] + c;
    bn_limb m;

    t[i + len] = (bn_limb)z;
    t[i + len + 1] = (bn_limb)(z >> BN_LIMB_BITS);
    /* Add the multiple of m that clears the lowest limb still standing. */
    m = (bn_limb)(t[i] * ctx->n0i);
    c = addmul_1(t + i, mod, len, m);
    z = (bn_wide)t[i + len] + c;
    t[i + len] = (bn_limb)z;
    t[i + len + 1] = (bn_limb)(t[i + len + 1] + (bn_limb)(z >> BN_LIMB_BITS));
  }
  reduce_once(r, t + len, t[2 * len], mod, len);
}

/* r = a / R mod m, where a is the low 2 * len limbs of t, which are consumed,
 * and a is below m * R. */
static void mont_reduce(bn_limb * r, const bn_mont * ctx, bn_limb * t) {
  const bn_limb * mod = ctx->mod.v;
  int len = ctx->mod.n;
  bn_limb carry = 0;
  int i;

  for (i = 0; i < len; i++) {
    bn_limb m = (bn_limb)(t[i] * ctx->n0i);
    bn_limb c = addmul_1(t + i, mod, len, m);
    bn_wide z = (bn_wide)t[i + len] + c + carry;

    t[i + len] = (bn_limb)z;
    carry = (bn_limb)(z >> BN_LIMB_BITS);
  }
  reduce_once(r, t + len, carry, mod, len);
}

/* r = a * a / R mod m. r may be a. a is below m. */
static void mont_sqr(bn_limb * r, const bn_limb * a, const bn_mont * ctx,
    bn_limb * t) {
  int len = ctx->mod.n;
  bn_limb shifted = 0;
  bn_limb carry = 0;
  int i;

  memset(t, 0, sizeof t[0] * (size_t)(2 * len));
  /* The products a[i] * a[j] with i below j, once each. */
  for (i = 0; i + 1 < len; i++) {
    t[i + len] = addmul_1(t + 2 * i + 1, a + i + 1, len - i - 1, a[i]);
  }
  /* Twice those, and the squares a[i] * a[i]. */
  for (i = 0; i < len; i++) {
    bn_wide square = (bn_wide)a[i] * a[i];
    bn_limb low = t[2 * i];
    bn_limb high = t[2 * i + 1];
    bn_wide z;

    z = (bn_wide)(bn_limb)((bn_limb)(low << 1) | shifted) + (bn_limb)square +
        carry;
    t[2 * i] = (bn_limb)z;
    carry = (bn_limb)(z >> BN_LIMB_BITS);
    z = (bn_wide)(bn_limb)((bn_limb)(high << 1) | (low >> (BN_LIMB_BITS - 1))) +
        (bn_limb)(square >> BN_LIMB_BITS) + carry;
    t[2 * i + 1] = (bn_limb)z;
    carry = (bn_limb)(z >> BN_LIMB_BITS);
    shifted = high >> (BN_LIMB_BITS - 1);
  }
  mont_reduce(r, ctx, t);
}

/* a = 2 * a mod m, a below m. No branch on either. */
static void mod_double(bn_limb * a, const bn_limb * mod, int len) {
  bn_limb d[BN_LIMBS];
  bn_limb carry = 0;
  uint32_t borrow;
  int i;

  for (i = 0; i < len; i++) {
    bn_limb next = a[i] >> (BN_LIMB_BITS - 1);

    a[i] = (bn_limb)(a[i] << 1) | carry;
    carry = next;
  }
  borrow = sub_n(d, a, mod, len);
  cmov(a, d, len, bn_fold(carry) | (borrow ^ 1u));
  gsec_wipe(d, sizeof d[0] * (size_t)len);
}

int bn_mont_init(bn_mont * ctx, const bn * mod, size_t nbytes) {
  bn_limb t[SCRATCH];
  bn_limb x = 1;
  bn_limb rest = 0;
  uint32_t good;
  size_t low;
  int len = mod->n;
  int width = len * BN_LIMB_BITS;
  int i;
  int bit;

  memset(ctx, 0, sizeof *ctx);
  if (nbytes == 0 || nbytes > (size_t)len * BN_LIMB_BYTES) {
    return 0;
  }
  for (i = 1; i < len; i++) {
    rest |= mod->v[i];
  }
  good = (uint32_t)(mod->v[0] & 1u) &
      (bn_fold(rest) | bn_fold(mod->v[0] ^ 1u));
#if defined(GSEC_CT_TEST)
  /* Whether a key is a usable one is not a secret about it. */
  VALGRIND_MAKE_MEM_DEFINED(&good, sizeof good);
#endif
  if (good == 0) {
    return 0;
  }
  ctx->mod = *mod;
  /* Newton's iteration doubles the correct bits, from one to 64. */
  for (i = 0; i < 6; i++) {
    x = (bn_limb)(x * (2u - mod->v[0] * x));
  }
  ctx->n0i = (bn_limb)(0u - x);

  /* 2^low is below m because the top one of its nbytes is nonzero, and m is
   * odd, so not equal to it. Doublings from there reach R mod m. */
  low = (nbytes - 1u) * 8u;
  ctx->one.n = len;
  ctx->one.v[low / BN_LIMB_BITS] = (bn_limb)1 << (low % BN_LIMB_BITS);
  for (i = (int)low; i < width; i++) {
    mod_double(ctx->one.v, mod->v, len);
  }

  /* R^2 mod m is the Montgomery form of R = 2^(len * BN_LIMB_BITS): form
   * 2^len by doubling, then square BN_LIMB_LOG times. */
  ctx->rr = ctx->one;
  for (i = 0; i < len; i++) {
    mod_double(ctx->rr.v, mod->v, len);
  }
  for (bit = 0; bit < BN_LIMB_LOG; bit++) {
    mont_sqr(ctx->rr.v, ctx->rr.v, ctx, t);
  }
  gsec_wipe(t, sizeof t[0] * (size_t)(2 * len + 2));
  return 1;
}

static void set_width(bn * o, int len) {
  memset(o->v + len, 0, sizeof o->v[0] * (size_t)(BN_LIMBS - len));
  o->n = len;
}

void bn_mont_mul(bn * out, const bn * a, const bn * b, const bn_mont * ctx) {
  bn_limb t[SCRATCH];
  int len = ctx->mod.n;

  mont_mul(out->v, a->v, b->v, ctx, t);
  set_width(out, len);
  gsec_wipe(t, sizeof t[0] * (size_t)(2 * len + 2));
}

void bn_modmul(bn * out, const bn * a, const bn * b, const bn_mont * ctx) {
  bn_limb t[SCRATCH];
  bn_limb am[BN_LIMBS];
  int len = ctx->mod.n;

  mont_mul(am, a->v, ctx->rr.v, ctx, t);
  mont_mul(out->v, am, b->v, ctx, t);
  set_width(out, len);
  gsec_wipe(am, sizeof am[0] * (size_t)len);
  gsec_wipe(t, sizeof t[0] * (size_t)(2 * len + 2));
}

void bn_reduce(bn * out, const bn_limb * a, int n, const bn_mont * ctx) {
  bn_limb t[SCRATCH];
  bn_limb r[BN_LIMBS];
  int len = ctx->mod.n;

  memset(t, 0, sizeof t[0] * (size_t)(2 * len));
  memcpy(t, a, sizeof a[0] * (size_t)n);
  /* a / R, then times R^2 / R. */
  mont_reduce(r, ctx, t);
  mont_mul(out->v, r, ctx->rr.v, ctx, t);
  set_width(out, len);
  gsec_wipe(r, sizeof r[0] * (size_t)len);
  gsec_wipe(t, sizeof t[0] * (size_t)(2 * len + 2));
}

void bn_rem_ct(bn * out, const bn_limb * a, int len, const bn * mod) {
  bn_limb r[BN_LIMBS];
  bn_limb d[BN_LIMBS];
  int width = mod->n;
  size_t bytes = sizeof r[0] * (size_t)width;
  int bit;
  int i;

  memset(r, 0, bytes);
  for (bit = len * BN_LIMB_BITS - 1; bit >= 0; bit--) {
    bn_limb carry = (a[bit / BN_LIMB_BITS] >> (bit % BN_LIMB_BITS)) & 1u;
    uint32_t borrow;

    /* Twice r and the bit is below twice mod, since r is below mod. */
    for (i = 0; i < width; i++) {
      bn_limb next = r[i] >> (BN_LIMB_BITS - 1);

      r[i] = (bn_limb)(r[i] << 1) | carry;
      carry = next;
    }
    borrow = sub_n(d, r, mod->v, width);
    cmov(r, d, width, bn_fold(carry) | (borrow ^ 1u));
  }
  memcpy(out->v, r, bytes);
  set_width(out, width);
  gsec_wipe(r, bytes);
  gsec_wipe(d, bytes);
}

void bn_modsub(bn * out, const bn * a, const bn * b, const bn_mont * ctx) {
  int len = ctx->mod.n;
  uint32_t borrow = sub_n(out->v, a->v, b->v, len);

  (void)add_masked(out->v, ctx->mod.v, len, mask_of(borrow));
  set_width(out, len);
}

void bn_mul_add(bn_limb * out, int len, const bn * a, const bn * b,
    const bn * c) {
  bn_limb t[SCRATCH];
  int w = a->n;
  bn_limb carry = 0;
  int i;

  memset(t, 0, sizeof t[0] * (size_t)(2 * w));
  memcpy(t, c->v, sizeof t[0] * (size_t)w);
  for (i = 0; i < w; i++) {
    bn_limb top = addmul_1(t + i, b->v, w, a->v[i]);
    bn_wide z = (bn_wide)t[i + w] + top + carry;

    t[i + w] = (bn_limb)z;
    carry = (bn_limb)(z >> BN_LIMB_BITS);
  }
  memcpy(out, t, sizeof t[0] * (size_t)len);
  gsec_wipe(t, sizeof t[0] * (size_t)(2 * w));
}

void bn_modexp(bn * out, const bn * base, const unsigned char * exp,
    size_t exp_len, const bn_mont * ctx) {
  bn_limb t[SCRATCH];
  bn_limb base_m[BN_LIMBS];
  bn_limb acc[BN_LIMBS];
  bn_limb one[BN_LIMBS];
  int len = ctx->mod.n;
  size_t bytes = sizeof acc[0] * (size_t)len;
  size_t i;
  int bit;
  int started = 0;

  mont_mul(base_m, base->v, ctx->rr.v, ctx, t);
  memcpy(acc, ctx->one.v, bytes);
  for (i = 0; i < exp_len; i++) {
    for (bit = 7; bit >= 0; bit--) {
      int on = (exp[i] >> bit) & 1;

      if (started) {
        mont_sqr(acc, acc, ctx, t);
        if (on) {
          mont_mul(acc, acc, base_m, ctx, t);
        }
      } else if (on) {
        started = 1;
        memcpy(acc, base_m, bytes);
      }
    }
  }
  memset(one, 0, bytes);
  one[0] = 1;
  mont_mul(out->v, acc, one, ctx, t);
  set_width(out, len);
  gsec_wipe(base_m, bytes);
  gsec_wipe(acc, bytes);
  gsec_wipe(t, sizeof t[0] * (size_t)(2 * len + 2));
}

/* 1 when a and b, both below 2^31, are the same. */
static uint32_t same_index(uint32_t a, uint32_t b) {
  return ((a ^ b) - 1u) >> 31;
}

/* The WINDOW_BITS bits of exp that start at bit, which is public. */
static uint32_t window_at(const bn * exp, int bit, int len) {
  int idx = bit / BN_LIMB_BITS;
  int shift = bit % BN_LIMB_BITS;
  bn_limb w = exp->v[idx] >> shift;

  if (shift > BN_LIMB_BITS - WINDOW_BITS && idx + 1 < len) {
    w |= (bn_limb)(exp->v[idx + 1] << (BN_LIMB_BITS - shift));
  }
  return (uint32_t)w & (uint32_t)(WINDOW_SIZE - 1);
}

/* pick = table[index], reading every entry. */
static void select_entry(bn_limb * pick, const bn_limb * table, int len,
    uint32_t index) {
  uint32_t i;
  int j;

  memset(pick, 0, sizeof pick[0] * (size_t)len);
  for (i = 0; i < WINDOW_SIZE; i++) {
    bn_limb mask = mask_of(same_index(i, index));

    for (j = 0; j < len; j++) {
      pick[j] |= table[(size_t)i * (size_t)len + (size_t)j] & mask;
    }
  }
}

void bn_modexp_ct(bn * out, const bn * base, const bn * exp,
    const bn_mont * ctx) {
  bn_limb t[SCRATCH];
  bn_limb table[WINDOW_SIZE * BN_LIMBS];
  bn_limb pick[BN_LIMBS];
  bn_limb acc[BN_LIMBS];
  int len = ctx->mod.n;
  size_t bytes = sizeof acc[0] * (size_t)len;
  int total = len * BN_LIMB_BITS;
  int bit = ((total - 1) / WINDOW_BITS) * WINDOW_BITS;
  int i;

  memcpy(table, ctx->one.v, bytes);
  mont_mul(table + len, base->v, ctx->rr.v, ctx, t);
  for (i = 2; i < WINDOW_SIZE; i++) {
    if ((i & 1) == 0) {
      mont_sqr(table + i * len, table + (i / 2) * len, ctx, t);
    } else {
      mont_mul(table + i * len, table + (i - 1) * len, table + len, ctx, t);
    }
  }
  select_entry(acc, table, len, window_at(exp, bit, len));
  for (bit -= WINDOW_BITS; bit >= 0; bit -= WINDOW_BITS) {
    for (i = 0; i < WINDOW_BITS; i++) {
      mont_sqr(acc, acc, ctx, t);
    }
    select_entry(pick, table, len, window_at(exp, bit, len));
    mont_mul(acc, acc, pick, ctx, t);
  }
  memset(pick, 0, bytes);
  pick[0] = 1;
  mont_mul(out->v, acc, pick, ctx, t);
  set_width(out, len);
  gsec_wipe(table, bytes * WINDOW_SIZE);
  gsec_wipe(pick, bytes);
  gsec_wipe(acc, bytes);
  gsec_wipe(t, sizeof t[0] * (size_t)(2 * len + 2));
}

uint32_t bn_nonzero(const bn * a) {
  bn_limb acc = 0;
  int i;

  for (i = 0; i < a->n; i++) {
    acc |= a->v[i];
  }
  return bn_fold(acc);
}

uint32_t bn_below(const bn * a, const bn * mod) {
  bn_limb d[BN_LIMBS];
  uint32_t borrow = sub_n(d, a->v, mod->v, a->n);

  gsec_wipe(d, sizeof d);
  return borrow;
}

uint32_t bn_same(const bn * a, const bn * b) {
  bn_limb diff = 0;
  int i;

  for (i = 0; i < a->n; i++) {
    diff |= a->v[i] ^ b->v[i];
  }
  return bn_fold(diff) ^ 1u;
}

/*
 * The inverse. Numbers here are signed, in limbs of STEP_BITS bits: every
 * limb but the top one is in [0, 2^STEP_BITS), and the top one carries the
 * sign. A batch of STEP_BITS division steps looks only at the low STEP_BITS
 * bits of f and g and yields a matrix, scaled by 2^STEP_BITS, that moves the
 * whole numbers as far.
 */
#if BN_LIMB_BITS == 64
typedef int64_t inv_limb;
__extension__ typedef __int128 inv_wide;
#define STEP_BITS 62
#else
typedef int32_t inv_limb;
typedef int64_t inv_wide;
#define STEP_BITS 30
#endif

#define STEP_MASK ((bn_limb)(((bn_limb)1 << STEP_BITS) - 1u))
#define INV_LIMBS ((4096 + 2 + STEP_BITS - 1) / STEP_BITS)

typedef struct {
  bn_limb u, v, q, r;
} inv_matrix;

/*
 * The division step is: when delta is positive and g is odd, (delta, f, g)
 * becomes (1 - delta, g, (g - f) / 2); otherwise (1 + delta, f,
 * (g + (g mod 2) f) / 2). The matrix (u, v; q, r) holds 2^i times the
 * transition after i steps. All of it is arithmetic modulo a limb, with
 * negative numbers in two's complement.
 */
static bn_limb division_steps(bn_limb delta, bn_limb f, bn_limb g,
    inv_matrix * m) {
  bn_limb u = 1;
  bn_limb v = 0;
  bn_limb q = 0;
  bn_limb r = 1;
  int i;

  for (i = 0; i < STEP_BITS; i++) {
    /* The top bit of -delta is set when delta is positive; delta stays far
     * smaller than a limb. */
    bn_limb positive = (bn_limb)(0u - delta) >> (BN_LIMB_BITS - 1);
    bn_limb swap = mask_of((uint32_t)(positive & g));
    bn_limb odd;
    bn_limb x;

    /* (delta, f, g) to (-delta, g, -f), and the rows with them. */
    delta = (bn_limb)((delta ^ swap) - swap);
    x = (f ^ g) & swap;
    f ^= x;
    g = (bn_limb)(((g ^ x) ^ swap) - swap);
    x = (u ^ q) & swap;
    u ^= x;
    q = (bn_limb)(((q ^ x) ^ swap) - swap);
    x = (v ^ r) & swap;
    v ^= x;
    r = (bn_limb)(((r ^ x) ^ swap) - swap);

    odd = mask_of((uint32_t)g);
    g = (bn_limb)(g + (f & odd));
    q = (bn_limb)(q + (u & odd));
    r = (bn_limb)(r + (v & odd));

    delta = (bn_limb)(delta + 1u);
    g >>= 1;
    u = (bn_limb)(u << 1);
    v = (bn_limb)(v << 1);
  }
  m->u = u;
  m->v = v;
  m->q = q;
  m->r = r;
  return delta;
}

/* (f, g) = (u f + v g, q f + r g) / 2^STEP_BITS, which divides exactly. */
static void apply_fg(inv_limb * f, inv_limb * g, int n, const inv_matrix * m) {
  inv_wide u = (inv_limb)m->u;
  inv_wide v = (inv_limb)m->v;
  inv_wide q = (inv_limb)m->q;
  inv_wide r = (inv_limb)m->r;
  inv_wide cf = u * f[0] + v * g[0];
  inv_wide cg = q * f[0] + r * g[0];
  int i;

  cf >>= STEP_BITS;
  cg >>= STEP_BITS;
  for (i = 1; i < n; i++) {
    cf += u * f[i] + v * g[i];
    cg += q * f[i] + r * g[i];
    f[i - 1] = (inv_limb)((bn_limb)cf & STEP_MASK);
    g[i - 1] = (inv_limb)((bn_limb)cg & STEP_MASK);
    cf >>= STEP_BITS;
    cg >>= STEP_BITS;
  }
  f[n - 1] = (inv_limb)cf;
  g[n - 1] = (inv_limb)cg;
}

/* r = a + (b & add) - (b & sub), in signed limbs. */
static void inv_add(inv_limb * r, const inv_limb * a, const inv_limb * b,
    int n, bn_limb add, bn_limb sub) {
  inv_wide c = 0;
  int i;

  for (i = 0; i < n - 1; i++) {
    c += (inv_wide)a[i] + (inv_limb)((bn_limb)b[i] & add) -
        (inv_limb)((bn_limb)b[i] & sub);
    r[i] = (inv_limb)((bn_limb)c & STEP_MASK);
    c >>= STEP_BITS;
  }
  c += (inv_wide)a[n - 1] + (inv_limb)((bn_limb)b[n - 1] & add) -
      (inv_limb)((bn_limb)b[n - 1] & sub);
  r[n - 1] = (inv_limb)c;
}

static bn_limb negative(inv_limb top) {
  return mask_of((uint32_t)((bn_limb)top >> (BN_LIMB_BITS - 1)));
}

/* Bring x from (-m, 2m) into [0, m). */
static void inv_normalize(inv_limb * x, const inv_limb * mod, int n) {
  inv_limb less[INV_LIMBS];
  bn_limb keep;
  int i;

  inv_add(x, x, mod, n, negative(x[n - 1]), 0);
  inv_add(less, x, mod, n, 0, ~(bn_limb)0);
  keep = negative(less[n - 1]);
  for (i = 0; i < n; i++) {
    x[i] = (inv_limb)(((bn_limb)x[i] & keep) | ((bn_limb)less[i] & ~keep));
  }
  gsec_wipe(less, sizeof less[0] * (size_t)n);
}

/* (d, e) = (u d + v e, q d + r e) / 2^STEP_BITS mod m, each in [0, m). A
 * multiple of m makes the division exact; n0i is -1 / m. */
static void apply_de(inv_limb * d, inv_limb * e, const inv_limb * mod, int n,
    bn_limb n0i, const inv_matrix * m) {
  inv_wide u = (inv_limb)m->u;
  inv_wide v = (inv_limb)m->v;
  inv_wide q = (inv_limb)m->q;
  inv_wide r = (inv_limb)m->r;
  inv_wide cd = u * d[0] + v * e[0];
  inv_wide ce = q * d[0] + r * e[0];
  inv_wide md = (inv_limb)(((bn_limb)cd * n0i) & STEP_MASK);
  inv_wide me = (inv_limb)(((bn_limb)ce * n0i) & STEP_MASK);
  int i;

  cd += md * mod[0];
  ce += me * mod[0];
  cd >>= STEP_BITS;
  ce >>= STEP_BITS;
  for (i = 1; i < n; i++) {
    cd += u * d[i] + v * e[i] + md * mod[i];
    ce += q * d[i] + r * e[i] + me * mod[i];
    d[i - 1] = (inv_limb)((bn_limb)cd & STEP_MASK);
    e[i - 1] = (inv_limb)((bn_limb)ce & STEP_MASK);
    cd >>= STEP_BITS;
    ce >>= STEP_BITS;
  }
  d[n - 1] = (inv_limb)cd;
  e[n - 1] = (inv_limb)ce;
  inv_normalize(d, mod, n);
  inv_normalize(e, mod, n);
}

static void to_steps(inv_limb * out, int n, const bn_limb * a, int len) {
  int i;

  for (i = 0; i < n; i++) {
    int bit = i * STEP_BITS;
    int idx = bit / BN_LIMB_BITS;
    int shift = bit % BN_LIMB_BITS;
    bn_limb w = 0;

    if (idx < len) {
      w = a[idx] >> shift;
      if (shift > BN_LIMB_BITS - STEP_BITS && idx + 1 < len) {
        w |= (bn_limb)(a[idx + 1] << (BN_LIMB_BITS - shift));
      }
    }
    out[i] = (inv_limb)(w & STEP_MASK);
  }
}

static void from_steps(bn_limb * out, int len, const inv_limb * a, int n) {
  int i;

  /* out is a bn's limbs, all of them: a length from len is one GCC cannot
   * bound. */
  memset(out, 0, sizeof out[0] * BN_LIMBS);
  for (i = 0; i < n; i++) {
    int bit = i * STEP_BITS;
    int idx = bit / BN_LIMB_BITS;
    int shift = bit % BN_LIMB_BITS;

    if (idx < len) {
      out[idx] |= (bn_limb)((bn_limb)a[i] << shift);
      if (shift > BN_LIMB_BITS - STEP_BITS && idx + 1 < len) {
        out[idx + 1] |= (bn_limb)a[i] >> (BN_LIMB_BITS - shift);
      }
    }
  }
}

void bn_modinv_ct(bn * out, const bn * a, const bn_mont * ctx) {
  inv_limb mod[INV_LIMBS];
  inv_limb f[INV_LIMBS];
  inv_limb g[INV_LIMBS];
  inv_limb d[INV_LIMBS];
  inv_limb e[INV_LIMBS];
  inv_limb flipped[INV_LIMBS];
  inv_matrix m;
  bn_limb delta = 1;
  bn_limb minus;
  int len = ctx->mod.n;
  int bits = len * BN_LIMB_BITS;
  int n = (bits + 2 + STEP_BITS - 1) / STEP_BITS;
  /* Theorem 11.2 of the paper: enough steps for any two numbers this wide. */
  int batches = ((49 * bits + 80) / 17 + STEP_BITS - 1) / STEP_BITS;
  int i;

  /* Zeroed so that GCC at -O3 can see the whole of it is set. */
  memset(mod, 0, sizeof mod);
  to_steps(mod, n, ctx->mod.v, len);
  memcpy(f, mod, sizeof f[0] * (size_t)n);
  to_steps(g, n, a->v, len);
  /* f = d * a and g = e * a modulo m, throughout. */
  memset(d, 0, sizeof d);
  memset(e, 0, sizeof e);
  e[0] = 1;
  for (i = 0; i < batches; i++) {
    delta = division_steps(delta, (bn_limb)f[0], (bn_limb)g[0], &m);
    apply_fg(f, g, n, &m);
    apply_de(d, e, mod, n, ctx->n0i, &m);
  }
  /* g is 0 and f is 1 or -1, so d is the inverse or its negation. */
  minus = negative(f[n - 1]);
  inv_add(flipped, mod, d, n, 0, ~(bn_limb)0);
  for (i = 0; i < n; i++) {
    d[i] = (inv_limb)(((bn_limb)flipped[i] & minus) | ((bn_limb)d[i] & ~minus));
  }
  from_steps(out->v, len, d, n);
  set_width(out, len);
  gsec_wipe(f, sizeof f);
  gsec_wipe(g, sizeof g);
  gsec_wipe(d, sizeof d);
  gsec_wipe(e, sizeof e);
  gsec_wipe(flipped, sizeof flipped);
  gsec_wipe(&m, sizeof m);
}
