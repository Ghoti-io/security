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
 * Montgomery multiplication modulo an odd modulus, with one subtraction
 * selected by a mask to finish each product. bn_modexp walks a public
 * exponent from the high bit and skips the leading zeros. bn_modexp_ct walks
 * the modulus width four bits at a time: four squarings and one
 * multiplication for every window, whatever the bits are, and the multiplier
 * is picked by reading the whole table through masks.
 */

#include "bn.h"

#include <ghoti.io/security/secret.h>

#include "../core/mask.h"

#include <string.h>

#define WINDOW_BITS 4
#define WINDOW_SIZE (1 << WINDOW_BITS)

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

static void cswap(bn_limb * a, bn_limb * b, int n, uint32_t bit) {
  bn_limb mask = mask_of(bit);
  int i;

  for (i = 0; i < n; i++) {
    bn_limb t = mask & (a[i] ^ b[i]);

    a[i] ^= t;
    b[i] ^= t;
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

/* a -= b when bit is 1, and the borrow of that. */
static uint32_t csub_n(bn_limb * a, const bn_limb * b, int n, uint32_t bit) {
  bn_limb mask = mask_of(bit);
  bn_limb borrow = 0;
  int i;

  for (i = 0; i < n; i++) {
    bn_wide t = (bn_wide)a[i] - (b[i] & mask) - borrow;

    a[i] = (bn_limb)t;
    borrow = (bn_limb)(t >> BN_LIMB_BITS) & 1u;
  }
  return (uint32_t)borrow;
}

/* a += b when bit is 1, and the carry of that. */
static uint32_t cadd_n(bn_limb * a, const bn_limb * b, int n, uint32_t bit) {
  bn_limb mask = mask_of(bit);
  bn_limb carry = 0;
  int i;

  for (i = 0; i < n; i++) {
    bn_wide t = (bn_wide)a[i] + (b[i] & mask) + carry;

    a[i] = (bn_limb)t;
    carry = (bn_limb)(t >> BN_LIMB_BITS);
  }
  return (uint32_t)carry;
}

static void shr1(bn_limb * a, int n, uint32_t top) {
  bn_limb carry = (bn_limb)(top & 1u);
  int i;

  for (i = n - 1; i >= 0; i--) {
    bn_limb next = a[i] & 1u;

    a[i] = (a[i] >> 1) | (carry << (BN_LIMB_BITS - 1));
    carry = next;
  }
}

/* r = a * b / R mod m. r may be a or b. Both are below m, so the product is
 * below 2m before the last step. */
static void mont_mul(bn * r, const bn * a, const bn * b, const bn_mont * ctx) {
  bn_limb t[BN_LIMBS + 2];
  bn_limb d[BN_LIMBS];
  const bn_limb * mod = ctx->mod.v;
  int len = ctx->mod.n;
  uint32_t borrow;
  int i;
  int j;

  memset(t, 0, sizeof t[0] * (size_t)(len + 2));
  for (i = 0; i < len; i++) {
    bn_limb ai = a->v[i];
    bn_limb c = 0;
    bn_limb m;
    bn_wide z;

    for (j = 0; j < len; j++) {
      z = (bn_wide)ai * b->v[j] + t[j] + c;
      t[j] = (bn_limb)z;
      c = (bn_limb)(z >> BN_LIMB_BITS);
    }
    z = (bn_wide)t[len] + c;
    t[len] = (bn_limb)z;
    t[len + 1] = (bn_limb)(z >> BN_LIMB_BITS);
    /* Add the multiple of m that clears the low limb, and drop that limb. */
    m = (bn_limb)(t[0] * ctx->n0i);
    z = (bn_wide)m * mod[0] + t[0];
    c = (bn_limb)(z >> BN_LIMB_BITS);
    for (j = 1; j < len; j++) {
      z = (bn_wide)m * mod[j] + t[j] + c;
      t[j - 1] = (bn_limb)z;
      c = (bn_limb)(z >> BN_LIMB_BITS);
    }
    z = (bn_wide)t[len] + c;
    t[len - 1] = (bn_limb)z;
    t[len] = (bn_limb)(t[len + 1] + (bn_limb)(z >> BN_LIMB_BITS));
  }
  /* Take the difference when it did not borrow past the top limb. */
  borrow = sub_n(d, t, mod, len);
  cmov(t, d, len, bn_fold(t[len]) | (borrow ^ 1u));
  memset(r->v, 0, sizeof r->v);
  memcpy(r->v, t, sizeof t[0] * (size_t)len);
  r->n = len;
  gsec_wipe(d, sizeof d[0] * (size_t)len);
  gsec_wipe(t, sizeof t[0] * (size_t)(len + 2));
}

/* Double a value below the modulus. Public. */
static void mod_double(bn * a, const bn * mod) {
  bn_limb carry = 0;
  int i;

  for (i = 0; i < a->n; i++) {
    bn_limb next = a->v[i] >> (BN_LIMB_BITS - 1);

    a->v[i] = (bn_limb)(a->v[i] << 1) | carry;
    carry = next;
  }
  if (carry != 0 || bn_cmp(a, mod) >= 0) {
    (void)sub_n(a->v, a->v, mod->v, a->n);
  }
}

int bn_mont_init(bn_mont * ctx, const bn * mod) {
  bn_limb x = 1;
  bn_limb top;
  int width;
  int bits;
  int i;

  memset(ctx, 0, sizeof *ctx);
  if ((mod->v[0] & 1u) == 0) {
    return 0;
  }
  ctx->mod = *mod;
  /* Newton's iteration doubles the correct bits, from one to 64. */
  for (i = 0; i < 6; i++) {
    x = (bn_limb)(x * (2u - mod->v[0] * x));
  }
  ctx->n0i = (bn_limb)(0u - x);

  /* 2^bits - m is below m, where bits is m's length; doublings reach R. */
  width = mod->n * BN_LIMB_BITS;
  top = mod->v[mod->n - 1];
  bits = width;
  while (bits > 0 && (top >> (BN_LIMB_BITS - 1)) == 0) {
    top = (bn_limb)(top << 1);
    bits--;
    if (bits == width - BN_LIMB_BITS) {
      return 0;
    }
  }
  ctx->one.n = mod->n;
  if (bits < width) {
    ctx->one.v[bits / BN_LIMB_BITS] = (bn_limb)1 << (bits % BN_LIMB_BITS);
  }
  (void)sub_n(ctx->one.v, ctx->one.v, mod->v, mod->n);
  for (i = bits; i < width; i++) {
    mod_double(&ctx->one, mod);
  }

  /* R^2 is 2^width in Montgomery form: raise 2 to that, in that form. */
  ctx->rr = ctx->one;
  for (i = 15; i >= 0; i--) {
    mont_mul(&ctx->rr, &ctx->rr, &ctx->rr, ctx);
    if (((width >> i) & 1) != 0) {
      mod_double(&ctx->rr, mod);
    }
  }
  return 1;
}

static void from_mont(bn * out, const bn * a, const bn_mont * ctx) {
  bn one;

  memset(&one, 0, sizeof one);
  one.n = ctx->mod.n;
  one.v[0] = 1;
  mont_mul(out, a, &one, ctx);
}

void bn_modexp(bn * out, const bn * base, const unsigned char * exp,
    size_t exp_len, const bn_mont * ctx) {
  bn base_m;
  bn acc;
  size_t i;
  int bit;
  int started = 0;

  mont_mul(&base_m, base, &ctx->rr, ctx);
  acc = ctx->one;
  for (i = 0; i < exp_len; i++) {
    for (bit = 7; bit >= 0; bit--) {
      int on = (exp[i] >> bit) & 1;

      if (started) {
        mont_mul(&acc, &acc, &acc, ctx);
        if (on) {
          mont_mul(&acc, &acc, &base_m, ctx);
        }
      } else if (on) {
        started = 1;
        acc = base_m;
      }
    }
  }
  from_mont(out, &acc, ctx);
  gsec_wipe(&base_m, sizeof base_m);
  gsec_wipe(&acc, sizeof acc);
}

/* 1 when a and b, both below 16, are the same. */
static uint32_t same_index(uint32_t a, uint32_t b) {
  return ((a ^ b) - 1u) >> 31;
}

void bn_modexp_ct(bn * out, const bn * base, const bn * exp,
    const bn_mont * ctx) {
  bn table[WINDOW_SIZE];
  bn pick;
  bn acc;
  int total = ctx->mod.n * BN_LIMB_BITS;
  int bit;
  int i;

  table[0] = ctx->one;
  mont_mul(&table[1], base, &ctx->rr, ctx);
  for (i = 2; i < WINDOW_SIZE; i++) {
    mont_mul(&table[i], &table[i - 1], &table[1], ctx);
  }
  acc = ctx->one;
  pick = ctx->one;
  for (bit = total - WINDOW_BITS; bit >= 0; bit -= WINDOW_BITS) {
    int idx = bit / BN_LIMB_BITS;
    bn_limb limb = idx < exp->n ? exp->v[idx] : 0;
    uint32_t window = (uint32_t)(limb >> (bit % BN_LIMB_BITS)) &
        (uint32_t)(WINDOW_SIZE - 1);

    for (i = 0; i < WINDOW_BITS; i++) {
      mont_mul(&acc, &acc, &acc, ctx);
    }
    for (i = 0; i < WINDOW_SIZE; i++) {
      cmov(pick.v, table[i].v, ctx->mod.n, same_index(window, (uint32_t)i));
    }
    mont_mul(&acc, &acc, &pick, ctx);
  }
  from_mont(out, &acc, ctx);
  gsec_wipe(table, sizeof table);
  gsec_wipe(&pick, sizeof pick);
  gsec_wipe(&acc, sizeof acc);
}

void bn_modmul(bn * out, const bn * a, const bn * b, const bn_mont * ctx) {
  bn a_m;

  mont_mul(&a_m, a, &ctx->rr, ctx);
  mont_mul(out, &a_m, b, ctx);
  gsec_wipe(&a_m, sizeof a_m);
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
 * Binary extended gcd. x1 * a = u and x2 * a = v, modulo m, and v is odd.
 * Each step makes u even - when it is odd, by putting the larger of the two in
 * u and subtracting - and halves it, so the two lengths together lose at least
 * a bit until u is 0. Both start no longer than m, so twice m's length is
 * enough. v is then the gcd, which is 1, and x2 is the inverse. The steps after
 * u reaches 0 halve 0 and leave v and x2 alone.
 */
void bn_modinv_ct(bn * out, const bn * a, const bn_mont * ctx) {
  bn_limb u[BN_LIMBS];
  bn_limb v[BN_LIMBS];
  bn_limb x1[BN_LIMBS];
  bn_limb x2[BN_LIMBS];
  bn_limb d[BN_LIMBS];
  const bn_limb * mod = ctx->mod.v;
  int n = ctx->mod.n;
  int steps = n * BN_LIMB_BITS * 2;
  int s;

  memset(x1, 0, sizeof x1);
  memset(x2, 0, sizeof x2);
  memcpy(u, a->v, sizeof u);
  memcpy(v, mod, sizeof v);
  x1[0] = 1;
  for (s = 0; s < steps; s++) {
    uint32_t odd = (uint32_t)(u[0] & 1u);
    uint32_t swap = odd & sub_n(d, u, v, n);
    uint32_t borrow;
    uint32_t carry;

    cswap(u, v, n, swap);
    cswap(x1, x2, n, swap);
    (void)csub_n(u, v, n, odd);
    borrow = csub_n(x1, x2, n, odd);
    (void)cadd_n(x1, mod, n, borrow);
    shr1(u, n, 0);
    /* Half of x1, or of x1 + m, which is even because m is odd. */
    carry = cadd_n(x1, mod, n, (uint32_t)(x1[0] & 1u));
    shr1(x1, n, carry);
  }
  memset(out->v, 0, sizeof out->v);
  memcpy(out->v, x2, sizeof x2[0] * (size_t)n);
  out->n = n;
  gsec_wipe(u, sizeof u);
  gsec_wipe(v, sizeof v);
  gsec_wipe(x1, sizeof x1);
  gsec_wipe(x2, sizeof x2);
  gsec_wipe(d, sizeof d);
}
