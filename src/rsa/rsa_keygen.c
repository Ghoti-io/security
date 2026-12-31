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
 * RSA key generation: FIPS 186-5 appendix A.1.3, random probable primes, and
 * the steps of NIST SP 800-56B Rev. 2 section 6.3 around it.
 *
 * What is secret and what is public. A candidate that is refused is thrown
 * away, and nothing kept depends on it, so which test refused it is public:
 * each such answer goes through rsa_publish, and the time of the search and
 * the branches on those answers show only that. For the two primes that are
 * kept every one of those answers is the same, so they show nothing about
 * them, with one exception: draw_base says whether a drawn base is in
 * 2 .. w - 2, and draws again if it is not (FIPS 186-5 B.3.1 rejects it). A
 * draw for a prime w is refused with probability 1 - (w - 3) / 2^(bits of w),
 * from nearly 0 to about 0.29, so the number of redraws over its rounds says a
 * little about how large w is: an observer of one generation has the 4 or 5
 * bases of each prime to estimate a bound on its top bits from. Up to each
 * answer, and in everything computed from p and q after, there is no branch
 * and no address that depends on a value. n is public. make check-ct holds
 * the latter; it takes the published answers as public.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/allocator.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>

#include "../core/mask.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "bn.h"
#include "rsa_key.h"
#include "rsa_pad.h"

#include <string.h>

/* The longest prime: half of the longest modulus. */
#define PRIME_BYTES_MAX (GSEC_RSA_MODULUS_MAX / 2u)

/* Trial division is by the odd primes below this (FIPS 186-5 appendix B.3
 * allows a limit from 10^3 to 10^5). It saves most rounds of Miller-Rabin and
 * changes no answer. */
#define TRIAL_LIMIT 8192u
/* This many are divided into a candidate side by side. */
#define TRIAL_LANES 4u

/* Draws in a row that fall outside the range a prime or a base must be in
 * before the source is taken to be broken. A working one is outside with a
 * probability below 3/4, so this many in a row has one below 2^-200. */
#define RANGE_TRIES 512u
/*
 * Runs of the whole procedure, from the first candidate for p, before the call
 * is given up. A run fails when a prime's candidates reach the standard's
 * limit, or when d is too small, which a random pair of primes gives with a
 * probability near 2^-(bits/2). The limit is reached by about one run in 180
 * for the exponent that leaves the fewest primes usable, the product of the
 * odd primes through 53, so that this many in a row fail only with a
 * probability below 2^-200.
 */
#define SEARCH_TRIES 32

/* The modulus lengths, and the rounds of Miller-Rabin each takes: FIPS 186-5
 * table B.1, for error probabilities of 2^-112, 2^-128 and 2^-144. The last
 * is below the 152 bits of strength that NIST SP 800-56B Rev. 2 table 2 gives
 * a 4096-bit modulus. */
static int rounds_for(size_t bits) {
  switch (bits) {
  case 2048:
    return 5;
  case 3072:
  case 4096:
    return 4;
  default:
    return 0;
  }
}

/* The source of every public call. */
static GSEC_Result kernel_draw(void * ctx, rsa_draw_kind kind, void * out,
    size_t n) {
  (void)ctx;
  (void)kind;
  return gsec_random_bytes(out, n, NULL);
}

typedef struct {
  rsa_draw_fn draw;
  void * ctx;
  bn e;                   /* the public exponent, at its own width */
  unsigned char sieve[TRIAL_LIMIT / 16u]; /* bit i: 2 i + 1 is composite */
  size_t bytes;           /* the length of a prime */
  int rounds;
} search;

static void make_sieve(unsigned char * sieve) {
  uint32_t i;
  uint32_t j;

  memset(sieve, 0, TRIAL_LIMIT / 16u);
  for (i = 3; i * i < TRIAL_LIMIT; i += 2) {
    if ((sieve[i / 16u] >> ((i / 2u) % 8u)) & 1u) {
      continue;
    }
    for (j = i * i; j < TRIAL_LIMIT; j += 2u * i) {
      sieve[j / 16u] |= (unsigned char)(1u << ((j / 2u) % 8u));
    }
  }
}

/*
 * 1 when one of the TRIAL_LANES primes divides w. Each remainder is kept
 * while w is taken sixteen bits at a time from the top; the quotient comes
 * from a multiplication by 2^32 / s, so that no division instruction, whose
 * time depends on what it divides, sees w.
 */
static uint32_t divides(const bn * w, const uint32_t s[TRIAL_LANES]) {
  uint32_t inverse[TRIAL_LANES];
  uint32_t r[TRIAL_LANES] = {0};
  uint32_t found = 0;
  unsigned lane;
  int at;

  for (lane = 0; lane < TRIAL_LANES; lane++) {
    inverse[lane] = 0xffffffffu / s[lane];
  }
  for (at = w->n * (BN_LIMB_BITS / 16) - 1; at >= 0; at--) {
    uint32_t half = (uint32_t)(w->v[at / (BN_LIMB_BITS / 16)] >>
        (16 * (at % (BN_LIMB_BITS / 16)))) & 0xffffu;

    for (lane = 0; lane < TRIAL_LANES; lane++) {
      /* r is below s, which is below 2^16: x fits, and the estimate of x / s
       * is the quotient or one less. */
      uint32_t x = (r[lane] << 16) | half;
      uint32_t q = (uint32_t)(((uint64_t)x * inverse[lane]) >> 32);
      uint32_t rest = x - q * s[lane];

      rest -= s[lane] & gsec_mask32((s[lane] - 1u - rest) >> 31);
      r[lane] = rest;
    }
  }
  for (lane = 0; lane < TRIAL_LANES; lane++) {
    found |= (r[lane] - 1u) >> 31;
  }
  return found;
}

static int has_small_factor(const search * s, const bn * w) {
  uint32_t lanes[TRIAL_LANES];
  unsigned filled = 0;
  uint32_t i;

  for (i = 3; i < TRIAL_LIMIT; i += 2) {
    if ((s->sieve[i / 16u] >> ((i / 2u) % 8u)) & 1u) {
      continue;
    }
    lanes[filled++] = i;
    if (filled == TRIAL_LANES) {
      if (rsa_publish(divides(w, lanes))) {
        return 1;
      }
      filled = 0;
    }
  }
  if (filled != 0) {
    /* The lanes left over repeat a prime, which changes no answer. */
    while (filled < TRIAL_LANES) {
      lanes[filled] = lanes[0];
      filled++;
    }
    return rsa_publish(divides(w, lanes));
  }
  return 0;
}

/* Draw s->bytes into a number of that length. */
static GSEC_Result draw_number(const search * s, rsa_draw_kind kind,
    bn * out) {
  unsigned char bytes[PRIME_BYTES_MAX];
  GSEC_Result result = s->draw(s->ctx, kind, bytes, s->bytes);

  if (result == GSEC_OK) {
    gsec_poison(bytes, s->bytes);
    /* A prime's length is well within a bn. */
    (void)bn_from_be(out, bytes, s->bytes);
  }
  gsec_wipe(bytes, sizeof bytes);
  return result;
}

/* 1 when w is at least the square root of 2 times 2^(bits of w - 1), bits
 * being its full width: that is when w squared has the top bit of twice that
 * width set, since the square of an integer is never an odd power of two. */
static uint32_t large_enough(const bn * w) {
  bn_limb square[BN_LIMBS];
  bn zero;
  uint32_t top;

  memset(&zero, 0, sizeof zero);
  zero.n = w->n;
  bn_mul_add(square, 2 * w->n, w, w, &zero);
  top = (uint32_t)(square[2 * w->n - 1] >> (BN_LIMB_BITS - 1));
  gsec_wipe(square, sizeof square);
  return top;
}

/* 1 when w - 1 and e share no factor. */
static uint32_t coprime_to_e(const bn * w, const bn * e) {
  bn order = *w;
  bn rest;
  bn common;
  uint32_t good;

  order.v[0] ^= 1u;
  bn_rem_ct(&rest, order.v, order.n, e);
  bn_gcd_ct(&common, e, &rest);
  common.v[0] ^= 1u;
  good = bn_nonzero(&common) ^ 1u;
  gsec_wipe(&order, sizeof order);
  gsec_wipe(&rest, sizeof rest);
  gsec_wipe(&common, sizeof common);
  return good;
}

/* A base 1 < b < w - 1, each as likely as the others (FIPS 186-5 B.3.1 steps
 * 4.1 and 4.2). */
static GSEC_Result draw_base(const search * s, const bn * w, bn * base) {
  bn last = *w;
  GSEC_Result result = GSEC_ERR_INTERNAL;
  unsigned tries;

  last.v[0] ^= 1u;
  for (tries = 0; tries < RANGE_TRIES; tries++) {
    bn_limb high = 0;
    int i;

    result = draw_number(s, RSA_DRAW_BASE, base);
    if (result != GSEC_OK) {
      break;
    }
    for (i = 1; i < base->n; i++) {
      high |= base->v[i];
    }
    high |= base->v[0] >> 1;
    if (rsa_publish(bn_fold(high) & bn_below(base, &last))) {
      break;
    }
    result = GSEC_ERR_INTERNAL;
  }
  gsec_wipe(&last, sizeof last);
  return result;
}

/* Sets *prime when every round passes w, which is odd and of full length. */
static GSEC_Result miller_rabin(const search * s, const bn * w, int * prime) {
  bn_mont ctx;
  bn order = *w;
  bn base;
  unsigned twos;
  GSEC_Result result = GSEC_OK;
  int round;

  *prime = 0;
  order.v[0] ^= 1u;
  twos = bn_twos(&order);
  /* The top byte of w is at least 0xb5, and w is odd, so this holds. */
  if (!bn_mont_init(&ctx, w, s->bytes)) {
    result = GSEC_ERR_INTERNAL;
  }
  for (round = 0; result == GSEC_OK && round < s->rounds; round++) {
    result = draw_base(s, w, &base);
    if (result == GSEC_OK &&
        !rsa_publish(bn_mr_round(&base, &ctx, twos))) {
      break;
    }
  }
  if (result == GSEC_OK && round == s->rounds) {
    *prime = 1;
  }
  gsec_wipe(&ctx, sizeof ctx);
  gsec_wipe(&order, sizeof order);
  gsec_wipe(&base, sizeof base);
  return result;
}

/*
 * A prime, FIPS 186-5 A.1.3 step 4, and with other, the first prime, step 5.
 * limit is the number of candidates in range that may be refused: 5 nlen for p
 * and 10 nlen for q. GSEC_ERR_MISMATCH is that many refused, for which the
 * procedure is run again; GSEC_ERR_INTERNAL is a broken source.
 */
GSEC_OUT_OF_LINE static GSEC_Result find_prime(const search * s, bn * w,
    const bn * other, size_t limit) {
  size_t refused = 0;
  unsigned out_of_range = 0;
  unsigned apart = (unsigned)(s->bytes * 8u - 100u);

  while (refused < limit) {
    GSEC_Result result = draw_number(s, RSA_DRAW_PRIME, w);
    uint32_t in_range;
    int prime = 0;

    if (result != GSEC_OK) {
      return result;
    }
    w->v[0] |= 1u;
    in_range = large_enough(w);
    if (other != NULL) {
      in_range &= bn_apart(w, other, apart);
    }
    if (!rsa_publish(in_range)) {
      if (++out_of_range == RANGE_TRIES) {
        return GSEC_ERR_INTERNAL;
      }
      continue;
    }
    out_of_range = 0;
    if (!has_small_factor(s, w) && rsa_publish(coprime_to_e(w, &s->e))) {
      result = miller_rabin(s, w, &prime);
      if (result != GSEC_OK) {
        return result;
      }
      if (prime) {
        return GSEC_OK;
      }
    }
    refused++;
  }
  return GSEC_ERR_MISMATCH;
}

/* The limbs of 1 + k lambda: lambda's, and eight bytes for k. */
#define PRODUCT_LIMBS (BN_LIMBS + 8 / (BN_LIMB_BITS / 8))

/*
 * d = 1 / e modulo lambda, which is even, so the inversion is turned round: k
 * is -1 / lambda modulo e, which is odd and short, and d is (1 + k lambda) / e,
 * a division with nothing left over, below lambda since k is below e. e has at
 * most eight bytes. 0 when something is left over, which means lambda and e
 * share a factor.
 */
static int invert_e(bn * d, const bn * lambda, const bn * e, size_t e_len) {
  bn_limb product[PRODUCT_LIMBS];
  bn_limb quotient[PRODUCT_LIMBS];
  bn_mont modulus;
  bn low;
  bn inverse;
  bn k;
  bn one;
  bn rest;
  uint64_t value = 0;
  uint64_t taken = 0;
  int len = lambda->n;
  int total = len + e->n;
  int exact = 0;
  int i;

  if (bn_mont_init(&modulus, e, e_len)) {
    bn_rem_ct(&low, lambda->v, len, e);
    bn_modinv_ct(&inverse, &low, &modulus);
    for (i = 0; i < e->n; i++) {
      value |= (uint64_t)e->v[i] << (i * BN_LIMB_BITS);
      taken |= (uint64_t)inverse.v[i] << (i * BN_LIMB_BITS);
    }
    value -= taken;
    memset(&k, 0, sizeof k);
    k.n = len;
    for (i = 0; i < e->n; i++) {
      k.v[i] = (bn_limb)(value >> (i * BN_LIMB_BITS));
    }
    memset(&one, 0, sizeof one);
    one.n = len;
    one.v[0] = 1;
    bn_mul_add(product, total, &k, lambda, &one);
    bn_divrem_ct(quotient, &rest, product, total, e);
    memset(d, 0, sizeof *d);
    memcpy(d->v, quotient, sizeof quotient[0] * (size_t)len);
    d->n = len;
    exact = rsa_publish(bn_nonzero(&rest) ^ 1u);
  }
  gsec_wipe(product, sizeof product);
  gsec_wipe(quotient, sizeof quotient);
  gsec_wipe(&modulus, sizeof modulus);
  gsec_wipe(&low, sizeof low);
  gsec_wipe(&inverse, sizeof inverse);
  gsec_wipe(&k, sizeof k);
  gsec_wipe(&rest, sizeof rest);
  gsec_wipe(&value, sizeof value);
  gsec_wipe(&taken, sizeof taken);
  return exact;
}

/*
 * Fill the key from p and q, FIPS 186-5 A.1.1 criterion 3: d is the inverse of
 * e modulo lcm(p - 1, q - 1). GSEC_ERR_MISMATCH is a d of at most
 * 2^(bits/2), for which new primes are wanted.
 */
GSEC_OUT_OF_LINE static GSEC_Result derive(GSEC_RsaPrivateKey * key,
    const bn * p, const bn * q, const bn * e, const unsigned char * e_bytes,
    size_t e_len, size_t k) {
  bn_limb limbs[BN_LIMBS];
  bn_limb quotient[BN_LIMBS];
  bn zero;
  bn n;
  bn p1 = *p;
  bn q1 = *q;
  bn common;
  bn reduced;
  bn lambda;
  bn rest;
  GSEC_Result result = GSEC_OK;
  int half = p->n;
  bn_limb high = 0;
  int i;

  memset(&zero, 0, sizeof zero);
  zero.n = half;
  memset(&n, 0, sizeof n);
  bn_mul_add(n.v, 2 * half, p, q, &zero);
  n.n = 2 * half;
  /* The modulus is the public key. */
  gsec_unpoison(&n, sizeof n);

  p1.v[0] ^= 1u;
  q1.v[0] ^= 1u;
  bn_gcd_ct(&common, &p1, &q1);
  bn_divrem_ct(quotient, &rest, p1.v, half, &common);
  memset(&reduced, 0, sizeof reduced);
  reduced.n = half;
  memcpy(reduced.v, quotient, sizeof quotient[0] * (size_t)half);
  bn_mul_add(limbs, 2 * half, &reduced, &q1, &zero);
  memset(&lambda, 0, sizeof lambda);
  memcpy(lambda.v, limbs, sizeof limbs[0] * (size_t)(2 * half));
  lambda.n = 2 * half;

  if (!invert_e(&key->d, &lambda, e, e_len)) {
    result = GSEC_ERR_INTERNAL;
  }
  if (result == GSEC_OK) {
    /* d is odd, lambda being even, so it is above 2^(bits/2) when any limb
     * of the upper half is not zero. */
    for (i = half; i < 2 * half; i++) {
      high |= key->d.v[i];
    }
    if (!rsa_publish(bn_fold(high))) {
      result = GSEC_ERR_MISMATCH;
    }
  }
  if (result == GSEC_OK) {
    result = rsa_public_init(&key->pub, &n, e_bytes, e_len, k);
  }
  if (result == GSEC_OK &&
      (!bn_mont_init(&key->crt.p, p, k / 2u) ||
          !bn_mont_init(&key->crt.q, q, k / 2u))) {
    result = GSEC_ERR_INTERNAL;
  }
  if (result == GSEC_OK) {
    bn q_mod_p;

    bn_rem_ct(&key->crt.dp, key->d.v, key->d.n, &p1);
    bn_rem_ct(&key->crt.dq, key->d.v, key->d.n, &q1);
    bn_reduce(&q_mod_p, q->v, q->n, &key->crt.p);
    bn_modinv_ct(&key->crt.qinv, &q_mod_p, &key->crt.p);
    gsec_wipe(&q_mod_p, sizeof q_mod_p);
    key->p_len = k / 2u;
    key->q_len = k / 2u;
  }
  gsec_wipe(limbs, sizeof limbs);
  gsec_wipe(quotient, sizeof quotient);
  gsec_wipe(&p1, sizeof p1);
  gsec_wipe(&q1, sizeof q1);
  gsec_wipe(&common, sizeof common);
  gsec_wipe(&reduced, sizeof reduced);
  gsec_wipe(&lambda, sizeof lambda);
  gsec_wipe(&rest, sizeof rest);
  return result;
}

/* The exponent without its leading zeros, or 65537. */
static GSEC_Result load_exponent(const void * e, size_t e_len,
    const unsigned char ** out, size_t * out_len) {
  static const unsigned char usual[3] = {0x01, 0x00, 0x01};
  const unsigned char * p = (const unsigned char *)e;

  if (e == NULL && e_len == 0) {
    *out = usual;
    *out_len = sizeof usual;
    return GSEC_OK;
  }
  if (e == NULL || e_len == 0) {
    return GSEC_ERR_INVALID;
  }
  if (e_len > GSEC_RSA_EXPONENT_MAX + 8u) {
    return GSEC_ERR_LIMIT;
  }
  while (e_len > 0 && p[0] == 0) {
    p++;
    e_len--;
  }
  if (e_len > GSEC_RSA_EXPONENT_MAX) {
    return GSEC_ERR_LIMIT;
  }
  /* Odd and above 2^16: three bytes whose first two are not below 1, 0. */
  if (e_len < 3 || (p[e_len - 1] & 1u) == 0) {
    return GSEC_ERR_INVALID;
  }
  *out = p;
  *out_len = e_len;
  return GSEC_OK;
}

static GSEC_Result generate(GSEC_RsaPrivateKey * key, search * s,
    size_t bits, const unsigned char * e_bytes, size_t e_len) {
  bn p;
  bn q;
  GSEC_Result result = GSEC_ERR_INTERNAL;
  int attempt;

  (void)bn_from_be(&s->e, e_bytes, e_len);
  make_sieve(s->sieve);
  for (attempt = 0; attempt < SEARCH_TRIES; attempt++) {
    result = find_prime(s, &p, NULL, 5u * bits);
    if (result == GSEC_OK) {
      result = find_prime(s, &q, &p, 10u * bits);
    }
    if (result == GSEC_OK) {
      result = derive(key, &p, &q, &s->e, e_bytes, e_len, bits / 8u);
    }
    if (result != GSEC_ERR_MISMATCH) {
      break;
    }
  }
  if (result == GSEC_ERR_MISMATCH) {
    result = GSEC_ERR_INTERNAL;
  }
  /* SP 800-56B Rev. 2 section 6.3.1.3 steps 6 and 7: the congruences of the
   * private numbers and the pairwise consistency test, as an imported key
   * gets them. */
  if (result == GSEC_OK && !rsa_private_key_check(key)) {
    result = GSEC_ERR_INTERNAL;
  }
  gsec_wipe(&p, sizeof p);
  gsec_wipe(&q, sizeof q);
  return result;
}

RSA_BODY static GSEC_Result make_key(const GSEC_Allocator * alloc,
    rsa_draw_fn draw, void * ctx, size_t bits, const void * e, size_t e_len,
    GSEC_RsaPrivateKey ** key) {
  const unsigned char * exponent = NULL;
  size_t exponent_len = 0;
  GSEC_RsaPrivateKey * made;
  search s;
  GSEC_Result result;

  if (key == NULL) {
    return GSEC_ERR_INVALID;
  }
  *key = NULL;
  memset(&s, 0, sizeof s);
  s.draw = draw;
  s.ctx = ctx;
  s.bytes = bits / 16u;
  s.rounds = rounds_for(bits);
  if (s.rounds == 0) {
    return GSEC_ERR_UNSUPPORTED;
  }
  result = load_exponent(e, e_len, &exponent, &exponent_len);
  if (result != GSEC_OK) {
    return result;
  }
  made = (GSEC_RsaPrivateKey *)alloc->calloc_fn(alloc->ctx, 1, sizeof *made);
  if (made == NULL) {
    return GSEC_ERR_OOM;
  }
  result = generate(made, &s, bits, exponent, exponent_len);
  if (result != GSEC_OK) {
    gsec_wipe(made, sizeof *made);
    alloc->free_fn(alloc->ctx, made);
    return result;
  }
  made->alloc = alloc;
  *key = made;
  return GSEC_OK;
}

GSEC_Result rsa_keygen_internal(const GSEC_Allocator * alloc, rsa_draw_fn draw,
    void * ctx, size_t bits, const void * e, size_t e_len,
    GSEC_RsaPrivateKey ** key) {
  GSEC_Result result = make_key(alloc, draw, ctx, bits, e, e_len, key);

  rsa_burn();
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_keygen_body(size_t bits,
    const void * e, size_t e_len, GSEC_RsaPrivateKey ** key) {
  return rsa_keygen_internal(gsec_allocator_default(), kernel_draw, NULL, bits,
      e, e_len, key);
}

GSEC_ON_PRIVATE_STACK(rsa_keygen_body, size_t, bits, const void *, e, size_t,
    e_len, GSEC_RsaPrivateKey **, key)

GSEC_Result gsec_rsa_keygen(size_t bits, const void * e, size_t e_len,
    GSEC_RsaPrivateKey ** key) {
  return registers_clear_then(rsa_keygen_body_private(bits, e, e_len, key));
}
