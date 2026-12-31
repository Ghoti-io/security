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
 */

/**
 * @file
 *
 * ML-DSA, FIPS 204: algorithms 6 to 8 and the external functions of section
 * 5 that call them.
 *
 * Working memory, 112 KiB for ML-DSA-87 signing, comes from the
 * default allocator, and is wiped before it is freed. Only signing stores the
 * matrix A, which it uses once per attempt; the others sample each entry
 * where it is used.
 *
 * Signing branches on whether an attempt was rejected, which is the standard's
 * own loop, and on the challenge seed c-tilde of every attempt: c is a hash of
 * the message representative and the commitment, and shows nothing about the
 * key. Each such value is declared with gsec_unpoison where it is made.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/mldsa.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>

#include "../core/burn_probe.h"
#include "../core/mask.h"
#include "../core/overlap.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../sha3/sha3.h"
#include "mldsa.h"

#include <string.h>

#define Q MLDSA_Q
#define T1_BITS 10u
#define T0_BITS MLDSA_D
#define T0_OFFSET (1u << (MLDSA_D - 1u))
#define HEADER_LEN (32u + 32u + MLDSA_TR_LEN)

/* Bytes below its own frame that a call clears before it returns: the frames
 * of the helpers it called, which hold what no local name reaches (spilled
 * temporaries, the SHAKE states' copies, and at -O0 every scalar a loop kept).
 * Locals and the working memory are wiped by name. The public calls clear
 * after everything they did has returned, so this has to reach past all of it
 * by itself; check-burn-depth fails when it does not. */
#if defined(__sparc__) && defined(__arch64__)
#define SCRUB_BYTES 5376u
#else
#define SCRUB_BYTES 5120u
#endif

const MldsaParams mldsa44_params = {
  4, 4, 2, 39, 78, 80, 17, 32, (Q - 1u) / 88u, MLDSA_MAX_ATTEMPTS,
  GSEC_MLDSA44_PK_LEN, GSEC_MLDSA44_SK_LEN, GSEC_MLDSA44_SIG_LEN,
};

const MldsaParams mldsa65_params = {
  6, 5, 4, 49, 196, 55, 19, 48, (Q - 1u) / 32u, MLDSA_MAX_ATTEMPTS,
  GSEC_MLDSA65_PK_LEN, GSEC_MLDSA65_SK_LEN, GSEC_MLDSA65_SIG_LEN,
};

const MldsaParams mldsa87_params = {
  8, 7, 2, 60, 120, 75, 19, 64, (Q - 1u) / 32u, MLDSA_MAX_ATTEMPTS,
  GSEC_MLDSA87_PK_LEN, GSEC_MLDSA87_SK_LEN, GSEC_MLDSA87_SIG_LEN,
};

/* Not inlined, so the array is below the caller's frame and not in it. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void scrub_stack(void) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_MLDSA, SCRUB_BYTES));
}

/* A copy of secret bytes made out of line, so a spill the compiler makes for
 * it is below the caller's frame, where the scrub reaches. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void copy_secret(unsigned char * to, const unsigned char * from,
    size_t n) {
  memcpy(to, from, n);
}

/* count polynomials of working memory, zeroed, or NULL. */
static MldsaPoly * take(const GSEC_Allocator * alloc, size_t count) {
  return (MldsaPoly *)alloc->calloc_fn(alloc->ctx, count, sizeof(MldsaPoly));
}

static void give(const GSEC_Allocator * alloc, MldsaPoly * work,
    size_t count) {
  gsec_wipe(work, count * sizeof(MldsaPoly));
  alloc->free_fn(alloc->ctx, work);
}

/* Bytes of one polynomial of s1 or s2, and the bits of one coefficient. */
static unsigned eta_bits(const MldsaParams * p) {
  return p->eta == 2 ? 3u : 4u;
}

static size_t eta_bytes(const MldsaParams * p) {
  return 32u * eta_bits(p);
}

static const unsigned char * sk_s1(const unsigned char * sk) {
  return sk + HEADER_LEN;
}

static const unsigned char * sk_s2(const MldsaParams * p,
    const unsigned char * sk) {
  return sk_s1(sk) + p->l * eta_bytes(p);
}

static const unsigned char * sk_t0(const MldsaParams * p,
    const unsigned char * sk) {
  return sk_s2(p, sk) + p->k * eta_bytes(p);
}

/* out = H(a || b || c), SHAKE256 (FIPS 204 section 3.7). */
static void hash_h(unsigned char * out, size_t out_len,
    const unsigned char * a, size_t an, const unsigned char * b, size_t bn,
    const unsigned char * c, size_t cn) {
  Sha3 h;

  sha3_init(&h, SHAKE256_RATE, SHAKE_DOMAIN);
  sha3_absorb(&h, a, an);
  sha3_absorb(&h, b, bn);
  sha3_absorb(&h, c, cn);
  sha3_finish(&h);
  sha3_squeeze(&h, out, out_len);
  sha3_wipe(&h);
}

/* Row i of t = A s1 + s2 (algorithm 6 line 5), with s1hat in Montgomery form,
 * left in t. a is scratch. */
static void row_of_t(const MldsaParams * p, const unsigned char * rho,
    unsigned i, const MldsaPoly * s1hat, const MldsaPoly * s2, MldsaPoly * t,
    MldsaPoly * a) {
  unsigned j;
  unsigned c;

  memset(t, 0, sizeof *t);
  for (j = 0; j < p->l; j++) {
    mldsa_rej_ntt_poly(a, rho, (unsigned char)j, (unsigned char)i);
    mldsa_pointwise_acc(t, a, &s1hat[j]);
  }
  mldsa_invntt(t);
  for (c = 0; c < MLDSA_N; c++) {
    uint32_t v = t->c[c] + s2->c[c] - Q;

    t->c[c] = v + (Q & gsec_mask32(v >> 31));
  }
}

/* Power2Round of every coefficient of t, leaving t1 in t and t0 in low. */
static void split_t(MldsaPoly * t, MldsaPoly * low) {
  unsigned c;

  for (c = 0; c < MLDSA_N; c++) {
    mldsa_power2round(t->c[c], &t->c[c], &low->c[c]);
  }
}

GSEC_Result mldsa_keygen_internal(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char xi[32],
    unsigned char * pk, unsigned char * sk) {
  size_t count = (size_t)p->l + p->k + 3u;
  MldsaPoly * work = take(alloc, count);
  MldsaPoly * s1hat;
  MldsaPoly * s2;
  MldsaPoly * t;
  MldsaPoly * t0;
  MldsaPoly * a;
  unsigned char seeds[128];
  unsigned char sizes[2];
  const unsigned char * rho = seeds;
  const unsigned char * rho_prime = seeds + 32;
  unsigned i;

  if (work == NULL) {
    return GSEC_ERR_OOM;
  }
  s1hat = work;
  s2 = s1hat + p->l;
  t = s2 + p->k;
  t0 = t + 1;
  a = t0 + 1;

  /* (rho, rho', K) = H(xi || k || l, 128). */
  sizes[0] = (unsigned char)p->k;
  sizes[1] = (unsigned char)p->l;
  hash_h(seeds, sizeof seeds, xi, 32, sizes, sizeof sizes, NULL, 0);
  /* rho goes into the public key, and the matrix sampled from it branches on
   * it. */
  gsec_unpoison(seeds, 32);

  for (i = 0; i < p->l; i++) {
    mldsa_rej_bounded_poly(&s1hat[i], rho_prime, i, p->eta);
    mldsa_pack(sk + HEADER_LEN + i * eta_bytes(p), &s1hat[i], eta_bits(p),
        p->eta);
    mldsa_ntt(&s1hat[i]);
    mldsa_to_mont(&s1hat[i]);
  }
  for (i = 0; i < p->k; i++) {
    mldsa_rej_bounded_poly(&s2[i], rho_prime, p->l + i, p->eta);
    mldsa_pack(sk + HEADER_LEN + (p->l + i) * eta_bytes(p), &s2[i],
        eta_bits(p), p->eta);
  }
  memcpy(pk, rho, 32);
  for (i = 0; i < p->k; i++) {
    row_of_t(p, rho, i, s1hat, &s2[i], t, a);
    split_t(t, t0);
    mldsa_pack(pk + 32 + i * 32u * T1_BITS, t, T1_BITS, Q);
    mldsa_pack(sk + HEADER_LEN + (p->l + p->k) * eta_bytes(p) +
        i * 32u * T0_BITS, t0, T0_BITS, T0_OFFSET);
  }
  /* The public key is public from here on. */
  gsec_unpoison(pk, p->pk_len);
  memcpy(sk, rho, 32);
  copy_secret(sk + 32, seeds + 96, 32);
  hash_h(sk + 64, MLDSA_TR_LEN, pk, p->pk_len, NULL, 0, NULL, 0);

  gsec_wipe(seeds, sizeof seeds);
  give(alloc, work, count);
  scrub_stack();
  return GSEC_OK;
}

/* Decode s1 and s2 into count = l + k polynomials, and say whether any
 * coefficient is outside [-eta, eta]: 1 when one is. */
static uint32_t decode_s(const MldsaParams * p, const unsigned char * sk,
    MldsaPoly * s) {
  uint32_t bad = 0;
  unsigned i;

  for (i = 0; i < p->l + p->k; i++) {
    mldsa_unpack(&s[i], sk_s1(sk) + i * eta_bytes(p), eta_bits(p), p->eta);
    bad |= mldsa_exceeds(&s[i], p->eta + 1u);
  }
  return bad;
}

GSEC_Result mldsa_public_internal(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char * sk,
    unsigned char * pk) {
  size_t count = (size_t)p->l + p->k + 4u;
  MldsaPoly * work = take(alloc, count);
  MldsaPoly * s1;
  MldsaPoly * s2;
  MldsaPoly * t;
  MldsaPoly * t0;
  MldsaPoly * kept;
  MldsaPoly * a;
  unsigned char tr[MLDSA_TR_LEN];
  uint32_t bad;
  uint32_t diff = 0;
  unsigned i;
  unsigned c;

  if (work == NULL) {
    return GSEC_ERR_OOM;
  }
  s1 = work;
  s2 = s1 + p->l;
  t = s2 + p->k;
  t0 = t + 1;
  kept = t0 + 1;
  a = kept + 1;

  bad = decode_s(p, sk, s1);
  for (i = 0; i < p->l; i++) {
    mldsa_ntt(&s1[i]);
    mldsa_to_mont(&s1[i]);
  }
  memcpy(pk, sk, 32);
  for (i = 0; i < p->k; i++) {
    row_of_t(p, sk, i, s1, &s2[i], t, a);
    split_t(t, t0);
    mldsa_pack(pk + 32 + i * 32u * T1_BITS, t, T1_BITS, Q);
    mldsa_unpack(kept, sk_t0(p, sk) + i * 32u * T0_BITS, T0_BITS, T0_OFFSET);
    for (c = 0; c < MLDSA_N; c++) {
      diff |= kept->c[c] ^ t0->c[c];
    }
  }
  /* Computed from secrets, and public if the key is good. */
  gsec_unpoison(pk, p->pk_len);
  hash_h(tr, sizeof tr, pk, p->pk_len, NULL, 0, NULL, 0);
  for (i = 0; i < MLDSA_TR_LEN; i++) {
    diff |= (uint32_t)(tr[i] ^ sk[64 + i]);
  }
  diff |= bad;
  /* Whether the key is consistent is this call's answer. */
  gsec_unpoison(&diff, sizeof diff);

  give(alloc, work, count);
  scrub_stack();
  if (diff != 0) {
    gsec_wipe(pk, p->pk_len);
    return GSEC_ERR_CORRUPT;
  }
  return GSEC_OK;
}

/* Bits of one coefficient of w1: 6 when it runs to 43, 4 when to 15. */
static unsigned w1_bits(const MldsaParams * p) {
  return p->gamma2 == (Q - 1u) / 88u ? 6u : 4u;
}

/* Absorb w1Encode of one polynomial (algorithm 28). */
static void absorb_w1(Sha3 * h, const MldsaParams * p, const MldsaPoly * w1) {
  unsigned char bytes[32u * 6u];
  unsigned bits = w1_bits(p);

  mldsa_pack(bytes, w1, bits, Q);
  sha3_absorb(h, bytes, 32u * bits);
  gsec_wipe(bytes, sizeof bytes);
}

/* One attempt of algorithm 7's loop. Returns 1 with the signature written, or
 * 0 for a rejected attempt. */
static int sign_attempt(const MldsaParams * p, const unsigned char * mu,
    const unsigned char * rho2, unsigned kappa, const MldsaPoly * A,
    const MldsaPoly * s1hat, const MldsaPoly * s2hat, const MldsaPoly * t0hat,
    MldsaPoly * y, MldsaPoly * z, MldsaPoly * w, MldsaPoly * h,
    MldsaPoly * chat, MldsaPoly * u, MldsaPoly * v, unsigned char * sig) {
  unsigned char ctilde[64];
  Sha3 commit;
  uint32_t bad = 0;
  uint32_t ones = 0;
  unsigned i;
  unsigned j;
  unsigned c;

  for (j = 0; j < p->l; j++) {
    mldsa_expand_mask_poly(&y[j], rho2, kappa + j, p->gamma1_bits);
    z[j] = y[j];
    mldsa_ntt(&z[j]);
    mldsa_to_mont(&z[j]);
  }
  /* w = A y, and c-tilde = H(mu || w1Encode(HighBits(w))). */
  sha3_init(&commit, SHAKE256_RATE, SHAKE_DOMAIN);
  sha3_absorb(&commit, mu, MLDSA_MU_LEN);
  for (i = 0; i < p->k; i++) {
    memset(&w[i], 0, sizeof w[i]);
    for (j = 0; j < p->l; j++) {
      mldsa_pointwise_acc(&w[i], &A[i * p->l + j], &z[j]);
    }
    mldsa_invntt(&w[i]);
    for (c = 0; c < MLDSA_N; c++) {
      mldsa_decompose(w[i].c[c], p->gamma2, &u->c[c], &v->c[c]);
    }
    absorb_w1(&commit, p, u);
  }
  sha3_finish(&commit);
  sha3_squeeze(&commit, ctilde, p->ctilde_len);
  sha3_wipe(&commit);
  gsec_unpoison(ctilde, p->ctilde_len);

  mldsa_sample_in_ball(chat, ctilde, p->ctilde_len, p->tau);
  mldsa_ntt(chat);
  mldsa_to_mont(chat);
  /* z = y + c s1. */
  for (j = 0; j < p->l; j++) {
    memset(u, 0, sizeof *u);
    mldsa_pointwise_acc(u, &s1hat[j], chat);
    mldsa_invntt(u);
    for (c = 0; c < MLDSA_N; c++) {
      uint32_t sum = y[j].c[c] + u->c[c] - Q;

      z[j].c[c] = sum + (Q & gsec_mask32(sum >> 31));
    }
    bad |= mldsa_exceeds(&z[j], p->gamma1_bits == 17u
        ? (1u << 17) - p->beta : (1u << 19) - p->beta);
  }
  /* w becomes w - c s2, and r0 = LowBits of it. */
  for (i = 0; i < p->k; i++) {
    memset(u, 0, sizeof *u);
    mldsa_pointwise_acc(u, &s2hat[i], chat);
    mldsa_invntt(u);
    for (c = 0; c < MLDSA_N; c++) {
      uint32_t difference = w[i].c[c] - u->c[c];

      w[i].c[c] = difference + (Q & gsec_mask32(difference >> 31));
      mldsa_decompose(w[i].c[c], p->gamma2, &u->c[c], &v->c[c]);
    }
    bad |= mldsa_exceeds(v, p->gamma2 - p->beta);
  }
  /* Algorithm 7 line 23: a rejection shows only that there was one. */
  gsec_unpoison(&bad, sizeof bad);
  if (bad != 0) {
    return 0;
  }
  /* h = MakeHint(-c t0, w - c s2 + c t0): where adding c t0 moves the high
   * bits. */
  for (i = 0; i < p->k; i++) {
    memset(u, 0, sizeof *u);
    mldsa_pointwise_acc(u, &t0hat[i], chat);
    mldsa_invntt(u);
    bad |= mldsa_exceeds(u, p->gamma2);
    for (c = 0; c < MLDSA_N; c++) {
      uint32_t sum = w[i].c[c] + u->c[c] - Q;
      uint32_t before;
      uint32_t after;
      uint32_t unused;

      sum += Q & gsec_mask32(sum >> 31);
      mldsa_decompose(sum, p->gamma2, &after, &unused);
      mldsa_decompose(w[i].c[c], p->gamma2, &before, &unused);
      h[i].c[c] = (0u - (after ^ before)) >> 31;
      ones += h[i].c[c];
    }
  }
  bad |= (p->omega - ones) >> 31;
  /* Line 28. */
  gsec_unpoison(&bad, sizeof bad);
  if (bad != 0) {
    return 0;
  }
  /* The signature is public. */
  gsec_unpoison(z, p->l * sizeof *z);
  gsec_unpoison(h, p->k * sizeof *h);
  memcpy(sig, ctilde, p->ctilde_len);
  for (j = 0; j < p->l; j++) {
    mldsa_pack(sig + p->ctilde_len + j * 32u * (p->gamma1_bits + 1u), &z[j],
        p->gamma1_bits + 1u, 1u << p->gamma1_bits);
  }
  mldsa_hint_pack(sig + p->ctilde_len + p->l * 32u * (p->gamma1_bits + 1u), h,
      p->k, p->omega);
  return 1;
}

GSEC_Result mldsa_sign_mu(const MldsaParams * p, const GSEC_Allocator * alloc,
    const unsigned char * sk, const unsigned char mu[MLDSA_MU_LEN],
    const unsigned char rnd[MLDSA_RND_LEN], unsigned char * sig) {
  size_t k = p->k;
  size_t l = p->l;
  /* A, then s1hat, s2hat, t0hat, y, z, w, h, then chat, u and v. */
  size_t count = k * l + l + k + k + l + l + k + k + 3u;
  MldsaPoly * work = take(alloc, count);
  MldsaPoly * A;
  MldsaPoly * s1hat;
  MldsaPoly * s2hat;
  MldsaPoly * t0hat;
  MldsaPoly * y;
  MldsaPoly * z;
  MldsaPoly * w;
  MldsaPoly * h;
  MldsaPoly * scratch;
  unsigned char rho2[64];
  uint32_t bad;
  unsigned attempt;
  unsigned i;
  unsigned j;
  int done = 0;
  GSEC_Result result;

  if (work == NULL) {
    return GSEC_ERR_OOM;
  }
  A = work;
  s1hat = A + k * l;
  s2hat = s1hat + l;
  t0hat = s2hat + k;
  y = t0hat + k;
  z = y + l;
  w = z + l;
  h = w + k;
  scratch = h + k;

  bad = decode_s(p, sk, s1hat);
  /* Whether the key is well formed is this call's answer. */
  gsec_unpoison(&bad, sizeof bad);
  if (bad != 0) {
    give(alloc, work, count);
    scrub_stack();
    return GSEC_ERR_CORRUPT;
  }
  for (i = 0; i < l; i++) {
    mldsa_ntt(&s1hat[i]);
  }
  for (i = 0; i < k; i++) {
    mldsa_ntt(&s2hat[i]);
    mldsa_unpack(&t0hat[i], sk_t0(p, sk) + i * 32u * T0_BITS, T0_BITS,
        T0_OFFSET);
    mldsa_ntt(&t0hat[i]);
  }
  for (i = 0; i < k; i++) {
    for (j = 0; j < l; j++) {
      mldsa_rej_ntt_poly(&A[i * l + j], sk, (unsigned char)j,
          (unsigned char)i);
    }
  }
  /* rho'' = H(K || rnd || mu, 64). */
  hash_h(rho2, sizeof rho2, sk + 32, 32, rnd, MLDSA_RND_LEN, mu,
      MLDSA_MU_LEN);

  for (attempt = 0; attempt < p->max_attempts && !done; attempt++) {
    done = sign_attempt(p, mu, rho2, attempt * p->l, A, s1hat, s2hat, t0hat,
        y, z, w, h, &scratch[0], &scratch[1], &scratch[2], sig);
  }
  result = done ? GSEC_OK : GSEC_ERR_INTERNAL;

  gsec_wipe(rho2, sizeof rho2);
  give(alloc, work, count);
  scrub_stack();
  return result;
}

GSEC_Result mldsa_sign_internal(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char * sk,
    const unsigned char * pre, size_t pre_len, const unsigned char * msg,
    size_t msg_len, const unsigned char rnd[MLDSA_RND_LEN],
    unsigned char * sig) {
  unsigned char mu[MLDSA_MU_LEN];
  GSEC_Result result;

  /* mu = H(tr || M', 64). */
  hash_h(mu, sizeof mu, sk + 64, MLDSA_TR_LEN, pre, pre_len, msg, msg_len);
  result = mldsa_sign_mu(p, alloc, sk, mu, rnd, sig);
  gsec_wipe(mu, sizeof mu);
  return result;
}

GSEC_Result mldsa_verify_mu(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char * pk,
    const unsigned char mu[MLDSA_MU_LEN], const unsigned char * sig) {
  size_t k = p->k;
  size_t l = p->l;
  /* z, h, then chat, w, u and a. */
  size_t count = l + k + 4u;
  MldsaPoly * work = take(alloc, count);
  MldsaPoly * z;
  MldsaPoly * h;
  MldsaPoly * chat;
  MldsaPoly * w;
  MldsaPoly * u;
  MldsaPoly * a;
  const unsigned char * hint = sig + p->ctilde_len +
      l * 32u * (p->gamma1_bits + 1u);
  uint32_t bound = (1u << p->gamma1_bits) - p->beta;
  unsigned char again[64];
  Sha3 commit;
  uint32_t big = 0;
  GSEC_Result result;
  unsigned i;
  unsigned j;
  unsigned c;

  if (work == NULL) {
    return GSEC_ERR_OOM;
  }
  z = work;
  h = z + l;
  chat = h + k;
  w = chat + 1;
  u = w + 1;
  a = u + 1;

  if (!mldsa_hint_unpack(h, hint, p->k, p->omega)) {
    give(alloc, work, count);
    return GSEC_ERR_CORRUPT;
  }
  for (j = 0; j < l; j++) {
    mldsa_unpack(&z[j], sig + p->ctilde_len +
        j * 32u * (p->gamma1_bits + 1u), p->gamma1_bits + 1u,
        1u << p->gamma1_bits);
    big |= mldsa_exceeds(&z[j], bound);
  }
  if (big != 0) {
    give(alloc, work, count);
    return GSEC_ERR_MISMATCH;
  }
  mldsa_sample_in_ball(chat, sig, p->ctilde_len, p->tau);
  mldsa_ntt(chat);
  mldsa_to_mont(chat);
  for (j = 0; j < l; j++) {
    mldsa_ntt(&z[j]);
    mldsa_to_mont(&z[j]);
  }
  sha3_init(&commit, SHAKE256_RATE, SHAKE_DOMAIN);
  sha3_absorb(&commit, mu, MLDSA_MU_LEN);
  for (i = 0; i < k; i++) {
    /* w = A z - c t1 2^d, row i. */
    memset(w, 0, sizeof *w);
    for (j = 0; j < l; j++) {
      mldsa_rej_ntt_poly(a, pk, (unsigned char)j, (unsigned char)i);
      mldsa_pointwise_acc(w, a, &z[j]);
    }
    mldsa_unpack(a, pk + 32 + i * 32u * T1_BITS, T1_BITS, Q);
    for (c = 0; c < MLDSA_N; c++) {
      a->c[c] <<= MLDSA_D;
    }
    mldsa_ntt(a);
    memset(u, 0, sizeof *u);
    mldsa_pointwise_acc(u, a, chat);
    for (c = 0; c < MLDSA_N; c++) {
      uint32_t difference = w->c[c] - u->c[c];

      w->c[c] = difference + (Q & gsec_mask32(difference >> 31));
    }
    mldsa_invntt(w);
    for (c = 0; c < MLDSA_N; c++) {
      w->c[c] = mldsa_use_hint(h[i].c[c], w->c[c], p->gamma2);
    }
    absorb_w1(&commit, p, w);
  }
  sha3_finish(&commit);
  sha3_squeeze(&commit, again, p->ctilde_len);
  sha3_wipe(&commit);
  result = gsec_equal(again, sig, p->ctilde_len);
  gsec_wipe(again, sizeof again);
  give(alloc, work, count);
  return result;
}

GSEC_Result mldsa_verify_internal(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char * pk,
    const unsigned char * pre, size_t pre_len, const unsigned char * msg,
    size_t msg_len, const unsigned char * sig) {
  unsigned char tr[MLDSA_TR_LEN];
  unsigned char mu[MLDSA_MU_LEN];

  hash_h(tr, sizeof tr, pk, p->pk_len, NULL, 0, NULL, 0);
  hash_h(mu, sizeof mu, tr, sizeof tr, pre, pre_len, msg, msg_len);
  return mldsa_verify_mu(p, alloc, pk, mu, sig);
}

/* ----------------------------------------------------------------------- */
/* The external functions, algorithms 1 to 3.                              */
/* ----------------------------------------------------------------------- */

/* The longest M' prefix: 0, the context's length, and the context. */
#define PREFIX_LEN (2u + GSEC_MLDSA_CONTEXT_MAX)

static size_t make_prefix(unsigned char pre[PREFIX_LEN], const void * ctx,
    size_t ctx_len) {
  pre[0] = 0;
  pre[1] = (unsigned char)ctx_len;
  if (ctx_len != 0) {
    memcpy(pre + 2, ctx, ctx_len);
  }
  return 2u + ctx_len;
}

static void wipe_out(void * p, size_t n) {
  if (p != NULL) {
    gsec_wipe(p, n);
  }
}

/* The bytes an input may occupy: the length the caller gave, or the length the
 * parameter set fixes when that is longer. */
static size_t input_span(size_t given, size_t fixed) {
  return given > fixed ? given : fixed;
}

/* 1 when the output [out, out + n) shares a byte with the input. A null on
 * either side shares nothing. */
static int touches(const void * out, size_t n, const void * in, size_t in_n) {
  return out != NULL && in != NULL && gsec_ranges_overlap(out, n, in, in_n);
}

/* Key generation from a seed, or from the kernel when seed_in is NULL. The
 * seed drawn is written to seed_out. */
GSEC_OUT_OF_LINE
static GSEC_Result keygen_body(const MldsaParams * p, const void * seed_in,
    void * seed_out, void * pk, void * sk) {
  unsigned char xi[32];
  GSEC_Result result = GSEC_OK;

  if (seed_in != NULL) {
    copy_secret(xi, (const unsigned char *)seed_in, sizeof xi);
  }
  else {
    result = gsec_random_bytes(xi, sizeof xi, NULL);
  }
  if (result == GSEC_OK) {
    result = mldsa_keygen_internal(p, gsec_allocator_default(), xi,
        (unsigned char *)pk, (unsigned char *)sk);
  }
  if (result == GSEC_OK && seed_out != NULL) {
    copy_secret((unsigned char *)seed_out, xi, sizeof xi);
  }
  if (result != GSEC_OK) {
    wipe_out(seed_out, sizeof xi);
    gsec_wipe(pk, p->pk_len);
    gsec_wipe(sk, p->sk_len);
  }
  gsec_wipe(xi, sizeof xi);
  return result;
}

static GSEC_Result keygen(const MldsaParams * p, const void * seed_in,
    void * seed_out, void * pk, void * sk) {
  GSEC_Result result = keygen_body(p, seed_in, seed_out, pk, sk);

  scrub_stack();
  return result;
}

static GSEC_Result keygen_random(const MldsaParams * p, void * seed, void * pk,
    void * sk) {
  if (seed == NULL || pk == NULL || sk == NULL ||
      gsec_ranges_overlap(seed, GSEC_MLDSA_SEED_LEN, pk, p->pk_len) ||
      gsec_ranges_overlap(seed, GSEC_MLDSA_SEED_LEN, sk, p->sk_len) ||
      gsec_ranges_overlap(pk, p->pk_len, sk, p->sk_len)) {
    wipe_out(seed, GSEC_MLDSA_SEED_LEN);
    wipe_out(pk, p->pk_len);
    wipe_out(sk, p->sk_len);
    return GSEC_ERR_INVALID;
  }
  return keygen(p, NULL, seed, pk, sk);
}

static GSEC_Result keygen_from_seed(const MldsaParams * p, const void * seed,
    void * pk, void * sk) {
  int pk_in = touches(pk, p->pk_len, seed, GSEC_MLDSA_SEED_LEN);
  int sk_in = touches(sk, p->sk_len, seed, GSEC_MLDSA_SEED_LEN);

  if (seed == NULL || pk == NULL || sk == NULL || pk_in || sk_in ||
      gsec_ranges_overlap(pk, p->pk_len, sk, p->sk_len)) {
    if (!pk_in) {
      wipe_out(pk, p->pk_len);
    }
    if (!sk_in) {
      wipe_out(sk, p->sk_len);
    }
    return GSEC_ERR_INVALID;
  }
  return keygen(p, seed, NULL, pk, sk);
}

GSEC_OUT_OF_LINE
static GSEC_Result public_body(const MldsaParams * p, const void * sk,
    size_t sk_len, void * pk) {
  int pk_in = touches(pk, p->pk_len, sk, input_span(sk_len, p->sk_len));
  GSEC_Result result;

  if (sk == NULL || pk == NULL || pk_in || sk_len != p->sk_len) {
    if (!pk_in) {
      wipe_out(pk, p->pk_len);
    }
    return GSEC_ERR_INVALID;
  }
  result = mldsa_public_internal(p, gsec_allocator_default(),
      (const unsigned char *)sk, (unsigned char *)pk);
  if (result != GSEC_OK) {
    gsec_wipe(pk, p->pk_len);
  }
  return result;
}

static GSEC_Result public_key(const MldsaParams * p, const void * sk,
    size_t sk_len, void * pk) {
  GSEC_Result result = public_body(p, sk, sk_len, pk);

  scrub_stack();
  return result;
}

GSEC_OUT_OF_LINE
static GSEC_Result sign_body(const MldsaParams * p, const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len, void * sig,
    int hedged) {
  unsigned char pre[PREFIX_LEN];
  unsigned char rnd[MLDSA_RND_LEN] = {0};
  size_t pre_len;
  int sig_in = touches(sig, p->sig_len, sk, input_span(sk_len, p->sk_len)) ||
      touches(sig, p->sig_len, data, n) ||
      touches(sig, p->sig_len, ctx, ctx_len);
  GSEC_Result result = GSEC_OK;

  if (sk == NULL || sig == NULL || sig_in || sk_len != p->sk_len ||
      (data == NULL && n != 0) || (ctx == NULL && ctx_len != 0) ||
      ctx_len > GSEC_MLDSA_CONTEXT_MAX) {
    if (!sig_in) {
      wipe_out(sig, p->sig_len);
    }
    return GSEC_ERR_INVALID;
  }
  pre_len = make_prefix(pre, ctx, ctx_len);
  if (hedged) {
    result = gsec_random_bytes(rnd, sizeof rnd, NULL);
  }
  if (result == GSEC_OK) {
    result = mldsa_sign_internal(p, gsec_allocator_default(),
        (const unsigned char *)sk, pre, pre_len, (const unsigned char *)data,
        n, rnd, (unsigned char *)sig);
  }
  if (result != GSEC_OK) {
    gsec_wipe(sig, p->sig_len);
  }
  gsec_wipe(rnd, sizeof rnd);
  return result;
}

static GSEC_Result sign(const MldsaParams * p, const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len, void * sig,
    int hedged) {
  GSEC_Result result = sign_body(p, sk, sk_len, data, n, ctx, ctx_len, sig, hedged);

  scrub_stack();
  return result;
}

static GSEC_Result verify(const MldsaParams * p, const void * pk,
    size_t pk_len, const void * data, size_t n, const void * sig,
    size_t sig_len, const void * ctx, size_t ctx_len) {
  unsigned char pre[PREFIX_LEN];
  size_t pre_len;

  if (pk == NULL || sig == NULL || pk_len != p->pk_len ||
      sig_len != p->sig_len || (data == NULL && n != 0) ||
      (ctx == NULL && ctx_len != 0) || ctx_len > GSEC_MLDSA_CONTEXT_MAX) {
    return GSEC_ERR_INVALID;
  }
  pre_len = make_prefix(pre, ctx, ctx_len);
  return mldsa_verify_internal(p, gsec_allocator_default(),
      (const unsigned char *)pk, pre, pre_len, (const unsigned char *)data, n,
      (const unsigned char *)sig);
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa44_keygen_body(
    void * seed, void * pk, void * sk) {
  return keygen_random(&mldsa44_params, seed, pk, sk);
}

GSEC_ON_PRIVATE_STACK(mldsa44_keygen_body, void *, seed, void *, pk, void *, sk)

GSEC_Result gsec_mldsa44_keygen(void * seed, void * pk, void * sk) {
  return registers_clear_then(mldsa44_keygen_body_private(seed, pk, sk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa44_keygen_from_seed_body(
    const void * seed, void * pk, void * sk) {
  return keygen_from_seed(&mldsa44_params, seed, pk, sk);
}

GSEC_ON_PRIVATE_STACK(
    mldsa44_keygen_from_seed_body, const void *, seed, void *, pk, void *, sk)

GSEC_Result gsec_mldsa44_keygen_from_seed(
    const void * seed, void * pk, void * sk) {
  return registers_clear_then(
      mldsa44_keygen_from_seed_body_private(seed, pk, sk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa44_public_body(
    const void * sk, size_t sk_len, void * pk) {
  return public_key(&mldsa44_params, sk, sk_len, pk);
}

GSEC_ON_PRIVATE_STACK(
    mldsa44_public_body, const void *, sk, size_t, sk_len, void *, pk)

GSEC_Result gsec_mldsa44_public(const void * sk, size_t sk_len, void * pk) {
  return registers_clear_then(mldsa44_public_body_private(sk, sk_len, pk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa44_sign_body(const void * sk,
    size_t sk_len, const void * data, size_t n, const void * ctx,
    size_t ctx_len, void * sig) {
  return sign(&mldsa44_params, sk, sk_len, data, n, ctx, ctx_len, sig, 1);
}

GSEC_ON_PRIVATE_STACK(mldsa44_sign_body, const void *, sk, size_t, sk_len,
    const void *, data, size_t, n, const void *, ctx, size_t, ctx_len, void *,
    sig)

GSEC_Result gsec_mldsa44_sign(const void * sk, size_t sk_len, const void * data,
    size_t n, const void * ctx, size_t ctx_len, void * sig) {
  return registers_clear_then(
      mldsa44_sign_body_private(sk, sk_len, data, n, ctx, ctx_len, sig));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa44_sign_deterministic_body(
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig) {
  return sign(&mldsa44_params, sk, sk_len, data, n, ctx, ctx_len, sig, 0);
}

GSEC_ON_PRIVATE_STACK(mldsa44_sign_deterministic_body, const void *, sk, size_t,
    sk_len, const void *, data, size_t, n, const void *, ctx, size_t, ctx_len,
    void *, sig)

GSEC_Result gsec_mldsa44_sign_deterministic(const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len, void * sig) {
  return registers_clear_then(mldsa44_sign_deterministic_body_private(
      sk, sk_len, data, n, ctx, ctx_len, sig));
}

GSEC_Result gsec_mldsa44_verify(const void * pk, size_t pk_len,
    const void * data, size_t n, const void * sig, size_t sig_len,
    const void * ctx, size_t ctx_len) {
  return verify(&mldsa44_params, pk, pk_len, data, n, sig, sig_len, ctx,
      ctx_len);
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa65_keygen_body(
    void * seed, void * pk, void * sk) {
  return keygen_random(&mldsa65_params, seed, pk, sk);
}

GSEC_ON_PRIVATE_STACK(mldsa65_keygen_body, void *, seed, void *, pk, void *, sk)

GSEC_Result gsec_mldsa65_keygen(void * seed, void * pk, void * sk) {
  return registers_clear_then(mldsa65_keygen_body_private(seed, pk, sk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa65_keygen_from_seed_body(
    const void * seed, void * pk, void * sk) {
  return keygen_from_seed(&mldsa65_params, seed, pk, sk);
}

GSEC_ON_PRIVATE_STACK(
    mldsa65_keygen_from_seed_body, const void *, seed, void *, pk, void *, sk)

GSEC_Result gsec_mldsa65_keygen_from_seed(
    const void * seed, void * pk, void * sk) {
  return registers_clear_then(
      mldsa65_keygen_from_seed_body_private(seed, pk, sk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa65_public_body(
    const void * sk, size_t sk_len, void * pk) {
  return public_key(&mldsa65_params, sk, sk_len, pk);
}

GSEC_ON_PRIVATE_STACK(
    mldsa65_public_body, const void *, sk, size_t, sk_len, void *, pk)

GSEC_Result gsec_mldsa65_public(const void * sk, size_t sk_len, void * pk) {
  return registers_clear_then(mldsa65_public_body_private(sk, sk_len, pk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa65_sign_body(const void * sk,
    size_t sk_len, const void * data, size_t n, const void * ctx,
    size_t ctx_len, void * sig) {
  return sign(&mldsa65_params, sk, sk_len, data, n, ctx, ctx_len, sig, 1);
}

GSEC_ON_PRIVATE_STACK(mldsa65_sign_body, const void *, sk, size_t, sk_len,
    const void *, data, size_t, n, const void *, ctx, size_t, ctx_len, void *,
    sig)

GSEC_Result gsec_mldsa65_sign(const void * sk, size_t sk_len, const void * data,
    size_t n, const void * ctx, size_t ctx_len, void * sig) {
  return registers_clear_then(
      mldsa65_sign_body_private(sk, sk_len, data, n, ctx, ctx_len, sig));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa65_sign_deterministic_body(
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig) {
  return sign(&mldsa65_params, sk, sk_len, data, n, ctx, ctx_len, sig, 0);
}

GSEC_ON_PRIVATE_STACK(mldsa65_sign_deterministic_body, const void *, sk, size_t,
    sk_len, const void *, data, size_t, n, const void *, ctx, size_t, ctx_len,
    void *, sig)

GSEC_Result gsec_mldsa65_sign_deterministic(const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len, void * sig) {
  return registers_clear_then(mldsa65_sign_deterministic_body_private(
      sk, sk_len, data, n, ctx, ctx_len, sig));
}

GSEC_Result gsec_mldsa65_verify(const void * pk, size_t pk_len,
    const void * data, size_t n, const void * sig, size_t sig_len,
    const void * ctx, size_t ctx_len) {
  return verify(&mldsa65_params, pk, pk_len, data, n, sig, sig_len, ctx,
      ctx_len);
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa87_keygen_body(
    void * seed, void * pk, void * sk) {
  return keygen_random(&mldsa87_params, seed, pk, sk);
}

GSEC_ON_PRIVATE_STACK(mldsa87_keygen_body, void *, seed, void *, pk, void *, sk)

GSEC_Result gsec_mldsa87_keygen(void * seed, void * pk, void * sk) {
  return registers_clear_then(mldsa87_keygen_body_private(seed, pk, sk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa87_keygen_from_seed_body(
    const void * seed, void * pk, void * sk) {
  return keygen_from_seed(&mldsa87_params, seed, pk, sk);
}

GSEC_ON_PRIVATE_STACK(
    mldsa87_keygen_from_seed_body, const void *, seed, void *, pk, void *, sk)

GSEC_Result gsec_mldsa87_keygen_from_seed(
    const void * seed, void * pk, void * sk) {
  return registers_clear_then(
      mldsa87_keygen_from_seed_body_private(seed, pk, sk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa87_public_body(
    const void * sk, size_t sk_len, void * pk) {
  return public_key(&mldsa87_params, sk, sk_len, pk);
}

GSEC_ON_PRIVATE_STACK(
    mldsa87_public_body, const void *, sk, size_t, sk_len, void *, pk)

GSEC_Result gsec_mldsa87_public(const void * sk, size_t sk_len, void * pk) {
  return registers_clear_then(mldsa87_public_body_private(sk, sk_len, pk));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa87_sign_body(const void * sk,
    size_t sk_len, const void * data, size_t n, const void * ctx,
    size_t ctx_len, void * sig) {
  return sign(&mldsa87_params, sk, sk_len, data, n, ctx, ctx_len, sig, 1);
}

GSEC_ON_PRIVATE_STACK(mldsa87_sign_body, const void *, sk, size_t, sk_len,
    const void *, data, size_t, n, const void *, ctx, size_t, ctx_len, void *,
    sig)

GSEC_Result gsec_mldsa87_sign(const void * sk, size_t sk_len, const void * data,
    size_t n, const void * ctx, size_t ctx_len, void * sig) {
  return registers_clear_then(
      mldsa87_sign_body_private(sk, sk_len, data, n, ctx, ctx_len, sig));
}

GSEC_OUT_OF_LINE static GSEC_Result mldsa87_sign_deterministic_body(
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig) {
  return sign(&mldsa87_params, sk, sk_len, data, n, ctx, ctx_len, sig, 0);
}

GSEC_ON_PRIVATE_STACK(mldsa87_sign_deterministic_body, const void *, sk, size_t,
    sk_len, const void *, data, size_t, n, const void *, ctx, size_t, ctx_len,
    void *, sig)

GSEC_Result gsec_mldsa87_sign_deterministic(const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len, void * sig) {
  return registers_clear_then(mldsa87_sign_deterministic_body_private(
      sk, sk_len, data, n, ctx, ctx_len, sig));
}

GSEC_Result gsec_mldsa87_verify(const void * pk, size_t pk_len,
    const void * data, size_t n, const void * sig, size_t sig_len,
    const void * ctx, size_t ctx_len) {
  return verify(&mldsa87_params, pk, pk_len, data, n, sig, sig_len, ctx,
      ctx_len);
}
