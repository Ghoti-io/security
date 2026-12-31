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
 * One Brainpool curve: its field, its scalars, ECDSA and ECDH. bp256.c,
 * bp384.c and bp512.c include this once each, after its parameters and these,
 * and define the public functions over the *_private and verify_* functions
 * here:
 *
 *   BP_N            limbs in a number
 *   BP_LEN          bytes in a number; the order has 8 BP_LEN bits
 *   BP(name)        an internal name of this curve
 *   ECDSA(name)     the name of a public ECDSA function, which is called here
 *   BP_UPPER(name)  a public constant
 *   BP_HASH, BP_HASH_BODY, BP_DIGEST_LEN   the hash ::sign and ::verify use
 *
 * RFC 5639 gives each curve a twist, brainpoolP*t1, with a = -3, and the
 * isomorphism (x, y) -> (x Z^2, y Z^3) from the curve to it. Points are moved
 * to the twist on the way in and back on the way out, and the arithmetic is
 * src/ec/point.h's, the complete formulas P-256 uses. An isomorphism keeps the
 * group, so scalars, private keys and signatures are those of the named curve.
 *
 * The field and the scalars are src/ec/mont.h. There is no table of multiples
 * of G: it is multiplied as any point is, so signing and key generation cost
 * about what an ECDH does.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>

#include "../core/burn_probe.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../core/unwrapped.h"
#include "../ec/burn.h"
#include "../ecdsa/rfc6979.h"

#include <string.h>

#if defined(GSEC_CT_TEST)
#include <valgrind/memcheck.h>
#endif

/* A draw, or a nonce, is below the order a little more than half the time
 * (brainpoolP384r1's order is 0.55 of 2^384), so this many are all above it
 * less than once in 2^140. */
#define BP_DRAWS 128

typedef struct {
  uint64_t v[BP_N];
} BP(fe);

typedef struct {
  uint64_t v[BP_N];
} BP(sc);

typedef struct {
  BP(fe) x;
  BP(fe) y;
  BP(fe) z;
} BP(point);

typedef struct {
  BP(fe) x;
  BP(fe) y;
} BP(affine);

#define FE(name) BP(fe_ ## name)

static void FE(add)(BP(fe) * o, const BP(fe) * a, const BP(fe) * b) {
  gsec_mont_add(o->v, a->v, b->v, &BP_P, BP_N);
}

static void FE(sub)(BP(fe) * o, const BP(fe) * a, const BP(fe) * b) {
  gsec_mont_sub(o->v, a->v, b->v, &BP_P, BP_N);
}

static void FE(mul)(BP(fe) * o, const BP(fe) * a, const BP(fe) * b) {
  gsec_mont_mul(o->v, a->v, b->v, &BP_P, BP_N);
}

static void FE(sqr)(BP(fe) * o, const BP(fe) * a) {
  gsec_mont_sqr(o->v, a->v, &BP_P, BP_N);
}

static void FE(cmov)(BP(fe) * o, const BP(fe) * a, int bit) {
  gsec_limbs_cmov(o->v, a->v, (uint64_t)bit, BP_N);
}

static void FE(set_u32)(BP(fe) * o, uint32_t x) {
  uint64_t v[BP_N] = {x};

  gsec_mont_to(o->v, v, &BP_P, BP_N);
}

/* z^(p - 2), so 0 gives 0. */
static void FE(inv)(BP(fe) * o, const BP(fe) * z) {
  uint64_t e[BP_N];

  memcpy(e, BP_P.m, sizeof e);
  e[0] -= 2;
  gsec_mont_pow(o->v, z->v, e, &BP_P, BP_N);
}

/* 0 when the bytes are not below the prime. The answer is a branch, so the
 * input is public. */
static int FE(from_bytes)(BP(fe) * o, const unsigned char * s) {
  uint64_t v[BP_N];
  int below;

  gsec_limbs_load(v, s, BP_N);
  below = (int)gsec_limbs_below(v, BP_P.m, BP_N);
  gsec_mont_to(o->v, v, &BP_P, BP_N);
  return below;
}

static void FE(to_bytes)(unsigned char * out, const BP(fe) * a) {
  uint64_t v[BP_N];

  gsec_mont_from(v, a->v, &BP_P, BP_N);
  gsec_limbs_store(out, v, BP_N);
  gsec_wipe(v, sizeof v);
}

static const BP(fe) BP(b) = {BP_B_LIMBS};
static const BP(fe) BP(z2) = {BP_Z2_LIMBS};
static const BP(fe) BP(z3) = {BP_Z3_LIMBS};
static const BP(fe) BP(zi2) = {BP_ZI2_LIMBS};
static const BP(fe) BP(zi3) = {BP_ZI3_LIMBS};
/* The generator, on the twist. */
static const BP(point) BP(g) = {{BP_GX_LIMBS}, {BP_GY_LIMBS}, {BP_ONE_LIMBS}};

#define EC(name) BP(name)
#define EF(name) FE(name)
#define EC_UPPER(name) BP_ ## name
#define EC_FE BP(fe)
#define EC_POINT BP(point)
#define EC_AFFINE BP(affine)
#define EC_BYTES BP_LEN
#define EC_BITS (8u * BP_LEN)
#define EC_B BP(b)
#define EC_WINDOW 5u
#define EC_TABLE 16u
#define EC_GENERATOR BP(g)
#define EC_LINKAGE static

#include "../ec/point.h"

/* x then y of a point on the named curve, to a point on the twist. Public. */
static int decode_public(BP(point) * p, const unsigned char * xy) {
  unsigned char moved[2 * BP_LEN];
  BP(fe) x;
  BP(fe) y;

  if (!FE(from_bytes)(&x, xy) || !FE(from_bytes)(&y, xy + BP_LEN)) {
    return 0;
  }
  FE(mul)(&x, &x, &BP(z2));
  FE(mul)(&y, &y, &BP(z3));
  FE(to_bytes)(moved, &x);
  FE(to_bytes)(moved + BP_LEN, &y);
  return BP(point_decode)(p, moved);
}

/* Affine coordinates on the twist, back to the named curve. */
static void untwist(BP(fe) * x, BP(fe) * y) {
  FE(mul)(x, x, &BP(zi2));
  FE(mul)(y, y, &BP(zi3));
}

static void sc_load(BP(sc) * o, const unsigned char * s) {
  gsec_limbs_load(o->v, s, BP_N);
}

static void sc_store(unsigned char * out, const BP(sc) * a) {
  gsec_limbs_store(out, a->v, BP_N);
}

/* The order's top bit is set, so a number of BP_LEN bytes is below twice the
 * order and one subtraction reduces it. */
static void sc_reduce(BP(sc) * o, const unsigned char * s) {
  sc_load(o, s);
  gsec_mont_reduce_once(o->v, o->v, 0, BP_Q.m, BP_N);
}

static void sc_add(BP(sc) * o, const BP(sc) * a, const BP(sc) * b) {
  gsec_mont_add(o->v, a->v, b->v, &BP_Q, BP_N);
}

static void sc_mul(BP(sc) * o, const BP(sc) * a, const BP(sc) * b) {
  uint64_t t[BP_N];

  gsec_mont_mul(t, a->v, b->v, &BP_Q, BP_N);
  gsec_mont_to(o->v, t, &BP_Q, BP_N);
  gsec_wipe(t, sizeof t);
}

/* z^(q - 2), so 0 gives 0. */
static void sc_inv(BP(sc) * o, const BP(sc) * z) {
  uint64_t e[BP_N];
  uint64_t t[BP_N];

  memcpy(e, BP_Q.m, sizeof e);
  e[0] -= 2;
  gsec_mont_to(t, z->v, &BP_Q, BP_N);
  gsec_mont_pow(t, t, e, &BP_Q, BP_N);
  gsec_mont_from(o->v, t, &BP_Q, BP_N);
  gsec_wipe(t, sizeof t);
}

static const unsigned char ZERO[BP_LEN];

static int publish(uint32_t bit) {
#if defined(GSEC_CT_TEST)
  VALGRIND_MAKE_MEM_DEFINED(&bit, sizeof bit);
#endif
  return bit != 0;
}

/* In the range 1 to q - 1. The answer is public. */
static int scalar_ok(const unsigned char * in, BP(sc) * d) {
  sc_load(d, in);
  return publish((uint32_t)gsec_limbs_below(d->v, BP_Q.m, BP_N)) &&
      gsec_equal(in, ZERO, BP_LEN) != GSEC_OK;
}

GSEC_OUT_OF_LINE
static GSEC_Result public_body(const void * scalar, void * out) {
  unsigned char scalar_copy[BP_LEN];
  unsigned char raw[2 * BP_LEN];
  BP(sc) d;
  BP(fe) x;
  BP(fe) y;

  if (scalar == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  memcpy(scalar_copy, scalar, sizeof scalar_copy);
  if (!scalar_ok(scalar_copy, &d) ||
      !BP(scalarmult_base)(&x, &y, scalar_copy)) {
    gsec_wipe(scalar_copy, sizeof scalar_copy);
    gsec_wipe(&d, sizeof d);
    gsec_wipe(out, 2 * BP_LEN);
    return GSEC_ERR_INVALID;
  }
  untwist(&x, &y);
  FE(to_bytes)(raw, &x);
  FE(to_bytes)(raw + BP_LEN, &y);
  memcpy(out, raw, sizeof raw);
  gsec_wipe(scalar_copy, sizeof scalar_copy);
  gsec_wipe(&d, sizeof d);
  gsec_wipe(&x, sizeof x);
  gsec_wipe(&y, sizeof y);
  gsec_wipe(raw, sizeof raw);
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdsa_public_body(
    const void * scalar, void * out) {
  GSEC_Result result = public_body(scalar, out);

  brainpool_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(ecdsa_public_body, const void *, scalar, void *, out)

GSEC_OUT_OF_LINE
static GSEC_Result keygen_body(void * scalar, void * out) {
  unsigned char draw[BP_LEN];
  BP(sc) d;
  GSEC_Result result = GSEC_ERR_INTERNAL;
  int attempt;

  if (scalar == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  /* Which draws were out of range is independent of the one that is kept. */
  for (attempt = 0; attempt < BP_DRAWS; attempt++) {
    result = gsec_random_bytes(draw, sizeof draw, NULL);
    if (result != GSEC_OK) {
      break;
    }
    if (scalar_ok(draw, &d)) {
      result = public_body(draw, out);
      break;
    }
    result = GSEC_ERR_INTERNAL;
  }
  if (result == GSEC_OK) {
    memcpy(scalar, draw, sizeof draw);
  } else {
    gsec_wipe(scalar, BP_LEN);
    gsec_wipe(out, 2 * BP_LEN);
  }
  gsec_wipe(draw, sizeof draw);
  gsec_wipe(&d, sizeof d);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdsa_keygen_body(
    void * scalar, void * out) {
  GSEC_Result result = keygen_body(scalar, out);

  brainpool_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(ecdsa_keygen_body, void *, scalar, void *, out)

GSEC_OUT_OF_LINE
static GSEC_Result sign_digest_body(const void * scalar, uint32_t hash,
    const void * digest, size_t digest_len, void * sig) {
  unsigned char scalar_copy[BP_LEN];
  unsigned char bits[BP_LEN];
  Rfc6979 nonce;
  BP(sc) d;
  BP(sc) e;
  int attempt;
  int done = 0;
  GSEC_Result result;

  if (scalar == NULL || digest == NULL || sig == NULL || digest_len == 0 ||
      digest_len != rfc6979_digest_len(hash)) {
    return GSEC_ERR_INVALID;
  }
  memcpy(scalar_copy, scalar, sizeof scalar_copy);
  if (!scalar_ok(scalar_copy, &d)) {
    gsec_wipe(scalar_copy, sizeof scalar_copy);
    gsec_wipe(&d, sizeof d);
    gsec_wipe(sig, 2 * BP_LEN);
    return GSEC_ERR_INVALID;
  }
  rfc6979_bits2int(bits, 8u * BP_LEN, (const unsigned char *)digest,
      digest_len);
  sc_reduce(&e, bits);
  sc_store(bits, &e);
  result = rfc6979_init(&nonce, hash, 8u * BP_LEN, scalar_copy, bits);
  for (attempt = 0; attempt < BP_DRAWS && result == GSEC_OK && !done;
       attempt++) {
    unsigned char kb[BP_LEN];
    unsigned char rb[BP_LEN];
    unsigned char sb[BP_LEN];
    BP(sc) k;
    BP(sc) r;
    BP(sc) s;
    BP(sc) rd;
    BP(sc) sum;
    BP(sc) kinv;
    BP(sc) neg;
    BP(fe) x;
    BP(fe) y;

    result = rfc6979_next(&nonce, kb);
    if (result != GSEC_OK) {
      gsec_wipe(kb, sizeof kb);
      break;
    }
    if (scalar_ok(kb, &k)) {
      if (BP(scalarmult_base)(&x, &y, kb)) {
        untwist(&x, &y);
        FE(to_bytes)(rb, &x);
        sc_reduce(&r, rb);
        sc_store(rb, &r);
        sc_mul(&rd, &r, &d);
        sc_add(&sum, &e, &rd);
        sc_inv(&kinv, &k);
        sc_mul(&s, &kinv, &sum);
        memset(&neg, 0, sizeof neg);
        gsec_mont_sub(neg.v, neg.v, s.v, &BP_Q, BP_N);
        /* The low s. */
        gsec_limbs_cmov(s.v, neg.v, gsec_limbs_below(BP_HALF, s.v, BP_N),
            BP_N);
        sc_store(sb, &s);
        if (gsec_equal(rb, ZERO, BP_LEN) != GSEC_OK &&
            gsec_equal(sb, ZERO, BP_LEN) != GSEC_OK) {
          memcpy(sig, rb, BP_LEN);
          memcpy((unsigned char *)sig + BP_LEN, sb, BP_LEN);
          done = 1;
        }
      }
      gsec_wipe(rb, sizeof rb);
      gsec_wipe(sb, sizeof sb);
      gsec_wipe(&r, sizeof r);
      gsec_wipe(&s, sizeof s);
      gsec_wipe(&rd, sizeof rd);
      gsec_wipe(&sum, sizeof sum);
      gsec_wipe(&kinv, sizeof kinv);
      gsec_wipe(&neg, sizeof neg);
      gsec_wipe(&x, sizeof x);
      gsec_wipe(&y, sizeof y);
    }
    gsec_wipe(kb, sizeof kb);
    gsec_wipe(&k, sizeof k);
    if (!done) {
      result = rfc6979_reject(&nonce);
    }
  }
  if (result == GSEC_OK && !done) {
    result = GSEC_ERR_INTERNAL;
  }
  if (result != GSEC_OK) {
    gsec_wipe(sig, 2 * BP_LEN);
  }
  gsec_wipe(scalar_copy, sizeof scalar_copy);
  gsec_wipe(bits, sizeof bits);
  gsec_wipe(&nonce, sizeof nonce);
  gsec_wipe(&d, sizeof d);
  gsec_wipe(&e, sizeof e);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdsa_sign_digest_body(
    const void * scalar, uint32_t hash, const void * digest, size_t digest_len,
    void * sig) {
  GSEC_Result result = sign_digest_body(scalar, hash, digest, digest_len, sig);

  brainpool_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(ecdsa_sign_digest_body, const void *, scalar, uint32_t,
    hash, const void *, digest, size_t, digest_len, void *, sig)

GSEC_OUT_OF_LINE static GSEC_Result ecdsa_sign_body(
    const void * scalar, const void * msg, size_t msg_len, void * sig) {
  unsigned char digest[BP_DIGEST_LEN];
  GSEC_Result result;

  if (scalar == NULL || sig == NULL || (msg == NULL && msg_len != 0)) {
    return GSEC_ERR_INVALID;
  }
  result = BP_HASH_BODY(msg, msg_len, digest);
  if (result == GSEC_OK) {
    result = ECDSA(sign_digest)(scalar, BP_HASH, digest, sizeof digest, sig);
  } else {
    gsec_wipe(sig, 2 * BP_LEN);
  }
  gsec_wipe(digest, sizeof digest);
  return result;
}

GSEC_ON_PRIVATE_STACK(ecdsa_sign_body, const void *, scalar, const void *,
    msg, size_t, msg_len, void *, sig)

/* Everything here is public. */
static GSEC_Result verify_digest_body(const void * pub, const void * digest,
    size_t digest_len, const void * sig) {
  const unsigned char * rs = (const unsigned char *)sig;
  unsigned char bits[BP_LEN];
  unsigned char u1b[BP_LEN];
  unsigned char u2b[BP_LEN];
  unsigned char xb[BP_LEN];
  BP(sc) e;
  BP(sc) r;
  BP(sc) s;
  BP(sc) w;
  BP(sc) u1;
  BP(sc) u2;
  BP(sc) got;
  BP(point) q;
  BP(point) first;
  BP(point) second;
  BP(fe) x;
  BP(fe) y;

  if (pub == NULL || digest == NULL || sig == NULL || digest_len < 20u ||
      digest_len > 64u) {
    return GSEC_ERR_INVALID;
  }
  if (!scalar_ok(rs, &r) || !scalar_ok(rs + BP_LEN, &s) ||
      !decode_public(&q, (const unsigned char *)pub)) {
    return GSEC_ERR_MISMATCH;
  }
  rfc6979_bits2int(bits, 8u * BP_LEN, (const unsigned char *)digest,
      digest_len);
  sc_reduce(&e, bits);
  sc_inv(&w, &s);
  sc_mul(&u1, &e, &w);
  sc_mul(&u2, &r, &w);
  sc_store(u1b, &u1);
  sc_store(u2b, &u2);
  BP(scalarmult_base_proj)(&first, u1b);
  BP(scalarmult_proj)(&second, u2b, &q);
  point_add(&first, &first, &second);
  if (!BP(point_affine)(&x, &y, &first)) {
    return GSEC_ERR_MISMATCH;
  }
  untwist(&x, &y);
  FE(to_bytes)(xb, &x);
  sc_reduce(&got, xb);
  sc_store(xb, &got);
  return gsec_equal(xb, rs, BP_LEN);
}

static GSEC_Result verify_body(const void * pub, const void * msg,
    size_t msg_len,
    const void * sig) {
  unsigned char digest[BP_DIGEST_LEN];
  GSEC_Result result;

  if (pub == NULL || sig == NULL || (msg == NULL && msg_len != 0)) {
    return GSEC_ERR_INVALID;
  }
  result = BP_HASH_BODY(msg, msg_len, digest);
  if (result == GSEC_OK) {
    result = verify_digest_body(pub, digest, sizeof digest, sig);
  }
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdh_public_body(
    const void * scalar, void * out) {
  return ECDSA(public)(scalar, out);
}

GSEC_ON_PRIVATE_STACK(ecdh_public_body, const void *, scalar, void *, out)

GSEC_OUT_OF_LINE static GSEC_Result ecdh_keygen_body(
    void * scalar, void * out) {
  return ECDSA(keygen)(scalar, out);
}

GSEC_ON_PRIVATE_STACK(ecdh_keygen_body, void *, scalar, void *, out)

GSEC_OUT_OF_LINE
static GSEC_Result shared_body(
    const void * scalar, const void * peer, void * out) {
  unsigned char scalar_copy[BP_LEN];
  unsigned char peer_copy[2 * BP_LEN];
  unsigned char raw[BP_LEN];
  BP(sc) d;
  BP(point) point;
  BP(fe) x;
  BP(fe) y;
  GSEC_Result result = GSEC_ERR_INVALID;

  if (scalar == NULL || peer == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  memcpy(scalar_copy, scalar, BP_LEN);
  memcpy(peer_copy, peer, 2 * BP_LEN);
  memset(&point, 0, sizeof point);
  memset(&x, 0, sizeof x);
  memset(&y, 0, sizeof y);
  if (scalar_ok(scalar_copy, &d) && decode_public(&point, peer_copy) &&
      BP(scalarmult)(&x, &y, scalar_copy, &point)) {
    untwist(&x, &y);
    FE(to_bytes)(raw, &x);
    memcpy(out, raw, BP_LEN);
    gsec_wipe(raw, sizeof raw);
    result = GSEC_OK;
  } else {
    gsec_wipe(out, BP_LEN);
  }
  gsec_wipe(scalar_copy, sizeof scalar_copy);
  gsec_wipe(peer_copy, sizeof peer_copy);
  gsec_wipe(&d, sizeof d);
  gsec_wipe(&point, sizeof point);
  gsec_wipe(&x, sizeof x);
  gsec_wipe(&y, sizeof y);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdh_body(
    const void * scalar, const void * peer, void * out) {
  GSEC_Result result = shared_body(scalar, peer, out);

  brainpool_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(
    ecdh_body, const void *, scalar, const void *, peer, void *, out)
