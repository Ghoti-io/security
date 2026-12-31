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
 * Ed448 and Ed448ph (RFC 8032 section 5.2) over fe448.h and SHAKE256.
 *
 * Points are projective on x^2 + y^2 = 1 + d x^2 y^2, with the formulas of
 * section 5.2.4, which are complete because d is not a square. A scalar is
 * multiplied four bits at a time, and the table entry is chosen by reading all
 * sixteen. The base point is multiplied as any other. Scalars are reduced
 * mod the order L by src/ec/mont.h.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/ed448.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha3.h>

#include "../core/burn_probe.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../core/unwrapped.h"
#include "../ec/burn.h"
#include "fe448.h"
#include "ge448.h"

#include <string.h>

/* RFC 8032 section 5.2.2: y, then the low bit of x in the last byte. */
static void ge_encode(unsigned char out[57], const ge448 * p) {
  fe448 zi, x, y;
  unsigned char xb[56];

  fe448_inv(&zi, &p->z);
  fe448_mul(&x, &p->x, &zi);
  fe448_mul(&y, &p->y, &zi);
  fe448_to_bytes(out, &y);
  fe448_to_bytes(xb, &x);
  out[56] = (unsigned char)((xb[0] & 1u) << 7);
  gsec_wipe(xb, sizeof xb);
  gsec_wipe(&zi, sizeof zi);
  gsec_wipe(&x, sizeof x);
  gsec_wipe(&y, sizeof y);
}

/* Section 5.2.3. The input is public, so this branches on it. 0 when it is not
 * the encoding of a point. */
static int ge_decode(ge448 * p, const unsigned char in[57]) {
  uint64_t v[CURVE448_N];
  uint64_t e[CURVE448_N];
  fe448 y, one, u, w, u3, t, x;
  unsigned char xb[56];
  unsigned char left[56];
  unsigned char right[56];
  static const unsigned char zero[56] = {0};
  unsigned sign = (unsigned)(in[56] >> 7);
  unsigned i;

  if ((in[56] & 0x7fu) != 0) {
    return 0;
  }
  curve448_load(v, in, 56);
  if (!gsec_limbs_below(v, CURVE448_P.m, CURVE448_N)) {
    return 0;
  }
  fe448_from_bytes(&y, in);
  fe448_one(&one);
  fe448_sqr(&t, &y);
  fe448_sub(&u, &t, &one);
  fe448_mul(&w, &t, &ED_D);
  fe448_sub(&w, &w, &one);
  /* x = u^3 w (u^5 w^3)^((p - 3) / 4). */
  fe448_sqr(&u3, &u);
  fe448_mul(&u3, &u3, &u);
  fe448_sqr(&t, &u);
  fe448_mul(&t, &t, &u3);
  fe448_sqr(&x, &w);
  fe448_mul(&x, &x, &w);
  fe448_mul(&t, &t, &x);
  memcpy(e, CURVE448_P.m, sizeof e);
  e[0] -= 3;
  for (i = 0; i < CURVE448_N; i++) {
    e[i] = (e[i] >> 2) | (i + 1 < CURVE448_N ? e[i + 1] << 62 : 0);
  }
  gsec_mont_pow(x.v, t.v, e, &CURVE448_P, CURVE448_N);
  fe448_mul(&x, &x, &u3);
  fe448_mul(&x, &x, &w);
  fe448_sqr(&t, &x);
  fe448_mul(&t, &t, &w);
  fe448_to_bytes(left, &t);
  fe448_to_bytes(right, &u);
  if (gsec_equal(left, right, sizeof left) != GSEC_OK) {
    return 0;
  }
  fe448_to_bytes(xb, &x);
  if (gsec_equal(xb, zero, sizeof xb) == GSEC_OK && sign != 0) {
    return 0;
  }
  if ((xb[0] & 1u) != sign) {
    memset(&t, 0, sizeof t);
    fe448_sub(&x, &t, &x);
  }
  p->x = x;
  p->y = y;
  fe448_one(&p->z);
  return 1;
}

/* A little-endian number of n bytes, mod L, taken 56 bytes at a time from the
 * top. */
static void sc_reduce(
    uint64_t o[CURVE448_N], const unsigned char * in, size_t n) {
  uint64_t chunk[CURVE448_N];
  uint64_t acc[CURVE448_N] = {0};
  size_t at = (n - 1) / 56;

  for (;;) {
    size_t len = n - 56 * at < 56 ? n - 56 * at : 56;

    /* acc 2^448 + chunk. */
    gsec_mont_mul(acc, acc, CURVE448_L.rr, &CURVE448_L, CURVE448_N);
    curve448_load(chunk, in + 56 * at, len);
    gsec_mont_to(chunk, chunk, &CURVE448_L, CURVE448_N);
    gsec_mont_from(chunk, chunk, &CURVE448_L, CURVE448_N);
    gsec_mont_add(acc, acc, chunk, &CURVE448_L, CURVE448_N);
    if (at == 0) {
      break;
    }
    at--;
  }
  memcpy(o, acc, sizeof acc);
  gsec_wipe(chunk, sizeof chunk);
  gsec_wipe(acc, sizeof acc);
}

/* SHAKE256 of dom4(flag, ctx), then up to three strings, to 114 bytes. */
static GSEC_Result dom_hash(unsigned char out[114], unsigned flag,
    const void * ctx, size_t ctx_len, const void * a, size_t a_len,
    const void * b, size_t b_len, const void * m, size_t m_len) {
  static const unsigned char name[8] = {
      'S', 'i', 'g', 'E', 'd', '4', '4', '8'};
  unsigned char tag[2];
  GSEC_Shake256 h;
  GSEC_Result result;

  tag[0] = (unsigned char)flag;
  tag[1] = (unsigned char)ctx_len;
  result = gsec_shake256_init(&h);
  if (result == GSEC_OK) {
    result = shake256_update_body(&h, name, sizeof name);
  }
  if (result == GSEC_OK) {
    result = shake256_update_body(&h, tag, sizeof tag);
  }
  if (result == GSEC_OK && ctx_len != 0) {
    result = shake256_update_body(&h, ctx, ctx_len);
  }
  if (result == GSEC_OK && a_len != 0) {
    result = shake256_update_body(&h, a, a_len);
  }
  if (result == GSEC_OK && b_len != 0) {
    result = shake256_update_body(&h, b, b_len);
  }
  if (result == GSEC_OK && m_len != 0) {
    result = shake256_update_body(&h, m, m_len);
  }
  if (result == GSEC_OK) {
    result = shake256_squeeze_body(&h, out, 114);
  }
  gsec_wipe(&h, sizeof h);
  return result;
}

/* The secret scalar, clamped, and the prefix that nonces are hashed from. */
static GSEC_Result expand(const unsigned char seed[57], unsigned char s[56],
    unsigned char prefix[57]) {
  unsigned char h[114];
  GSEC_Result result = shake256_body(seed, 57, h, sizeof h);

  if (result == GSEC_OK) {
    h[0] &= 252u;
    h[55] |= 128u;
    memcpy(s, h, 56);
    memcpy(prefix, h + 57, 57);
  }
  gsec_wipe(h, sizeof h);
  return result;
}

static void base_mult(unsigned char out[57], const unsigned char s[56]) {
  ge448 base;
  ge448 p;

  ge_base(&base);
  ge_scalarmult(&p, s, &base);
  ge_encode(out, &p);
  gsec_wipe(&p, sizeof p);
}

GSEC_OUT_OF_LINE
static GSEC_Result public_body(const void * seed, void * out) {
  unsigned char s[56];
  unsigned char prefix[57];
  unsigned char a[57];
  GSEC_Result result;

  if (seed == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  result = expand((const unsigned char *)seed, s, prefix);
  if (result == GSEC_OK) {
    base_mult(a, s);
    memcpy(out, a, sizeof a);
  } else {
    gsec_wipe(out, GSEC_ED448_LEN);
  }
  gsec_wipe(s, sizeof s);
  gsec_wipe(prefix, sizeof prefix);
  return result;
}

GSEC_OUT_OF_LINE
static GSEC_Result keygen_body(void * seed, void * out) {
  unsigned char draw[57];
  GSEC_Result result;

  if (seed == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  result = gsec_random_bytes(draw, sizeof draw, NULL);
  if (result == GSEC_OK) {
    result = public_body(draw, out);
  }
  if (result == GSEC_OK) {
    memcpy(seed, draw, sizeof draw);
  } else {
    gsec_wipe(seed, GSEC_ED448_LEN);
    gsec_wipe(out, GSEC_ED448_LEN);
  }
  gsec_wipe(draw, sizeof draw);
  return result;
}

GSEC_OUT_OF_LINE
static GSEC_Result sign_body(const void * seed, const void * data, size_t n,
    const void * ctx, size_t ctx_len, unsigned prehash, void * out) {
  unsigned char s[56];
  unsigned char prefix[57];
  unsigned char a[57];
  unsigned char sig[114];
  unsigned char wide[114];
  unsigned char rb[56];
  unsigned char ph[64];
  uint64_t r[CURVE448_N];
  uint64_t k[CURVE448_N];
  uint64_t x[CURVE448_N];
  const void * m = data;
  size_t m_len = n;
  GSEC_Result result = GSEC_OK;

  if (seed == NULL || out == NULL || (data == NULL && n != 0) ||
      (ctx == NULL && ctx_len != 0) || ctx_len > 255) {
    return GSEC_ERR_INVALID;
  }
  if (prehash) {
    result = shake256_body(data, n, ph, sizeof ph);
    m = ph;
    m_len = sizeof ph;
  }
  if (result == GSEC_OK) {
    result = expand((const unsigned char *)seed, s, prefix);
  }
  if (result == GSEC_OK) {
    base_mult(a, s);
    result = dom_hash(wide, prehash, ctx, ctx_len, prefix, sizeof prefix, NULL,
        0, m, m_len);
  }
  if (result == GSEC_OK) {
    sc_reduce(r, wide, sizeof wide);
    curve448_store(rb, r);
    base_mult(sig, rb);
    result = dom_hash(wide, prehash, ctx, ctx_len, sig, 57, a, sizeof a, m,
        m_len);
  }
  if (result == GSEC_OK) {
    /* S = r + k s mod L. */
    sc_reduce(k, wide, sizeof wide);
    sc_reduce(x, s, sizeof s);
    gsec_mont_mul(x, x, k, &CURVE448_L, CURVE448_N);
    gsec_mont_to(x, x, &CURVE448_L, CURVE448_N);
    gsec_mont_add(x, x, r, &CURVE448_L, CURVE448_N);
    curve448_store(sig + 57, x);
    sig[113] = 0;
    memcpy(out, sig, sizeof sig);
  } else {
    gsec_wipe(out, GSEC_ED448_SIG_LEN);
  }
  gsec_wipe(s, sizeof s);
  gsec_wipe(prefix, sizeof prefix);
  gsec_wipe(wide, sizeof wide);
  gsec_wipe(rb, sizeof rb);
  gsec_wipe(r, sizeof r);
  gsec_wipe(x, sizeof x);
  return result;
}

/* Everything here is public. */
static GSEC_Result verify_body(const void * public_key, const void * data,
    size_t n, const void * sig, const void * ctx, size_t ctx_len,
    unsigned prehash) {
  const unsigned char * sg = (const unsigned char *)sig;
  unsigned char wide[114];
  unsigned char kb[56];
  unsigned char check[57];
  unsigned char ph[64];
  uint64_t s[CURVE448_N];
  uint64_t k[CURVE448_N];
  ge448 a, r, base, sb, ka;
  fe448 zero;
  const void * m = data;
  size_t m_len = n;
  GSEC_Result result = GSEC_OK;

  if (public_key == NULL || sig == NULL || (data == NULL && n != 0) ||
      (ctx == NULL && ctx_len != 0) || ctx_len > 255) {
    return GSEC_ERR_INVALID;
  }
  /* S below L, so its last byte is zero. */
  curve448_load(s, sg + 57, 56);
  if (sg[113] != 0 || !gsec_limbs_below(s, CURVE448_L.m, CURVE448_N) ||
      !ge_decode(&a, (const unsigned char *)public_key) ||
      !ge_decode(&r, sg)) {
    return GSEC_ERR_INVALID;
  }
  if (prehash) {
    result = shake256_body(data, n, ph, sizeof ph);
    m = ph;
    m_len = sizeof ph;
  }
  if (result == GSEC_OK) {
    result = dom_hash(
        wide, prehash, ctx, ctx_len, sg, 57, public_key, 57, m, m_len);
  }
  if (result != GSEC_OK) {
    return result;
  }
  sc_reduce(k, wide, sizeof wide);
  curve448_store(kb, k);
  /* [S]B - [k]A is R, without the cofactor, as ed25519.c checks it. */
  memset(&zero, 0, sizeof zero);
  fe448_sub(&a.x, &zero, &a.x);
  ge_base(&base);
  ge_scalarmult(&sb, sg + 57, &base);
  ge_scalarmult(&ka, kb, &a);
  ge_add(&sb, &sb, &ka);
  ge_encode(check, &sb);
  return gsec_equal(check, sg, sizeof check);
}

GSEC_OUT_OF_LINE static GSEC_Result ed448_public_body(
    const void * seed, void * out) {
  GSEC_Result result = public_body(seed, out);

  curve448_burn();
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ed448_keygen_body(
    void * seed, void * out) {
  GSEC_Result result = keygen_body(seed, out);

  curve448_burn();
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ed448_sign_body(const void * seed,
    const void * data, size_t n, const void * ctx, size_t ctx_len,
    uint32_t prehash, void * out) {
  GSEC_Result result =
      sign_body(seed, data, n, ctx, ctx_len, prehash, out);

  curve448_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(ed448_public_body, const void *, seed, void *, out)
GSEC_ON_PRIVATE_STACK(ed448_keygen_body, void *, seed, void *, out)
GSEC_ON_PRIVATE_STACK(ed448_sign_body, const void *, seed, const void *, data,
    size_t, n, const void *, ctx, size_t, ctx_len, uint32_t, prehash, void *,
    out)

GSEC_Result gsec_ed448_public(const void * seed, void * out) {
  return registers_clear_then(ed448_public_body_private(seed, out));
}

GSEC_Result gsec_ed448_keygen(void * seed, void * out) {
  return registers_clear_then(ed448_keygen_body_private(seed, out));
}

GSEC_Result gsec_ed448_sign(
    const void * seed, const void * data, size_t n, void * out) {
  return registers_clear_then(
      ed448_sign_body_private(seed, data, n, NULL, 0, 0, out));
}

GSEC_Result gsec_ed448_ctx_sign(const void * seed, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * out) {
  return registers_clear_then(
      ed448_sign_body_private(seed, data, n, ctx, ctx_len, 0, out));
}

GSEC_Result gsec_ed448_ph_sign(const void * seed, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * out) {
  return registers_clear_then(
      ed448_sign_body_private(seed, data, n, ctx, ctx_len, 1, out));
}

GSEC_Result gsec_ed448_verify(const void * public_key, const void * data,
    size_t n, const void * sig) {
  return verify_body(public_key, data, n, sig, NULL, 0, 0);
}

GSEC_Result gsec_ed448_ctx_verify(const void * public_key, const void * data,
    size_t n, const void * sig, const void * ctx, size_t ctx_len) {
  return verify_body(public_key, data, n, sig, ctx, ctx_len, 0);
}

GSEC_Result gsec_ed448_ph_verify(const void * public_key, const void * data,
    size_t n, const void * sig, const void * ctx, size_t ctx_len) {
  return verify_body(public_key, data, n, sig, ctx, ctx_len, 1);
}
