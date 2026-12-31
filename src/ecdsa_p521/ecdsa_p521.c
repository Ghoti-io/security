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
 * ECDSA P-521. The nonce is RFC 6979, so signing does not read the
 * entropy source. The scalar arithmetic is src/p521/sc_p521.c.
 *
 * The files of the three curves are one text with the names changed, and
 * check-mirror fails when they are not.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/ecdsa_p521.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha512.h>

#include "../core/burn_probe.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../core/unwrapped.h"
#include "../ec/burn.h"
#include "../ecdsa/rfc6979.h"
#include "../p521/p521_point.h"
#include "../p521/p521_vartime.h"
#include "../p521/sc_p521.h"

#include <string.h>

#if defined(GSEC_CT_TEST)
#include <valgrind/memcheck.h>
#endif

#define LEN GSEC_ECDSA_P521_LEN
#define DIGEST_LEN_MIN 20u
#define DIGEST_LEN_MAX 64u

static const unsigned char ZERO[LEN];

static int publish(uint32_t bit) {
#if defined(GSEC_CT_TEST)
  VALGRIND_MAKE_MEM_DEFINED(&bit, sizeof bit);
#endif
  return bit != 0;
}

/* In the range 1 to n - 1. The answer is public. */
static int scalar_ok(const unsigned char in[LEN], sc_p521 * d) {
  sc_p521_set_bytes(d, in);
  return publish(sc_p521_lt_n(d)) && gsec_equal(in, ZERO, LEN) != GSEC_OK;
}

GSEC_OUT_OF_LINE
static GSEC_Result public_body(const void * scalar, void * out) {
  unsigned char scalar_copy[LEN];
  unsigned char raw[GSEC_ECDSA_P521_PUBLIC_LEN];
  sc_p521 d;
  fe_p521 x;
  fe_p521 y;

  if (scalar == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  memcpy(scalar_copy, scalar, sizeof scalar_copy);
  if (!scalar_ok(scalar_copy, &d) ||
      !p521_scalarmult_base(&x, &y, scalar_copy)) {
    gsec_wipe(scalar_copy, sizeof scalar_copy);
    gsec_wipe(&d, sizeof d);
    gsec_wipe(out, GSEC_ECDSA_P521_PUBLIC_LEN);
    return GSEC_ERR_INVALID;
  }
  fe_p521_to_bytes(raw, &x);
  fe_p521_to_bytes(raw + LEN, &y);
  memcpy(out, raw, sizeof raw);
  gsec_wipe(scalar_copy, sizeof scalar_copy);
  gsec_wipe(&d, sizeof d);
  gsec_wipe(&x, sizeof x);
  gsec_wipe(&y, sizeof y);
  gsec_wipe(raw, sizeof raw);
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdsa_p521_public_body(
    const void * scalar, void * out) {
  GSEC_Result result = public_body(scalar, out);

  p521_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(ecdsa_p521_public_body, const void *, scalar, void *, out)

GSEC_Result gsec_ecdsa_p521_public(const void * scalar, void * out) {
  return registers_clear_then(ecdsa_p521_public_body_private(scalar, out));
}

GSEC_OUT_OF_LINE
static GSEC_Result keygen_body(void * scalar, void * out) {
  unsigned char draw[LEN];
  sc_p521 d;
  GSEC_Result result = GSEC_ERR_INTERNAL;
  int attempt;

  if (scalar == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  /* A draw is out of range once in 2^32 tries at the most, and which draws
   * were is independent of the one that is kept. */
  for (attempt = 0; attempt < 8; attempt++) {
    result = gsec_random_bytes(draw, sizeof draw, NULL);
    if (result != GSEC_OK) {
      break;
    }
    /* No draw has more bits than the order. */
    draw[0] &= (unsigned char)(0xffu >> (8u * LEN - SC_P521_BITS));
    if (scalar_ok(draw, &d)) {
      result = public_body(draw, out);
      break;
    }
    result = GSEC_ERR_INTERNAL;
  }
  if (result == GSEC_OK) {
    memcpy(scalar, draw, sizeof draw);
  } else {
    gsec_wipe(scalar, LEN);
    gsec_wipe(out, GSEC_ECDSA_P521_PUBLIC_LEN);
  }
  gsec_wipe(draw, sizeof draw);
  gsec_wipe(&d, sizeof d);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdsa_p521_keygen_body(
    void * scalar, void * out) {
  GSEC_Result result = keygen_body(scalar, out);

  p521_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(ecdsa_p521_keygen_body, void *, scalar, void *, out)

GSEC_Result gsec_ecdsa_p521_keygen(void * scalar, void * out) {
  return registers_clear_then(ecdsa_p521_keygen_body_private(scalar, out));
}

GSEC_OUT_OF_LINE
static GSEC_Result sign_digest_body(const void * scalar, uint32_t hash,
    const void * digest, size_t digest_len, void * sig) {
  unsigned char scalar_copy[LEN];
  unsigned char bits[LEN];
  Rfc6979 nonce;
  sc_p521 d;
  sc_p521 e;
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
    gsec_wipe(sig, GSEC_ECDSA_P521_SIG_LEN);
    return GSEC_ERR_INVALID;
  }
  rfc6979_bits2int(bits, SC_P521_BITS, (const unsigned char *)digest, digest_len);
  sc_p521_reduce_bytes(&e, bits);
  sc_p521_to_bytes(bits, &e);
  result = rfc6979_init(&nonce, hash, SC_P521_BITS, scalar_copy, bits);
  for (attempt = 0; attempt < 8 && result == GSEC_OK && !done; attempt++) {
    unsigned char kb[LEN];
    unsigned char rb[LEN];
    unsigned char sb[LEN];
    sc_p521 k;
    sc_p521 r;
    sc_p521 s;
    sc_p521 rd;
    sc_p521 sum;
    sc_p521 kinv;
    sc_p521 neg;
    p521_point R;
    fe_p521 x;
    fe_p521 y;

    result = rfc6979_next(&nonce, kb);
    if (result != GSEC_OK) {
      gsec_wipe(kb, sizeof kb);
      break;
    }
    if (scalar_ok(kb, &k)) {
      p521_scalarmult_base_proj(&R, kb);
      if (p521_point_affine(&x, &y, &R)) {
        fe_p521_to_bytes(rb, &x);
        sc_p521_reduce_bytes(&r, rb);
        sc_p521_to_bytes(rb, &r);
        sc_p521_mul(&rd, &r, &d);
        sc_p521_add(&sum, &e, &rd);
        sc_p521_inv(&kinv, &k);
        sc_p521_mul(&s, &kinv, &sum);
        memset(&neg, 0, sizeof neg);
        sc_p521_sub(&neg, &neg, &s);
        sc_p521_cmov(&s, &neg, sc_p521_gt_half(&s));
        sc_p521_to_bytes(sb, &s);
        if (gsec_equal(rb, ZERO, LEN) != GSEC_OK &&
            gsec_equal(sb, ZERO, LEN) != GSEC_OK) {
          memcpy(sig, rb, LEN);
          memcpy((unsigned char *)sig + LEN, sb, LEN);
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
      gsec_wipe(&R, sizeof R);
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
    gsec_wipe(sig, GSEC_ECDSA_P521_SIG_LEN);
  }
  gsec_wipe(scalar_copy, sizeof scalar_copy);
  gsec_wipe(bits, sizeof bits);
  gsec_wipe(&nonce, sizeof nonce);
  gsec_wipe(&d, sizeof d);
  gsec_wipe(&e, sizeof e);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdsa_p521_sign_digest_body(
    const void * scalar, uint32_t hash, const void * digest, size_t digest_len,
    void * sig) {
  GSEC_Result result = sign_digest_body(scalar, hash, digest, digest_len, sig);

  p521_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(ecdsa_p521_sign_digest_body, const void *, scalar,
    uint32_t, hash, const void *, digest, size_t, digest_len, void *, sig)

GSEC_Result gsec_ecdsa_p521_sign_digest(const void * scalar, uint32_t hash,
    const void * digest, size_t digest_len, void * sig) {
  return registers_clear_then(ecdsa_p521_sign_digest_body_private(
      scalar, hash, digest, digest_len, sig));
}

GSEC_OUT_OF_LINE static GSEC_Result ecdsa_p521_sign_body(
    const void * scalar, const void * msg, size_t msg_len, void * sig) {
  unsigned char digest[GSEC_SHA512_DIGEST_LEN];
  GSEC_Result result;

  if (scalar == NULL || sig == NULL || (msg == NULL && msg_len != 0)) {
    return GSEC_ERR_INVALID;
  }
  result = sha512_body(msg, msg_len, digest);
  if (result == GSEC_OK) {
    result = gsec_ecdsa_p521_sign_digest(scalar, GSEC_HMAC_SHA512, digest,
        sizeof digest, sig);
  } else {
    gsec_wipe(sig, GSEC_ECDSA_P521_SIG_LEN);
  }
  gsec_wipe(digest, sizeof digest);
  return result;
}

GSEC_ON_PRIVATE_STACK(ecdsa_p521_sign_body, const void *, scalar, const void *,
    msg, size_t, msg_len, void *, sig)

GSEC_Result gsec_ecdsa_p521_sign(
    const void * scalar, const void * msg, size_t msg_len, void * sig) {
  return registers_clear_then(
      ecdsa_p521_sign_body_private(scalar, msg, msg_len, sig));
}

/* Everything here is public. */
GSEC_Result gsec_ecdsa_p521_verify_digest(const void * pub,
    const void * digest, size_t digest_len, const void * sig) {
  const unsigned char * rs = (const unsigned char *)sig;
  unsigned char bits[LEN];
  unsigned char u1b[LEN];
  unsigned char u2b[LEN];
  sc_p521 e;
  sc_p521 r;
  sc_p521 s;
  sc_p521 w;
  sc_p521 u1;
  sc_p521 u2;
  p521_point Q;

  if (pub == NULL || digest == NULL || sig == NULL ||
      digest_len < DIGEST_LEN_MIN || digest_len > DIGEST_LEN_MAX) {
    return GSEC_ERR_INVALID;
  }
  if (!scalar_ok(rs, &r) || !scalar_ok(rs + LEN, &s) ||
      !p521_point_decode(&Q, pub)) {
    return GSEC_ERR_MISMATCH;
  }
  rfc6979_bits2int(bits, SC_P521_BITS, (const unsigned char *)digest, digest_len);
  sc_p521_reduce_bytes(&e, bits);
  sc_p521_inv(&w, &s);
  sc_p521_mul(&u1, &e, &w);
  sc_p521_mul(&u2, &r, &w);
  sc_p521_to_bytes(u1b, &u1);
  sc_p521_to_bytes(u2b, &u2);
  return p521_verify_vartime(u1b, u2b, &Q, rs) ? GSEC_OK : GSEC_ERR_MISMATCH;
}

GSEC_Result gsec_ecdsa_p521_verify(const void * pub, const void * msg,
    size_t msg_len, const void * sig) {
  unsigned char digest[GSEC_SHA512_DIGEST_LEN];
  GSEC_Result result;

  if (pub == NULL || sig == NULL || (msg == NULL && msg_len != 0)) {
    return GSEC_ERR_INVALID;
  }
  result = sha512_body(msg, msg_len, digest);
  if (result == GSEC_OK) {
    result = gsec_ecdsa_p521_verify_digest(pub, digest, sizeof digest, sig);
  }
  return result;
}
