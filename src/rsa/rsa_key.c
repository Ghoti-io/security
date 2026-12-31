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
 * RSA key objects. A public key keeps the Montgomery constants of its modulus;
 * a private key keeps the same for n, p, and q and takes private operations
 * through the Chinese remainder theorem (RFC 8017 section 5.1.2). A key is
 * not changed after it is made, so any number of threads may use one. A
 * private key is made here from a caller's numbers, or by rsa_keygen.c, and
 * its numbers can be written out again.
 *
 * A private key is checked when it is made: n is p * q, qInv is the inverse
 * of q modulo p, e dP is 1 modulo p - 1 and e dQ is 1 modulo q - 1, d is dP
 * modulo p - 1 and dQ modulo q - 1, and a private operation on a fixed value
 * is undone by the public exponent. None of that shows that p and q are
 * prime.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/allocator.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>

#include "../core/private_stack.h"
#include "../core/registers.h"
#include "bn.h"
#include "rsa_key.h"
#include "rsa_pad.h"

#include <string.h>

GSEC_Result rsa_public_init(rsa_public * pub, const bn * mod,
    const unsigned char * exp, size_t e_len, size_t k) {
  if (!bn_mont_init(&pub->n, mod, k)) {
    return GSEC_ERR_INVALID;
  }
  memset(pub->e, 0, sizeof pub->e);
  memcpy(pub->e, exp, e_len);
  pub->e_len = e_len;
  pub->k = k;
  pub->top = (unsigned char)(mod->v[(k - 1u) / BN_LIMB_BYTES] >>
      (((k - 1u) % BN_LIMB_BYTES) * 8u));
  return GSEC_OK;
}

static void release(const GSEC_Allocator * alloc, void * p, size_t n) {
  gsec_wipe(p, n);
  alloc->free_fn(alloc->ctx, p);
}

static void * take(const GSEC_Allocator * alloc, size_t n) {
  return alloc->calloc_fn(alloc->ctx, 1, n);
}

GSEC_Result rsa_public_key_new_internal(const GSEC_Allocator * alloc,
    const void * n, size_t n_len, const void * e, size_t e_len,
    GSEC_RsaPublicKey ** key) {
  GSEC_RsaPublicKey * made;
  bn mod;
  const unsigned char * exp = NULL;
  size_t exp_len = 0;
  size_t k = 0;
  GSEC_Result result;

  if (key == NULL) {
    return GSEC_ERR_INVALID;
  }
  *key = NULL;
  result = rsa_load_public(&mod, &exp, &exp_len, n, n_len, e, e_len, &k);
  if (result != GSEC_OK) {
    return result;
  }
  made = (GSEC_RsaPublicKey *)take(alloc, sizeof *made);
  if (made == NULL) {
    return GSEC_ERR_OOM;
  }
  result = rsa_public_init(&made->pub, &mod, exp, exp_len, k);
  if (result != GSEC_OK) {
    release(alloc, made, sizeof *made);
    return result;
  }
  made->alloc = alloc;
  *key = made;
  return GSEC_OK;
}

GSEC_Result gsec_rsa_public_key_new(const void * n, size_t n_len,
    const void * e, size_t e_len, GSEC_RsaPublicKey ** key) {
  return rsa_public_key_new_internal(gsec_allocator_default(), n, n_len, e,
      e_len, key);
}

void gsec_rsa_public_key_free(GSEC_RsaPublicKey * key) {
  if (key != NULL) {
    release(key->alloc, key, sizeof *key);
  }
}

size_t gsec_rsa_public_key_size(const GSEC_RsaPublicKey * key) {
  return key == NULL ? 0 : key->pub.k;
}

/* A prime as the parts give it, without its leading zeros. How long the
 * primes are is not a secret. */
static GSEC_Result load_prime(bn * out, size_t * nbytes, const void * raw,
    size_t raw_len, size_t k) {
  const unsigned char * p = (const unsigned char *)raw;
  size_t n = raw_len;

  if (raw == NULL || raw_len == 0) {
    return GSEC_ERR_INVALID;
  }
  if (raw_len > GSEC_RSA_MODULUS_MAX + 8u) {
    return GSEC_ERR_LIMIT;
  }
  while (n > 0 && !rsa_publish(bn_fold(p[0]))) {
    p++;
    n--;
  }
  if (n == 0 || n > k) {
    return GSEC_ERR_INVALID;
  }
  if (!bn_from_be(out, p, n)) {
    return GSEC_ERR_LIMIT;
  }
  *nbytes = n;
  return GSEC_OK;
}

/* a mod m for a below R, out of Montgomery form. */
static void reduce_narrow(bn * out, const bn * a, const bn_mont * ctx) {
  bn_reduce(out, a->v, a->n, ctx);
}

/* All of p q: each prime may be up to the modulus's width, so the product may
 * be up to twice as long as n, and none of it is left out. */
uint32_t rsa_is_product(const bn * n, const bn * p, const bn * q) {
  bn_limb product[2 * BN_LIMBS];
  bn_limb diff = 0;
  bn zero;
  int limbs = 2 * p->n;
  int i;

  if (n->n > limbs) {
    return 0;
  }
  memset(&zero, 0, sizeof zero);
  zero.n = p->n;
  bn_mul_add(product, limbs, p, q, &zero);
  for (i = 0; i < limbs; i++) {
    diff |= product[i] ^ (i < n->n ? n->v[i] : 0);
  }
  gsec_wipe(product, sizeof product[0] * (size_t)limbs);
  return bn_fold(diff) ^ 1u;
}

/* Whether n is p * q and qInv * q is 1 modulo p. crt->qinv holds qInv as
 * loaded on the way in, and its Montgomery form on the way out. */
static int consistent(const rsa_public * pub, rsa_crt * crt) {
  uint32_t product;
  bn q_mod_p;
  bn check;
  bn form;
  int good;

  product = rsa_is_product(&pub->n.mod, &crt->p.mod, &crt->q.mod);
  reduce_narrow(&q_mod_p, &crt->q.mod, &crt->p);
  bn_modmul(&check, &crt->qinv, &q_mod_p, &crt->p);
  check.v[0] ^= 1u;
  good = rsa_publish(product & (bn_nonzero(&check) ^ 1u));
  bn_mont_mul(&form, &crt->qinv, &crt->p.rr, &crt->p);
  crt->qinv = form;
  gsec_wipe(&q_mod_p, sizeof q_mod_p);
  gsec_wipe(&check, sizeof check);
  gsec_wipe(&form, sizeof form);
  return good;
}

/* p - 1, for a prime p. It is odd, so no borrow is involved. */
static void order_of(bn * out, const bn_mont * prime) {
  *out = prime->mod;
  out->v[0] ^= 1u;
}

/* 1 when e times exponent is 1 modulo prime - 1 (RFC 8017 section 3.2), which
 * is what makes it the exponent that undoes e modulo the prime. Trying the key
 * on a value does not show that: a value's order can divide a proper part of
 * prime - 1, and then an exponent that is wrong by that part passes. */
static uint32_t undoes_e(const rsa_public * pub, const bn_mont * prime,
    const bn * exponent) {
  bn_limb product[2 * BN_LIMBS];
  bn order;
  bn wide = *exponent;
  bn e;
  bn zero;
  bn rest;
  int width;
  int limbs;
  uint32_t good;

  order_of(&order, prime);
  /* At most GSEC_RSA_EXPONENT_MAX bytes, which every bn holds. */
  (void)bn_from_be(&e, pub->e, pub->e_len);
  width = e.n > exponent->n ? e.n : exponent->n;
  limbs = exponent->n + e.n;
  limbs = limbs < 2 * width ? limbs : 2 * width;
  wide.n = width;
  e.n = width;
  memset(&zero, 0, sizeof zero);
  zero.n = width;
  bn_mul_add(product, limbs, &wide, &e, &zero);
  bn_rem_ct(&rest, product, limbs, &order);
  rest.v[0] ^= 1u;
  good = bn_nonzero(&rest) ^ 1u;
  gsec_wipe(product, sizeof product[0] * (size_t)limbs);
  gsec_wipe(&order, sizeof order);
  gsec_wipe(&wide, sizeof wide);
  gsec_wipe(&rest, sizeof rest);
  return good;
}

/* 1 when d is exponent modulo prime - 1. */
static uint32_t reduces_to(const bn * d, const bn_mont * prime,
    const bn * exponent) {
  bn order;
  bn rest;
  uint32_t good;

  order_of(&order, prime);
  bn_rem_ct(&rest, d->v, d->n, &order);
  good = bn_same(&rest, exponent);
  gsec_wipe(&order, sizeof order);
  gsec_wipe(&rest, sizeof rest);
  return good;
}

/*
 * Whether dP and dQ go with e, and d with them. d is used for one thing when
 * the primes are known, the message that stands for a bad PKCS#1 v1.5
 * padding, and whoever can guess d can tell that message from a real one. A d
 * that is dP modulo p - 1 and dQ modulo q - 1 is a private exponent, whether
 * it was reduced modulo lambda(n) or modulo phi(n).
 */
static int exponents_agree(const GSEC_RsaPrivateKey * key) {
  return rsa_publish(undoes_e(&key->pub, &key->crt.p, &key->crt.dp) &
      undoes_e(&key->pub, &key->crt.q, &key->crt.dq) &
      reduces_to(&key->d, &key->crt.p, &key->crt.dp) &
      reduces_to(&key->d, &key->crt.q, &key->crt.dq));
}

/* Whether a private operation on 2 is undone by the public exponent: a run of
 * the arithmetic the key will be used with, which also refuses most keys whose
 * p or q is not prime. */
static int round_trips(const GSEC_RsaPrivateKey * key) {
  rsa_private priv;
  bn two;
  bn x;
  bn back;
  int good;

  priv.pub = &key->pub;
  priv.d = &key->d;
  priv.crt = &key->crt;
  memset(&two, 0, sizeof two);
  two.n = key->pub.n.mod.n;
  two.v[0] = 2;
  rsa_private_exp(&x, &two, &priv);
  bn_modexp(&back, &x, key->pub.e, key->pub.e_len, &key->pub.n);
  good = rsa_publish(bn_same(&back, &two));
  gsec_wipe(&x, sizeof x);
  gsec_wipe(&back, sizeof back);
  return good;
}

int rsa_private_key_check(GSEC_RsaPrivateKey * key) {
  return consistent(&key->pub, &key->crt) && exponents_agree(key) &&
      round_trips(key);
}

static GSEC_Result fill(GSEC_RsaPrivateKey * key,
    const GSEC_RsaPrivateParts * parts) {
  bn mod;
  bn p;
  bn q;
  const unsigned char * exp = NULL;
  size_t exp_len = 0;
  size_t k = 0;
  size_t p_bytes = 0;
  size_t q_bytes = 0;
  GSEC_Result result;

  result = rsa_load_public(&mod, &exp, &exp_len, parts->n, parts->n_len,
      parts->e, parts->e_len, &k);
  if (result == GSEC_OK) {
    result = rsa_public_init(&key->pub, &mod, exp, exp_len, k);
  }
  if (result == GSEC_OK) {
    result = rsa_load_private(&key->d, &mod, parts->d, parts->d_len);
  }
  if (result == GSEC_OK) {
    result = load_prime(&p, &p_bytes, parts->p, parts->p_len, k);
  }
  if (result == GSEC_OK) {
    result = load_prime(&q, &q_bytes, parts->q, parts->q_len, k);
  }
  if (result == GSEC_OK) {
    /* One width for both primes, so that n is below p * R and q * R. */
    int width = p.n > q.n ? p.n : q.n;

    p.n = width;
    q.n = width;
    if (!bn_mont_init(&key->crt.p, &p, p_bytes) ||
        !bn_mont_init(&key->crt.q, &q, q_bytes)) {
      result = GSEC_ERR_INVALID;
    }
  }
  if (result == GSEC_OK) {
    result = rsa_load_private(&key->crt.dp, &key->crt.p.mod, parts->dp,
        parts->dp_len);
  }
  if (result == GSEC_OK) {
    result = rsa_load_private(&key->crt.dq, &key->crt.q.mod, parts->dq,
        parts->dq_len);
  }
  if (result == GSEC_OK) {
    result = rsa_load_private(&key->crt.qinv, &key->crt.p.mod, parts->qinv,
        parts->qinv_len);
  }
  if (result == GSEC_OK && !rsa_private_key_check(key)) {
    result = GSEC_ERR_INVALID;
  }
  key->p_len = p_bytes;
  key->q_len = q_bytes;
  gsec_wipe(&p, sizeof p);
  gsec_wipe(&q, sizeof q);
  return result;
}

RSA_BODY static GSEC_Result make_private_key(const GSEC_Allocator * alloc,
    const GSEC_RsaPrivateParts * parts, GSEC_RsaPrivateKey ** key) {
  GSEC_RsaPrivateKey * made;
  GSEC_Result result;

  if (key == NULL) {
    return GSEC_ERR_INVALID;
  }
  *key = NULL;
  if (parts == NULL) {
    return GSEC_ERR_INVALID;
  }
  made = (GSEC_RsaPrivateKey *)take(alloc, sizeof *made);
  if (made == NULL) {
    return GSEC_ERR_OOM;
  }
  result = fill(made, parts);
  if (result != GSEC_OK) {
    release(alloc, made, sizeof *made);
    return result;
  }
  made->alloc = alloc;
  *key = made;
  return GSEC_OK;
}

GSEC_Result rsa_private_key_new_internal(const GSEC_Allocator * alloc,
    const GSEC_RsaPrivateParts * parts, GSEC_RsaPrivateKey ** key) {
  GSEC_Result result = make_private_key(alloc, parts, key);

  rsa_burn();
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_key_new_body(
    const GSEC_RsaPrivateParts * parts, GSEC_RsaPrivateKey ** key) {
  return rsa_private_key_new_internal(gsec_allocator_default(), parts, key);
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_new_body, const GSEC_RsaPrivateParts *,
    parts, GSEC_RsaPrivateKey **, key)

GSEC_Result gsec_rsa_private_key_new(
    const GSEC_RsaPrivateParts * parts, GSEC_RsaPrivateKey ** key) {
  return registers_clear_then(rsa_private_key_new_body_private(parts, key));
}

void gsec_rsa_private_key_free(GSEC_RsaPrivateKey * key) {
  if (key != NULL) {
    release(key->alloc, key, sizeof *key);
  }
}

size_t gsec_rsa_private_key_size(const GSEC_RsaPrivateKey * key) {
  return key == NULL ? 0 : key->pub.k;
}

/* The numbers of a key, one after another in buf, and parts pointing at them.
 * The order and the lengths are public; the copies take the same time whatever
 * the numbers are. */
RSA_BODY static GSEC_Result export_key(const GSEC_RsaPrivateKey * key,
    void * buf, size_t buf_len, GSEC_RsaPrivateParts * parts) {
  unsigned char * at = (unsigned char *)buf;
  size_t k;
  size_t p_len;
  size_t q_len;
  bn one;
  bn qinv;

  if (parts == NULL) {
    return GSEC_ERR_INVALID;
  }
  memset(parts, 0, sizeof *parts);
  if (key == NULL || buf == NULL) {
    return GSEC_ERR_INVALID;
  }
  k = key->pub.k;
  p_len = key->p_len;
  q_len = key->q_len;
  if (buf_len < 2u * k + key->pub.e_len + 3u * p_len + 2u * q_len) {
    return GSEC_ERR_LIMIT;
  }

  parts->n = at;
  parts->n_len = k;
  bn_to_be(at, k, &key->pub.n.mod);
  at += k;
  parts->e = at;
  parts->e_len = key->pub.e_len;
  memcpy(at, key->pub.e, key->pub.e_len);
  at += key->pub.e_len;
  parts->d = at;
  parts->d_len = k;
  bn_to_be(at, k, &key->d);
  at += k;
  parts->p = at;
  parts->p_len = p_len;
  bn_to_be(at, p_len, &key->crt.p.mod);
  at += p_len;
  parts->q = at;
  parts->q_len = q_len;
  bn_to_be(at, q_len, &key->crt.q.mod);
  at += q_len;
  parts->dp = at;
  parts->dp_len = p_len;
  bn_to_be(at, p_len, &key->crt.dp);
  at += p_len;
  parts->dq = at;
  parts->dq_len = q_len;
  bn_to_be(at, q_len, &key->crt.dq);
  at += q_len;
  parts->qinv = at;
  parts->qinv_len = p_len;
  memset(&one, 0, sizeof one);
  one.n = key->crt.p.mod.n;
  one.v[0] = 1;
  bn_mont_mul(&qinv, &key->crt.qinv, &one, &key->crt.p);
  bn_to_be(at, p_len, &qinv);
  gsec_wipe(&qinv, sizeof qinv);
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_key_export_body(
    const GSEC_RsaPrivateKey * key, void * buf, size_t buf_len,
    GSEC_RsaPrivateParts * parts) {
  GSEC_Result result = export_key(key, buf, buf_len, parts);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_export_body, const GSEC_RsaPrivateKey *,
    key, void *, buf, size_t, buf_len, GSEC_RsaPrivateParts *, parts)

GSEC_Result gsec_rsa_private_key_export(const GSEC_RsaPrivateKey * key,
    void * buf, size_t buf_len, GSEC_RsaPrivateParts * parts) {
  return registers_clear_then(
      rsa_private_key_export_body_private(key, buf, buf_len, parts));
}
