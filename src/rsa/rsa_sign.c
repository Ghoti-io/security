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
 * RSA signing. The private exponent is raised with bn_modexp_ct. The base
 * is m * r^e, and the result is multiplied by the inverse of r, so the
 * signature bytes are still m^d mod n. r comes from the kernel generator.
 * A factor shared with the modulus would not invert; the public exponent
 * checks the signature, and eight failures return an internal error
 * rather than a value that does not verify.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/random.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>

#include "../core/private_stack.h"
#include "../core/registers.h"
#include "bn.h"
#include "rsa_key.h"
#include "rsa_pad.h"

#include <string.h>

#if defined(GSEC_CT_TEST)
#include <valgrind/memcheck.h>
#endif

int rsa_publish(uint32_t bit) {
#if defined(GSEC_CT_TEST)
  VALGRIND_MAKE_MEM_DEFINED(&bit, sizeof bit);
#endif
  return bit != 0;
}

GSEC_Result rsa_load_private(bn * d, const bn * mod, const void * raw,
    size_t raw_len) {
  const unsigned char * p = raw;
  size_t n = raw_len;
  bn_limb past;
  uint32_t hi = 0;
  size_t i;

  if (raw == NULL || raw_len == 0) {
    return GSEC_ERR_INVALID;
  }
  if (raw_len > GSEC_RSA_MODULUS_MAX + 8u) {
    return GSEC_ERR_LIMIT;
  }
  if (n > GSEC_RSA_MODULUS_MAX) {
    for (i = 0; i < n - GSEC_RSA_MODULUS_MAX; i++) {
      hi |= p[i];
    }
    p += n - GSEC_RSA_MODULUS_MAX;
    n = GSEC_RSA_MODULUS_MAX;
  }
  if (!rsa_publish(bn_fold(hi) ^ 1u)) {
    return GSEC_ERR_INVALID;
  }
  if (!bn_from_be(d, p, n)) {
    return GSEC_ERR_LIMIT;
  }
  past = 0;
  for (i = (size_t)mod->n; i < (size_t)d->n; i++) {
    past |= d->v[i];
  }
  if (!rsa_publish(bn_fold(past) ^ 1u)) {
    gsec_wipe(d, sizeof *d);
    return GSEC_ERR_INVALID;
  }
  d->n = mod->n;
  if (!rsa_publish(bn_below(d, mod) & bn_nonzero(d))) {
    gsec_wipe(d, sizeof *d);
    return GSEC_ERR_INVALID;
  }
  return GSEC_OK;
}

/* h = qInv (m1 - m2) mod p, and m = m2 + h q, which is below p q = n. */
static void crt_exp(bn * out, const bn * c, const rsa_private * priv) {
  const rsa_crt * crt = priv->crt;
  bn cp;
  bn cq;
  bn m1;
  bn m2;
  bn h;
  int len = priv->pub->n.mod.n;

  bn_reduce(&cp, c->v, c->n, &crt->p);
  bn_reduce(&cq, c->v, c->n, &crt->q);
  bn_modexp_ct(&m1, &cp, &crt->dp, &crt->p);
  bn_modexp_ct(&m2, &cq, &crt->dq, &crt->q);
  /* m2 is below q and may be above p. */
  bn_reduce(&h, m2.v, m2.n, &crt->p);
  bn_modsub(&h, &m1, &h, &crt->p);
  bn_mont_mul(&h, &h, &crt->qinv, &crt->p);
  memset(out, 0, sizeof *out);
  bn_mul_add(out->v, len, &h, &crt->q.mod, &m2);
  out->n = len;
  gsec_wipe(&cp, sizeof cp);
  gsec_wipe(&cq, sizeof cq);
  gsec_wipe(&m1, sizeof m1);
  gsec_wipe(&m2, sizeof m2);
  gsec_wipe(&h, sizeof h);
}

void rsa_private_exp(bn * out, const bn * c, const rsa_private * priv) {
  if (priv->crt != NULL) {
    crt_exp(out, c, priv);
  } else {
    bn_modexp_ct(out, c, priv->d, &priv->pub->n);
  }
}

GSEC_Result rsa_blinded(unsigned char * sig, const rsa_private * priv,
    const unsigned char * em) {
  const rsa_public * pub = priv->pub;
  const bn * mod = &pub->n.mod;
  size_t k = pub->k;
  bn m;
  bn r;
  bn re;
  bn base;
  bn raised;
  bn inv;
  bn s;
  bn check;
  unsigned char rbytes[GSEC_RSA_MODULUS_MAX];
  unsigned char top[GSEC_RSA_MODULUS_MAX];
  unsigned char cover;
  GSEC_Result result = GSEC_ERR_INTERNAL;
  int attempt;

  memset(&m, 0, sizeof m);
  memset(&r, 0, sizeof r);
  memset(&re, 0, sizeof re);
  memset(&base, 0, sizeof base);
  memset(&raised, 0, sizeof raised);
  memset(&inv, 0, sizeof inv);
  memset(&s, 0, sizeof s);
  memset(&check, 0, sizeof check);
  memset(rbytes, 0, sizeof rbytes);
  if (!bn_from_be(&m, em, k)) {
    result = GSEC_ERR_LIMIT;
    goto out;
  }
  if (!rsa_publish(bn_below(&m, mod))) {
    result = GSEC_ERR_INVALID;
    goto out;
  }
  /* The bits below the modulus's top bit, so a draw is below the modulus. */
  bn_to_be(top, k, mod);
  cover = 0xffu;
  while ((unsigned)cover + 1u > top[0]) {
    cover = (unsigned char)(cover >> 1);
  }
  for (attempt = 0; attempt < 8; attempt++) {
    result = gsec_random_bytes(rbytes, k, NULL);
    if (result != GSEC_OK) {
      goto out;
    }
    rbytes[0] = (unsigned char)(rbytes[0] & cover);
    if (!bn_from_be(&r, rbytes, k)) {
      result = GSEC_ERR_LIMIT;
      goto out;
    }
    if (!rsa_publish(bn_nonzero(&r))) {
      continue;
    }
    bn_modexp(&re, &r, pub->e, pub->e_len, &pub->n);
    bn_modmul(&base, &m, &re, &pub->n);
    rsa_private_exp(&raised, &base, priv);
    bn_modinv_ct(&inv, &r, &pub->n);
    bn_modmul(&s, &raised, &inv, &pub->n);
    /* Nothing leaves unless the public exponent takes it back. A fault in one
     * half of the remainder theorem gives a result whose check would factor
     * n (D. Boneh, R. DeMillo, R. Lipton, 1997). */
    bn_modexp(&check, &s, pub->e, pub->e_len, &pub->n);
    if (rsa_publish(bn_same(&check, &m))) {
      bn_to_be(sig, k, &s);
      result = GSEC_OK;
      goto out;
    }
  }
  result = GSEC_ERR_INTERNAL;
out:
  if (result != GSEC_OK) {
    gsec_wipe(sig, k);
  }
  gsec_wipe(&m, sizeof m);
  gsec_wipe(&r, sizeof r);
  gsec_wipe(&re, sizeof re);
  gsec_wipe(&base, sizeof base);
  gsec_wipe(&raised, sizeof raised);
  gsec_wipe(&inv, sizeof inv);
  gsec_wipe(&s, sizeof s);
  gsec_wipe(&check, sizeof check);
  gsec_wipe(rbytes, sizeof rbytes);
  return result;
}

/* In what follows, msg is the message, or with hashed set its digest under
 * hash; see rsa_take_digest. */
static GSEC_Result pkcs1_em(uint32_t hash, const void * msg, size_t msg_len,
    int hashed, size_t k, unsigned char em[GSEC_RSA_MODULUS_MAX]) {
  unsigned char dig[GSEC_SHA512_DIGEST_LEN];
  const unsigned char * prefix = NULL;
  size_t hlen = 0;
  size_t prefix_len = 0;
  size_t tlen;
  GSEC_Result result;

  result = rsa_take_digest(hash, msg, msg_len, hashed, dig, &hlen, &prefix,
      &prefix_len);
  if (result != GSEC_OK || prefix_len == 0) {
    gsec_wipe(dig, sizeof dig);
    return result != GSEC_OK ? result : GSEC_ERR_INVALID;
  }
  tlen = prefix_len + hlen;
  if (k < tlen + 11u) {
    gsec_wipe(dig, sizeof dig);
    return GSEC_ERR_INVALID;
  }
  memset(em, 0xff, k);
  em[0] = 0x00;
  em[1] = 0x01;
  em[k - tlen - 1u] = 0x00;
  memcpy(em + (k - tlen), prefix, prefix_len);
  memcpy(em + (k - hlen), dig, hlen);
  gsec_wipe(dig, sizeof dig);
  return GSEC_OK;
}

static GSEC_Result pss_em(uint32_t hash, uint32_t mgf_hash, const void * msg,
    size_t msg_len, int hashed, const unsigned char * np, size_t k,
    const void * salt,
    size_t salt_len, unsigned char em[GSEC_RSA_MODULUS_MAX]) {
  unsigned char dig[GSEC_SHA512_DIGEST_LEN];
  unsigned char hash2[GSEC_SHA512_DIGEST_LEN];
  unsigned char stored[GSEC_RSA_MODULUS_MAX];
  unsigned char db[GSEC_RSA_MODULUS_MAX];
  unsigned char mask[GSEC_RSA_MODULUS_MAX];
  unsigned char prime[8u + GSEC_SHA512_DIGEST_LEN + GSEC_RSA_MODULUS_MAX];
  const unsigned char * prefix = NULL;
  unsigned char * body;
  size_t hlen = 0;
  size_t prefix_len = 0;
  size_t hlen2 = 0;
  size_t em_len = 0;
  size_t db_len;
  size_t ps;
  size_t i;
  unsigned unused = 0;
  GSEC_Result result;

  if (salt == NULL && salt_len != 0) {
    return GSEC_ERR_INVALID;
  }
  if (salt_len > GSEC_RSA_MODULUS_MAX || !rsa_pss_pair(hash, mgf_hash)) {
    return GSEC_ERR_INVALID;
  }
  result = rsa_take_digest(hash, msg, msg_len, hashed, dig, &hlen, &prefix,
      &prefix_len);
  if (result != GSEC_OK) {
    gsec_wipe(dig, sizeof dig);
    return result;
  }
  rsa_em_shape(np, k, &em_len, &unused);
  if (em_len < hlen + salt_len + 2u) {
    gsec_wipe(dig, sizeof dig);
    return GSEC_ERR_INVALID;
  }
  if (salt_len > 0) {
    memcpy(stored, salt, salt_len);
  }
  memset(prime, 0, 8);
  memcpy(prime + 8, dig, hlen);
  if (salt_len > 0) {
    memcpy(prime + 8u + hlen, stored, salt_len);
  }
  result = rsa_hash_one(hash, prime, 8u + hlen + salt_len, hash2, &hlen2,
      &prefix, &prefix_len);
  if (result != GSEC_OK) {
    gsec_wipe(dig, sizeof dig);
    gsec_wipe(stored, sizeof stored);
    gsec_wipe(prime, sizeof prime);
    gsec_wipe(hash2, sizeof hash2);
    return result;
  }
  db_len = em_len - hlen - 1u;
  ps = db_len - salt_len - 1u;
  memset(db, 0, db_len);
  db[ps] = 0x01;
  if (salt_len > 0) {
    memcpy(db + ps + 1u, stored, salt_len);
  }
  result = rsa_mgf1(mgf_hash, hash2, hlen, mask, db_len);
  if (result != GSEC_OK) {
    gsec_wipe(dig, sizeof dig);
    gsec_wipe(stored, sizeof stored);
    gsec_wipe(prime, sizeof prime);
    gsec_wipe(hash2, sizeof hash2);
    gsec_wipe(db, sizeof db);
    gsec_wipe(mask, sizeof mask);
    return result;
  }
  memset(em, 0, k);
  body = em + (k - em_len);
  for (i = 0; i < db_len; i++) {
    body[i] = (unsigned char)(db[i] ^ mask[i]);
  }
  if (unused > 0) {
    body[0] = (unsigned char)(body[0] & (unsigned char)(0xffu >> unused));
  }
  memcpy(body + db_len, hash2, hlen);
  body[em_len - 1u] = 0xbc;
  gsec_wipe(dig, sizeof dig);
  gsec_wipe(stored, sizeof stored);
  gsec_wipe(prime, sizeof prime);
  gsec_wipe(hash2, sizeof hash2);
  gsec_wipe(db, sizeof db);
  gsec_wipe(mask, sizeof mask);
  return GSEC_OK;
}

/* A collision in the message hash is a forgery of the signature, and the
 * signer is the one who can decline. Verification still takes these two, so
 * an old signature can be identified before it is rejected. MGF1 does not
 * depend on collision resistance, so its hash is not checked here. */
static int collides(uint32_t hash) {
  return hash == GSEC_RSA_MD5 || hash == GSEC_RSA_SHA1;
}

/* The signing cores. The caller has checked sig against the modulus length
 * and refused a hash that collides. */
static GSEC_Result sign_pkcs1(const rsa_private * priv, uint32_t hash,
    const void * msg, size_t msg_len, int hashed, void * sig) {
  unsigned char em[GSEC_RSA_MODULUS_MAX];
  size_t k = priv->pub->k;
  GSEC_Result result;

  result = pkcs1_em(hash, msg, msg_len, hashed, k, em);
  if (result != GSEC_OK) {
    gsec_wipe(sig, k);
  } else {
    result = rsa_blinded(sig, priv, em);
  }
  gsec_wipe(em, sizeof em);
  return result;
}

static GSEC_Result sign_pss(const rsa_private * priv, uint32_t hash,
    uint32_t mgf_hash, const void * msg, size_t msg_len, int hashed,
    void * sig, const void * salt, size_t salt_len) {
  unsigned char em[GSEC_RSA_MODULUS_MAX];
  size_t k = priv->pub->k;
  GSEC_Result result;

  result = pss_em(hash, mgf_hash, msg, msg_len, hashed, &priv->pub->top, k,
      salt, salt_len, em);
  if (result != GSEC_OK) {
    gsec_wipe(sig, k);
  } else {
    result = rsa_blinded(sig, priv, em);
  }
  gsec_wipe(em, sizeof em);
  return result;
}

/* What a one-shot call makes of its arguments: everything a signature needs
 * but the message. sig is checked against the modulus, and wiped when what
 * follows that check fails. */
static GSEC_Result load_signer(rsa_public * pub, bn * d, uint32_t hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * raw_d, size_t d_len, void * sig, size_t sig_len) {
  bn mod;
  const unsigned char * exp = NULL;
  size_t exp_len = 0;
  size_t k = 0;
  GSEC_Result result;

  result = rsa_load_public(&mod, &exp, &exp_len, n, n_len, e, e_len, &k);
  if (result != GSEC_OK) {
    return result;
  }
  if (sig == NULL || sig_len != k) {
    return GSEC_ERR_INVALID;
  }
  if (collides(hash)) {
    gsec_wipe(sig, sig_len);
    return GSEC_ERR_UNSUPPORTED;
  }
  result = rsa_load_private(d, &mod, raw_d, d_len);
  if (result == GSEC_OK) {
    result = rsa_public_init(pub, &mod, exp, exp_len, k);
  }
  if (result != GSEC_OK) {
    gsec_wipe(d, sizeof *d);
    gsec_wipe(sig, sig_len);
  }
  return result;
}

/* The arguments that do not depend on the key: a message may be absent only
 * when it is empty, and a digest never. */
static int absent(const void * msg, size_t msg_len, int hashed) {
  return msg == NULL && (hashed || msg_len != 0);
}

RSA_BODY static GSEC_Result one_shot_pkcs1_sign(uint32_t hash, const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * msg, size_t msg_len, int hashed, void * sig, size_t sig_len) {
  rsa_public pub;
  bn exponent;
  rsa_private priv = {&pub, &exponent, NULL};
  GSEC_Result result;

  if (absent(msg, msg_len, hashed)) {
    return GSEC_ERR_INVALID;
  }
  result = load_signer(&pub, &exponent, hash, n, n_len, e, e_len, d, d_len,
      sig, sig_len);
  if (result != GSEC_OK) {
    return result;
  }
  result = sign_pkcs1(&priv, hash, msg, msg_len, hashed, sig);
  gsec_wipe(&exponent, sizeof exponent);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_pkcs1_v15_sign_body(
    uint32_t hash, const void * n, size_t n_len, const void * e, size_t e_len,
    const void * d, size_t d_len, const void * msg, size_t msg_len, int hashed,
    void * sig, size_t sig_len) {
  GSEC_Result result = one_shot_pkcs1_sign(hash, n, n_len, e, e_len, d, d_len,
      msg, msg_len, hashed, sig, sig_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_pkcs1_v15_sign_body, uint32_t, hash,
    const void *, n, size_t, n_len, const void *, e, size_t, e_len,
    const void *, d, size_t, d_len, const void *, msg, size_t, msg_len, int,
    hashed, void *, sig, size_t, sig_len)

GSEC_Result gsec_rsa_private_pkcs1_v15_sign(uint32_t hash, const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * msg, size_t msg_len, void * sig, size_t sig_len) {
  return registers_clear_then(rsa_private_pkcs1_v15_sign_body_private(
      hash, n, n_len, e, e_len, d, d_len, msg, msg_len, 0, sig, sig_len));
}

GSEC_Result gsec_rsa_private_pkcs1_v15_sign_digest(uint32_t hash,
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * digest, size_t digest_len, void * sig,
    size_t sig_len) {
  return registers_clear_then(rsa_private_pkcs1_v15_sign_body_private(
      hash, n, n_len, e, e_len, d, d_len, digest, digest_len, 1, sig, sig_len));
}

RSA_BODY static GSEC_Result one_shot_pss_sign(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * msg, size_t msg_len, int hashed, void * sig,
    size_t sig_len, const void * salt, size_t salt_len) {
  rsa_public pub;
  bn exponent;
  rsa_private priv = {&pub, &exponent, NULL};
  GSEC_Result result;

  if (absent(msg, msg_len, hashed)) {
    return GSEC_ERR_INVALID;
  }
  result = load_signer(&pub, &exponent, hash, n, n_len, e, e_len, d, d_len,
      sig, sig_len);
  if (result != GSEC_OK) {
    return result;
  }
  result = sign_pss(&priv, hash, mgf_hash, msg, msg_len, hashed, sig, salt,
      salt_len);
  gsec_wipe(&exponent, sizeof exponent);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_pss_sign_body(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * d, size_t d_len, const void * msg,
    size_t msg_len, int hashed, void * sig, size_t sig_len, const void * salt,
    size_t salt_len) {
  GSEC_Result result = one_shot_pss_sign(hash, mgf_hash, n, n_len, e, e_len, d,
      d_len, msg, msg_len, hashed, sig, sig_len, salt, salt_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_pss_sign_body, uint32_t, hash, uint32_t,
    mgf_hash, const void *, n, size_t, n_len, const void *, e, size_t, e_len,
    const void *, d, size_t, d_len, const void *, msg, size_t, msg_len, int,
    hashed, void *, sig, size_t, sig_len, const void *, salt, size_t, salt_len)

GSEC_Result gsec_rsa_private_pss_sign(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * msg, size_t msg_len, void * sig, size_t sig_len,
    const void * salt, size_t salt_len) {
  return registers_clear_then(
      rsa_private_pss_sign_body_private(hash, mgf_hash, n, n_len, e, e_len, d,
          d_len, msg, msg_len, 0, sig, sig_len, salt, salt_len));
}

GSEC_Result gsec_rsa_private_pss_sign_digest(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * digest, size_t digest_len, void * sig,
    size_t sig_len, const void * salt, size_t salt_len) {
  return registers_clear_then(
      rsa_private_pss_sign_body_private(hash, mgf_hash, n, n_len, e, e_len, d,
          d_len, digest, digest_len, 1, sig, sig_len, salt, salt_len));
}

/* The checks of a signing call that has a key object. */
static GSEC_Result key_signer(const GSEC_RsaPrivateKey * key,
    rsa_private * priv, uint32_t hash, const void * msg, size_t msg_len,
    int hashed, void * sig, size_t sig_len) {
  if (key == NULL || absent(msg, msg_len, hashed)) {
    return GSEC_ERR_INVALID;
  }
  if (sig == NULL || sig_len != key->pub.k) {
    return GSEC_ERR_INVALID;
  }
  if (collides(hash)) {
    gsec_wipe(sig, sig_len);
    return GSEC_ERR_UNSUPPORTED;
  }
  priv->pub = &key->pub;
  priv->d = &key->d;
  priv->crt = &key->crt;
  return GSEC_OK;
}

RSA_BODY static GSEC_Result key_pkcs1_sign(const GSEC_RsaPrivateKey * key,
    uint32_t hash, const void * msg, size_t msg_len, int hashed, void * sig,
    size_t sig_len) {
  rsa_private priv;
  GSEC_Result result;

  result = key_signer(key, &priv, hash, msg, msg_len, hashed, sig, sig_len);
  if (result != GSEC_OK) {
    return result;
  }
  return sign_pkcs1(&priv, hash, msg, msg_len, hashed, sig);
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_key_pkcs1_v15_sign_body(
    const GSEC_RsaPrivateKey * key, uint32_t hash, const void * msg,
    size_t msg_len, int hashed, void * sig, size_t sig_len) {
  GSEC_Result result = key_pkcs1_sign(key, hash, msg, msg_len, hashed, sig,
      sig_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_pkcs1_v15_sign_body,
    const GSEC_RsaPrivateKey *, key, uint32_t, hash, const void *, msg, size_t,
    msg_len, int, hashed, void *, sig, size_t, sig_len)

GSEC_Result gsec_rsa_private_key_pkcs1_v15_sign(const GSEC_RsaPrivateKey * key,
    uint32_t hash, const void * msg, size_t msg_len, void * sig,
    size_t sig_len) {
  return registers_clear_then(rsa_private_key_pkcs1_v15_sign_body_private(
      key, hash, msg, msg_len, 0, sig, sig_len));
}

GSEC_Result gsec_rsa_private_key_pkcs1_v15_sign_digest(
    const GSEC_RsaPrivateKey * key, uint32_t hash, const void * digest,
    size_t digest_len, void * sig, size_t sig_len) {
  return registers_clear_then(rsa_private_key_pkcs1_v15_sign_body_private(
      key, hash, digest, digest_len, 1, sig, sig_len));
}

RSA_BODY static GSEC_Result key_pss_sign(const GSEC_RsaPrivateKey * key,
    uint32_t hash, uint32_t mgf_hash, const void * msg, size_t msg_len,
    int hashed, void * sig, size_t sig_len, const void * salt,
    size_t salt_len) {
  rsa_private priv;
  GSEC_Result result;

  result = key_signer(key, &priv, hash, msg, msg_len, hashed, sig, sig_len);
  if (result != GSEC_OK) {
    return result;
  }
  return sign_pss(&priv, hash, mgf_hash, msg, msg_len, hashed, sig, salt,
      salt_len);
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_key_pss_sign_body(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * msg, size_t msg_len, int hashed, void * sig, size_t sig_len,
    const void * salt, size_t salt_len) {
  GSEC_Result result = key_pss_sign(key, hash, mgf_hash, msg, msg_len, hashed,
      sig, sig_len, salt, salt_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_pss_sign_body, const GSEC_RsaPrivateKey *,
    key, uint32_t, hash, uint32_t, mgf_hash, const void *, msg, size_t, msg_len,
    int, hashed, void *, sig, size_t, sig_len, const void *, salt, size_t,
    salt_len)

GSEC_Result gsec_rsa_private_key_pss_sign(const GSEC_RsaPrivateKey * key,
    uint32_t hash, uint32_t mgf_hash, const void * msg, size_t msg_len,
    void * sig, size_t sig_len, const void * salt, size_t salt_len) {
  return registers_clear_then(rsa_private_key_pss_sign_body_private(
      key, hash, mgf_hash, msg, msg_len, 0, sig, sig_len, salt, salt_len));
}

GSEC_Result gsec_rsa_private_key_pss_sign_digest(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * digest, size_t digest_len, void * sig, size_t sig_len,
    const void * salt, size_t salt_len) {
  return registers_clear_then(rsa_private_key_pss_sign_body_private(key, hash,
      mgf_hash, digest, digest_len, 1, sig, sig_len, salt, salt_len));
}

/* The salt is as long as the digest of hash. */
static size_t salt_length(uint32_t hash) {
  const unsigned char * prefix;
  size_t prefix_len;
  size_t hlen;

  /* An id that is not a hash is refused by the signing that follows. */
  if (rsa_digest_info(hash, &hlen, &prefix, &prefix_len) != GSEC_OK) {
    return GSEC_SHA256_DIGEST_LEN;
  }
  return hlen;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_pss_sign_random_body(
    uint32_t hash, uint32_t mgf_hash, const void * n, size_t n_len,
    const void * e, size_t e_len, const void * d, size_t d_len,
    const void * msg, size_t msg_len, int hashed, void * sig, size_t sig_len) {
  unsigned char salt[GSEC_SHA512_DIGEST_LEN];
  size_t salt_len = salt_length(hash);
  GSEC_Result result;

  result = gsec_random_bytes(salt, salt_len, NULL);
  if (result == GSEC_OK) {
    result = hashed
        ? gsec_rsa_private_pss_sign_digest(hash, mgf_hash, n, n_len, e, e_len,
              d, d_len, msg, msg_len, sig, sig_len, salt, salt_len)
        : gsec_rsa_private_pss_sign(hash, mgf_hash, n, n_len, e, e_len, d,
              d_len, msg, msg_len, sig, sig_len, salt, salt_len);
  }
  gsec_wipe(salt, sizeof salt);
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_pss_sign_random_body, uint32_t, hash,
    uint32_t, mgf_hash, const void *, n, size_t, n_len, const void *, e, size_t,
    e_len, const void *, d, size_t, d_len, const void *, msg, size_t, msg_len,
    int, hashed, void *, sig, size_t, sig_len)

GSEC_Result gsec_rsa_private_pss_sign_random(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * msg, size_t msg_len, void * sig,
    size_t sig_len) {
  return registers_clear_then(rsa_private_pss_sign_random_body_private(hash,
      mgf_hash, n, n_len, e, e_len, d, d_len, msg, msg_len, 0, sig, sig_len));
}

GSEC_Result gsec_rsa_private_pss_sign_digest_random(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * d, size_t d_len, const void * digest,
    size_t digest_len, void * sig, size_t sig_len) {
  return registers_clear_then(
      rsa_private_pss_sign_random_body_private(hash, mgf_hash, n, n_len, e,
          e_len, d, d_len, digest, digest_len, 1, sig, sig_len));
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_key_pss_sign_random_body(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * msg, size_t msg_len, int hashed, void * sig, size_t sig_len) {
  unsigned char salt[GSEC_SHA512_DIGEST_LEN];
  size_t salt_len = salt_length(hash);
  GSEC_Result result;

  result = gsec_random_bytes(salt, salt_len, NULL);
  if (result == GSEC_OK) {
    result = hashed
        ? gsec_rsa_private_key_pss_sign_digest(key, hash, mgf_hash, msg,
              msg_len, sig, sig_len, salt, salt_len)
        : gsec_rsa_private_key_pss_sign(key, hash, mgf_hash, msg, msg_len,
              sig, sig_len, salt, salt_len);
  }
  gsec_wipe(salt, sizeof salt);
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_pss_sign_random_body,
    const GSEC_RsaPrivateKey *, key, uint32_t, hash, uint32_t, mgf_hash,
    const void *, msg, size_t, msg_len, int, hashed, void *, sig, size_t,
    sig_len)

GSEC_Result gsec_rsa_private_key_pss_sign_random(const GSEC_RsaPrivateKey * key,
    uint32_t hash, uint32_t mgf_hash, const void * msg, size_t msg_len,
    void * sig, size_t sig_len) {
  return registers_clear_then(rsa_private_key_pss_sign_random_body_private(
      key, hash, mgf_hash, msg, msg_len, 0, sig, sig_len));
}

GSEC_Result gsec_rsa_private_key_pss_sign_digest_random(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * digest, size_t digest_len, void * sig, size_t sig_len) {
  return registers_clear_then(rsa_private_key_pss_sign_random_body_private(
      key, hash, mgf_hash, digest, digest_len, 1, sig, sig_len));
}
