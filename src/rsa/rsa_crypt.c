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
 * RSA encryption. The private exponent goes through rsa_blinded, the same
 * exponentiation signing uses. PKCS#1 v1.5 and OAEP both scan the encoded
 * message with arithmetic and branch only on the answer the caller sees.
 *
 * For PKCS#1 v1.5 that answer must not say whether the padding was good,
 * because a peer that learns that can decrypt a message by asking about many
 * of its relatives. A bad padding therefore has a message too: one derived
 * from the private exponent and the ciphertext, as the IRTF's
 * draft-irtf-cfrg-rsa-guidance describes, so the same ciphertext always gives
 * the same bytes and nothing but the key tells them from a real message. For a
 * caller that names the length, the same bytes also stand for a good padding
 * around a message of another length.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>

#include "../core/mask.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../core/stack_clear.h"
#include "../core/unwrapped.h"

#include "bn.h"
#include "rsa_key.h"
#include "rsa_pad.h"

#include <string.h>

#if defined(GSEC_CT_TEST)
#include <valgrind/memcheck.h>
#endif

static uint32_t bit_of(uint32_t x) {
  x |= x >> 16;
  x |= x >> 8;
  x |= x >> 4;
  x |= x >> 2;
  x |= x >> 1;
  return x & 1u;
}

static uint32_t eq_u32(uint32_t a, uint32_t b) {
  return bit_of(a ^ b) ^ 1u;
}

static uint32_t below_u32(uint32_t a, uint32_t b) {
  return (a - b) >> 31;
}

static void mark_public(void * p, size_t n) {
#if defined(GSEC_CT_TEST)
  VALGRIND_MAKE_MEM_DEFINED(p, n);
#else
  (void)p;
  (void)n;
#endif
}

static GSEC_Result hash_len(uint32_t hash, size_t * hlen) {
  if (hash == GSEC_RSA_MD5) {
    *hlen = 16u;
  } else if (hash == GSEC_RSA_SHA1) {
    *hlen = 20u;
  } else if (hash == GSEC_RSA_SHA256) {
    *hlen = 32u;
  } else if (hash == GSEC_RSA_SHA384) {
    *hlen = 48u;
  } else if (hash == GSEC_RSA_SHA512) {
    *hlen = 64u;
  } else if (hash == GSEC_RSA_SHA224 || hash == GSEC_RSA_SHA3_224) {
    *hlen = 28u;
  } else if (hash == GSEC_RSA_SHA3_256) {
    *hlen = 32u;
  } else if (hash == GSEC_RSA_SHA3_384) {
    *hlen = 48u;
  } else if (hash == GSEC_RSA_SHA3_512) {
    *hlen = 64u;
  } else {
    return GSEC_ERR_INVALID;
  }
  return GSEC_OK;
}

static GSEC_Result apply_public(unsigned char * out, const rsa_public * pub,
    const unsigned char * em) {
  bn m;
  bn c;

  if (!bn_from_be(&m, em, pub->k)) {
    return GSEC_ERR_LIMIT;
  }
  if (bn_cmp(&m, &pub->n.mod) >= 0) {
    gsec_wipe(&m, sizeof m);
    return GSEC_ERR_INVALID;
  }
  bn_modexp(&c, &m, pub->e, pub->e_len, &pub->n);
  bn_to_be(out, pub->k, &c);
  gsec_wipe(&m, sizeof m);
  gsec_wipe(&c, sizeof c);
  return GSEC_OK;
}

static GSEC_Result nonzero_pad(unsigned char * ps, size_t n) {
  size_t filled = 0;

  while (filled < n) {
    unsigned char draw[GSEC_RSA_MODULUS_MAX];
    size_t want = n - filled;
    size_t i;
    GSEC_Result result;

    if (want > sizeof draw) {
      want = sizeof draw;
    }
    result = gsec_random_bytes(draw, want, NULL);
    if (result != GSEC_OK) {
      gsec_wipe(draw, sizeof draw);
      return result;
    }
    for (i = 0; i < want; i++) {
      if (draw[i] != 0) {
        ps[filled] = draw[i];
        filled++;
      }
    }
    gsec_wipe(draw, sizeof draw);
  }
  return GSEC_OK;
}

/* `src_len` is how much of `em` was written, and it is public: it is the
 * modulus length for PKCS#1 v1.5 and DB's length for OAEP. The selector used
 * to run to `k` in both cases, so the OAEP path read the tail of a buffer
 * nothing had written - masked to zero on the way out, and within the
 * allocation, but an indeterminate read all the same, and one that only
 * memcheck's handling of `& 0` kept quiet. */
static void take_msg(unsigned char * plain, size_t k, const unsigned char * em,
    size_t src_len, uint32_t start, uint32_t mlen) {
  const volatile unsigned char * secret = em;
  size_t i;

  memset(plain, 0, k);
  for (i = 0; i < k; i++) {
    uint32_t src = start + (uint32_t)i;
    uint32_t use = below_u32((uint32_t)i, mlen);
    volatile unsigned char acc = 0;
    size_t j;

    for (j = 0; j < src_len; j++) {
      uint32_t match = eq_u32((uint32_t)j, src);
      acc = (unsigned char)(acc | (unsigned char)(secret[j] & gsec_mask32(match)));
    }
    plain[i] = (unsigned char)(acc & (unsigned char)gsec_mask32(use));
  }
}

static GSEC_Result finish_msg(unsigned char * msg, size_t msg_cap,
    size_t * msg_len, unsigned char * plain, size_t k, uint32_t ok,
    uint32_t mlen) {
  mark_public(&ok, sizeof ok);
  mark_public(&mlen, sizeof mlen);
  mark_public(plain, k);
  if (ok == 0) {
    gsec_wipe(plain, k);
    gsec_wipe(msg, msg_cap < k ? msg_cap : k);
    return GSEC_ERR_MISMATCH;
  }
  if ((size_t)mlen > msg_cap) {
    gsec_wipe(plain, k);
    gsec_wipe(msg, msg_cap < k ? msg_cap : k);
    return GSEC_ERR_LIMIT;
  }
  if (mlen > 0) {
    memcpy(msg, plain, mlen);
  }
  *msg_len = mlen;
  gsec_wipe(plain, k);
  return GSEC_OK;
}

/* The key of a one-shot private call. */
static GSEC_Result open_private(rsa_public * pub, bn * d, const void * n,
    size_t n_len, const void * e, size_t e_len, const void * raw_d,
    size_t d_len, const void * cipher, size_t cipher_len, const void * msg,
    const size_t * msg_len) {
  bn mod;
  const unsigned char * exp = NULL;
  size_t exp_len = 0;
  size_t k = 0;
  GSEC_Result result;

  if (msg == NULL || msg_len == NULL) {
    return GSEC_ERR_INVALID;
  }
  result = rsa_load_public(&mod, &exp, &exp_len, n, n_len, e, e_len, &k);
  if (result != GSEC_OK) {
    return result;
  }
  if (cipher == NULL || cipher_len != k) {
    return GSEC_ERR_MISMATCH;
  }
  result = rsa_load_private(d, &mod, raw_d, d_len);
  if (result != GSEC_OK) {
    return result;
  }
  result = rsa_public_init(pub, &mod, exp, exp_len, k);
  if (result != GSEC_OK) {
    gsec_wipe(d, sizeof *d);
  }
  return result;
}

/* The same checks for a call with a key object. */
static GSEC_Result key_private(const GSEC_RsaPrivateKey * key,
    rsa_private * priv, const void * cipher, size_t cipher_len,
    const void * msg, const size_t * msg_len) {
  if (key == NULL || msg == NULL || msg_len == NULL) {
    return GSEC_ERR_INVALID;
  }
  if (cipher == NULL || cipher_len != key->pub.k) {
    return GSEC_ERR_MISMATCH;
  }
  priv->pub = &key->pub;
  priv->d = &key->d;
  priv->crt = &key->crt;
  return GSEC_OK;
}

static GSEC_Result load_encryptor(rsa_public * pub, const void * n,
    size_t n_len, const void * e, size_t e_len) {
  bn mod;
  const unsigned char * exp = NULL;
  size_t exp_len = 0;
  size_t k = 0;
  GSEC_Result result;

  result = rsa_load_public(&mod, &exp, &exp_len, n, n_len, e, e_len, &k);
  if (result != GSEC_OK) {
    return result;
  }
  return rsa_public_init(pub, &mod, exp, exp_len, k);
}

static GSEC_Result encrypt_pkcs1(const rsa_public * pub, const void * msg,
    size_t msg_len, void * out, size_t out_len) {
  unsigned char em[GSEC_RSA_MODULUS_MAX];
  size_t k = pub->k;
  size_t ps_len;
  GSEC_Result result;

  if (out == NULL || out_len != k || msg_len > k || k < msg_len + 11u) {
    if (out != NULL && out_len == k) {
      gsec_wipe(out, out_len);
    }
    return GSEC_ERR_INVALID;
  }
  em[0] = 0x00;
  em[1] = 0x02;
  ps_len = k - msg_len - 3u;
  result = nonzero_pad(em + 2, ps_len);
  if (result != GSEC_OK) {
    gsec_wipe(em, sizeof em);
    gsec_wipe(out, out_len);
    return result;
  }
  em[2u + ps_len] = 0x00;
  if (msg_len > 0) {
    memcpy(em + 3u + ps_len, msg, msg_len);
  }
  result = apply_public(out, pub, em);
  gsec_wipe(em, sizeof em);
  if (result != GSEC_OK) {
    gsec_wipe(out, out_len);
  }
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_pkcs1_v15_encrypt_body(const void * n,
    size_t n_len, const void * e, size_t e_len, const void * msg,
    size_t msg_len, void * out, size_t out_len) {
  rsa_public pub;
  GSEC_Result result;

  if (msg == NULL && msg_len != 0) {
    return GSEC_ERR_INVALID;
  }
  result = load_encryptor(&pub, n, n_len, e, e_len);
  if (result != GSEC_OK) {
    return result;
  }
  return encrypt_pkcs1(&pub, msg, msg_len, out, out_len);
}

GSEC_Result gsec_rsa_pkcs1_v15_encrypt(const void * n, size_t n_len,
    const void * e, size_t e_len, const void * msg, size_t msg_len, void * out,
    size_t out_len) {
  return registers_clear_then(
      stack_clear_rsa_encrypt_then(rsa_pkcs1_v15_encrypt_body(
          n, n_len, e, e_len, msg, msg_len, out, out_len)));
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_public_key_pkcs1_v15_encrypt_body(
    const GSEC_RsaPublicKey * key, const void * msg, size_t msg_len, void * out,
    size_t out_len) {
  if (key == NULL || (msg == NULL && msg_len != 0)) {
    return GSEC_ERR_INVALID;
  }
  return encrypt_pkcs1(&key->pub, msg, msg_len, out, out_len);
}

GSEC_Result gsec_rsa_public_key_pkcs1_v15_encrypt(const GSEC_RsaPublicKey * key,
    const void * msg, size_t msg_len, void * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_rsa_encrypt_then(rsa_public_key_pkcs1_v15_encrypt_body(
          key, msg, msg_len, out, out_len)));
}

/* HMAC(key, counter || label || bits) for as many blocks as it takes. */
static GSEC_Result expand(unsigned char * out, size_t n,
    const unsigned char key[GSEC_SHA256_DIGEST_LEN], const char * label,
    size_t label_len) {
  unsigned char block[GSEC_SHA256_DIGEST_LEN];
  unsigned char be[2];
  GSEC_Hmac keyed;
  GSEC_Hmac ctx;
  size_t bits = n * 8u;
  size_t off;
  unsigned counter = 0;
  GSEC_Result result;

  result = hmac_init_body(&keyed, GSEC_HMAC_SHA256, key,
      GSEC_SHA256_DIGEST_LEN);
  for (off = 0; off < n && result == GSEC_OK; counter++) {
    size_t take = n - off;

    if (take > sizeof block) {
      take = sizeof block;
    }
    ctx = keyed;
    be[0] = (unsigned char)(counter >> 8);
    be[1] = (unsigned char)counter;
    result = hmac_update_body(&ctx, be, sizeof be);
    if (result == GSEC_OK) {
      result = hmac_update_body(&ctx, label, label_len);
    }
    be[0] = (unsigned char)(bits >> 8);
    be[1] = (unsigned char)bits;
    if (result == GSEC_OK) {
      result = hmac_update_body(&ctx, be, sizeof be);
    }
    if (result == GSEC_OK) {
      result = hmac_final_body(&ctx, block);
    }
    if (result == GSEC_OK) {
      memcpy(out + off, block, take);
    }
    off += take;
  }
  gsec_wipe(&keyed, sizeof keyed);
  gsec_wipe(&ctx, sizeof ctx);
  gsec_wipe(block, sizeof block);
  return result;
}

#define CANDIDATES 128u

/* The key derivation key of a ciphertext: HMAC, under the hash of d, of the
 * ciphertext. */
static GSEC_Result rejection_key(unsigned char kdk[GSEC_SHA256_DIGEST_LEN],
    size_t k, const bn * exponent, const unsigned char * cipher) {
  unsigned char d[GSEC_RSA_MODULUS_MAX];
  unsigned char hash[GSEC_SHA256_DIGEST_LEN];
  GSEC_Result result;

  bn_to_be(d, k, exponent);
  result = sha256_body(d, k, hash);
  gsec_wipe(d, sizeof d);
  if (result == GSEC_OK) {
    result = hmac_body(GSEC_HMAC_SHA256, hash, sizeof hash, cipher, k, kdk);
  }
  gsec_wipe(hash, sizeof hash);
  return result;
}

/* The message a bad padding stands for: k bytes, of which the last *len are
 * it. */
static GSEC_Result substitute(unsigned char * out, uint32_t * len, size_t k,
    const bn * exponent, const unsigned char * cipher) {
  unsigned char kdk[GSEC_SHA256_DIGEST_LEN];
  unsigned char lengths[CANDIDATES * 2u];
  /* A message needs room for the two leading bytes, eight of padding, and
   * the separator. */
  uint32_t limit = (uint32_t)k - 10u;
  uint32_t mask = limit;
  uint32_t pick = 0;
  size_t i;
  GSEC_Result result;

  result = rejection_key(kdk, k, exponent, cipher);
  if (result == GSEC_OK) {
    result = expand(lengths, sizeof lengths, kdk, "length", 6);
  }
  if (result == GSEC_OK) {
    result = expand(out, k, kdk, "message", 7);
  }
  if (result == GSEC_OK) {
    /* The last candidate in range, after the bits no length has are cleared.
     * At least half are in range, so all 128 miss once in 2^128. */
    mask |= mask >> 1;
    mask |= mask >> 2;
    mask |= mask >> 4;
    mask |= mask >> 8;
    for (i = 0; i < CANDIDATES; i++) {
      uint32_t c = (((uint32_t)lengths[2u * i] << 8) | lengths[2u * i + 1u]) &
          mask;
      uint32_t use = gsec_mask32(below_u32(c, limit));

      pick = (pick & ~use) | (c & use);
    }
    *len = pick;
  }
  gsec_wipe(kdk, sizeof kdk);
  gsec_wipe(lengths, sizeof lengths);
  return result;
}

/* The encoded message, whether its padding is good, and where the message
 * starts if it is. */
static GSEC_Result open_pkcs1(unsigned char em[GSEC_RSA_MODULUS_MAX],
    uint32_t * ok_out, uint32_t * start_out, const rsa_private * priv,
    const void * cipher) {
  size_t k = priv->pub->k;
  const volatile unsigned char * secret = em;
  uint32_t found = 0;
  uint32_t sep = 0;
  uint32_t ok;
  size_t i;
  GSEC_Result result;

  result = rsa_blinded(em, priv, cipher);
  if (result != GSEC_OK) {
    return result;
  }
  ok = eq_u32(secret[0], 0x00) & eq_u32(secret[1], 0x02);
  for (i = 2; i < k; i++) {
    uint32_t is_zero = eq_u32(secret[i], 0x00);
    uint32_t take = (found ^ 1u) & is_zero;

    sep |= (uint32_t)i & gsec_mask32(take);
    found |= is_zero;
  }
  ok &= found;
  ok &= (9u - sep) >> 31;
  *ok_out = ok;
  *start_out = sep + 1u;
  return GSEC_OK;
}

/* A modulus with no room for a message has nothing to decrypt. */
static int pkcs1_room(size_t k) {
  return k >= 11u;
}

static GSEC_Result decrypt_pkcs1(const rsa_private * priv,
    const void * cipher, void * msg, size_t msg_cap, size_t * msg_len) {
  unsigned char em[GSEC_RSA_MODULUS_MAX];
  unsigned char other[GSEC_RSA_MODULUS_MAX];
  unsigned char plain[GSEC_RSA_MODULUS_MAX];
  unsigned char copy[GSEC_RSA_MODULUS_MAX];
  size_t k = priv->pub->k;
  size_t i;
  uint32_t ok = 0;
  uint32_t start = 0;
  uint32_t mlen = 0;
  uint32_t mask;
  GSEC_Result result;

  if (!pkcs1_room(k)) {
    result = GSEC_ERR_INVALID;
  } else {
    /* The substitute is made whether it is used or not, and before msg is
     * written, because msg may be the ciphertext. */
    memcpy(copy, cipher, k);
    result = substitute(other, &mlen, k, priv->d, copy);
  }
  if (result == GSEC_OK) {
    result = open_pkcs1(em, &ok, &start, priv, copy);
  }
  if (result != GSEC_OK) {
    gsec_wipe(em, sizeof em);
    gsec_wipe(other, sizeof other);
    gsec_wipe(msg, msg_cap < k ? msg_cap : k);
    return result;
  }
  mask = gsec_mask32(ok);
  start = (start & mask) | (((uint32_t)k - mlen) & ~mask);
  mlen = (uint32_t)k - start;
  for (i = 0; i < k; i++) {
    const volatile unsigned char * secret = em;

    other[i] = (unsigned char)((secret[i] & mask) | (other[i] & ~mask));
  }
  take_msg(plain, k, other, k, start, mlen);
  gsec_wipe(em, sizeof em);
  gsec_wipe(other, sizeof other);
  return finish_msg(msg, msg_cap, msg_len, plain, k, 1u, mlen);
}

static GSEC_Result decrypt_fixed(const rsa_private * priv,
    const void * cipher, void * msg, size_t msg_len) {
  unsigned char em[GSEC_RSA_MODULUS_MAX];
  const volatile unsigned char * secret = em;
  unsigned char * out = (unsigned char *)msg;
  size_t k = priv->pub->k;
  size_t i;
  uint32_t ok = 0;
  uint32_t start = 0;
  uint32_t mask;
  GSEC_Result result;

  if (!pkcs1_room(k) || msg_len > k - 11u) {
    result = GSEC_ERR_INVALID;
  } else {
    result = open_pkcs1(em, &ok, &start, priv, cipher);
  }
  if (result == GSEC_OK) {
    /* The length is the caller's, so the message is at one place and the only
     * secret is whether to take it. */
    ok &= eq_u32(start, (uint32_t)(k - msg_len));
    mask = gsec_mask32(ok);
    for (i = 0; i < msg_len; i++) {
      unsigned char have = secret[k - msg_len + i];

      out[i] = (unsigned char)((have & mask) | (out[i] & ~mask));
    }
  }
  gsec_wipe(em, sizeof em);
  return result;
}

/* The message of exactly msg_len bytes, or a substitute for it: msg_len bytes
 * of the same PRF under the same key, under a label of its own. The PRF takes
 * the number of bytes it is to give, so substitutes at two lengths are
 * unrelated to each other and to decrypt_pkcs1's message. Both are made and
 * both are read whatever the padding is. */
static GSEC_Result decrypt_implicit(const rsa_private * priv,
    const void * cipher, void * msg, size_t msg_len) {
  unsigned char em[GSEC_RSA_MODULUS_MAX];
  unsigned char other[GSEC_RSA_MODULUS_MAX];
  unsigned char kdk[GSEC_SHA256_DIGEST_LEN];
  const volatile unsigned char * secret = em;
  const volatile unsigned char * stand_in = other;
  unsigned char * out = (unsigned char *)msg;
  size_t k = priv->pub->k;
  size_t i;
  uint32_t ok = 0;
  uint32_t start = 0;
  uint32_t mask;
  GSEC_Result result;

  if (!pkcs1_room(k) || msg_len > k - 11u) {
    return GSEC_ERR_INVALID;
  }
  /* Both read the ciphertext before msg, which may be it, is written. */
  result = rejection_key(kdk, k, priv->d, (const unsigned char *)cipher);
  if (result == GSEC_OK) {
    result = expand(other, msg_len, kdk, "fixed length", 12);
  }
  if (result == GSEC_OK) {
    result = open_pkcs1(em, &ok, &start, priv, cipher);
  }
  if (result == GSEC_OK) {
    ok &= eq_u32(start, (uint32_t)(k - msg_len));
    mask = gsec_mask32(ok);
    for (i = 0; i < msg_len; i++) {
      size_t at = k - msg_len + i;

      out[i] = (unsigned char)((secret[at] & mask) | (stand_in[i] & ~mask));
    }
  } else {
    gsec_wipe(msg, msg_len);
  }
  gsec_wipe(em, sizeof em);
  gsec_wipe(other, sizeof other);
  gsec_wipe(kdk, sizeof kdk);
  return result;
}

RSA_BODY static GSEC_Result one_shot_pkcs1_decrypt(const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len) {
  rsa_public pub;
  bn exponent;
  rsa_private priv = {&pub, &exponent, NULL};
  GSEC_Result result;

  result = open_private(&pub, &exponent, n, n_len, e, e_len, d, d_len, cipher,
      cipher_len, msg, msg_len);
  if (result != GSEC_OK) {
    return result;
  }
  result = decrypt_pkcs1(&priv, cipher, msg, msg_cap, msg_len);
  gsec_wipe(&exponent, sizeof exponent);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_pkcs1_v15_decrypt_body(const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len) {
  GSEC_Result result = one_shot_pkcs1_decrypt(n, n_len, e, e_len, d, d_len,
      cipher, cipher_len, msg, msg_cap, msg_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_pkcs1_v15_decrypt_body, const void *, n, size_t,
    n_len, const void *, e, size_t, e_len, const void *, d, size_t, d_len,
    const void *, cipher, size_t, cipher_len, void *, msg, size_t, msg_cap,
    size_t *, msg_len)

GSEC_Result gsec_rsa_pkcs1_v15_decrypt(const void * n, size_t n_len,
    const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len) {
  return registers_clear_then(rsa_pkcs1_v15_decrypt_body_private(
      n, n_len, e, e_len, d, d_len, cipher, cipher_len, msg, msg_cap, msg_len));
}

RSA_BODY static GSEC_Result key_pkcs1_decrypt(const GSEC_RsaPrivateKey * key,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len) {
  rsa_private priv;
  GSEC_Result result;

  result = key_private(key, &priv, cipher, cipher_len, msg, msg_len);
  if (result != GSEC_OK) {
    return result;
  }
  return decrypt_pkcs1(&priv, cipher, msg, msg_cap, msg_len);
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_key_pkcs1_v15_decrypt_body(
    const GSEC_RsaPrivateKey * key, const void * cipher, size_t cipher_len,
    void * msg, size_t msg_cap, size_t * msg_len) {
  GSEC_Result result = key_pkcs1_decrypt(key, cipher, cipher_len, msg, msg_cap,
      msg_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_pkcs1_v15_decrypt_body,
    const GSEC_RsaPrivateKey *, key, const void *, cipher, size_t, cipher_len,
    void *, msg, size_t, msg_cap, size_t *, msg_len)

GSEC_Result gsec_rsa_private_key_pkcs1_v15_decrypt(
    const GSEC_RsaPrivateKey * key, const void * cipher, size_t cipher_len,
    void * msg, size_t msg_cap, size_t * msg_len) {
  return registers_clear_then(rsa_private_key_pkcs1_v15_decrypt_body_private(
      key, cipher, cipher_len, msg, msg_cap, msg_len));
}

RSA_BODY static GSEC_Result one_shot_fixed_decrypt(const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len) {
  rsa_public pub;
  bn exponent;
  rsa_private priv = {&pub, &exponent, NULL};
  size_t unused = 0;
  GSEC_Result result;

  if (msg_len == 0) {
    return GSEC_ERR_INVALID;
  }
  result = open_private(&pub, &exponent, n, n_len, e, e_len, d, d_len, cipher,
      cipher_len, msg, &unused);
  if (result != GSEC_OK) {
    return result;
  }
  result = decrypt_fixed(&priv, cipher, msg, msg_len);
  gsec_wipe(&exponent, sizeof exponent);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_pkcs1_v15_decrypt_fixed_body(
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * cipher, size_t cipher_len, void * msg,
    size_t msg_len) {
  GSEC_Result result = one_shot_fixed_decrypt(n, n_len, e, e_len, d, d_len,
      cipher, cipher_len, msg, msg_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_pkcs1_v15_decrypt_fixed_body, const void *, n, size_t,
    n_len, const void *, e, size_t, e_len, const void *, d, size_t, d_len,
    const void *, cipher, size_t, cipher_len, void *, msg, size_t, msg_len)

GSEC_Result gsec_rsa_pkcs1_v15_decrypt_fixed(const void * n, size_t n_len,
    const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len) {
  return registers_clear_then(rsa_pkcs1_v15_decrypt_fixed_body_private(
      n, n_len, e, e_len, d, d_len, cipher, cipher_len, msg, msg_len));
}

RSA_BODY static GSEC_Result key_fixed_decrypt(const GSEC_RsaPrivateKey * key,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len) {
  rsa_private priv;
  size_t unused = 0;
  GSEC_Result result;

  if (msg_len == 0) {
    return GSEC_ERR_INVALID;
  }
  result = key_private(key, &priv, cipher, cipher_len, msg, &unused);
  if (result != GSEC_OK) {
    return result;
  }
  return decrypt_fixed(&priv, cipher, msg, msg_len);
}

GSEC_OUT_OF_LINE static GSEC_Result
rsa_private_key_pkcs1_v15_decrypt_fixed_body(const GSEC_RsaPrivateKey * key,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len) {
  GSEC_Result result = key_fixed_decrypt(key, cipher, cipher_len, msg,
      msg_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_pkcs1_v15_decrypt_fixed_body,
    const GSEC_RsaPrivateKey *, key, const void *, cipher, size_t, cipher_len,
    void *, msg, size_t, msg_len)

GSEC_Result gsec_rsa_private_key_pkcs1_v15_decrypt_fixed(
    const GSEC_RsaPrivateKey * key, const void * cipher, size_t cipher_len,
    void * msg, size_t msg_len) {
  return registers_clear_then(
      rsa_private_key_pkcs1_v15_decrypt_fixed_body_private(
          key, cipher, cipher_len, msg, msg_len));
}

RSA_BODY static GSEC_Result one_shot_implicit_decrypt(const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len) {
  rsa_public pub;
  bn exponent;
  rsa_private priv = {&pub, &exponent, NULL};
  size_t unused = 0;
  GSEC_Result result;

  if (msg_len == 0) {
    return GSEC_ERR_INVALID;
  }
  result = open_private(&pub, &exponent, n, n_len, e, e_len, d, d_len, cipher,
      cipher_len, msg, &unused);
  if (result != GSEC_OK) {
    return result;
  }
  result = decrypt_implicit(&priv, cipher, msg, msg_len);
  gsec_wipe(&exponent, sizeof exponent);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_pkcs1_v15_decrypt_implicit_body(
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * cipher, size_t cipher_len, void * msg,
    size_t msg_len) {
  GSEC_Result result = one_shot_implicit_decrypt(n, n_len, e, e_len, d, d_len,
      cipher, cipher_len, msg, msg_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_pkcs1_v15_decrypt_implicit_body, const void *, n,
    size_t, n_len, const void *, e, size_t, e_len, const void *, d, size_t,
    d_len, const void *, cipher, size_t, cipher_len, void *, msg, size_t,
    msg_len)

GSEC_Result gsec_rsa_pkcs1_v15_decrypt_implicit(const void * n, size_t n_len,
    const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len) {
  return registers_clear_then(rsa_pkcs1_v15_decrypt_implicit_body_private(
      n, n_len, e, e_len, d, d_len, cipher, cipher_len, msg, msg_len));
}

RSA_BODY static GSEC_Result key_implicit_decrypt(
    const GSEC_RsaPrivateKey * key, const void * cipher, size_t cipher_len,
    void * msg, size_t msg_len) {
  rsa_private priv;
  size_t unused = 0;
  GSEC_Result result;

  if (msg_len == 0) {
    return GSEC_ERR_INVALID;
  }
  result = key_private(key, &priv, cipher, cipher_len, msg, &unused);
  if (result != GSEC_OK) {
    return result;
  }
  return decrypt_implicit(&priv, cipher, msg, msg_len);
}

GSEC_OUT_OF_LINE static GSEC_Result
rsa_private_key_pkcs1_v15_decrypt_implicit_body(const GSEC_RsaPrivateKey * key,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len) {
  GSEC_Result result = key_implicit_decrypt(key, cipher, cipher_len, msg,
      msg_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_pkcs1_v15_decrypt_implicit_body,
    const GSEC_RsaPrivateKey *, key, const void *, cipher, size_t, cipher_len,
    void *, msg, size_t, msg_len)

GSEC_Result gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(
    const GSEC_RsaPrivateKey * key, const void * cipher, size_t cipher_len,
    void * msg, size_t msg_len) {
  return registers_clear_then(
      rsa_private_key_pkcs1_v15_decrypt_implicit_body_private(
          key, cipher, cipher_len, msg, msg_len));
}

static GSEC_Result label_hash(uint32_t hash, const void * label,
    size_t label_len, unsigned char * out, size_t * hlen) {
  unsigned char dig[GSEC_SHA512_DIGEST_LEN];
  const unsigned char * prefix;
  size_t prefix_len;
  static const unsigned char empty = 0;
  const void * data = label_len == 0 ? (const void *)&empty : label;
  GSEC_Result result;

  result = rsa_hash_one(hash, data, label_len, dig, hlen, &prefix,
      &prefix_len);
  if (result != GSEC_OK) {
    gsec_wipe(dig, sizeof dig);
    return result;
  }
  memcpy(out, dig, *hlen);
  gsec_wipe(dig, sizeof dig);
  (void)prefix;
  return GSEC_OK;
}

static GSEC_Result encrypt_oaep(const rsa_public * pub, uint32_t hash,
    uint32_t mgf_hash, const void * label, size_t label_len, const void * msg,
    size_t msg_len, void * out, size_t out_len) {
  unsigned char em[GSEC_RSA_MODULUS_MAX];
  unsigned char db[GSEC_RSA_MODULUS_MAX];
  unsigned char seed[GSEC_SHA512_DIGEST_LEN];
  unsigned char mask[GSEC_RSA_MODULUS_MAX];
  unsigned char lhash[GSEC_SHA512_DIGEST_LEN];
  size_t k = pub->k;
  size_t hlen = 0;
  size_t db_len;
  size_t i;
  GSEC_Result result;

  result = hash_len(hash, &hlen);
  if (result != GSEC_OK) {
    return result;
  }
  if (out == NULL || out_len != k || k < 2u * hlen + 2u ||
      msg_len > k - 2u * hlen - 2u) {
    if (out != NULL && out_len == k) {
      gsec_wipe(out, out_len);
    }
    return GSEC_ERR_INVALID;
  }
  result = label_hash(hash, label, label_len, lhash, &hlen);
  if (result != GSEC_OK) {
    gsec_wipe(out, out_len);
    return result;
  }
  db_len = k - hlen - 1u;
  memset(db, 0, db_len);
  memcpy(db, lhash, hlen);
  db[db_len - msg_len - 1u] = 0x01;
  if (msg_len > 0) {
    memcpy(db + (db_len - msg_len), msg, msg_len);
  }
  result = gsec_random_bytes(seed, hlen, NULL);
  if (result != GSEC_OK) {
    goto fail;
  }
  result = rsa_mgf1(mgf_hash, seed, hlen, mask, db_len);
  if (result != GSEC_OK) {
    goto fail;
  }
  for (i = 0; i < db_len; i++) {
    db[i] = (unsigned char)(db[i] ^ mask[i]);
  }
  result = rsa_mgf1(mgf_hash, db, db_len, mask, hlen);
  if (result != GSEC_OK) {
    goto fail;
  }
  em[0] = 0x00;
  for (i = 0; i < hlen; i++) {
    em[1u + i] = (unsigned char)(seed[i] ^ mask[i]);
  }
  memcpy(em + 1u + hlen, db, db_len);
  result = apply_public(out, pub, em);
  gsec_wipe(em, sizeof em);
  gsec_wipe(db, sizeof db);
  gsec_wipe(seed, sizeof seed);
  gsec_wipe(mask, sizeof mask);
  gsec_wipe(lhash, sizeof lhash);
  if (result != GSEC_OK) {
    gsec_wipe(out, out_len);
  }
  return result;
fail:
  gsec_wipe(em, sizeof em);
  gsec_wipe(db, sizeof db);
  gsec_wipe(seed, sizeof seed);
  gsec_wipe(mask, sizeof mask);
  gsec_wipe(lhash, sizeof lhash);
  gsec_wipe(out, out_len);
  return result;
}

/* The hash ids and the pointers of an OAEP call. */
static GSEC_Result oaep_arguments(uint32_t hash, uint32_t mgf_hash,
    const void * label, size_t label_len, const void * msg, size_t msg_len,
    size_t * hlen) {
  size_t mgf_len = 0;
  GSEC_Result result;

  if ((label == NULL && label_len != 0) || (msg == NULL && msg_len != 0)) {
    return GSEC_ERR_INVALID;
  }
  result = hash_len(mgf_hash, &mgf_len);
  if (result != GSEC_OK) {
    return result;
  }
  return hash_len(hash, hlen);
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_oaep_mgf_encrypt_body(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * label, size_t label_len, const void * msg,
    size_t msg_len, void * out, size_t out_len) {
  rsa_public pub;
  size_t hlen = 0;
  GSEC_Result result;

  result = oaep_arguments(hash, mgf_hash, label, label_len, msg, msg_len,
      &hlen);
  if (result == GSEC_OK) {
    result = load_encryptor(&pub, n, n_len, e, e_len);
  }
  if (result != GSEC_OK) {
    return result;
  }
  return encrypt_oaep(&pub, hash, mgf_hash, label, label_len, msg, msg_len,
      out, out_len);
}

GSEC_Result gsec_rsa_oaep_mgf_encrypt(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * label, size_t label_len, const void * msg, size_t msg_len,
    void * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_rsa_encrypt_then(rsa_oaep_mgf_encrypt_body(
          hash, mgf_hash, n, n_len, e, e_len, label, label_len, msg, msg_len,
          out, out_len)));
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_public_key_oaep_encrypt_body(
    const GSEC_RsaPublicKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * label, size_t label_len, const void * msg, size_t msg_len,
    void * out, size_t out_len) {
  size_t hlen = 0;
  GSEC_Result result;

  if (key == NULL) {
    return GSEC_ERR_INVALID;
  }
  result = oaep_arguments(hash, mgf_hash, label, label_len, msg, msg_len,
      &hlen);
  if (result != GSEC_OK) {
    return result;
  }
  return encrypt_oaep(&key->pub, hash, mgf_hash, label, label_len, msg,
      msg_len, out, out_len);
}

GSEC_Result gsec_rsa_public_key_oaep_encrypt(const GSEC_RsaPublicKey * key,
    uint32_t hash, uint32_t mgf_hash, const void * label, size_t label_len,
    const void * msg, size_t msg_len, void * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_rsa_encrypt_then(rsa_public_key_oaep_encrypt_body(
          key, hash, mgf_hash, label, label_len, msg, msg_len, out, out_len)));
}

static GSEC_Result decrypt_oaep(const rsa_private * priv, uint32_t hash,
    uint32_t mgf_hash, const void * label, size_t label_len,
    const void * cipher, void * msg, size_t msg_cap, size_t * msg_len) {
  unsigned char em[GSEC_RSA_MODULUS_MAX];
  unsigned char db[GSEC_RSA_MODULUS_MAX];
  unsigned char seed[GSEC_SHA512_DIGEST_LEN];
  unsigned char mask[GSEC_RSA_MODULUS_MAX];
  unsigned char lhash[GSEC_SHA512_DIGEST_LEN];
  unsigned char plain[GSEC_RSA_MODULUS_MAX];
  const volatile unsigned char * secret;
  const volatile unsigned char * dbv;
  size_t k = priv->pub->k;
  size_t hlen = 0;
  size_t db_len;
  size_t i;
  uint32_t found = 0;
  uint32_t bad = 0;
  uint32_t sep = 0;
  uint32_t ok;
  uint32_t mlen;
  uint32_t ldiff = 0;
  GSEC_Result result;

  result = hash_len(hash, &hlen);
  if (result != GSEC_OK) {
    return result;
  }
  if (k < 2u * hlen + 2u) {
    return GSEC_ERR_INVALID;
  }
  result = label_hash(hash, label, label_len, lhash, &hlen);
  if (result != GSEC_OK) {
    return result;
  }
  result = rsa_blinded(em, priv, cipher);
  if (result != GSEC_OK) {
    gsec_wipe(em, sizeof em);
    gsec_wipe(lhash, sizeof lhash);
    gsec_wipe(msg, msg_cap < k ? msg_cap : k);
    return result;
  }
  secret = em;
  db_len = k - hlen - 1u;
  result = rsa_mgf1(mgf_hash, em + 1u + hlen, db_len, mask, hlen);
  if (result != GSEC_OK) {
    goto fail_em;
  }
  for (i = 0; i < hlen; i++) {
    seed[i] = (unsigned char)(secret[1u + i] ^ mask[i]);
  }
  result = rsa_mgf1(mgf_hash, seed, hlen, db, db_len);
  if (result != GSEC_OK) {
    goto fail_em;
  }
  for (i = 0; i < db_len; i++) {
    db[i] = (unsigned char)(db[i] ^ secret[1u + hlen + i]);
  }
  dbv = db;
  for (i = 0; i < hlen; i++) {
    ldiff |= (uint32_t)(dbv[i] ^ lhash[i]);
  }
  ok = eq_u32(secret[0], 0x00) & (bit_of(ldiff) ^ 1u);
  for (i = hlen; i < db_len; i++) {
    uint32_t is_one = eq_u32(dbv[i], 0x01);
    uint32_t is_zero = eq_u32(dbv[i], 0x00);
    uint32_t looking = found ^ 1u;
    uint32_t take = looking & is_one;

    sep |= (uint32_t)i & gsec_mask32(take);
    found |= take;
    bad |= looking & (is_zero ^ 1u) & (is_one ^ 1u);
  }
  ok &= found & (bad ^ 1u);
  mlen = (uint32_t)db_len - sep - 1u;
  take_msg(plain, k, db, db_len, sep + 1u, mlen);
  gsec_wipe(em, sizeof em);
  gsec_wipe(db, sizeof db);
  gsec_wipe(seed, sizeof seed);
  gsec_wipe(mask, sizeof mask);
  gsec_wipe(lhash, sizeof lhash);
  return finish_msg(msg, msg_cap, msg_len, plain, k, ok, mlen);
fail_em:
  gsec_wipe(em, sizeof em);
  gsec_wipe(db, sizeof db);
  gsec_wipe(seed, sizeof seed);
  gsec_wipe(mask, sizeof mask);
  gsec_wipe(lhash, sizeof lhash);
  gsec_wipe(msg, msg_cap < k ? msg_cap : k);
  return result;
}

RSA_BODY static GSEC_Result one_shot_oaep_decrypt(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * d, size_t d_len, const void * label,
    size_t label_len, const void * cipher, size_t cipher_len, void * msg,
    size_t msg_cap, size_t * msg_len) {
  rsa_public pub;
  bn exponent;
  rsa_private priv = {&pub, &exponent, NULL};
  size_t hlen = 0;
  GSEC_Result result;

  result = oaep_arguments(hash, mgf_hash, label, label_len, NULL, 0, &hlen);
  if (result == GSEC_OK) {
    result = open_private(&pub, &exponent, n, n_len, e, e_len, d, d_len,
        cipher, cipher_len, msg, msg_len);
  }
  if (result != GSEC_OK) {
    return result;
  }
  result = decrypt_oaep(&priv, hash, mgf_hash, label, label_len, cipher, msg,
      msg_cap, msg_len);
  gsec_wipe(&exponent, sizeof exponent);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_oaep_mgf_decrypt_body(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * d, size_t d_len, const void * label,
    size_t label_len, const void * cipher, size_t cipher_len, void * msg,
    size_t msg_cap, size_t * msg_len) {
  GSEC_Result result = one_shot_oaep_decrypt(hash, mgf_hash, n, n_len, e,
      e_len, d, d_len, label, label_len, cipher, cipher_len, msg, msg_cap,
      msg_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_oaep_mgf_decrypt_body, uint32_t, hash, uint32_t,
    mgf_hash, const void *, n, size_t, n_len, const void *, e, size_t, e_len,
    const void *, d, size_t, d_len, const void *, label, size_t, label_len,
    const void *, cipher, size_t, cipher_len, void *, msg, size_t, msg_cap,
    size_t *, msg_len)

GSEC_Result gsec_rsa_oaep_mgf_decrypt(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * label, size_t label_len, const void * cipher,
    size_t cipher_len, void * msg, size_t msg_cap, size_t * msg_len) {
  return registers_clear_then(
      rsa_oaep_mgf_decrypt_body_private(hash, mgf_hash, n, n_len, e, e_len, d,
          d_len, label, label_len, cipher, cipher_len, msg, msg_cap, msg_len));
}

RSA_BODY static GSEC_Result key_oaep_decrypt(const GSEC_RsaPrivateKey * key,
    uint32_t hash, uint32_t mgf_hash, const void * label, size_t label_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len) {
  rsa_private priv;
  size_t hlen = 0;
  GSEC_Result result;

  result = oaep_arguments(hash, mgf_hash, label, label_len, NULL, 0, &hlen);
  if (result == GSEC_OK) {
    result = key_private(key, &priv, cipher, cipher_len, msg, msg_len);
  }
  if (result != GSEC_OK) {
    return result;
  }
  return decrypt_oaep(&priv, hash, mgf_hash, label, label_len, cipher, msg,
      msg_cap, msg_len);
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_private_key_oaep_decrypt_body(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * label, size_t label_len, const void * cipher,
    size_t cipher_len, void * msg, size_t msg_cap, size_t * msg_len) {
  GSEC_Result result = key_oaep_decrypt(key, hash, mgf_hash, label, label_len,
      cipher, cipher_len, msg, msg_cap, msg_len);

  rsa_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(rsa_private_key_oaep_decrypt_body,
    const GSEC_RsaPrivateKey *, key, uint32_t, hash, uint32_t, mgf_hash,
    const void *, label, size_t, label_len, const void *, cipher, size_t,
    cipher_len, void *, msg, size_t, msg_cap, size_t *, msg_len)

GSEC_Result gsec_rsa_private_key_oaep_decrypt(const GSEC_RsaPrivateKey * key,
    uint32_t hash, uint32_t mgf_hash, const void * label, size_t label_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len) {
  return registers_clear_then(
      rsa_private_key_oaep_decrypt_body_private(key, hash, mgf_hash, label,
          label_len, cipher, cipher_len, msg, msg_cap, msg_len));
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_oaep_encrypt_body(uint32_t hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * label, size_t label_len, const void * msg, size_t msg_len,
    void * out, size_t out_len) {
  return rsa_oaep_mgf_encrypt_body(hash, hash, n, n_len, e, e_len, label,
      label_len, msg, msg_len, out, out_len);
}

GSEC_Result gsec_rsa_oaep_encrypt(uint32_t hash, const void * n, size_t n_len,
    const void * e, size_t e_len, const void * label, size_t label_len,
    const void * msg, size_t msg_len, void * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_rsa_encrypt_then(rsa_oaep_encrypt_body(
          hash, n, n_len, e, e_len, label, label_len, msg, msg_len, out,
          out_len)));
}

GSEC_OUT_OF_LINE static GSEC_Result rsa_oaep_decrypt_body(uint32_t hash,
    const void * n, size_t n_len, const void * e, size_t e_len, const void * d,
    size_t d_len, const void * label, size_t label_len, const void * cipher,
    size_t cipher_len, void * msg, size_t msg_cap, size_t * msg_len) {
  return gsec_rsa_oaep_mgf_decrypt(hash, hash, n, n_len, e, e_len, d, d_len,
      label, label_len, cipher, cipher_len, msg, msg_cap, msg_len);
}

GSEC_ON_PRIVATE_STACK(rsa_oaep_decrypt_body, uint32_t, hash, const void *, n,
    size_t, n_len, const void *, e, size_t, e_len, const void *, d, size_t,
    d_len, const void *, label, size_t, label_len, const void *, cipher, size_t,
    cipher_len, void *, msg, size_t, msg_cap, size_t *, msg_len)

GSEC_Result gsec_rsa_oaep_decrypt(uint32_t hash, const void * n, size_t n_len,
    const void * e, size_t e_len, const void * d, size_t d_len,
    const void * label, size_t label_len, const void * cipher,
    size_t cipher_len, void * msg, size_t msg_cap, size_t * msg_len) {
  return registers_clear_then(
      rsa_oaep_decrypt_body_private(hash, n, n_len, e, e_len, d, d_len, label,
          label_len, cipher, cipher_len, msg, msg_cap, msg_len));
}
