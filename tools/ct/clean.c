/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * Constant-time gate, clean plant.
 *
 * Built against the library compiled with GSEC_CT_TEST and run under
 * memcheck. A conditional jump on a poisoned byte here means gsec_equal or
 * gsec_wipe leaked. Refuses to run outside Valgrind: without it the poison
 * marks are invisible and a green exit would mean nothing.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/hkdf.h>
#include <ghoti.io/security/pbkdf2.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/aes.h>
#include <ghoti.io/security/aes_cbc.h>
#include <ghoti.io/security/aes_ctr.h>
#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/aes_kw.h>
#include <ghoti.io/security/x963kdf.h>
#include <ghoti.io/security/chacha20_poly1305.h>
#include <ghoti.io/security/ecdsa_p256.h>
#include <ghoti.io/security/ecdsa_p384.h>
#include <ghoti.io/security/ecdsa_p521.h>
#include <ghoti.io/security/ecdh_p256.h>
#include <ghoti.io/security/ecdh_brainpoolp256r1.h>
#include <ghoti.io/security/ecdh_brainpoolp384r1.h>
#include <ghoti.io/security/ecdh_brainpoolp512r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp256r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp384r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp512r1.h>
#include <ghoti.io/security/ed448.h>
#include <ghoti.io/security/x448.h>
#include <ghoti.io/security/ecdh_p384.h>
#include <ghoti.io/security/ecdh_p521.h>
#include <ghoti.io/security/ed25519.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/x25519.h>
#include <ghoti.io/security/mldsa.h>
#include <ghoti.io/security/slhdsa.h>
#include <ghoti.io/security/mlkem1024.h>
#include <ghoti.io/security/mlkem512.h>
#include <ghoti.io/security/mlkem768.h>
#include <ghoti.io/security/md5.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha224.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha3.h>
#include <ghoti.io/security/shake.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/sha512_256.h>

#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "../../src/aes/aes_impl.h"
#include "../../src/rsa/rsa_key.h"
#include "../../src/mldsa/mldsa.h"
#include "../../src/slhdsa/slhdsa.h"
#include "../../src/mlkem/mlkem.h"
#include "../../src/sha3/sha3.h"

#define SECRET_LEN 8u

/* Key wrap and the X9.63 KDF. The key encryption key, the key being wrapped
 * and the shared secret are poisoned. A wrapped key is public, so it is
 * unpoisoned before it is unwrapped, and then damaged. */
static int cms_cases(void) {
  static const size_t key_lens[3] = {16, 24, 32};
  unsigned char kek[32];
  unsigned char data[40];
  unsigned char wrapped[48];
  unsigned char out[200];
  size_t n = 0;
  size_t k;
  size_t len;

  for (k = 0; k < 3u; k++) {
    memset(kek, 0x3c, sizeof kek);
    memset(data, 0x5a, sizeof data);
    gsec_poison(kek, sizeof kek);
    gsec_poison(data, sizeof data);
    if (gsec_aes_kw_wrap(kek, key_lens[k], data, 32, wrapped, 40) !=
        GSEC_OK) {
      return 62;
    }
    gsec_unpoison(wrapped, sizeof wrapped);
    if (gsec_aes_kw_unwrap(kek, key_lens[k], wrapped, 40, out, 32) !=
        GSEC_OK) {
      return 63;
    }
    wrapped[3] ^= 1;
    if (gsec_aes_kw_unwrap(kek, key_lens[k], wrapped, 40, out, 32) !=
        GSEC_ERR_MISMATCH) {
      return 64;
    }
    /* One block, and the general form. */
    for (len = 5; len <= 29; len += 24) {
      size_t w = GSEC_AES_KWP_WRAPPED_LEN(len);

      if (gsec_aes_kwp_wrap(kek, key_lens[k], data, len, wrapped, w) !=
          GSEC_OK) {
        return 65;
      }
      gsec_unpoison(wrapped, sizeof wrapped);
      if (gsec_aes_kwp_unwrap(kek, key_lens[k], wrapped, w, out, sizeof out,
          &n) != GSEC_OK || n != len) {
        return 66;
      }
      wrapped[0] ^= 1;
      if (gsec_aes_kwp_unwrap(kek, key_lens[k], wrapped, w, out, sizeof out,
          &n) != GSEC_ERR_MISMATCH) {
        return 67;
      }
    }
    gsec_wipe(out, sizeof out);
  }
  {
    static const uint32_t hashes[5] = {GSEC_X963KDF_SHA1,
        GSEC_X963KDF_SHA224, GSEC_X963KDF_SHA256, GSEC_X963KDF_SHA384,
        GSEC_X963KDF_SHA512};

    for (k = 0; k < 5u; k++) {
      memset(data, 0x5a, sizeof data);
      gsec_poison(data, sizeof data);
      if (gsec_x963kdf(hashes[k], data, sizeof data, kek, 0, out,
          sizeof out) != GSEC_OK) {
        return 68;
      }
      gsec_wipe(out, sizeof out);
    }
  }
  gsec_wipe(kek, sizeof kek);
  gsec_wipe(data, sizeof data);
  return 0;
}

/* Every AES call, on whichever implementation is forced. */
static int aes_cases(unsigned char * secret) {
  {
    unsigned char block[GSEC_AES_BLOCK_LEN];
    unsigned char out[GSEC_AES_BLOCK_LEN];
    unsigned char key[GSEC_AES128_KEY_LEN];

    memset(block, 0x5a, sizeof block);
    memset(key, 0x3c, sizeof key);
    gsec_poison(key, sizeof key);
    gsec_poison(block, sizeof block);
    if (gsec_aes_encrypt(key, sizeof key, block, out) != GSEC_OK) {
      return 15;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(key, sizeof key);
    gsec_wipe(block, sizeof block);
  }
  {
    unsigned char counter[GSEC_AES_BLOCK_LEN];
    unsigned char out[32];
    unsigned char key[GSEC_AES128_KEY_LEN];

    memset(counter, 1, sizeof counter);
    memset(key, 0x3c, sizeof key);
    gsec_poison(key, sizeof key);
    gsec_poison(secret, SECRET_LEN);
    if (gsec_aes_ctr(key, sizeof key, counter, GSEC_AES_CTR_BE, secret, out,
        SECRET_LEN) != GSEC_OK) {
      return 16;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(key, sizeof key);
  }
  {
    unsigned char plain[GSEC_AES_BLOCK_LEN];
    unsigned char iv[GSEC_AES_BLOCK_LEN];
    unsigned char out[GSEC_AES_BLOCK_LEN];
    unsigned char key[GSEC_AES128_KEY_LEN];

    memset(plain, 0xa5, sizeof plain);
    memset(iv, 1, sizeof iv);
    memset(key, 0x3c, sizeof key);
    gsec_poison(key, sizeof key);
    gsec_poison(plain, sizeof plain);
    if (gsec_aes_cbc_encrypt(key, sizeof key, iv, plain, sizeof plain, out) !=
        GSEC_OK) {
      return 25;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(plain, sizeof plain);
    gsec_wipe(key, sizeof key);
  }
  {
    unsigned char iv[12];
    unsigned char tag[16];
    unsigned char out[8];
    unsigned char key[GSEC_AES128_KEY_LEN];

    memset(iv, 2, sizeof iv);
    memset(key, 0x3c, sizeof key);
    gsec_poison(key, sizeof key);
    gsec_poison(secret, SECRET_LEN);
    if (gsec_aes_gcm_encrypt(key, sizeof key, iv, sizeof iv, secret,
        SECRET_LEN, secret, SECRET_LEN, out, tag, sizeof tag) !=
        GSEC_OK) {
      return 17;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(tag, sizeof tag);
    gsec_wipe(key, sizeof key);
  }
  {
    GSEC_Aes_Gcm ctx;
    unsigned char key[GSEC_AES256_KEY_LEN];
    unsigned char data[100];
    unsigned char tag[16];
    static const unsigned char iv[16] = {1};

    /* A prepared key, a nonce that is hashed, and more than a batch. */
    memset(key, 0x3c, sizeof key);
    memset(data, 0x5a, sizeof data);
    gsec_poison(key, sizeof key);
    gsec_poison(data, sizeof data);
    if (gsec_aes_gcm_init(&ctx, key, sizeof key) != GSEC_OK ||
        gsec_aes_gcm_seal(&ctx, iv, sizeof iv, data, 20, data, sizeof data,
            data, tag, sizeof tag) != GSEC_OK) {
      return 43;
    }
    /* What a peer would send, which is public. */
    gsec_unpoison(tag, sizeof tag);
    gsec_unpoison(data, sizeof data);
    if (gsec_aes_gcm_open(&ctx, iv, sizeof iv, data, 20, data, sizeof data,
            data, tag, sizeof tag) == GSEC_ERR_INVALID) {
      return 44;
    }
    if (gsec_aes_decrypt(key, sizeof key, data, data) != GSEC_OK) {
      return 45;
    }
    gsec_wipe(data, sizeof data);
    gsec_wipe(key, sizeof key);
    gsec_aes_gcm_wipe(&ctx);
  }
  /* The lengths that reach each path's widest code: the instruction paths
   * take eight blocks at a time, CTR takes eight-block runs from 128 bytes
   * on, and GHASH takes four blocks per reduction. 300 bytes is two whole
   * groups of eight and a partial block, at every key size, AES-192
   * included, whose schedule ends in the middle of a round key. */
  {
    static const size_t key_lens[3] = {GSEC_AES128_KEY_LEN,
        GSEC_AES192_KEY_LEN, GSEC_AES256_KEY_LEN};
    unsigned char key[GSEC_AES256_KEY_LEN];
    unsigned char iv[GSEC_AES_BLOCK_LEN];
    unsigned char data[300];
    unsigned char out[300];
    unsigned char tag[16];
    GSEC_Aes_Gcm ctx;
    size_t k;

    for (k = 0; k < 3u; k++) {
      size_t key_len = key_lens[k];

      memset(key, 0x3c + (int)k, sizeof key);
      memset(iv, 1, sizeof iv);
      memset(data, 0x5a, sizeof data);
      gsec_poison(key, sizeof key);
      gsec_poison(data, sizeof data);
      if (gsec_aes_encrypt(key, key_len, data, out) != GSEC_OK ||
          gsec_aes_decrypt(key, key_len, data, out) != GSEC_OK) {
        return 46;
      }
      if (gsec_aes_ctr(key, key_len, iv, GSEC_AES_CTR_BE, data, out,
          sizeof data) != GSEC_OK) {
        return 47;
      }
      /* CBC on 288 bytes: whole blocks, eighteen of them. */
      if (gsec_aes_cbc_encrypt(key, key_len, iv, data, 288, out) !=
          GSEC_OK || gsec_aes_cbc_decrypt(key, key_len, iv, data, 288,
          out) != GSEC_OK) {
        return 48;
      }
      if (gsec_aes_gcm_init(&ctx, key, key_len) != GSEC_OK ||
          gsec_aes_gcm_seal(&ctx, iv, 12, data, 70, data, sizeof data, out,
              tag, sizeof tag) != GSEC_OK) {
        return 49;
      }
      gsec_unpoison(tag, sizeof tag);
      gsec_unpoison(out, sizeof out);
      if (gsec_aes_gcm_open(&ctx, iv, 12, data, 70, out, sizeof out, out,
          tag, sizeof tag) == GSEC_ERR_INVALID) {
        return 50;
      }
      gsec_aes_gcm_wipe(&ctx);
      gsec_wipe(out, sizeof out);
      gsec_wipe(data, sizeof data);
      gsec_wipe(key, sizeof key);
    }
  }
  return 0;
}

/*
 * Candidates for a 2048-bit key, from tests/data/vectors/rsa_keygen.vec: one
 * that each test refuses, and the two that are kept.
 */
static const unsigned char ct_below[128] = {
  0xb5, 0x04, 0xf3, 0x33, 0xf9, 0xde, 0x64, 0x84, 0x59, 0x7d, 0x89, 0xb3,
  0x75, 0x4a, 0xbe, 0x9f, 0x1d, 0x6f, 0x60, 0xba, 0x89, 0x3b, 0xa8, 0x4c,
  0xed, 0x17, 0xac, 0x85, 0x83, 0x33, 0x99, 0x15, 0x4a, 0xfc, 0x83, 0x04,
  0x3a, 0xb8, 0xa2, 0xc3, 0xa8, 0xb1, 0xfe, 0x6f, 0xdc, 0x83, 0xdb, 0x39,
  0x0f, 0x74, 0xa8, 0x5e, 0x43, 0x9c, 0x7b, 0x4a, 0x78, 0x04, 0x87, 0x36,
  0x3d, 0xfa, 0x27, 0x68, 0xd2, 0x20, 0x2e, 0x87, 0x42, 0xaf, 0x1f, 0x4e,
  0x53, 0x05, 0x9c, 0x60, 0x11, 0xbc, 0x33, 0x7b, 0xca, 0xb1, 0xbc, 0x91,
  0x16, 0x88, 0x45, 0x8a, 0x46, 0x0a, 0xbc, 0x72, 0x2f, 0x7c, 0x4e, 0x33,
  0xc6, 0xd5, 0xa8, 0xa3, 0x8b, 0xb7, 0xe9, 0xdc, 0xcb, 0x2a, 0x63, 0x43,
  0x31, 0xf3, 0xc8, 0x4d, 0xf5, 0x2f, 0x12, 0x0f, 0x83, 0x6e, 0x58, 0x2e,
  0xea, 0xa4, 0xa0, 0x89, 0x90, 0x40, 0xc6, 0x19,
};
static const unsigned char ct_factor[128] = {
  0xe6, 0x32, 0xea, 0x9d, 0xc0, 0x51, 0x82, 0x3b, 0xe3, 0xe3, 0x1f, 0xea,
  0x9d, 0x19, 0x42, 0xcd, 0x17, 0xc9, 0x2a, 0xd5, 0xa3, 0x3e, 0xe3, 0x13,
  0x08, 0x21, 0x91, 0xb4, 0x9d, 0x16, 0x71, 0xf4, 0x75, 0xa7, 0xf5, 0x61,
  0x2b, 0xf9, 0x3e, 0x20, 0x6f, 0x3c, 0x75, 0x1d, 0x88, 0x45, 0xb9, 0x39,
  0x73, 0x3e, 0x04, 0x6c, 0xfc, 0xed, 0x17, 0x94, 0x84, 0xbc, 0x13, 0x4e,
  0xc2, 0x83, 0xe1, 0x18, 0x26, 0x96, 0x22, 0xc4, 0xd5, 0xe6, 0x37, 0x16,
  0x07, 0x85, 0xf3, 0xac, 0x02, 0x9e, 0xd5, 0x26, 0xdb, 0x59, 0x13, 0x3d,
  0x94, 0x00, 0x7c, 0x48, 0xf2, 0x37, 0x7d, 0xf6, 0x00, 0xd2, 0x2c, 0xa9,
  0xe7, 0x4e, 0xba, 0xce, 0x4f, 0x96, 0x57, 0x35, 0xb3, 0x91, 0xd4, 0x4f,
  0x5f, 0x52, 0x44, 0xc9, 0xb6, 0xb3, 0x5d, 0x42, 0x32, 0x7e, 0x91, 0x3e,
  0x92, 0x3e, 0x66, 0x72, 0x77, 0xac, 0x61, 0xf1,
};
static const unsigned char ct_shares[128] = {
  0xd6, 0x72, 0xbe, 0xfd, 0xa2, 0x85, 0x5c, 0xa1, 0x2d, 0x32, 0x7c, 0xd0,
  0xb7, 0xd6, 0x1a, 0x20, 0xd2, 0xdb, 0x5e, 0xdc, 0x7d, 0xca, 0x5f, 0x6f,
  0xd5, 0x6a, 0xa0, 0x3d, 0xfc, 0xc5, 0x35, 0x3b, 0xfd, 0x1a, 0x4e, 0x6e,
  0xfa, 0x51, 0xfd, 0x8f, 0xb7, 0xcd, 0x2f, 0x6f, 0x48, 0x8b, 0xb0, 0x26,
  0xe8, 0x7a, 0x51, 0x14, 0x6b, 0xa7, 0xc6, 0x5f, 0x49, 0x68, 0xc9, 0x85,
  0x3d, 0xdc, 0x12, 0x25, 0x76, 0x05, 0xf3, 0xd4, 0x35, 0xb6, 0xa7, 0x6d,
  0x42, 0x49, 0x76, 0xcd, 0xd2, 0x48, 0xe7, 0x3f, 0x5c, 0xcf, 0x28, 0x47,
  0x18, 0xbe, 0x01, 0x37, 0x03, 0x8e, 0x28, 0x53, 0xec, 0x3d, 0x5a, 0x45,
  0xd2, 0x7e, 0x95, 0xab, 0x79, 0xcf, 0x26, 0x0b, 0xd6, 0xd7, 0x88, 0xdf,
  0xde, 0xb5, 0xe2, 0x67, 0xba, 0xcf, 0xd3, 0x8f, 0x1a, 0x67, 0xe9, 0x5a,
  0x0a, 0xd0, 0xdc, 0xc4, 0x1b, 0xc3, 0xac, 0x35,
};
static const unsigned char ct_composite[128] = {
  0xb5, 0x04, 0xf3, 0x33, 0xf9, 0xde, 0x64, 0x84, 0x59, 0x7d, 0x89, 0xb3,
  0x75, 0x4a, 0xbe, 0x9f, 0x1d, 0x6f, 0x60, 0xba, 0x89, 0x3b, 0xa8, 0x4c,
  0xed, 0x17, 0xac, 0x85, 0x83, 0x33, 0x99, 0x15, 0x4a, 0xfc, 0x83, 0x04,
  0x3a, 0xb8, 0xa2, 0xcb, 0x2c, 0x62, 0xc3, 0x84, 0xf6, 0xcd, 0xc0, 0xc2,
  0x67, 0x24, 0x8f, 0xd8, 0x9e, 0xaa, 0x3b, 0xd1, 0x48, 0xbf, 0x1b, 0x43,
  0x4e, 0xe6, 0x32, 0xdd, 0x6d, 0x4b, 0xbe, 0xde, 0xb7, 0x01, 0xd4, 0x2b,
  0xd1, 0x4c, 0xef, 0xcc, 0xd7, 0xb6, 0x55, 0xd1, 0xca, 0x7c, 0x1e, 0xa5,
  0xd0, 0x80, 0x48, 0x6c, 0xd1, 0x68, 0x6c, 0x71, 0x62, 0xd1, 0xd7, 0x5b,
  0x53, 0xeb, 0x46, 0x83, 0x27, 0x1a, 0xc5, 0xb2, 0xdf, 0x5f, 0x7b, 0xd5,
  0x66, 0x6e, 0x7d, 0xf8, 0x2b, 0xc5, 0x82, 0xdd, 0xba, 0x11, 0x97, 0x26,
  0x4d, 0x0a, 0x38, 0x31, 0x25, 0x2e, 0x7b, 0x19,
};
static const unsigned char ct_p[128] = {
  0xb5, 0x04, 0xf3, 0x33, 0xf9, 0xde, 0x64, 0x84, 0x59, 0x7d, 0x89, 0xb3,
  0x75, 0x4a, 0xbe, 0x9f, 0x1d, 0x6f, 0x60, 0xba, 0x89, 0x3b, 0xa8, 0x4c,
  0xed, 0x17, 0xac, 0x85, 0x83, 0x33, 0x99, 0x15, 0x4a, 0xfc, 0x83, 0x04,
  0x3a, 0xb8, 0xa2, 0xc3, 0xa8, 0xb1, 0xfe, 0x6f, 0xdc, 0x83, 0xdb, 0x39,
  0x0f, 0x74, 0xa8, 0x5e, 0x43, 0x9c, 0x7b, 0x4a, 0x78, 0x04, 0x87, 0x36,
  0x3d, 0xfa, 0x27, 0x68, 0xd2, 0x20, 0x2e, 0x87, 0x42, 0xaf, 0x1f, 0x4e,
  0x53, 0x05, 0x9c, 0x60, 0x11, 0xbc, 0x33, 0x7b, 0xca, 0xb1, 0xbc, 0x91,
  0x16, 0x88, 0x45, 0x8a, 0x46, 0x0a, 0xbc, 0x72, 0x2f, 0x7c, 0x4e, 0x33,
  0xc6, 0xd5, 0xa8, 0xa3, 0x8b, 0xb7, 0xe9, 0xdc, 0xcb, 0x2a, 0x63, 0x43,
  0x31, 0xf3, 0xc8, 0x4d, 0xf5, 0x2f, 0x12, 0x0f, 0x83, 0x6e, 0x58, 0x2e,
  0xea, 0xa4, 0xa0, 0x89, 0x90, 0x40, 0xca, 0x6f,
};
static const unsigned char ct_q[128] = {
  0xde, 0xe6, 0x57, 0x3a, 0x10, 0x7e, 0x23, 0x28, 0xb1, 0xc6, 0x5b, 0x5e,
  0x2a, 0x2d, 0xfe, 0x44, 0xf8, 0x46, 0x21, 0x85, 0x22, 0xfa, 0xc3, 0x69,
  0x9e, 0x0e, 0x2d, 0x43, 0x22, 0xe6, 0x28, 0x0f, 0x6a, 0x47, 0xb1, 0x1b,
  0xdd, 0x8c, 0xdc, 0xca, 0xb8, 0x32, 0x8d, 0x44, 0xa8, 0x5a, 0x3c, 0xab,
  0xee, 0x38, 0xb9, 0xd3, 0x53, 0x71, 0x3c, 0xae, 0x52, 0xc6, 0x45, 0x0f,
  0x9c, 0xd5, 0xcd, 0x2a, 0xac, 0x50, 0xbb, 0xa2, 0x98, 0x96, 0x69, 0xf7,
  0x8c, 0x1e, 0x5b, 0xba, 0xf0, 0xdd, 0xd0, 0xb6, 0x2c, 0xbd, 0xac, 0x63,
  0x8a, 0xe4, 0x89, 0x8b, 0xc0, 0xb3, 0x46, 0x34, 0x9b, 0xd3, 0x6a, 0x32,
  0xc6, 0x00, 0xd3, 0xd0, 0x73, 0xe6, 0x5e, 0x82, 0xd1, 0xa1, 0x8a, 0xb5,
  0xb6, 0x80, 0xec, 0x8d, 0x40, 0xb1, 0x06, 0xfe, 0x83, 0x05, 0x38, 0x88,
  0x9d, 0x61, 0x49, 0xfa, 0xbb, 0xe8, 0xe3, 0xd3,
};

typedef struct {
  const unsigned char * offers[7];
  size_t next;
} CtKeygenSource;

/* The generator poisons what it draws, so the primes, and every base, are
 * secret to memcheck from the draw on. */
static GSEC_Result ct_draw(void * ctx, rsa_draw_kind kind, void * out,
    size_t n) {
  CtKeygenSource * s = (CtKeygenSource *)ctx;

  if (kind == RSA_DRAW_PRIME) {
    if (s->next == sizeof s->offers / sizeof s->offers[0]) {
      return GSEC_ERR_IO;
    }
    memcpy(out, s->offers[s->next++], n);
    return GSEC_OK;
  }
  memset(out, 0, n);
  ((unsigned char *)out)[n - 1] = 3;
  return GSEC_OK;
}

/* Generation down every path that refuses a candidate and the one that keeps
 * it, and the export of what it made. */
static int rsa_keygen_cases(void) {
  CtKeygenSource source = {
    {ct_below, ct_factor, ct_shares, ct_composite, ct_p, ct_p, ct_q}, 0
  };
  unsigned char exported[GSEC_RSA_PRIVATE_KEY_EXPORT_MAX];
  GSEC_RsaPrivateParts parts;
  GSEC_RsaPrivateKey * key = NULL;
  int result = 0;

  if (rsa_keygen_internal(gsec_allocator_default(), ct_draw, &source, 2048,
          NULL, 0, &key) != GSEC_OK ||
      source.next != 7) {
    return 1;
  }
  if (gsec_rsa_private_key_export(key, exported, sizeof exported, &parts) !=
      GSEC_OK) {
    result = 1;
  }
  gsec_rsa_private_key_free(key);
  gsec_wipe(exported, sizeof exported);
  if (result == 0) {
    puts("ct-rsa-keygen: checked");
  }
  return result;
}

/* The Brainpool curves: every operation that takes a private key. */
static int brainpool_cases(void) {
  {
    unsigned char scalar[GSEC_BRAINPOOLP256R1_LEN];
    unsigned char pub[GSEC_BRAINPOOLP256R1_PUBLIC_LEN];
    unsigned char out[GSEC_BRAINPOOLP256R1_PUBLIC_LEN];
    unsigned char sig[GSEC_ECDSA_BRAINPOOLP256R1_SIG_LEN];
    static const unsigned char message[1] = {0x72};

    memset(scalar, 0x3c, sizeof scalar);
    if (gsec_ecdh_brainpoolp256r1_public(scalar, pub) != GSEC_OK) {
      return 1;
    }
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdh_brainpoolp256r1_public(scalar, out) != GSEC_OK ||
        gsec_ecdh_brainpoolp256r1(scalar, pub, out) != GSEC_OK ||
        gsec_ecdsa_brainpoolp256r1_public(scalar, out) != GSEC_OK ||
        gsec_ecdsa_brainpoolp256r1_sign(scalar, message, sizeof message, sig)
            != GSEC_OK ||
        gsec_ecdsa_brainpoolp256r1_sign_digest(scalar, GSEC_HMAC_SHA256, pub, 32, sig)
            != GSEC_OK) {
      return 1;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char scalar[GSEC_BRAINPOOLP384R1_LEN];
    unsigned char pub[GSEC_BRAINPOOLP384R1_PUBLIC_LEN];
    unsigned char out[GSEC_BRAINPOOLP384R1_PUBLIC_LEN];
    unsigned char sig[GSEC_ECDSA_BRAINPOOLP384R1_SIG_LEN];
    static const unsigned char message[1] = {0x72};

    memset(scalar, 0x3c, sizeof scalar);
    if (gsec_ecdh_brainpoolp384r1_public(scalar, pub) != GSEC_OK) {
      return 1;
    }
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdh_brainpoolp384r1_public(scalar, out) != GSEC_OK ||
        gsec_ecdh_brainpoolp384r1(scalar, pub, out) != GSEC_OK ||
        gsec_ecdsa_brainpoolp384r1_public(scalar, out) != GSEC_OK ||
        gsec_ecdsa_brainpoolp384r1_sign(scalar, message, sizeof message, sig)
            != GSEC_OK ||
        gsec_ecdsa_brainpoolp384r1_sign_digest(scalar, GSEC_HMAC_SHA256, pub, 32, sig)
            != GSEC_OK) {
      return 1;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char scalar[GSEC_BRAINPOOLP512R1_LEN];
    unsigned char pub[GSEC_BRAINPOOLP512R1_PUBLIC_LEN];
    unsigned char out[GSEC_BRAINPOOLP512R1_PUBLIC_LEN];
    unsigned char sig[GSEC_ECDSA_BRAINPOOLP512R1_SIG_LEN];
    static const unsigned char message[1] = {0x72};

    memset(scalar, 0x3c, sizeof scalar);
    if (gsec_ecdh_brainpoolp512r1_public(scalar, pub) != GSEC_OK) {
      return 1;
    }
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdh_brainpoolp512r1_public(scalar, out) != GSEC_OK ||
        gsec_ecdh_brainpoolp512r1(scalar, pub, out) != GSEC_OK ||
        gsec_ecdsa_brainpoolp512r1_public(scalar, out) != GSEC_OK ||
        gsec_ecdsa_brainpoolp512r1_sign(scalar, message, sizeof message, sig)
            != GSEC_OK ||
        gsec_ecdsa_brainpoolp512r1_sign_digest(scalar, GSEC_HMAC_SHA256, pub, 32, sig)
            != GSEC_OK) {
      return 1;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(scalar, sizeof scalar);
  }
  return 0;
}

/* X448 and Ed448: every operation that takes a private key. */
static int curve448_cases(void) {
  unsigned char scalar[GSEC_ED448_LEN];
  unsigned char pub[GSEC_X448_LEN];
  unsigned char out[GSEC_ED448_LEN];
  unsigned char sig[GSEC_ED448_SIG_LEN];
  static const unsigned char message[1] = {0x72};

  memset(scalar, 0x3c, sizeof scalar);
  if (gsec_x448_public(scalar, pub) != GSEC_OK) {
    return 1;
  }
  gsec_poison(scalar, sizeof scalar);
  if (gsec_x448_public(scalar, out) != GSEC_OK ||
      gsec_x448(scalar, pub, out) != GSEC_OK ||
      gsec_ed448_public(scalar, out) != GSEC_OK ||
      gsec_ed448_sign(scalar, message, sizeof message, sig) != GSEC_OK ||
      gsec_ed448_ctx_sign(scalar, message, sizeof message, message,
          sizeof message, sig) != GSEC_OK ||
      gsec_ed448_ph_sign(scalar, message, sizeof message, NULL, 0, sig)
          != GSEC_OK) {
    return 1;
  }
  gsec_wipe(out, sizeof out);
  gsec_wipe(sig, sizeof sig);
  gsec_wipe(scalar, sizeof scalar);
  return 0;
}

int main(void) {
  unsigned char a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  unsigned char b[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  unsigned char secret[8];
  GSEC_Result result;
  size_t i;

  if (RUNNING_ON_VALGRIND == 0) {
    return 2;
  }

  gsec_poison(a, sizeof a);
  gsec_poison(b, sizeof b);
  result = gsec_equal(a, b, sizeof a);
  if (result != GSEC_OK) {
    return 3;
  }

  b[7] = 9;
  gsec_poison(b, sizeof b);
  result = gsec_equal(a, b, sizeof a);
  if (result != GSEC_ERR_MISMATCH) {
    return 4;
  }

  memset(secret, 0xA5, sizeof secret);
  gsec_poison(secret, sizeof secret);
  if (gsec_wipe(secret, sizeof secret) != GSEC_OK) {
    return 5;
  }
  for (i = 0; i < sizeof secret; i++) {
    if (secret[i] != 0) {
      return 6;
    }
  }

  /* The message is secret. A branch or a table index on one of its bytes
   * inside SHA-256 is the leak this run exists to report. The digest is a
   * function of that message, so it is wiped rather than inspected. */
  {
    unsigned char digest[GSEC_SHA256_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha256(secret, sizeof secret, digest) != GSEC_OK) {
      return 7;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_SHA512_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha512(secret, sizeof secret, digest) != GSEC_OK) {
      return 8;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_SHA384_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha384(secret, sizeof secret, digest) != GSEC_OK) {
      return 9;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_SHA3_224_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha3_224(secret, sizeof secret, digest) != GSEC_OK) {
      return 50;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_SHA3_256_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha3_256(secret, sizeof secret, digest) != GSEC_OK) {
      return 50;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_SHA3_384_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha3_384(secret, sizeof secret, digest) != GSEC_OK) {
      return 50;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_SHA3_512_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha3_512(secret, sizeof secret, digest) != GSEC_OK) {
      return 50;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char output[GSEC_SHAKE128_BLOCK_LEN + 1];

    gsec_poison(secret, sizeof secret);
    if (gsec_shake128(secret, sizeof secret, output, sizeof output) !=
        GSEC_OK) {
      return 50;
    }
    gsec_wipe(output, sizeof output);
  }
  {
    unsigned char output[GSEC_SHAKE256_BLOCK_LEN + 1];

    gsec_poison(secret, sizeof secret);
    if (gsec_shake256(secret, sizeof secret, output, sizeof output) !=
        GSEC_OK) {
      return 50;
    }
    gsec_wipe(output, sizeof output);
  }
  {
    unsigned char digest[GSEC_SHA224_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha224(secret, sizeof secret, digest) != GSEC_OK) {
      return 50;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_SHA512_256_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha512_256(secret, sizeof secret, digest) != GSEC_OK) {
      return 51;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_SHA1_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_sha1(secret, sizeof secret, digest) != GSEC_OK) {
      return 10;
    }
    gsec_wipe(digest, sizeof digest);
  }
  {
    unsigned char digest[GSEC_MD5_DIGEST_LEN];

    gsec_poison(secret, sizeof secret);
    if (gsec_md5(secret, sizeof secret, digest) != GSEC_OK) {
      return 14;
    }
    gsec_wipe(digest, sizeof digest);
  }
  /* The four FIPS 202 functions, internal to the library, over a message
   * longer than SHAKE128's block so a whole block is absorbed as lanes and
   * the rest a byte at a time. */
  {
    unsigned char message[200];
    unsigned char digest[200];

    memset(message, 0x5c, sizeof message);
    gsec_poison(message, sizeof message);
    sha3_256(message, sizeof message, digest);
    sha3_512(message, sizeof message, digest);
    shake128(message, sizeof message, digest, sizeof digest);
    shake256(message, sizeof message, digest, sizeof digest);
    gsec_wipe(digest, sizeof digest);
    gsec_wipe(message, sizeof message);
  }
  /* ML-KEM-512, -768 and -1024 through the section 6 functions, so the secret
   * inputs can be marked: d and z for key generation, m for encapsulation,
   * and in decapsulation dk_PKE and z, the two secret parts of the key. The
   * ciphertext, ek and H(ek) are public. Decapsulation runs twice, on a
   * ciphertext that re-encrypts and on one that does not, so both arms of
   * the implicit-rejection select are taken. */
  {
    static unsigned char ek[MLKEM_MAX_EK_LEN];
    static unsigned char dk[MLKEM_MAX_DK_LEN];
    static unsigned char ct[MLKEM_MAX_CT_LEN];
    const MlkemParams * sets[3] = {&mlkem512_params, &mlkem768_params,
        &mlkem1024_params};
    unsigned char seed[64];
    unsigned char key[MLKEM_SS_LEN];
    int set;
    int pass;

    for (set = 0; set < 3; set++) {
      const MlkemParams * p = sets[set];

      memset(seed, 0x6b, sizeof seed);
      gsec_poison(seed, sizeof seed);
      mlkem_keygen_internal(p, seed, seed + 32, ek, dk);
      /* The public form a caller with a stored seed takes. */
      {
        GSEC_Result made = set == 0
            ? gsec_mlkem512_keygen_from_seed(seed, sizeof seed, ek, dk)
            : set == 1
            ? gsec_mlkem768_keygen_from_seed(seed, sizeof seed, ek, dk)
            : gsec_mlkem1024_keygen_from_seed(seed, sizeof seed, ek, dk);

        if (made != GSEC_OK) {
          return 72;
        }
      }
      gsec_unpoison(ek, sizeof ek);
      gsec_poison(seed, 32);
      mlkem_encaps_internal(p, ek, seed, key, ct);
      gsec_unpoison(ct, sizeof ct);
      gsec_wipe(key, sizeof key);
      for (pass = 0; pass < 2; pass++) {
        GSEC_Result result;

        gsec_unpoison(dk, sizeof dk);
        gsec_poison(dk, 384u * p->k);
        gsec_poison(dk + p->dk_len - 32, 32);
        result = set == 0
            ? gsec_mlkem512_decaps(dk, p->dk_len, ct, p->ct_len, key)
            : set == 1
            ? gsec_mlkem768_decaps(dk, p->dk_len, ct, p->ct_len, key)
            : gsec_mlkem1024_decaps(dk, p->dk_len, ct, p->ct_len, key);
        if (result != GSEC_OK) {
          return 90 + 2 * set + pass;
        }
        gsec_wipe(key, sizeof key);
        ct[pass * 500] ^= 0x10;
      }
      gsec_wipe(seed, sizeof seed);
      gsec_wipe(dk, sizeof dk);
    }
    fprintf(stderr, "ct-mlkem: checked\n");
  }
  /* ML-DSA, each parameter set. The secrets are the seed, and in signing and
   * in recovering a public key K, s1, s2 and t0, with rnd. rho, tr, the
   * message and the public key are public. The signing loop's branch on a
   * rejected attempt is declared where it is made, and four messages give
   * both arms of it. */
  {
    static unsigned char pk[GSEC_MLDSA87_PK_LEN];
    static unsigned char sk[GSEC_MLDSA87_SK_LEN];
    static unsigned char sig[GSEC_MLDSA87_SIG_LEN];
    const MldsaParams * sets[3] = {&mldsa44_params, &mldsa65_params,
        &mldsa87_params};
    const GSEC_Allocator * alloc = gsec_allocator_default();
    unsigned n;

    for (n = 0; n < 3; n++) {
      const MldsaParams * p = sets[n];
      unsigned char xi[32];
      unsigned char rnd[MLDSA_RND_LEN];
      unsigned char message[4] = {0, 0, 0, 0};
      unsigned turn;

      memset(xi, 0x42, sizeof xi);
      gsec_poison(xi, sizeof xi);
      if (mldsa_keygen_internal(p, alloc, xi, pk, sk) != GSEC_OK) {
        return 50;
      }
      for (turn = 0; turn < 4; turn++) {
        memset(rnd, (int)turn, sizeof rnd);
        gsec_poison(rnd, sizeof rnd);
        /* K, and everything after tr. */
        gsec_poison(sk + 32, 32);
        gsec_poison(sk + 128, p->sk_len - 128);
        message[0] = (unsigned char)turn;
        if (mldsa_sign_internal(p, alloc, sk, NULL, 0, message,
                sizeof message, rnd, sig) != GSEC_OK) {
          return 51;
        }
        gsec_unpoison(sk, p->sk_len);
        if (mldsa_verify_internal(p, alloc, pk, NULL, 0, message,
                sizeof message, sig) != GSEC_OK) {
          return 52;
        }
      }
      gsec_poison(sk + 32, 32);
      gsec_poison(sk + 128, p->sk_len - 128);
      if (mldsa_public_internal(p, alloc, sk, pk) != GSEC_OK) {
        return 53;
      }
      gsec_wipe(xi, sizeof xi);
      gsec_wipe(rnd, sizeof rnd);
      gsec_wipe(sk, sizeof sk);
    }
    fprintf(stderr, "ct-mldsa: checked\n");
  }
  /* SLH-DSA: an `f` set of each hash and each width of the SHA2 ones. The
   * secrets are SK.seed and SK.prf, with the randomness. The public values the
   * library declares as it makes them (R and the roots) are what branches and
   * addresses follow from. */
  {
    static unsigned char sig[GSEC_SLHDSA_SIGNATURE_MAX];
    static const uint32_t sets[4] = {GSEC_SLHDSA_SHA2_128F,
        GSEC_SLHDSA_SHA2_192F, GSEC_SLHDSA_SHAKE_128F,
        GSEC_SLHDSA_SHAKE_256F};
    unsigned n;

    for (n = 0; n < 4; n++) {
      const SlhdsaParams * p = slhdsa_lookup(sets[n]);
      unsigned char seeds[GSEC_SLHDSA_SEED_MAX];
      unsigned char pk[GSEC_SLHDSA_PUBLIC_KEY_MAX];
      unsigned char sk[GSEC_SLHDSA_PRIVATE_KEY_MAX];
      unsigned char addrnd[SLHDSA_N_MAX];
      unsigned char message[4] = {1, 2, 3, 4};
      SlhdsaPart part = {message, sizeof message};

      memset(seeds, 0x42, sizeof seeds);
      /* SK.seed and SK.prf; PK.seed is in the public key. */
      gsec_poison(seeds, 2u * p->n);
      slhdsa_keygen_internal(p, seeds, pk, sk);
      memset(addrnd, 7, sizeof addrnd);
      gsec_poison(addrnd, p->n);
      if (slhdsa_sign_internal(p, sk, &part, 1, addrnd, sig) != GSEC_OK) {
        return 54;
      }
      if (slhdsa_verify_internal(p, pk, &part, 1, sig) != GSEC_OK) {
        return 55;
      }
      if (gsec_slhdsa_public(sets[n], sk, 4u * p->n, pk, 2u * p->n) !=
          GSEC_OK) {
        return 56;
      }
      gsec_wipe(seeds, sizeof seeds);
      gsec_wipe(sk, sizeof sk);
    }
    fprintf(stderr, "ct-slhdsa: checked\n");
  }
  /* AES and GHASH on every implementation this host can run. The
   * instruction paths are opaque to memcheck: it sees a poisoned key go in
   * and a poisoned block come out, and reports a branch or an address
   * computed from either around the instructions, but not what the
   * processor does inside one. Their timing is the vendor's statement. */
  {
    unsigned impl;

    for (impl = 0; impl < AES_IMPL_COUNT; impl++) {
      int code;

      if (!aes_impl_force(impl)) {
        fprintf(stderr, "ct-aes: %s skipped, not run on this host\n",
            aes_impl_name(impl));
        continue;
      }
      code = aes_cases(secret);
      aes_impl_force(AES_IMPL_AUTO);
      if (code != 0) {
        return 100 * (int)impl + code;
      }
      fprintf(stderr, "ct-aes: %s checked\n", aes_impl_name(impl));
    }
  }
  {
    unsigned char nonce[GSEC_CHACHA20_NONCE_LEN];
    unsigned char tag[GSEC_POLY1305_TAG_LEN];
    unsigned char out[8];
    unsigned char key[GSEC_CHACHA20_KEY_LEN];

    memset(nonce, 2, sizeof nonce);
    memset(key, 0x3c, sizeof key);
    gsec_poison(key, sizeof key);
    gsec_poison(secret, sizeof secret);
    if (gsec_chacha20_poly1305_encrypt(key, nonce, secret, sizeof secret,
        secret, sizeof secret, out, tag) != GSEC_OK) {
      return 18;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(tag, sizeof tag);
    gsec_wipe(key, sizeof key);
  }
  {
    unsigned char scalar[GSEC_X25519_LEN];
    unsigned char point[GSEC_X25519_LEN];
    unsigned char out[GSEC_X25519_LEN];

    memset(scalar, 0x3c, sizeof scalar);
    memset(point, 0, sizeof point);
    point[0] = 9;
    gsec_poison(scalar, sizeof scalar);
    if (gsec_x25519(scalar, point, out) != GSEC_OK) {
      return 19;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char seed[GSEC_ED25519_LEN];
    unsigned char sig[GSEC_ED25519_SIG_LEN];
    static const unsigned char message[1] = {0x72};

    memset(seed, 0x3c, sizeof seed);
    gsec_poison(seed, sizeof seed);
    if (gsec_ed25519_sign(seed, message, sizeof message, sig) != GSEC_OK) {
      return 20;
    }
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(seed, sizeof seed);
  }
  {
    unsigned char scalar[GSEC_P256_LEN];
    unsigned char peer[GSEC_P256_PUBLIC_LEN] = {
      0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
      0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
      0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
      0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
      0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
      0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
      0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
      0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5
    };
    unsigned char out[GSEC_P256_LEN];

    memset(scalar, 0x3c, sizeof scalar);
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdh_p256(scalar, peer, out) != GSEC_OK) {
      return 21;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char scalar[GSEC_P384_LEN];
    unsigned char peer[GSEC_P384_PUBLIC_LEN] = {
      0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e,
      0xf3, 0x20, 0xad, 0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98,
      0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d,
      0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
      0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf,
      0x92, 0x92, 0xdc, 0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c,
      0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce,
      0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f
    };
    unsigned char out[GSEC_P384_LEN];

    memset(scalar, 0x3c, sizeof scalar);
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdh_p384(scalar, peer, out) != GSEC_OK) {
      return 31;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char scalar[GSEC_P521_LEN];
    unsigned char peer[GSEC_P521_PUBLIC_LEN] = {
      0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e,
      0xcb, 0x66, 0x23, 0x95, 0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f,
      0xb5, 0x21, 0xf8, 0x28, 0xaf, 0x60, 0x6b, 0x4d, 0x3d, 0xba, 0xa1, 0x4b,
      0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28, 0xfe, 0x1d, 0xc1, 0x27, 0xa2, 0xff,
      0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a, 0x42, 0x9b, 0xf9, 0x7e,
      0x7e, 0x31, 0xc2, 0xe5, 0xbd, 0x66, 0x01, 0x18, 0x39, 0x29, 0x6a, 0x78,
      0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f, 0xb4, 0x2c, 0x7d, 0x1b, 0xd9,
      0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf, 0xbd, 0x17,
      0x27, 0x3e, 0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40,
      0xc5, 0x50, 0xb9, 0x01, 0x3f, 0xad, 0x07, 0x61, 0x35, 0x3c, 0x70, 0x86,
      0xa2, 0x72, 0xc2, 0x40, 0x88, 0xbe, 0x94, 0x76, 0x9f, 0xd1, 0x66, 0x50
    };
    unsigned char out[GSEC_P521_LEN];

    memset(scalar, 0x3c, sizeof scalar);
    scalar[0] = 0x00;
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdh_p521(scalar, peer, out) != GSEC_OK) {
      return 57;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char scalar[GSEC_ECDSA_P256_LEN];
    unsigned char sig[GSEC_ECDSA_P256_SIG_LEN];
    static const unsigned char message[1] = {0x72};

    memset(scalar, 0x3c, sizeof scalar);
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdsa_p256_sign(scalar, message, sizeof message, sig) != GSEC_OK) {
      return 22;
    }
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char scalar[GSEC_ECDSA_P384_LEN];
    unsigned char sig[GSEC_ECDSA_P384_SIG_LEN];
    static const unsigned char message[1] = {0x72};

    memset(scalar, 0x3c, sizeof scalar);
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdsa_p384_sign(scalar, message, sizeof message, sig) != GSEC_OK) {
      return 27;
    }
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char scalar[GSEC_ECDSA_P521_LEN];
    unsigned char sig[GSEC_ECDSA_P521_SIG_LEN];
    static const unsigned char message[1] = {0x72};

    memset(scalar, 0x3c, sizeof scalar);
    scalar[0] = 0x00;
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdsa_p521_sign(scalar, message, sizeof message, sig) != GSEC_OK) {
      return 58;
    }
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(scalar, sizeof scalar);
  }
  /* The other hashes, whose nonces take two blocks, and the derivations. */
  {
    unsigned char scalar[GSEC_ECDSA_P521_LEN];
    unsigned char digest[GSEC_SHA384_DIGEST_LEN];
    unsigned char sig[GSEC_ECDSA_P521_SIG_LEN];
    unsigned char out[GSEC_P521_PUBLIC_LEN];

    memset(scalar, 0x3c, sizeof scalar);
    scalar[0] = 0x00;
    memset(digest, 0x77, sizeof digest);
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdsa_p521_sign_digest(scalar, GSEC_HMAC_SHA256, digest, 32, sig)
            != GSEC_OK ||
        gsec_ecdsa_p521_sign_digest(scalar, GSEC_HMAC_SHA384, digest, 48, sig)
            != GSEC_OK ||
        gsec_ecdsa_p521_public(scalar, out) != GSEC_OK ||
        gsec_ecdh_p521_public(scalar, out) != GSEC_OK) {
      return 59;
    }
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(out, sizeof out);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    static const unsigned char n[64] = {
      0xc8, 0x8a, 0xe1, 0x14, 0xb3, 0xe5, 0x6a, 0x6f,
      0x5e, 0xc5, 0x24, 0xd3, 0x3d, 0x15, 0xe5, 0x48,
      0xaf, 0x33, 0xb2, 0xcb, 0xc0, 0xcc, 0x0b, 0xaf,
      0x87, 0x2f, 0x53, 0xe5, 0x5a, 0x25, 0x53, 0xb2,
      0x26, 0x05, 0xc2, 0x31, 0x85, 0x8e, 0xe4, 0x73,
      0x03, 0xeb, 0xfd, 0x9d, 0x47, 0xe1, 0x8e, 0x1e,
      0x7b, 0x3c, 0xd4, 0x92, 0xe6, 0xd0, 0x9a, 0xc0,
      0xd2, 0x73, 0x3a, 0x4a, 0x45, 0x94, 0x83, 0x21
    };
    static const unsigned char e[3] = {0x01, 0x00, 0x01};
    unsigned char d[64] = {
      0xaf, 0xa3, 0x22, 0x9a, 0x75, 0x2c, 0x3a, 0x59,
      0xac, 0x10, 0xd1, 0xbd, 0xc8, 0x44, 0x42, 0xf9,
      0xb3, 0xa8, 0x7d, 0xb1, 0x81, 0xfb, 0xb3, 0x48,
      0x5a, 0x07, 0x93, 0x5c, 0xcd, 0xe4, 0xdf, 0x35,
      0x1a, 0xb5, 0x1b, 0xb6, 0x93, 0x92, 0x59, 0x2b,
      0xa0, 0x32, 0xf1, 0x36, 0xd3, 0x98, 0x28, 0xbf,
      0xda, 0xc4, 0x9a, 0xc3, 0x24, 0xd9, 0x71, 0xe9,
      0xbc, 0x31, 0x11, 0x7c, 0xa7, 0x33, 0x89, 0xd9
    };
    static const unsigned char message[1] = {0x72};
    static const unsigned char salt[8] = {
      0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    };
    unsigned char sig[64];

    gsec_poison(d, sizeof d);
    if (gsec_rsa_private_pkcs1_v15_sign(GSEC_RSA_SHA256, n, sizeof n, e,
        sizeof e, d, sizeof d, message, sizeof message, sig,
        sizeof sig) != GSEC_OK) {
      return 23;
    }
    gsec_wipe(sig, sizeof sig);
    if (gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256, n, sizeof n,
        e, sizeof e, d, sizeof d, message, sizeof message, sig, sizeof sig,
        salt, sizeof salt) != GSEC_OK) {
      return 24;
    }
    gsec_wipe(sig, sizeof sig);
    {
      static const unsigned char digest[GSEC_SHA256_DIGEST_LEN] = {0x72};

      if (gsec_rsa_private_pkcs1_v15_sign_digest(GSEC_RSA_SHA256, n, sizeof n,
              e, sizeof e, d, sizeof d, digest, sizeof digest, sig,
              sizeof sig) != GSEC_OK ||
          gsec_rsa_private_pss_sign_digest(GSEC_RSA_SHA256, GSEC_RSA_SHA256, n,
              sizeof n, e, sizeof e, d, sizeof d, digest, sizeof digest, sig,
              sizeof sig, salt, sizeof salt) != GSEC_OK) {
        return 61;
      }
      gsec_wipe(sig, sizeof sig);
    }
    if (gsec_rsa_pkcs1_v15_encrypt(n, sizeof n, e, sizeof e, message,
        sizeof message, sig, sizeof sig) != GSEC_OK) {
      return 32;
    }
    {
      unsigned char got[8];
      size_t got_len = 0;

      if (gsec_rsa_pkcs1_v15_decrypt(n, sizeof n, e, sizeof e, d, sizeof d,
          sig, sizeof sig, got, sizeof got, &got_len) != GSEC_OK ||
          got_len != sizeof message || got[0] != message[0]) {
        return 33;
      }
      gsec_wipe(got, sizeof got);
      /* The bytes the fixed form keeps are the caller's secret as well. */
      memset(got, 0x11, sizeof got);
      gsec_poison(got, sizeof got);
      if (gsec_rsa_pkcs1_v15_decrypt_fixed(n, sizeof n, e, sizeof e, d,
          sizeof d, sig, sizeof sig, got, sizeof message) != GSEC_OK) {
        return 34;
      }
      gsec_wipe(got, sizeof got);
      if (gsec_rsa_pkcs1_v15_decrypt_implicit(n, sizeof n, e, sizeof e, d,
          sizeof d, sig, sizeof sig, got, sizeof message) != GSEC_OK) {
        return 73;
      }
      gsec_wipe(got, sizeof got);
    }
    {
      /* The same two with a bad padding, where the substitute is the answer
       * and the branch on it is the one that must not exist. */
      unsigned char got[sizeof sig];
      size_t got_len = 0;

      sig[20] ^= 1u;
      if (gsec_rsa_pkcs1_v15_decrypt(n, sizeof n, e, sizeof e, d, sizeof d,
          sig, sizeof sig, got, sizeof got, &got_len) != GSEC_OK) {
        return 35;
      }
      memset(got, 0x11, sizeof got);
      gsec_poison(got, sizeof got);
      if (gsec_rsa_pkcs1_v15_decrypt_fixed(n, sizeof n, e, sizeof e, d,
          sizeof d, sig, sizeof sig, got, sizeof message) != GSEC_OK) {
        return 36;
      }
      if (gsec_rsa_pkcs1_v15_decrypt_implicit(n, sizeof n, e, sizeof e, d,
          sizeof d, sig, sizeof sig, got, sizeof message) != GSEC_OK) {
        return 74;
      }
      gsec_wipe(got, sizeof got);
    }
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(d, sizeof d);
  }
  {
    static const unsigned char kn[64] = {
      0xe7, 0x0a, 0x16, 0x6e, 0xe8, 0xef, 0xac, 0x7e,
      0x4f, 0xe1, 0xa7, 0x20, 0x96, 0x77, 0x64, 0x0e,
      0x39, 0xd9, 0x69, 0xa7, 0xc5, 0x84, 0x4f, 0x26,
      0xee, 0x4b, 0xfe, 0x16, 0x64, 0x0f, 0x24, 0x23,
      0x9c, 0xd9, 0x7c, 0xac, 0x04, 0x7c, 0xe1, 0xc0,
      0xa7, 0x65, 0xc8, 0x80, 0x43, 0x4d, 0x1a, 0x78,
      0x70, 0xf4, 0xfa, 0xef, 0xe2, 0x1e, 0xb1, 0xd3,
      0xba, 0xc3, 0xbd, 0x0b, 0xc6, 0x2e, 0x6d, 0x63
    };
    static const unsigned char ke[3] = {
      0x01, 0x00, 0x01
    };
    static unsigned char kd[64] = {
      0x72, 0x42, 0x67, 0xe3, 0xc3, 0xe9, 0x3c, 0x1a,
      0x5f, 0xb1, 0x0e, 0x31, 0x2c, 0x98, 0xb0, 0xef,
      0xe4, 0x26, 0x24, 0x7d, 0x67, 0x4e, 0x4e, 0xc2,
      0xc7, 0x18, 0xe7, 0xf8, 0xf4, 0xd5, 0x14, 0x1e,
      0x64, 0x0e, 0x57, 0x25, 0x97, 0x0e, 0x86, 0x0f,
      0xf9, 0xc2, 0xc4, 0x28, 0x76, 0x6d, 0x61, 0x58,
      0xb8, 0xdb, 0x45, 0x40, 0x78, 0x8d, 0xa2, 0xdd,
      0xf3, 0xfa, 0xdc, 0x0e, 0xf5, 0xdd, 0x0f, 0x51
    };
    static unsigned char kp[32] = {
      0xf7, 0x80, 0x03, 0xb6, 0x4d, 0xc0, 0x64, 0xfe,
      0xa7, 0x10, 0xe9, 0xad, 0x25, 0x5b, 0x35, 0x64,
      0x73, 0x8f, 0x09, 0x40, 0xd4, 0x2b, 0x6e, 0x16,
      0x92, 0xc4, 0xfe, 0x47, 0x94, 0xd6, 0x81, 0x59
    };
    static unsigned char kq[32] = {
      0xee, 0xf9, 0x5a, 0x78, 0xd1, 0xfe, 0x48, 0x05,
      0xec, 0x1f, 0x04, 0xca, 0x8c, 0xe1, 0x9e, 0x21,
      0xe9, 0xd3, 0x5e, 0xa9, 0x84, 0xe6, 0xd0, 0x2b,
      0xa6, 0x79, 0xe2, 0x21, 0x2e, 0xda, 0xf1, 0x1b
    };
    static unsigned char kdp[32] = {
      0xa5, 0x24, 0x6c, 0xd5, 0xaa, 0xa1, 0x92, 0x81,
      0xfc, 0x55, 0xa3, 0xa6, 0x1d, 0x83, 0xf3, 0x67,
      0x58, 0x57, 0xfb, 0x93, 0x9f, 0x3e, 0x6f, 0x51,
      0x6e, 0x93, 0x35, 0x1b, 0xec, 0x2b, 0x08, 0xd9
    };
    static unsigned char kdq[32] = {
      0x27, 0x28, 0x9f, 0x05, 0x9b, 0x4b, 0x72, 0x9b,
      0xdd, 0xd4, 0x3b, 0x61, 0xc1, 0x72, 0x1b, 0x0a,
      0x6d, 0x99, 0x60, 0x32, 0xa0, 0xff, 0x7d, 0x6f,
      0x19, 0xa9, 0x71, 0x3f, 0x84, 0xc1, 0x05, 0xaf
    };
    static unsigned char kqinv[32] = {
      0x47, 0xfc, 0xef, 0x0f, 0xa7, 0x8d, 0xb6, 0x7f,
      0xf6, 0x51, 0x4f, 0xa0, 0x3f, 0xf2, 0x53, 0x9f,
      0xdf, 0x40, 0xc8, 0x1f, 0x02, 0xf8, 0xf5, 0x26,
      0x28, 0x9d, 0xc2, 0xdf, 0xf6, 0x43, 0xfc, 0xea
    };
    static const unsigned char message[1] = {0x72};
    static const unsigned char key_digest[GSEC_SHA256_DIGEST_LEN] = {0x72};
    static const unsigned char salt[8] = {
      0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    };
    const GSEC_RsaPrivateParts parts = {kn, sizeof kn, ke, sizeof ke, kd,
        sizeof kd, kp, sizeof kp, kq, sizeof kq, kdp, sizeof kdp, kdq,
        sizeof kdq, kqinv, sizeof kqinv};
    GSEC_RsaPrivateKey * key = NULL;
    GSEC_RsaPublicKey * pub = NULL;
    unsigned char sig[64];
    unsigned char got[sizeof sig];
    size_t got_len = 0;
    int failed = 0;

    gsec_poison(kd, sizeof kd);
    gsec_poison(kp, sizeof kp);
    gsec_poison(kq, sizeof kq);
    gsec_poison(kdp, sizeof kdp);
    gsec_poison(kdq, sizeof kdq);
    gsec_poison(kqinv, sizeof kqinv);
    if (gsec_rsa_private_key_new(&parts, &key) != GSEC_OK ||
        gsec_rsa_public_key_new(kn, sizeof kn, ke, sizeof ke, &pub) !=
            GSEC_OK) {
      failed = 68;
    } else if (gsec_rsa_private_key_pkcs1_v15_sign(key, GSEC_RSA_SHA256,
                   message, sizeof message, sig, sizeof sig) != GSEC_OK ||
        gsec_rsa_private_key_pss_sign(key, GSEC_RSA_SHA256, GSEC_RSA_SHA256,
            message, sizeof message, sig, sizeof sig, salt,
            sizeof salt) != GSEC_OK ||
        gsec_rsa_private_key_pkcs1_v15_sign_digest(key, GSEC_RSA_SHA256,
            key_digest, sizeof key_digest, sig, sizeof sig) != GSEC_OK ||
        gsec_rsa_private_key_pss_sign_digest(key, GSEC_RSA_SHA256,
            GSEC_RSA_SHA256, key_digest, sizeof key_digest, sig, sizeof sig,
            salt, sizeof salt) != GSEC_OK ||
        gsec_rsa_public_key_pkcs1_v15_encrypt(pub, message, sizeof message,
            sig, sizeof sig) != GSEC_OK) {
      failed = 69;
    } else if (gsec_rsa_private_key_pkcs1_v15_decrypt(key, sig, sizeof sig,
                   got, sizeof got, &got_len) != GSEC_OK ||
        got_len != sizeof message || got[0] != message[0]) {
      failed = 70;
    } else if (gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(key, sig,
                   sizeof sig, got, sizeof message) != GSEC_OK) {
      failed = 75;
    } else {
      /* A bad padding, where the substitute is the answer. */
      sig[20] ^= 1u;
      if (gsec_rsa_private_key_pkcs1_v15_decrypt(key, sig, sizeof sig, got,
              sizeof got, &got_len) != GSEC_OK) {
        failed = 71;
      }
      memset(got, 0x11, sizeof got);
      gsec_poison(got, sizeof got);
      if (gsec_rsa_private_key_pkcs1_v15_decrypt_fixed(key, sig, sizeof sig,
              got, sizeof message) != GSEC_OK) {
        failed = 72;
      }
      if (gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(key, sig,
              sizeof sig, got, sizeof message) != GSEC_OK) {
        failed = 76;
      }
    }
    gsec_rsa_private_key_free(key);
    gsec_rsa_public_key_free(pub);
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(got, sizeof got);
    if (failed != 0) {
      return failed;
    }
  }
  {
    unsigned char mac[GSEC_SHA256_DIGEST_LEN];
    unsigned char key[8];

    memset(key, 0x3c, sizeof key);
    gsec_poison(key, sizeof key);
    gsec_poison(secret, sizeof secret);
    if (gsec_hmac(GSEC_HMAC_SHA256, key, sizeof key, secret, sizeof secret,
        mac) != GSEC_OK) {
      return 11;
    }
    gsec_wipe(mac, sizeof mac);
    gsec_wipe(key, sizeof key);
  }
  {
    unsigned char okm[16];

    gsec_poison(secret, sizeof secret);
    if (gsec_hkdf(GSEC_HKDF_SHA256, NULL, 0, secret, sizeof secret, NULL, 0,
        okm, sizeof okm) != GSEC_OK) {
      return 12;
    }
    gsec_wipe(okm, sizeof okm);
  }
  {
    unsigned char dk[16];

    gsec_poison(secret, sizeof secret);
    if (gsec_pbkdf2(GSEC_PBKDF2_SHA1, secret, sizeof secret, NULL, 0, 2, dk,
        sizeof dk, NULL) != GSEC_OK) {
      return 13;
    }
    gsec_wipe(dk, sizeof dk);
  }

  /* Decryption. Until 2026-09-28 only the encrypt direction of the AEADs and
   * of CBC was poisoned here, and OAEP decrypt was absent entirely - the
   * direction that takes attacker-chosen bytes and a secret key, which is
   * where a data-dependent branch is worth money. */
  {
    unsigned char iv[12];
    unsigned char tag[16];
    unsigned char ct[8];
    unsigned char back[8];
    unsigned char key[GSEC_AES128_KEY_LEN];

    memset(iv, 2, sizeof iv);
    memset(key, 0x3c, sizeof key);
    memset(secret, 0x5a, sizeof secret);
    if (gsec_aes_gcm_encrypt(key, sizeof key, iv, sizeof iv, NULL, 0, secret,
        sizeof secret, ct, tag, sizeof tag) != GSEC_OK) {
      return 30;
    }
    gsec_poison(key, sizeof key);
    gsec_poison(ct, sizeof ct);
    gsec_poison(tag, sizeof tag);
    if (gsec_aes_gcm_decrypt(key, sizeof key, iv, sizeof iv, NULL, 0, ct,
        sizeof ct, back, tag, sizeof tag) != GSEC_OK) {
      return 31;
    }
    gsec_wipe(back, sizeof back);
    gsec_wipe(key, sizeof key);
    gsec_wipe(ct, sizeof ct);
    gsec_wipe(tag, sizeof tag);
  }
  {
    unsigned char nonce[GSEC_CHACHA20_NONCE_LEN];
    unsigned char tag[GSEC_POLY1305_TAG_LEN];
    unsigned char ct[8];
    unsigned char back[8];
    unsigned char key[GSEC_CHACHA20_KEY_LEN];

    memset(nonce, 2, sizeof nonce);
    memset(key, 0x3c, sizeof key);
    memset(secret, 0x5a, sizeof secret);
    if (gsec_chacha20_poly1305_encrypt(key, nonce, NULL, 0, secret,
        sizeof secret, ct, tag) != GSEC_OK) {
      return 32;
    }
    gsec_poison(key, sizeof key);
    gsec_poison(ct, sizeof ct);
    gsec_poison(tag, sizeof tag);
    if (gsec_chacha20_poly1305_decrypt(key, nonce, NULL, 0, ct, sizeof ct,
        back, tag) != GSEC_OK) {
      return 33;
    }
    gsec_wipe(back, sizeof back);
    gsec_wipe(key, sizeof key);
    gsec_wipe(ct, sizeof ct);
    gsec_wipe(tag, sizeof tag);
  }
  {
    unsigned char iv[GSEC_AES_BLOCK_LEN];
    unsigned char plain[GSEC_AES_BLOCK_LEN];
    unsigned char ct[GSEC_AES_BLOCK_LEN];
    unsigned char back[GSEC_AES_BLOCK_LEN];
    unsigned char key[GSEC_AES128_KEY_LEN];

    memset(iv, 1, sizeof iv);
    memset(key, 0x3c, sizeof key);
    memset(plain, 0xa5, sizeof plain);
    if (gsec_aes_cbc_encrypt(key, sizeof key, iv, plain, sizeof plain, ct) !=
        GSEC_OK) {
      return 34;
    }
    gsec_poison(key, sizeof key);
    gsec_poison(ct, sizeof ct);
    if (gsec_aes_cbc_decrypt(key, sizeof key, iv, ct, sizeof ct, back) !=
        GSEC_OK) {
      return 35;
    }
    gsec_wipe(back, sizeof back);
    gsec_wipe(key, sizeof key);
    gsec_wipe(ct, sizeof ct);
  }
  {
    unsigned char mac[GSEC_SHA256_DIGEST_LEN];
    unsigned char key[16];

    memset(key, 0x3c, sizeof key);
    memset(secret, 0x5a, sizeof secret);
    if (gsec_hmac(GSEC_HMAC_SHA256, key, sizeof key, secret, sizeof secret,
        mac) != GSEC_OK) {
      return 36;
    }
    gsec_poison(key, sizeof key);
    gsec_poison(mac, sizeof mac);
    if (gsec_hmac_verify(GSEC_HMAC_SHA256, key, sizeof key, secret,
        sizeof secret, mac, sizeof mac) != GSEC_OK) {
      return 37;
    }
    gsec_wipe(mac, sizeof mac);
    gsec_wipe(key, sizeof key);
  }
  {
    /* OAEP decrypt: Manger's attack lives here, and this gate had no probe
     * for it. The same 512-bit key the PKCS#1 v1.5 block above uses. */
    static const unsigned char n[64] = {
      0xc8, 0x8a, 0xe1, 0x14, 0xb3, 0xe5, 0x6a, 0x6f,
      0x5e, 0xc5, 0x24, 0xd3, 0x3d, 0x15, 0xe5, 0x48,
      0xaf, 0x33, 0xb2, 0xcb, 0xc0, 0xcc, 0x0b, 0xaf,
      0x87, 0x2f, 0x53, 0xe5, 0x5a, 0x25, 0x53, 0xb2,
      0x26, 0x05, 0xc2, 0x31, 0x85, 0x8e, 0xe4, 0x73,
      0x03, 0xeb, 0xfd, 0x9d, 0x47, 0xe1, 0x8e, 0x1e,
      0x7b, 0x3c, 0xd4, 0x92, 0xe6, 0xd0, 0x9a, 0xc0,
      0xd2, 0x73, 0x3a, 0x4a, 0x45, 0x94, 0x83, 0x21
    };
    static const unsigned char pub[3] = {0x01, 0x00, 0x01};
    unsigned char priv[64] = {
      0xaf, 0xa3, 0x22, 0x9a, 0x75, 0x2c, 0x3a, 0x59,
      0xac, 0x10, 0xd1, 0xbd, 0xc8, 0x44, 0x42, 0xf9,
      0xb3, 0xa8, 0x7d, 0xb1, 0x81, 0xfb, 0xb3, 0x48,
      0x5a, 0x07, 0x93, 0x5c, 0xcd, 0xe4, 0xdf, 0x35,
      0x1a, 0xb5, 0x1b, 0xb6, 0x93, 0x92, 0x59, 0x2b,
      0xa0, 0x32, 0xf1, 0x36, 0xd3, 0x98, 0x28, 0xbf,
      0xda, 0xc4, 0x9a, 0xc3, 0x24, 0xd9, 0x71, 0xe9,
      0xbc, 0x31, 0x11, 0x7c, 0xa7, 0x33, 0x89, 0xd9
    };
    unsigned char ct[64];
    unsigned char got[64];
    size_t got_len = 0;

    memset(secret, 0x5a, sizeof secret);
    if (gsec_rsa_oaep_encrypt(GSEC_RSA_SHA1, n, sizeof n, pub, sizeof pub, NULL,
        0, secret, 4, ct, sizeof ct) != GSEC_OK) {
      return 38;
    }
    gsec_poison(priv, sizeof priv);
    if (gsec_rsa_oaep_decrypt(GSEC_RSA_SHA1, n, sizeof n, pub, sizeof pub, priv,
        sizeof priv, NULL, 0, ct, sizeof ct, got, sizeof got, &got_len) !=
        GSEC_OK) {
      return 39;
    }
    gsec_wipe(got, sizeof got);
    gsec_wipe(priv, sizeof priv);
  }
  /* Every public key is a function of its private key, and each derivation is
   * a scalar multiplication a caller runs on its own. */
  {
    unsigned char scalar[GSEC_P384_LEN];
    unsigned char out[GSEC_P384_PUBLIC_LEN];

    memset(scalar, 0x3c, sizeof scalar);
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdsa_p256_public(scalar, out) != GSEC_OK ||
        gsec_ecdh_p256_public(scalar, out) != GSEC_OK ||
        gsec_ecdsa_p384_public(scalar, out) != GSEC_OK ||
        gsec_ecdh_p384_public(scalar, out) != GSEC_OK ||
        gsec_x25519_public(scalar, out) != GSEC_OK ||
        gsec_ed25519_public(scalar, out) != GSEC_OK) {
      return 40;
    }
    gsec_wipe(out, sizeof out);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    unsigned char scalar[GSEC_ECDSA_P384_LEN];
    unsigned char digest[GSEC_SHA512_DIGEST_LEN];
    unsigned char sig[GSEC_ECDSA_P384_SIG_LEN];
    static const unsigned char message[1] = {0x72};

    /* The other hashes: a nonce made of two blocks, and a cut digest. The
     * digest is not poisoned, because the signature publishes it. */
    memset(scalar, 0x3c, sizeof scalar);
    memset(digest, 0x77, sizeof digest);
    gsec_poison(scalar, sizeof scalar);
    if (gsec_ecdsa_p256_sign_digest(scalar, GSEC_HMAC_SHA512, digest, 64, sig)
            != GSEC_OK ||
        gsec_ecdsa_p384_sign_digest(scalar, GSEC_HMAC_SHA256, digest, 32, sig)
            != GSEC_OK ||
        gsec_ed25519_ctx_sign(scalar, message, sizeof message, message,
            sizeof message, sig) != GSEC_OK ||
        gsec_ed25519_ph_sign(scalar, message, sizeof message, NULL, 0, sig)
            != GSEC_OK) {
      return 41;
    }
    gsec_wipe(sig, sizeof sig);
    gsec_wipe(scalar, sizeof scalar);
  }
  {
    GSEC_Hmac ctx;
    unsigned char key[200];
    unsigned char mac[GSEC_SHA512_DIGEST_LEN];
    unsigned char okm[100];
    static const uint32_t hashes[] = {
      GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384, GSEC_HMAC_SHA512,
      GSEC_HMAC_SHA224, GSEC_HMAC_SHA3_224, GSEC_HMAC_SHA3_256,
      GSEC_HMAC_SHA3_384, GSEC_HMAC_SHA3_512
    };

    /* A key longer than the block, in pieces, under every hash. */
    for (i = 0; i < sizeof hashes / sizeof hashes[0]; i++) {
      memset(key, 0x3c, sizeof key);
      gsec_poison(key, sizeof key);
      if (gsec_hmac_init(&ctx, hashes[i], key, sizeof key) != GSEC_OK ||
          gsec_hmac_update(&ctx, key, 7) != GSEC_OK ||
          gsec_hmac_update(&ctx, key, sizeof key) != GSEC_OK ||
          gsec_hmac_final(&ctx, mac) != GSEC_OK ||
          gsec_hkdf_expand(hashes[i], key, sizeof key, key, 3, okm,
              sizeof okm) != GSEC_OK ||
          gsec_pbkdf2(hashes[i], key, sizeof key, NULL, 0, 2, okm,
              sizeof okm, NULL) != GSEC_OK) {
        return 42;
      }
      gsec_wipe(mac, sizeof mac);
      gsec_wipe(okm, sizeof okm);
    }
    gsec_wipe(key, sizeof key);
  }
  if (cms_cases() != 0) {
    return 60;
  }
  if (brainpool_cases() != 0) {
    return 70;
  }
  if (curve448_cases() != 0) {
    return 71;
  }
  if (rsa_keygen_cases() != 0) {
    return 43;
  }
  return 0;
}
