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
 * Every public call that takes a key, a password, or data that may be secret,
 * and is not a public-key one, with the ways each succeeds and refuses.
 * test_symmetric_stack.cpp looks for what each leaves on the stack, and
 * test_burn_depth.cpp holds each call's clear to its depth.
 * tools/check-registers.py requires every such public function to be here.
 *
 * A call is set up for one of two secrets, outside the stack that is read, in
 * the same buffers both times.
 */

#ifndef GHOTI_IO_GSEC_TEST_SYMMETRIC_CALLS_H
#define GHOTI_IO_GSEC_TEST_SYMMETRIC_CALLS_H

#include <ghoti.io/security/security.h>

#include "vec_reader.h"

extern "C" {
#include "../src/aes/aes_impl.h"
}

#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace gsectest {

/* Whether a call succeeds or refuses. A refusal returns by another path,
 * which has to leave nothing behind as well. */
enum class Expect { ok, refused };

struct SymmetricCall {
  std::string name;
  /** Get ready to run with secret number `which`, 0 or 1. */
  std::function<void(int which)> setup;
  /** The call under test, and nothing else. */
  std::function<GSEC_Result()> call;
  Expect expect = Expect::ok;
  /** How many times the call clears the stack. */
  unsigned clears = 1;
  /** The least a clear may reach: that of the whole family, for a call that
   *  compresses and so must not be taken for one that only buffers. */
  size_t clears_at_least = 0;
};

/** The buffers the calls work in. They do not move between a call's setups. */
struct SymmetricState {
  unsigned char secret[2][512];
  unsigned char key[512];
  unsigned char in[512];
  unsigned char out[1024];
  unsigned char tag[64];
  unsigned char mac[2][64];
  unsigned char salt[64];
  size_t n_out = 0;
  char phc[512];
  size_t phc_len = 0;
  size_t len = 0;
  GSEC_Sha1 sha1;
  GSEC_Sha224 sha224;
  GSEC_Sha256 sha256;
  GSEC_Sha384 sha384;
  GSEC_Sha512 sha512;
  GSEC_Sha512_256 sha512_256;
  GSEC_Sha3_224 sha3_224;
  GSEC_Sha3_256 sha3_256;
  GSEC_Sha3_384 sha3_384;
  GSEC_Sha3_512 sha3_512;
  GSEC_Shake128 shake128;
  GSEC_Shake256 shake256;
  GSEC_Md5 md5;
  GSEC_Hmac hmac;
  GSEC_Aes aes;
  GSEC_Aes_Ctr ctr;
  GSEC_Aes_Gcm gcm;
  std::vector<uint8_t> n;
  std::vector<uint8_t> e;
  GSEC_RsaPublicKey * rsa = nullptr;

  ~SymmetricState() { gsec_rsa_public_key_free(rsa); }

  SymmetricState() {
    /* Two secrets that agree nowhere in particular: xorshift, two seeds. */
    for (int which = 0; which < 2; which++) {
      uint64_t x = which == 0 ? UINT64_C(0x9e3779b97f4a7c15)
          : UINT64_C(0xd1b54a32d192ed03);
      for (size_t i = 0; i < sizeof secret[which]; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        secret[which][i] = static_cast<unsigned char>(x >> 24);
      }
    }
    for (size_t i = 0; i < sizeof salt; i++) {
      salt[i] = static_cast<unsigned char>(i + 1);
    }
  }

  /** The secret as both the key and the data of the next call. */
  void load(int which) {
    std::memcpy(key, secret[which], sizeof key);
    std::memcpy(in, secret[which], sizeof in);
  }
};

inline std::vector<SymmetricCall> symmetric_calls(SymmetricState & s) {
  std::vector<SymmetricCall> calls;
  SymmetricState * p = &s;
  auto load = [p](int which) { p->load(which); };
  auto add = [&calls](const std::string & name,
      std::function<void(int)> setup, std::function<GSEC_Result()> call,
      Expect expect = Expect::ok) {
    calls.push_back({name, setup, call, expect, 1, 0});
  };

  /* Hashes: of a key, or of anything else that is secret. 10 bytes stay in
   * the context; 200 are compressed. */
#define HASH(NAME, T, F)                                                      \
  add(#NAME " oneshot", load, [p]() {                                         \
    return gsec_##NAME(p->in, 200, p->out); });                               \
  add(#NAME " oneshot short", load, [p]() {                                   \
    return gsec_##NAME(p->in, 10, p->out); });                                \
  add(#NAME " update", [p](int w) { p->load(w); gsec_##T##_init(&p->F); },    \
      [p]() { return gsec_##NAME##_update(&p->F, p->in, 200); });             \
  add(#NAME " final", [p](int w) { p->load(w); gsec_##T##_init(&p->F);        \
      gsec_##NAME##_update(&p->F, p->in, 100); },                             \
      [p]() { return gsec_##NAME##_final(&p->F, p->out); });
  HASH(sha1, sha1, sha1)
  HASH(sha224, sha224, sha224)
  HASH(sha256, sha256, sha256)
  HASH(sha384, sha384, sha384)
  HASH(sha512, sha512, sha512)
  HASH(sha512_256, sha512_256, sha512_256)
  HASH(sha3_224, sha3_224, sha3_224)
  HASH(sha3_256, sha3_256, sha3_256)
  HASH(sha3_384, sha3_384, sha3_384)
  HASH(sha3_512, sha3_512, sha3_512)
  HASH(md5, md5, md5)
#undef HASH

  /* Updates that only fill the context's block, which clear less on 32-bit
   * Arm (src/core/stack_clear.h): one byte, all a block takes but one, after
   * part of one, and nothing; then the byte that completes the block and is
   * compressed, and a refusal. The source is off by one to be unaligned. */
#define BUFFERED(NAME, T, F, B, COUNT)                                        \
  {                                                                           \
    auto empty = [p](int w) { p->load(w); gsec_##T##_init(&p->F); };          \
    auto part = [p](int w) { p->load(w); gsec_##T##_init(&p->F);              \
        gsec_##NAME##_update(&p->F, p->in, 7); };                             \
    add(#NAME " update one byte", empty, [p]() {                              \
      return gsec_##NAME##_update(&p->F, p->in + 1, 1); });                   \
    add(#NAME " update one short", empty, [p]() {                             \
      return gsec_##NAME##_update(&p->F, p->in + 1, (B) - 1); });             \
    add(#NAME " update rest of block", part, [p]() {                          \
      return gsec_##NAME##_update(&p->F, p->in + 1, (B) - 8); });             \
    add(#NAME " update completes block", part, [p]() {                        \
      return gsec_##NAME##_update(&p->F, p->in + 1, (B) - 7); });             \
    calls.back().clears_at_least = 3072;                                      \
    add(#NAME " update over limit", [p](int w) { p->load(w);                  \
        gsec_##T##_init(&p->F); gsec_##NAME##_update(&p->F, p->in, 7);        \
        COUNT; },                                                             \
      [p]() { return gsec_##NAME##_update(&p->F, p->in + 1, 1); },            \
      Expect::refused);                                                       \
    add(#NAME " update nothing", part, [p]() {                                \
      return gsec_##NAME##_update(&p->F, p->in, 0); });                       \
    add(#NAME " update no data", part, [p]() {                                \
      return gsec_##NAME##_update(&p->F, nullptr, 1); }, Expect::refused);    \
  }
  BUFFERED(sha1, sha1, sha1, 64, p->sha1.nbits = UINT64_MAX - 1)
  BUFFERED(sha224, sha224, sha224, 64, p->sha224.sha256.nbits = UINT64_MAX - 1)
  BUFFERED(sha256, sha256, sha256, 64, p->sha256.nbits = UINT64_MAX - 1)
  BUFFERED(sha384, sha384, sha384, 128,
      (p->sha384.nbits_hi = UINT64_MAX, p->sha384.nbits_lo = UINT64_MAX - 1))
  BUFFERED(sha512, sha512, sha512, 128,
      (p->sha512.nbits_hi = UINT64_MAX, p->sha512.nbits_lo = UINT64_MAX - 1))
  BUFFERED(sha512_256, sha512_256, sha512_256, 128,
      (p->sha512_256.nbits_hi = UINT64_MAX, p->sha512_256.nbits_lo = UINT64_MAX - 1))
  BUFFERED(md5, md5, md5, 64, p->md5.nbits = UINT64_MAX - 1)
#undef BUFFERED

  /* The sponges have no length limit to be over, and the same short updates. */
#define BUFFERED_SPONGE(NAME, T, F, B)                                        \
  {                                                                           \
    auto empty = [p](int w) { p->load(w); gsec_##T##_init(&p->F); };          \
    auto part = [p](int w) { p->load(w); gsec_##T##_init(&p->F);              \
        gsec_##NAME##_update(&p->F, p->in, 7); };                             \
    add(#NAME " update one byte", empty, [p]() {                              \
      return gsec_##NAME##_update(&p->F, p->in + 1, 1); });                   \
    add(#NAME " update one short", empty, [p]() {                             \
      return gsec_##NAME##_update(&p->F, p->in + 1, (B) - 1); });             \
    add(#NAME " update rest of block", part, [p]() {                          \
      return gsec_##NAME##_update(&p->F, p->in + 1, (B) - 8); });             \
    add(#NAME " update completes block", part, [p]() {                        \
      return gsec_##NAME##_update(&p->F, p->in + 1, (B) - 7); });             \
    calls.back().clears_at_least = 3072;                                      \
    add(#NAME " update nothing", part, [p]() {                                \
      return gsec_##NAME##_update(&p->F, p->in, 0); });                       \
    add(#NAME " update no data", part, [p]() {                                \
      return gsec_##NAME##_update(&p->F, nullptr, 1); }, Expect::refused);    \
  }
  BUFFERED_SPONGE(sha3_224, sha3_224, sha3_224, 144)
  BUFFERED_SPONGE(sha3_256, sha3_256, sha3_256, 136)
  BUFFERED_SPONGE(sha3_384, sha3_384, sha3_384, 104)
  BUFFERED_SPONGE(sha3_512, sha3_512, sha3_512, 72)
  BUFFERED_SPONGE(shake128, shake128, shake128, 168)
  BUFFERED_SPONGE(shake256, shake256, shake256, 136)
#undef BUFFERED_SPONGE

#define XOF(NAME, B)                                                          \
  {                                                                           \
    auto absorbed = [p](int w) { p->load(w); gsec_##NAME##_init(&p->NAME);    \
        gsec_##NAME##_update(&p->NAME, p->in, 100); };                        \
    add(#NAME " oneshot", load, [p]() {                                       \
      return gsec_##NAME(p->in, 200, p->out, 2 * (B) + 5); });                \
    add(#NAME " oneshot short", load, [p]() {                                 \
      return gsec_##NAME(p->in, 10, p->out, 16); });                          \
    add(#NAME " update", [p](int w) { p->load(w);                             \
        gsec_##NAME##_init(&p->NAME); },                                      \
      [p]() { return gsec_##NAME##_update(&p->NAME, p->in, 200); });          \
    add(#NAME " squeeze first", absorbed, [p]() {                             \
      return gsec_##NAME##_squeeze(&p->NAME, p->out, 16); });                 \
    add(#NAME " squeeze again", [p, absorbed](int w) { absorbed(w);           \
        gsec_##NAME##_squeeze(&p->NAME, p->out, 16); },                       \
      [p]() { return gsec_##NAME##_squeeze(&p->NAME, p->out, 2 * (B)); });    \
    add(#NAME " final", absorbed, [p]() {                                     \
      return gsec_##NAME##_final(&p->NAME, p->out, 64); });                   \
    add(#NAME " final no buffer", absorbed, [p]() {                           \
      return gsec_##NAME##_final(&p->NAME, nullptr, 1); }, Expect::refused);  \
  }
  XOF(shake128, 168)
  XOF(shake256, 136)
#undef XOF

  const struct { uint32_t id; const char * name; size_t len; size_t block; }
      hashes[] = {{GSEC_HMAC_SHA1, "sha1", 20, 64},
          {GSEC_HMAC_SHA256, "sha256", 32, 64},
          {GSEC_HMAC_SHA384, "sha384", 48, 128},
          {GSEC_HMAC_SHA512, "sha512", 64, 128},
          {GSEC_HMAC_SHA224, "sha224", 28, 64},
          {GSEC_HMAC_SHA3_224, "sha3_224", 28, 144},
          {GSEC_HMAC_SHA3_256, "sha3_256", 32, 136},
          {GSEC_HMAC_SHA3_384, "sha3_384", 48, 104},
          {GSEC_HMAC_SHA3_512, "sha3_512", 64, 72}};
  for (const auto & h : hashes) {
    const uint32_t id = h.id;
    const size_t dig = h.len;
    const size_t block = h.block;
    const std::string n = std::string(" ") + h.name;
    /* A key within a block, and one that has to be hashed first. */
    for (size_t key_len : {size_t{32}, size_t{200}}) {
      const std::string k = n + " key " + std::to_string(key_len);
      add("hmac init" + k, load, [p, id, key_len]() {
        return gsec_hmac_init(&p->hmac, id, p->key, key_len); });
      add("hmac" + k, load, [p, id, key_len]() {
        return gsec_hmac(id, p->key, key_len, p->in, 40, p->out); });
    }
    auto keyed = [p, id](int w) {
      p->load(w);
      gsec_hmac_init(&p->hmac, id, p->key, 32);
    };
    add("hmac update" + n, keyed, [p]() {
      return gsec_hmac_update(&p->hmac, p->in, 200); });
    auto partly = [p, keyed](int w) {
      keyed(w);
      gsec_hmac_update(&p->hmac, p->in, 7);
    };
    add("hmac update one byte" + n, keyed, [p]() {
      return gsec_hmac_update(&p->hmac, p->in + 1, 1); });
    add("hmac update one short" + n, keyed, [p, block]() {
      return gsec_hmac_update(&p->hmac, p->in + 1, block - 1); });
    add("hmac update rest of block" + n, partly, [p, block]() {
      return gsec_hmac_update(&p->hmac, p->in + 1, block - 8); });
    add("hmac update completes block" + n, partly, [p, block]() {
      return gsec_hmac_update(&p->hmac, p->in + 1, block - 7); });
    calls.back().clears_at_least = 5120;
    add("hmac update nothing" + n, partly, [p]() {
      return gsec_hmac_update(&p->hmac, p->in, 0); });
    add("hmac update no data" + n, partly, [p]() {
      return gsec_hmac_update(&p->hmac, nullptr, 1); }, Expect::refused);
    add("hmac final" + n, keyed, [p]() {
      return gsec_hmac_final(&p->hmac, p->out); });
    add("hmac verify" + n, [p, id](int w) {
      p->load(w);
      gsec_hmac(id, p->key, 32, p->in, 40, p->mac[0]);
    }, [p, id, dig]() {
      return gsec_hmac_verify(id, p->key, 32, p->in, 40, p->mac[0], dig); });
    add("hmac verify" + n + " wrong mac", load, [p, id, dig]() {
      return gsec_hmac_verify(id, p->key, 32, p->in, 40, p->salt, dig); },
      Expect::refused);
    add("hkdf extract" + n, load, [p, id]() {
      return gsec_hkdf_extract(id, p->salt, 16, p->key, 32, p->out); });
    add("hkdf expand" + n, load, [p, id, dig]() {
      return gsec_hkdf_expand(id, p->key, dig, p->salt, 10, p->out, 100); });
    add("hkdf" + n, load, [p, id]() {
      return gsec_hkdf(id, p->salt, 16, p->key, 32, p->salt, 10, p->out,
          100); });
    add("hkdf" + n + " too long", load, [p, id, dig]() {
      return gsec_hkdf(id, p->salt, 16, p->key, 32, p->salt, 10, p->out,
          255 * dig + 1); }, Expect::refused);
    add("pbkdf2" + n, load, [p, id]() {
      return gsec_pbkdf2(id, p->key, 32, p->salt, 16, 3, p->out, 100,
          nullptr); });
    add("pbkdf2" + n + " long password", load, [p, id]() {
      return gsec_pbkdf2(id, p->key, 200, p->salt, 16, 1, p->out, 20,
          nullptr); });
  }

  for (uint32_t id : {GSEC_X963KDF_SHA1, GSEC_X963KDF_SHA224,
           GSEC_X963KDF_SHA256, GSEC_X963KDF_SHA384, GSEC_X963KDF_SHA512}) {
    add("x963kdf " + std::to_string(id), load, [p, id]() {
      return gsec_x963kdf(id, p->key, 32, p->salt, 16, p->out, 200); });
  }

  add("chacha20 seal", load, [p]() {
    return gsec_chacha20_poly1305_encrypt(p->key, p->salt, p->salt, 12, p->in,
        200, p->out, p->tag); });
  auto sealed = [p](int w) {
    p->load(w);
    gsec_chacha20_poly1305_encrypt(p->key, p->salt, p->salt, 12, p->secret[w],
        200, p->in, p->tag);
  };
  add("chacha20 open", sealed, [p]() {
    return gsec_chacha20_poly1305_decrypt(p->key, p->salt, p->salt, 12, p->in,
        200, p->out, p->tag); });
  add("chacha20 open wrong tag", [p, sealed](int w) {
    sealed(w);
    p->tag[0] ^= 1;
  }, [p]() {
    return gsec_chacha20_poly1305_decrypt(p->key, p->salt, p->salt, 12, p->in,
        200, p->out, p->tag); }, Expect::refused);

#define DES(NAME)                                                             \
  add(#NAME " encrypt", load, [p]() {                                         \
    return gsec_##NAME##_encrypt(p->key, p->in, p->out); });                  \
  add(#NAME " decrypt", load, [p]() {                                         \
    return gsec_##NAME##_decrypt(p->key, p->in, p->out); });
  DES(des)
  DES(des_ede2)
  DES(des_ede3)
#undef DES
#define DES_CBC(NAME)                                                         \
  add(#NAME " encrypt", load, [p]() {                                         \
    return gsec_##NAME##_encrypt(p->key, p->salt, p->in, 32, p->out); });     \
  add(#NAME " decrypt", load, [p]() {                                         \
    return gsec_##NAME##_decrypt(p->key, p->salt, p->in, 32, p->out); });
  DES_CBC(des_cbc)
  DES_CBC(des_ede2_cbc)
  DES_CBC(des_ede3_cbc)
#undef DES_CBC

  add("rc2 encrypt", load, [p]() {
    return gsec_rc2_encrypt(p->key, 16, 128, p->in, p->out); });
  add("rc2 decrypt", load, [p]() {
    return gsec_rc2_decrypt(p->key, 16, 128, p->in, p->out); });
  add("rc2 cbc encrypt", load, [p]() {
    return gsec_rc2_cbc_encrypt(p->key, 16, 128, p->salt, p->in, 32, p->out); });
  add("rc2 cbc decrypt", load, [p]() {
    return gsec_rc2_cbc_decrypt(p->key, 16, 128, p->salt, p->in, 32, p->out); });
  add("rc4", load, [p]() {
    return gsec_rc4(p->key, 16, p->in, 40, p->out); });

  add("scrypt", load, [p]() {
    return gsec_scrypt(p->key, 32, p->salt, 16, 16, 1, 2, p->out, 64,
        nullptr); });
  add("scrypt refused", load, [p]() {
    return gsec_scrypt(p->key, 32, p->salt, 16, 3, 1, 1, p->out, 64,
        nullptr); }, Expect::refused);
  for (uint32_t type : {GSEC_ARGON2_D, GSEC_ARGON2_I, GSEC_ARGON2_ID}) {
    const std::string n = "argon2 type " + std::to_string(type);
    add(n, load, [p, type]() {
      return gsec_argon2(type, p->key, 32, p->salt, 16, p->key + 32, 16,
          nullptr, 0, 32, 1, 2, p->out, 64, nullptr); });
  }
  add("argon2 version 0x10", load, [p]() {
    return gsec_argon2_version(GSEC_ARGON2_VERSION_10, GSEC_ARGON2_ID, p->key,
        32, p->salt, 16, nullptr, 0, nullptr, 0, 32, 1, 1, p->out, 100,
        nullptr); });
  add("argon2 phc", load, [p]() {
    return gsec_argon2_phc(GSEC_ARGON2_VERSION_13, GSEC_ARGON2_ID, p->key, 32,
        p->salt, 16, nullptr, 0, nullptr, 0, 32, 1, 1, 32, p->phc,
        sizeof p->phc, &p->phc_len, nullptr); });
  auto hashed = [p](int w) {
    p->load(w);
    gsec_argon2_phc(GSEC_ARGON2_VERSION_13, GSEC_ARGON2_ID, p->key, 32,
        p->salt, 16, nullptr, 0, nullptr, 0, 32, 1, 1, 32, p->phc,
        sizeof p->phc, &p->phc_len, nullptr);
  };
  add("argon2 phc verify", hashed, [p]() {
    return gsec_argon2_phc_verify(p->phc, p->phc_len, p->key, 32, nullptr, 0,
        nullptr, 0, nullptr); });
  add("argon2 phc verify wrong password", [p, hashed](int w) {
    hashed(w);
    p->key[0] ^= 1;
  }, [p]() {
    return gsec_argon2_phc_verify(p->phc, p->phc_len, p->key, 32, nullptr, 0,
        nullptr, 0, nullptr); }, Expect::refused);
#define BCRYPT(NAME)                                                          \
  add(#NAME, load, [p]() {                                                    \
    return gsec_##NAME(p->key, 32, p->salt, GSEC_BCRYPT_SALT_LEN,             \
        GSEC_BCRYPT_COST_MIN, p->out, GSEC_BCRYPT_HASH_LEN, nullptr); });
  BCRYPT(bcrypt)
  BCRYPT(bcrypt_2a)
  BCRYPT(bcrypt_2x)
#undef BCRYPT

  /* RSA encryption: the key is public and the message is the secret. */
  {
    std::vector<VecCase> cases;
    std::string error;
    if (read_vec("rsa_crt.vec", "rsa_crt",
        {"hash", "n", "e", "d", "dphi", "p", "q", "dp", "dq", "qinv", "msg",
            "salt", "pkcs1", "pss", "hidden_dp", "hidden_dp_d", "hidden_dq",
            "hidden_dq_d"},
        {}, &cases, &error)) {
      for (const VecCase & c : cases) {
        if (c.name == "balanced-2048") {
          s.n = vec_bytes(c, "n");
          s.e = vec_bytes(c, "e");
        }
      }
    }
    const uint32_t h = GSEC_RSA_SHA256;
    if (!s.n.empty() &&
        gsec_rsa_public_key_new(s.n.data(), s.n.size(), s.e.data(),
            s.e.size(), &s.rsa) == GSEC_OK) {
      add("rsa pkcs1 encrypt", load, [p]() {
        return gsec_rsa_pkcs1_v15_encrypt(p->n.data(), p->n.size(),
            p->e.data(), p->e.size(), p->in, 32, p->out, p->n.size()); });
      add("rsa key pkcs1 encrypt", load, [p]() {
        return gsec_rsa_public_key_pkcs1_v15_encrypt(p->rsa, p->in, 32,
            p->out, p->n.size()); });
      add("rsa oaep encrypt", load, [p]() {
        return gsec_rsa_oaep_encrypt(h, p->n.data(), p->n.size(),
            p->e.data(), p->e.size(), nullptr, 0, p->in, 32, p->out,
            p->n.size()); });
      add("rsa oaep mgf encrypt", load, [p]() {
        return gsec_rsa_oaep_mgf_encrypt(h, h, p->n.data(), p->n.size(),
            p->e.data(), p->e.size(), nullptr, 0, p->in, 32, p->out,
            p->n.size()); });
      add("rsa key oaep encrypt", load, [p]() {
        return gsec_rsa_public_key_oaep_encrypt(p->rsa, h, h, nullptr, 0,
            p->in, 32, p->out, p->n.size()); });
    }
  }

  /* AES, once for each implementation this processor runs. */
  for (unsigned impl = 0; impl < AES_IMPL_COUNT; impl++) {
    const char * why = nullptr;
    if (!aes_impl_usable(impl, &why)) {
      continue;
    }
    for (size_t key_len : {size_t{16}, size_t{32}}) {
      const std::string n = " " + std::to_string(key_len * 8) + " " +
          aes_impl_name(impl);
      auto use = [p, impl](int w) {
        aes_impl_force(impl);
        p->load(w);
      };
      add("aes init" + n, use, [p, key_len]() {
        return gsec_aes_encrypt_init(&p->aes, p->key, key_len); });
      auto ready = [p, use, key_len](int w) {
        use(w);
        gsec_aes_encrypt_init(&p->aes, p->key, key_len);
      };
      add("aes encrypt block" + n, ready, [p]() {
        return gsec_aes_encrypt_block(&p->aes, p->in, p->out); });
      add("aes decrypt block" + n, ready, [p]() {
        return gsec_aes_decrypt_block(&p->aes, p->in, p->out); });
      add("aes encrypt" + n, use, [p, key_len]() {
        return gsec_aes_encrypt(p->key, key_len, p->in, p->out); });
      add("aes decrypt" + n, use, [p, key_len]() {
        return gsec_aes_decrypt(p->key, key_len, p->in, p->out); });
      add("aes cbc encrypt" + n, use, [p, key_len]() {
        return gsec_aes_cbc_encrypt(p->key, key_len, p->salt, p->in, 160,
            p->out); });
      add("aes cbc decrypt" + n, use, [p, key_len]() {
        return gsec_aes_cbc_decrypt(p->key, key_len, p->salt, p->in, 160,
            p->out); });
      add("aes ctr init" + n, use, [p, key_len]() {
        return gsec_aes_ctr_init(&p->ctr, p->key, key_len, p->salt,
            GSEC_AES_CTR_BE); });
      add("aes ctr update" + n, [p, use, key_len](int w) {
        use(w);
        gsec_aes_ctr_init(&p->ctr, p->key, key_len, p->salt, GSEC_AES_CTR_BE);
      }, [p]() { return gsec_aes_ctr_update(&p->ctr, p->in, p->out, 200); });
      add("aes ctr" + n, use, [p, key_len]() {
        return gsec_aes_ctr(p->key, key_len, p->salt, GSEC_AES_CTR_BE, p->in,
            p->out, 200); });
      add("aes kw wrap" + n, use, [p, key_len]() {
        return gsec_aes_kw_wrap(p->key, key_len, p->in, 64, p->out, 72); });
      auto kw = [p, use, key_len](int w) {
        use(w);
        gsec_aes_kw_wrap(p->key, key_len, p->secret[w], 64, p->in, 72);
      };
      add("aes kw unwrap" + n, kw, [p, key_len]() {
        return gsec_aes_kw_unwrap(p->key, key_len, p->in, 72, p->out, 64); });
      add("aes kw unwrap damaged" + n, [p, kw](int w) {
        kw(w);
        p->in[0] ^= 1;
      }, [p, key_len]() {
        return gsec_aes_kw_unwrap(p->key, key_len, p->in, 72, p->out, 64); },
          Expect::refused);
      for (size_t len : {size_t{7}, size_t{61}}) {
        const std::string m = n + " " + std::to_string(len);
        const size_t wl = GSEC_AES_KWP_WRAPPED_LEN(len);
        add("aes kwp wrap" + m, use, [p, key_len, len, wl]() {
          return gsec_aes_kwp_wrap(p->key, key_len, p->in, len, p->out, wl); });
        add("aes kwp unwrap" + m, [p, use, key_len, len, wl](int w) {
          use(w);
          gsec_aes_kwp_wrap(p->key, key_len, p->secret[w], len, p->in, wl);
        }, [p, key_len, wl]() {
          return gsec_aes_kwp_unwrap(p->key, key_len, p->in, wl, p->out, 64,
              &p->n_out); });
      }
      add("aes gcm init" + n, use, [p, key_len]() {
        return gsec_aes_gcm_init(&p->gcm, p->key, key_len); });
      auto gcm = [p, use, key_len](int w) {
        use(w);
        gsec_aes_gcm_init(&p->gcm, p->key, key_len);
        gsec_aes_gcm_seal(&p->gcm, p->salt, 12, p->salt, 20, p->secret[w], 200,
            p->in, p->tag, 16);
      };
      add("aes gcm seal" + n, gcm, [p]() {
        return gsec_aes_gcm_seal(&p->gcm, p->salt, 12, p->salt, 20, p->in, 200,
            p->out, p->mac[1], 16); });
      add("aes gcm open" + n, gcm, [p]() {
        return gsec_aes_gcm_open(&p->gcm, p->salt, 12, p->salt, 20, p->in, 200,
            p->out, p->tag, 16); });
      add("aes gcm open wrong tag" + n, [p, gcm](int w) {
        gcm(w);
        p->tag[0] ^= 1;
      }, [p]() {
        return gsec_aes_gcm_open(&p->gcm, p->salt, 12, p->salt, 20, p->in, 200,
            p->out, p->tag, 16); }, Expect::refused);
      add("aes gcm encrypt" + n, use, [p, key_len]() {
        return gsec_aes_gcm_encrypt(p->key, key_len, p->salt, 12, p->salt, 20,
            p->in, 200, p->out, p->tag, 16); });
      add("aes gcm decrypt" + n, gcm, [p, key_len]() {
        return gsec_aes_gcm_decrypt(p->key, key_len, p->salt, 12, p->salt, 20,
            p->in, 200, p->out, p->tag, 16); });
      add("aes gcm decrypt wrong tag" + n, [p, gcm](int w) {
        gcm(w);
        p->tag[0] ^= 1;
      }, [p, key_len]() {
        return gsec_aes_gcm_decrypt(p->key, key_len, p->salt, 12, p->salt, 20,
            p->in, 200, p->out, p->tag, 16); }, Expect::refused);
    }
  }
  return calls;
}

} /* namespace gsectest */

#endif /* GHOTI_IO_GSEC_TEST_SYMMETRIC_CALLS_H */
