/**
 * @file
 *
 * No register still holds anything when a function that handles a secret
 * returns.
 *
 * Each call is made with every register filled with a pattern first, and every
 * register read the moment it returns (register_snapshot.h). Each register the
 * function may destroy has to be zero, but the one carrying the result, and
 * each it has to preserve has to be as it was. A function that does not clear
 * fails whether or not its own code ever touched a register, and whatever the
 * compiler did with its secrets. check-registers repeats this with GCC and
 * Clang at each optimization level, and builds the library without the clear
 * to see every test here fail.
 *
 * tools/check-registers.py holds the list of public functions to this file: a
 * new one is either called here or listed there with why it holds no secret.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/security/ed448.h>
#include <ghoti.io/security/x448.h>
#include <ghoti.io/security/ecdh_brainpoolp256r1.h>
#include <ghoti.io/security/ecdh_brainpoolp384r1.h>
#include <ghoti.io/security/ecdh_brainpoolp512r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp256r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp384r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp512r1.h>
#include <ghoti.io/security/security.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <type_traits>
#include <vector>

#include "../vec_reader.h"
#include "register_snapshot.h"

/* A sanitizer runs its own code on the way out of every function, after the
 * library's last instruction, and leaves what it likes in the registers. */
#if defined(GSEC_TEST_ASAN) || defined(__SANITIZE_THREAD__)
#define GSEC_REGISTERS_SKIP "a sanitizer's code runs after the clear"
#elif !defined(GSEC_SNAPSHOT)
#define GSEC_REGISTERS_SKIP "no register reader is written for this target"
#endif

namespace {

#ifndef GSEC_REGISTERS_SKIP

using gsectest::Bytes;
using gsectest::Registers;
using gsectest::Slot;

enum class Expect { ok, refused, any };

/* One argument as the machine passes it: a register or a stack word, and two
 * for a 64-bit integer on a 32-bit target, low half first. */
template <class T> void push(std::vector<uintptr_t> & out, T value) {
  if constexpr (std::is_pointer_v<T>) {
    out.push_back(reinterpret_cast<uintptr_t>(value));
  }
  else {
    out.push_back(static_cast<uintptr_t>(value));
    if constexpr (sizeof(T) > sizeof(uintptr_t)) {
      static_assert(sizeof(T) == 2 * sizeof(uintptr_t), "at most two words");
      out.push_back(static_cast<uintptr_t>(static_cast<uint64_t>(value) >> 32));
    }
  }
}

template <class... T> std::vector<uintptr_t> words(T... values) {
  std::vector<uintptr_t> out;
  (push(out, values), ...);
  return out;
}

void snapshot_call(const char * name, void (*fn)(void),
    std::vector<uintptr_t> args, Expect expect) {
  SCOPED_TRACE(name);
  static Registers in, out;
  const uint64_t level = gsectest::register_level();
  ASSERT_LE(args.size(), static_cast<size_t>(GSEC_SNAPSHOT_ARGS));
  args.resize(
      GSEC_SNAPSHOT_ARGS, static_cast<uintptr_t>(0x5a5a5a5a5a5a5a5aull));
  gsectest::fill_registers(in, level, 0x11);
  gsectest::fill_registers(out, level, 0);
  gsec_snapshot(fn, args.data(), &in, &out);

  const unsigned char * before = reinterpret_cast<const unsigned char *>(&in);
  const unsigned char * after = reinterpret_cast<const unsigned char *>(&out);
  const uint32_t result = static_cast<uint32_t>(out.gpr[0]);
  if (expect == Expect::ok) {
    EXPECT_EQ(result, static_cast<uint32_t>(GSEC_OK));
  }
  else if (expect == Expect::refused) {
    EXPECT_NE(result, static_cast<uint32_t>(GSEC_OK));
  }
  std::string dirty, destroyed;
  bool first = true;
  for (const Slot & slot : gsectest::register_slots(level)) {
    /* The first is the general register that carries the result. */
    const bool is_result = first;
    first = false;
    if (slot.preserved) {
      if (std::memcmp(before + slot.offset, after + slot.offset, slot.size) !=
          0) {
        destroyed += " " + slot.name;
      }
      continue;
    }
    if (is_result) {
      continue;
    }
    for (size_t i = 0; i < slot.size; i++) {
      if (after[slot.offset + i] != 0) {
        dirty += " " + slot.name;
        break;
      }
    }
  }
  EXPECT_EQ(dirty, "") << name << " returned with these registers not cleared";
  EXPECT_EQ(destroyed, "") << name << " did not preserve these";
}

/* The arguments are converted to the function's own parameter types, so a
 * call that does not match its signature does not compile. */
template <class... P, class... A>
void call(const char * name, Expect expect, GSEC_Result (*fn)(P...), A... a) {
  snapshot_call(name, reinterpret_cast<void (*)(void)>(fn),
      words(static_cast<P>(a)...), expect);
}

/* Every argument zero: the refusal that comes before anything else. */
template <class... P>
void refuse_null(const char * name, GSEC_Result (*fn)(P...)) {
  snapshot_call(name, reinterpret_cast<void (*)(void)>(fn),
      words(static_cast<P>(0)...), Expect::any);
}

#define CALL(fn, ...) call(#fn, Expect::ok, fn __VA_OPT__(, ) __VA_ARGS__)
#define REFUSE(fn, ...) call(#fn " refused", Expect::refused, fn, __VA_ARGS__)
#define NULLS(fn) refuse_null(#fn " nulls", fn)

/* The registers have to be seen holding something, or reading them proves
 * nothing: the pattern survives a function that touches none of them. */
GSEC_Result leave_alone(void) {
  return GSEC_OK;
}

struct Buffers {
  Bytes key = Bytes(64, 0x42);
  Bytes msg = Bytes(256, 0x17);
  Bytes iv = Bytes(16, 0x24);
  Bytes out = Bytes(1024);
  Bytes tag = Bytes(64);
  size_t len = 0;
};

void snapshot_control(void) {
  static Registers in, out;
  const uint64_t level = gsectest::register_level();
  std::vector<uintptr_t> args(GSEC_SNAPSHOT_ARGS, 0);
  gsectest::fill_registers(in, level, 0x11);
  gsectest::fill_registers(out, level, 0);
  gsec_snapshot(
      reinterpret_cast<void (*)(void)>(leave_alone), args.data(), &in, &out);
  /* Everything but the registers the call itself takes. */
  size_t held = 0, vectors = 0;
  for (const Slot & slot : gsectest::register_slots(level)) {
    if (slot.offset < offsetof(Registers, vec) &&
        slot.offset >= offsetof(Registers, mask)) {
      held += std::memcmp(reinterpret_cast<unsigned char *>(&in) + slot.offset,
                  reinterpret_cast<unsigned char *>(&out) + slot.offset,
                  slot.size) == 0;
    }
    else if (slot.offset >= offsetof(Registers, vec)) {
      vectors++;
      held += std::memcmp(reinterpret_cast<unsigned char *>(&in) + slot.offset,
                  reinterpret_cast<unsigned char *>(&out) + slot.offset,
                  slot.size) == 0;
    }
  }
  EXPECT_GE(held, vectors) << "the pattern was not in the registers";
  EXPECT_GT(vectors, 0u);
}

void hashes(void) {
  Buffers b;
  CALL(gsec_sha1, b.msg.data(), 200, b.out.data());
  CALL(gsec_sha256, b.msg.data(), 200, b.out.data());
  CALL(gsec_sha224, b.msg.data(), 200, b.out.data());
  CALL(gsec_sha384, b.msg.data(), 200, b.out.data());
  CALL(gsec_sha512, b.msg.data(), 200, b.out.data());
  CALL(gsec_sha512_256, b.msg.data(), 200, b.out.data());
  CALL(gsec_md5, b.msg.data(), 200, b.out.data());
  NULLS(gsec_sha1);
  NULLS(gsec_sha256);
  NULLS(gsec_sha224);
  NULLS(gsec_sha384);
  NULLS(gsec_sha512);
  NULLS(gsec_sha512_256);
  NULLS(gsec_md5);
#define STREAM(T, P)                                                           \
  do {                                                                         \
    T ctx;                                                                     \
    ASSERT_EQ(P##_init(&ctx), GSEC_OK);                                        \
    CALL(P##_update, &ctx, b.msg.data(), 200);                                 \
    CALL(P##_final, &ctx, b.out.data());                                       \
    NULLS(P##_update);                                                         \
    NULLS(P##_final);                                                          \
  } while (0)
  STREAM(GSEC_Sha1, gsec_sha1);
  STREAM(GSEC_Sha256, gsec_sha256);
  STREAM(GSEC_Sha224, gsec_sha224);
  STREAM(GSEC_Md5, gsec_md5);
  STREAM(GSEC_Sha512, gsec_sha512);
  STREAM(GSEC_Sha384, gsec_sha384);
  STREAM(GSEC_Sha512_256, gsec_sha512_256);
  CALL(gsec_sha3_224, b.msg.data(), 200, b.out.data());
  NULLS(gsec_sha3_224);
  STREAM(GSEC_Sha3_224, gsec_sha3_224);
  CALL(gsec_sha3_256, b.msg.data(), 200, b.out.data());
  NULLS(gsec_sha3_256);
  STREAM(GSEC_Sha3_256, gsec_sha3_256);
  CALL(gsec_sha3_384, b.msg.data(), 200, b.out.data());
  NULLS(gsec_sha3_384);
  STREAM(GSEC_Sha3_384, gsec_sha3_384);
  CALL(gsec_sha3_512, b.msg.data(), 200, b.out.data());
  NULLS(gsec_sha3_512);
  STREAM(GSEC_Sha3_512, gsec_sha3_512);
  CALL(gsec_shake128, b.msg.data(), 200, b.out.data(), 32);
  NULLS(gsec_shake128);
  {
    GSEC_Shake128 ctx;
    ASSERT_EQ(gsec_shake128_init(&ctx), GSEC_OK);
    CALL(gsec_shake128_update, &ctx, b.msg.data(), 200);
    CALL(gsec_shake128_squeeze, &ctx, b.out.data(), 200);
    CALL(gsec_shake128_final, &ctx, b.out.data(), 32);
    NULLS(gsec_shake128_update);
    NULLS(gsec_shake128_squeeze);
    NULLS(gsec_shake128_final);
  }
  CALL(gsec_shake256, b.msg.data(), 200, b.out.data(), 32);
  NULLS(gsec_shake256);
  {
    GSEC_Shake256 ctx;
    ASSERT_EQ(gsec_shake256_init(&ctx), GSEC_OK);
    CALL(gsec_shake256_update, &ctx, b.msg.data(), 200);
    CALL(gsec_shake256_squeeze, &ctx, b.out.data(), 200);
    CALL(gsec_shake256_final, &ctx, b.out.data(), 32);
    NULLS(gsec_shake256_update);
    NULLS(gsec_shake256_squeeze);
    NULLS(gsec_shake256_final);
  }
}

void macs_and_kdfs(void) {
  Buffers b;
  GSEC_Limits limits;
  gsec_limits_default(&limits);
  for (uint32_t h :
      {GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384, GSEC_HMAC_SHA512,
          GSEC_HMAC_SHA224, GSEC_HMAC_SHA3_224, GSEC_HMAC_SHA3_256,
          GSEC_HMAC_SHA3_384, GSEC_HMAC_SHA3_512}) {
    GSEC_Hmac ctx;
    CALL(gsec_hmac_init, &ctx, h, b.key.data(), 32);
    CALL(gsec_hmac_update, &ctx, b.msg.data(), 200);
    CALL(gsec_hmac_final, &ctx, b.out.data());
    CALL(gsec_hmac, h, b.key.data(), 32, b.msg.data(), 200, b.out.data());
  }
  const size_t n = 32;
  CALL(gsec_hmac, GSEC_HMAC_SHA256, b.key.data(), 32, b.msg.data(), 200,
      b.tag.data());
  CALL(gsec_hmac_verify, GSEC_HMAC_SHA256, b.key.data(), 32, b.msg.data(), 200,
      b.tag.data(), n);
  REFUSE(gsec_hmac_verify, GSEC_HMAC_SHA256, b.key.data(), 32, b.msg.data(),
      199, b.tag.data(), n);
  REFUSE(gsec_hmac_init, static_cast<GSEC_Hmac *>(nullptr), GSEC_HMAC_SHA256,
      b.key.data(), 32);
  NULLS(gsec_hmac_init);
  NULLS(gsec_hmac_update);
  NULLS(gsec_hmac_final);
  NULLS(gsec_hmac);
  NULLS(gsec_hmac_verify);

  CALL(gsec_hkdf_extract, GSEC_HMAC_SHA256, b.msg.data(), 32, b.key.data(), 32,
      b.tag.data());
  CALL(gsec_hkdf_expand, GSEC_HMAC_SHA256, b.key.data(), 32, b.msg.data(), 8,
      b.out.data(), 80);
  CALL(gsec_hkdf, GSEC_HMAC_SHA256, b.msg.data(), 32, b.key.data(), 32,
      b.msg.data(), 8, b.out.data(), 80);
  REFUSE(gsec_hkdf, GSEC_HMAC_SHA256, b.msg.data(), 32, b.key.data(), 32,
      b.msg.data(), 8, b.out.data(), 255 * 32 + 1);
  NULLS(gsec_hkdf_extract);
  NULLS(gsec_hkdf_expand);
  NULLS(gsec_hkdf);

  for (uint32_t h : {GSEC_X963KDF_SHA1, GSEC_X963KDF_SHA224,
           GSEC_X963KDF_SHA256, GSEC_X963KDF_SHA384, GSEC_X963KDF_SHA512}) {
    CALL(gsec_x963kdf, h, b.key.data(), 32, b.msg.data(), 16, b.out.data(),
        100);
  }
  REFUSE(gsec_x963kdf, 0, b.key.data(), 32, b.msg.data(), 16, b.out.data(),
      100);
  NULLS(gsec_x963kdf);

  CALL(gsec_pbkdf2, GSEC_HMAC_SHA256, b.key.data(), 32, b.msg.data(), 16, 3,
      b.out.data(), 80, &limits);
  REFUSE(gsec_pbkdf2, GSEC_HMAC_SHA256, b.key.data(), 32, b.msg.data(), 16, 0,
      b.out.data(), 80, &limits);
  NULLS(gsec_pbkdf2);

  CALL(gsec_scrypt, b.key.data(), 32, b.msg.data(), 16, 16, 1, 1, b.out.data(),
      64, &limits);
  REFUSE(gsec_scrypt, b.key.data(), 32, b.msg.data(), 16, 3, 1, 1, b.out.data(),
      64, &limits);
  NULLS(gsec_scrypt);

  CALL(gsec_argon2, GSEC_ARGON2_ID, b.key.data(), 32, b.msg.data(), 16, nullptr,
      0, nullptr, 0, 32, 1, 1, b.out.data(), 32, &limits);
  CALL(gsec_argon2_version, GSEC_ARGON2_VERSION_13, GSEC_ARGON2_ID,
      b.key.data(), 32, b.msg.data(), 16, nullptr, 0, nullptr, 0, 32, 1, 1,
      b.out.data(), 32, &limits);
  REFUSE(gsec_argon2, GSEC_ARGON2_ID, b.key.data(), 32, b.msg.data(), 2,
      nullptr, 0, nullptr, 0, 32, 1, 1, b.out.data(), 32, &limits);
  size_t phc_len = 0;
  CALL(gsec_argon2_phc, GSEC_ARGON2_VERSION_13, GSEC_ARGON2_ID, b.key.data(),
      32, b.msg.data(), 16, nullptr, 0, nullptr, 0, 32, 1, 1, 32, b.out.data(),
      b.out.size(), &phc_len, &limits);
  CALL(gsec_argon2_phc_verify, b.out.data(), phc_len, b.key.data(), 32, nullptr,
      0, nullptr, 0, &limits);
  REFUSE(gsec_argon2_phc_verify, b.out.data(), phc_len, b.msg.data(), 32,
      nullptr, 0, nullptr, 0, &limits);
  NULLS(gsec_argon2);
  NULLS(gsec_argon2_version);
  NULLS(gsec_argon2_phc);
  NULLS(gsec_argon2_phc_verify);

  CALL(gsec_bcrypt, b.key.data(), 32, b.msg.data(), 16, 4, b.out.data(), 24,
      &limits);
  CALL(gsec_bcrypt_2a, b.key.data(), 32, b.msg.data(), 16, 4, b.out.data(), 24,
      &limits);
  CALL(gsec_bcrypt_2x, b.key.data(), 32, b.msg.data(), 16, 4, b.out.data(), 24,
      &limits);
  NULLS(gsec_bcrypt);
  NULLS(gsec_bcrypt_2a);
  NULLS(gsec_bcrypt_2x);

  CALL(gsec_equal, b.key.data(), b.key.data(), 64);
  REFUSE(gsec_equal, b.key.data(), b.msg.data(), 64);
  NULLS(gsec_equal);
  CALL(gsec_registers_clear);
  CALL(gsec_random_bytes, b.out.data(), 64, &limits);
  NULLS(gsec_random_bytes);
}

void aes(void) {
  Buffers b;
  for (size_t klen : {16u, 24u, 32u}) {
    GSEC_Aes ctx;
    CALL(gsec_aes_encrypt_init, &ctx, b.key.data(), klen);
    CALL(gsec_aes_encrypt_block, &ctx, b.msg.data(), b.out.data());
    CALL(gsec_aes_decrypt_block, &ctx, b.msg.data(), b.out.data());
    CALL(gsec_aes_encrypt, b.key.data(), klen, b.msg.data(), b.out.data());
    CALL(gsec_aes_decrypt, b.key.data(), klen, b.msg.data(), b.out.data());
    CALL(gsec_aes_cbc_encrypt, b.key.data(), klen, b.iv.data(), b.msg.data(),
        160, b.out.data());
    CALL(gsec_aes_cbc_decrypt, b.key.data(), klen, b.iv.data(), b.msg.data(),
        160, b.out.data());
  }
  {
    std::vector<unsigned char> w(64), u(64);
    size_t n = 0;
    for (size_t klen : {16u, 24u, 32u}) {
      CALL(gsec_aes_kw_wrap, b.key.data(), klen, b.msg.data(), 32, w.data(),
          40);
      CALL(gsec_aes_kw_unwrap, b.key.data(), klen, w.data(), 40, u.data(), 32);
      REFUSE(gsec_aes_kw_unwrap, b.key.data(), klen, b.msg.data(), 40,
          u.data(), 32);
      for (size_t len : {5u, 29u}) {
        const size_t wl = GSEC_AES_KWP_WRAPPED_LEN(len);
        CALL(gsec_aes_kwp_wrap, b.key.data(), klen, b.msg.data(), len,
            w.data(), wl);
        CALL(gsec_aes_kwp_unwrap, b.key.data(), klen, w.data(), wl, u.data(),
            u.size(), &n);
        REFUSE(gsec_aes_kwp_unwrap, b.key.data(), klen, b.msg.data(), wl,
            u.data(), u.size(), &n);
      }
    }
  }
  NULLS(gsec_aes_kw_wrap);
  NULLS(gsec_aes_kw_unwrap);
  NULLS(gsec_aes_kwp_wrap);
  NULLS(gsec_aes_kwp_unwrap);
  CALL(gsec_aes_cbc_encrypt, b.key.data(), 32, b.iv.data(), b.msg.data(), 0,
      b.out.data());
  REFUSE(gsec_aes_cbc_encrypt, b.key.data(), 32, b.iv.data(), b.msg.data(), 15,
      b.out.data());
  REFUSE(gsec_aes_cbc_decrypt, b.key.data(), 32, b.iv.data(), b.msg.data(), 15,
      b.out.data());

  GSEC_Aes_Ctr ctr;
  CALL(gsec_aes_ctr_init, &ctr, b.key.data(), 32, b.iv.data(), GSEC_AES_CTR_BE);
  CALL(gsec_aes_ctr_update, &ctr, b.msg.data(), b.out.data(), 5);
  CALL(gsec_aes_ctr_update, &ctr, b.msg.data(), b.out.data(), 200);
  CALL(gsec_aes_ctr_update, &ctr, b.msg.data(), b.out.data(), 0);
  CALL(gsec_aes_ctr, b.key.data(), 32, b.iv.data(), GSEC_AES_CTR_LE,
      b.msg.data(), b.out.data(), 200);
  REFUSE(gsec_aes_ctr, b.key.data(), 31, b.iv.data(), GSEC_AES_CTR_LE,
      b.msg.data(), b.out.data(), 200);

  GSEC_Aes_Gcm gcm;
  CALL(gsec_aes_gcm_init, &gcm, b.key.data(), 32);
  CALL(gsec_aes_gcm_seal, &gcm, b.iv.data(), 12, b.msg.data(), 20, b.msg.data(),
      200, b.out.data(), b.tag.data(), 16);
  CALL(gsec_aes_gcm_open, &gcm, b.iv.data(), 12, b.msg.data(), 20, b.out.data(),
      200, b.out.data() + 512, b.tag.data(), 16);
  REFUSE(gsec_aes_gcm_open, &gcm, b.iv.data(), 12, b.msg.data(), 19,
      b.out.data(), 200, b.out.data() + 512, b.tag.data(), 16);
  CALL(gsec_aes_gcm_encrypt, b.key.data(), 32, b.iv.data(), 12, nullptr, 0,
      b.msg.data(), 200, b.out.data(), b.tag.data(), 16);
  CALL(gsec_aes_gcm_decrypt, b.key.data(), 32, b.iv.data(), 12, nullptr, 0,
      b.out.data(), 200, b.out.data() + 512, b.tag.data(), 16);
  REFUSE(gsec_aes_gcm_decrypt, b.key.data(), 32, b.iv.data(), 12, nullptr, 0,
      b.out.data(), 199, b.out.data() + 512, b.tag.data(), 16);
  NULLS(gsec_aes_encrypt_init);
  NULLS(gsec_aes_encrypt_block);
  NULLS(gsec_aes_decrypt_block);
  NULLS(gsec_aes_encrypt);
  NULLS(gsec_aes_decrypt);
  NULLS(gsec_aes_cbc_encrypt);
  NULLS(gsec_aes_cbc_decrypt);
  NULLS(gsec_aes_ctr_init);
  NULLS(gsec_aes_ctr_update);
  NULLS(gsec_aes_ctr);
  NULLS(gsec_aes_gcm_init);
  NULLS(gsec_aes_gcm_seal);
  NULLS(gsec_aes_gcm_open);
  NULLS(gsec_aes_gcm_encrypt);
  NULLS(gsec_aes_gcm_decrypt);
}

void other_ciphers(void) {
  Buffers b;
  CALL(gsec_chacha20_poly1305_encrypt, b.key.data(), b.iv.data(), b.msg.data(),
      20, b.msg.data(), 200, b.out.data(), b.tag.data());
  CALL(gsec_chacha20_poly1305_decrypt, b.key.data(), b.iv.data(), b.msg.data(),
      20, b.out.data(), 200, b.out.data() + 512, b.tag.data());
  REFUSE(gsec_chacha20_poly1305_decrypt, b.key.data(), b.iv.data(),
      b.msg.data(), 19, b.out.data(), 200, b.out.data() + 512, b.tag.data());
  NULLS(gsec_chacha20_poly1305_encrypt);
  NULLS(gsec_chacha20_poly1305_decrypt);

  /* Distinct key halves, so no variant refuses them as one key. */
  Bytes k(24);
  for (size_t i = 0; i < k.size(); i++) {
    k[i] = static_cast<uint8_t>(i * 11 + 1);
  }
  CALL(gsec_des_encrypt, k.data(), b.msg.data(), b.out.data());
  CALL(gsec_des_decrypt, k.data(), b.msg.data(), b.out.data());
  CALL(gsec_des_ede2_encrypt, k.data(), b.msg.data(), b.out.data());
  CALL(gsec_des_ede2_decrypt, k.data(), b.msg.data(), b.out.data());
  CALL(gsec_des_ede3_encrypt, k.data(), b.msg.data(), b.out.data());
  CALL(gsec_des_ede3_decrypt, k.data(), b.msg.data(), b.out.data());
  CALL(gsec_des_cbc_encrypt, k.data(), b.iv.data(), b.msg.data(), 64,
      b.out.data());
  CALL(gsec_des_cbc_decrypt, k.data(), b.iv.data(), b.msg.data(), 64,
      b.out.data());
  CALL(gsec_des_ede2_cbc_encrypt, k.data(), b.iv.data(), b.msg.data(), 64,
      b.out.data());
  CALL(gsec_des_ede2_cbc_decrypt, k.data(), b.iv.data(), b.msg.data(), 64,
      b.out.data());
  CALL(gsec_des_ede3_cbc_encrypt, k.data(), b.iv.data(), b.msg.data(), 64,
      b.out.data());
  CALL(gsec_des_ede3_cbc_decrypt, k.data(), b.iv.data(), b.msg.data(), 64,
      b.out.data());
  NULLS(gsec_des_encrypt);
  NULLS(gsec_des_decrypt);
  NULLS(gsec_des_ede2_encrypt);
  NULLS(gsec_des_ede2_decrypt);
  NULLS(gsec_des_ede3_encrypt);
  NULLS(gsec_des_ede3_decrypt);
  NULLS(gsec_des_cbc_encrypt);
  NULLS(gsec_des_cbc_decrypt);
  NULLS(gsec_des_ede2_cbc_encrypt);
  NULLS(gsec_des_ede2_cbc_decrypt);
  NULLS(gsec_des_ede3_cbc_encrypt);
  NULLS(gsec_des_ede3_cbc_decrypt);

  CALL(gsec_rc2_encrypt, k.data(), 16, 128, b.msg.data(), b.out.data());
  CALL(gsec_rc2_decrypt, k.data(), 16, 128, b.msg.data(), b.out.data());
  CALL(gsec_rc2_cbc_encrypt, k.data(), 16, 128, b.iv.data(), b.msg.data(), 64,
      b.out.data());
  CALL(gsec_rc2_cbc_decrypt, k.data(), 16, 128, b.iv.data(), b.msg.data(), 64,
      b.out.data());
  CALL(gsec_rc4, k.data(), 16, b.msg.data(), 200, b.out.data());
  NULLS(gsec_rc2_encrypt);
  NULLS(gsec_rc2_decrypt);
  NULLS(gsec_rc2_cbc_encrypt);
  NULLS(gsec_rc2_cbc_decrypt);
  NULLS(gsec_rc4);
}

#define CURVE(C)                                                               \
  void curve_##C(void) {                                                       \
    Bytes d(GSEC_P##C##_LEN);                                                  \
    Bytes pub(GSEC_ECDSA_P##C##_PUBLIC_LEN);                                   \
    Bytes sig(GSEC_ECDSA_P##C##_SIG_LEN);                                      \
    Bytes out(GSEC_ECDSA_P##C##_PUBLIC_LEN);                                   \
    Bytes digest(64, 0x5c);                                                    \
    CALL(gsec_ecdsa_p##C##_keygen, d.data(), pub.data());                      \
    CALL(gsec_ecdsa_p##C##_public, d.data(), out.data());                      \
    CALL(gsec_ecdsa_p##C##_sign, d.data(), "sample", 6, sig.data());           \
    CALL(gsec_ecdsa_p##C##_sign_digest, d.data(), GSEC_HMAC_SHA256,            \
        digest.data(), 32, sig.data());                                        \
    CALL(gsec_ecdh_p##C##_keygen, d.data(), pub.data());                       \
    CALL(gsec_ecdh_p##C##_public, d.data(), out.data());                       \
    CALL(gsec_ecdh_p##C, d.data(), pub.data(), out.data());                    \
    const Bytes zero(GSEC_P##C##_LEN, 0);                                      \
    const Bytes off(GSEC_ECDSA_P##C##_PUBLIC_LEN, 1);                          \
    REFUSE(gsec_ecdsa_p##C##_public, zero.data(), out.data());                 \
    REFUSE(gsec_ecdsa_p##C##_sign_digest, zero.data(), GSEC_HMAC_SHA256,       \
        digest.data(), 32, sig.data());                                        \
    REFUSE(gsec_ecdh_p##C##_public, zero.data(), out.data());                  \
    REFUSE(gsec_ecdh_p##C, zero.data(), pub.data(), out.data());               \
    REFUSE(gsec_ecdh_p##C, d.data(), off.data(), out.data());                  \
    NULLS(gsec_ecdsa_p##C##_keygen);                                           \
    NULLS(gsec_ecdsa_p##C##_public);                                           \
    NULLS(gsec_ecdsa_p##C##_sign);                                             \
    NULLS(gsec_ecdsa_p##C##_sign_digest);                                      \
    NULLS(gsec_ecdh_p##C##_keygen);                                            \
    NULLS(gsec_ecdh_p##C##_public);                                            \
    NULLS(gsec_ecdh_p##C);                                                     \
  }

CURVE(256)
CURVE(384)
CURVE(521)

#define BRAINPOOL(B)                                                           \
  void brainpool_##B(void) {                                                   \
    Bytes d(GSEC_BRAINPOOLP##B##R1_LEN);                                       \
    Bytes pub(GSEC_ECDSA_BRAINPOOLP##B##R1_PUBLIC_LEN);                        \
    Bytes sig(GSEC_ECDSA_BRAINPOOLP##B##R1_SIG_LEN);                           \
    Bytes out(GSEC_ECDSA_BRAINPOOLP##B##R1_PUBLIC_LEN);                        \
    Bytes digest(64, 0x5c);                                                    \
    CALL(gsec_ecdsa_brainpoolp##B##r1_keygen, d.data(), pub.data());           \
    CALL(gsec_ecdsa_brainpoolp##B##r1_public, d.data(), out.data());           \
    CALL(gsec_ecdsa_brainpoolp##B##r1_sign, d.data(), "sample", 6, sig.data()); \
    CALL(gsec_ecdsa_brainpoolp##B##r1_sign_digest, d.data(), GSEC_HMAC_SHA256, \
        digest.data(), 32, sig.data());                                        \
    CALL(gsec_ecdh_brainpoolp##B##r1_keygen, d.data(), pub.data());            \
    CALL(gsec_ecdh_brainpoolp##B##r1_public, d.data(), out.data());            \
    CALL(gsec_ecdh_brainpoolp##B##r1, d.data(), pub.data(), out.data());       \
    const Bytes zero(GSEC_BRAINPOOLP##B##R1_LEN, 0);                           \
    const Bytes off(GSEC_ECDSA_BRAINPOOLP##B##R1_PUBLIC_LEN, 1);               \
    REFUSE(gsec_ecdsa_brainpoolp##B##r1_public, zero.data(), out.data());      \
    REFUSE(gsec_ecdsa_brainpoolp##B##r1_sign_digest, zero.data(), GSEC_HMAC_SHA256, \
        digest.data(), 32, sig.data());                                        \
    REFUSE(gsec_ecdh_brainpoolp##B##r1_public, zero.data(), out.data());       \
    REFUSE(gsec_ecdh_brainpoolp##B##r1, zero.data(), pub.data(), out.data());  \
    REFUSE(gsec_ecdh_brainpoolp##B##r1, d.data(), off.data(), out.data());     \
    NULLS(gsec_ecdsa_brainpoolp##B##r1_keygen);                                \
    NULLS(gsec_ecdsa_brainpoolp##B##r1_public);                                \
    NULLS(gsec_ecdsa_brainpoolp##B##r1_sign);                                  \
    NULLS(gsec_ecdsa_brainpoolp##B##r1_sign_digest);                           \
    NULLS(gsec_ecdh_brainpoolp##B##r1_keygen);                                 \
    NULLS(gsec_ecdh_brainpoolp##B##r1_public);                                 \
    NULLS(gsec_ecdh_brainpoolp##B##r1);                                        \
  }

BRAINPOOL(256)
BRAINPOOL(384)
BRAINPOOL(512)

void curve448(void) {
  Bytes d(GSEC_X448_LEN);
  Bytes pub(GSEC_X448_LEN);
  Bytes out(GSEC_X448_LEN);
  const Bytes low_order(GSEC_X448_LEN, 0);
  Bytes seed(GSEC_ED448_LEN);
  Bytes epub(GSEC_ED448_LEN);
  Bytes sig(GSEC_ED448_SIG_LEN);
  CALL(gsec_x448_keygen, d.data(), pub.data());
  CALL(gsec_x448_public, d.data(), out.data());
  CALL(gsec_x448, d.data(), pub.data(), out.data());
  REFUSE(gsec_x448, d.data(), low_order.data(), out.data());
  CALL(gsec_ed448_keygen, seed.data(), epub.data());
  CALL(gsec_ed448_public, seed.data(), epub.data());
  CALL(gsec_ed448_sign, seed.data(), "sample", 6, sig.data());
  CALL(gsec_ed448_ctx_sign, seed.data(), "sample", 6, "ctx", 3, sig.data());
  CALL(gsec_ed448_ph_sign, seed.data(), "sample", 6, nullptr, 0, sig.data());
  NULLS(gsec_x448_keygen);
  NULLS(gsec_x448_public);
  NULLS(gsec_x448);
  NULLS(gsec_ed448_keygen);
  NULLS(gsec_ed448_public);
  NULLS(gsec_ed448_sign);
  NULLS(gsec_ed448_ctx_sign);
  NULLS(gsec_ed448_ph_sign);
}

void curve25519(void) {
  Bytes d(GSEC_X25519_LEN);
  Bytes pub(GSEC_X25519_LEN);
  Bytes out(GSEC_X25519_LEN);
  const Bytes low_order(GSEC_X25519_LEN, 0);
  CALL(gsec_x25519_keygen, d.data(), pub.data());
  CALL(gsec_x25519_public, d.data(), out.data());
  CALL(gsec_x25519, d.data(), pub.data(), out.data());
  REFUSE(gsec_x25519, d.data(), low_order.data(), out.data());
  NULLS(gsec_x25519_keygen);
  NULLS(gsec_x25519_public);
  NULLS(gsec_x25519);

  Bytes seed(GSEC_ED25519_LEN);
  Bytes sig(GSEC_ED25519_SIG_LEN);
  CALL(gsec_ed25519_keygen, seed.data(), pub.data());
  CALL(gsec_ed25519_public, seed.data(), pub.data());
  CALL(gsec_ed25519_sign, seed.data(), "sample", 6, sig.data());
  CALL(gsec_ed25519_ctx_sign, seed.data(), "sample", 6, "ctx", 3, sig.data());
  CALL(gsec_ed25519_ph_sign, seed.data(), "sample", 6, nullptr, 0, sig.data());
  REFUSE(
      gsec_ed25519_ctx_sign, seed.data(), "sample", 6, "ctx", 256, sig.data());
  NULLS(gsec_ed25519_keygen);
  NULLS(gsec_ed25519_public);
  NULLS(gsec_ed25519_sign);
  NULLS(gsec_ed25519_ctx_sign);
  NULLS(gsec_ed25519_ph_sign);
}

#define MLKEM(S)                                                               \
  void mlkem_##S(void) {                                                       \
    Bytes ek(GSEC_MLKEM##S##_EK_LEN);                                          \
    Bytes dk(GSEC_MLKEM##S##_DK_LEN);                                          \
    Bytes ct(GSEC_MLKEM##S##_CT_LEN);                                          \
    Bytes ss(GSEC_MLKEM##S##_SS_LEN);                                          \
    CALL(gsec_mlkem##S##_keygen, ek.data(), dk.data());                        \
    Bytes seed(GSEC_MLKEM##S##_SEED_LEN, 0x6b);                                \
    CALL(gsec_mlkem##S##_keygen_from_seed, seed.data(), seed.size(),           \
        ek.data(), dk.data());                                                 \
    REFUSE(gsec_mlkem##S##_keygen_from_seed, seed.data(), seed.size() - 1,     \
        ek.data(), dk.data());                                                 \
    CALL(gsec_mlkem##S##_keygen, ek.data(), dk.data());                        \
    CALL(gsec_mlkem##S##_encaps, ek.data(), ek.size(), ct.data(), ss.data());  \
    CALL(gsec_mlkem##S##_decaps, dk.data(), dk.size(), ct.data(), ct.size(),   \
        ss.data());                                                            \
    Bytes bad_dk = dk;                                                         \
    bad_dk[bad_dk.size() - 40] ^= 1;                                           \
    REFUSE(gsec_mlkem##S##_decaps, bad_dk.data(), bad_dk.size(), ct.data(),    \
        ct.size(), ss.data());                                                 \
    NULLS(gsec_mlkem##S##_keygen);                                             \
    NULLS(gsec_mlkem##S##_keygen_from_seed);                                   \
    NULLS(gsec_mlkem##S##_encaps);                                             \
    NULLS(gsec_mlkem##S##_decaps);                                             \
  }

MLKEM(512)
MLKEM(768)
MLKEM(1024)

#define MLDSA(S)                                                               \
  void mldsa_##S(void) {                                                       \
    Bytes seed(32);                                                            \
    Bytes pk(GSEC_MLDSA##S##_PK_LEN);                                          \
    Bytes sk(GSEC_MLDSA##S##_SK_LEN);                                          \
    Bytes sig(GSEC_MLDSA##S##_SIG_LEN);                                        \
    CALL(gsec_mldsa##S##_keygen, seed.data(), pk.data(), sk.data());           \
    CALL(gsec_mldsa##S##_keygen_from_seed, seed.data(), pk.data(), sk.data()); \
    CALL(gsec_mldsa##S##_public, sk.data(), sk.size(), pk.data());             \
    CALL(gsec_mldsa##S##_sign, sk.data(), sk.size(), "sample", 6, nullptr, 0,  \
        sig.data());                                                           \
    CALL(gsec_mldsa##S##_sign_deterministic, sk.data(), sk.size(), "sample",   \
        6, nullptr, 0, sig.data());                                            \
    Bytes bad_s1 = sk;                                                         \
    bad_s1[128] = 0xff; /* a coefficient of s1 out of range */                 \
    REFUSE(gsec_mldsa##S##_sign, bad_s1.data(), bad_s1.size(), "sample", 6,    \
        nullptr, 0, sig.data());                                               \
    Bytes bad_sk = sk;                                                         \
    bad_sk[70] ^= 1;                                                           \
    REFUSE(gsec_mldsa##S##_public, bad_sk.data(), bad_sk.size(), pk.data());   \
    NULLS(gsec_mldsa##S##_keygen);                                             \
    NULLS(gsec_mldsa##S##_keygen_from_seed);                                   \
    NULLS(gsec_mldsa##S##_public);                                             \
    NULLS(gsec_mldsa##S##_sign);                                               \
    NULLS(gsec_mldsa##S##_sign_deterministic);                                 \
  }

MLDSA(44)
MLDSA(65)
MLDSA(87)

/* The clear is the same for every parameter set: one with each hash. */
void slhdsa(void) {
  for (uint32_t set : {GSEC_SLHDSA_SHA2_128F, GSEC_SLHDSA_SHAKE_128F}) {
    Bytes seed(gsec_slhdsa_seed_len(set), 7);
    Bytes pk(gsec_slhdsa_public_key_len(set));
    Bytes sk(gsec_slhdsa_private_key_len(set));
    Bytes sig(gsec_slhdsa_signature_len(set));
    CALL(gsec_slhdsa_keygen, set, pk.data(), pk.size(), sk.data(), sk.size());
    CALL(gsec_slhdsa_keygen_from_seed, set, seed.data(), seed.size(), pk.data(),
        pk.size(), sk.data(), sk.size());
    CALL(gsec_slhdsa_public, set, sk.data(), sk.size(), pk.data(), pk.size());
    CALL(gsec_slhdsa_sign, set, sk.data(), sk.size(), "sample", 6, nullptr, 0,
        sig.data(), sig.size());
    CALL(gsec_slhdsa_sign_deterministic, set, sk.data(), sk.size(), "sample", 6,
        nullptr, 0, sig.data(), sig.size());
    CALL(gsec_slhdsa_sign_prehash, set, GSEC_SLHDSA_PREHASH_SHA512, sk.data(),
        sk.size(), "sample", 6, nullptr, 0, sig.data(), sig.size());
    CALL(gsec_slhdsa_sign_prehash_deterministic, set,
        GSEC_SLHDSA_PREHASH_SHA512, sk.data(), sk.size(), "sample", 6, nullptr,
        0, sig.data(), sig.size());
    Bytes bad_sk = sk;
    bad_sk.back() ^= 1;
    REFUSE(gsec_slhdsa_public, set, bad_sk.data(), bad_sk.size(), pk.data(),
        pk.size());
  }
  NULLS(gsec_slhdsa_keygen);
  NULLS(gsec_slhdsa_keygen_from_seed);
  NULLS(gsec_slhdsa_public);
  NULLS(gsec_slhdsa_sign);
  NULLS(gsec_slhdsa_sign_deterministic);
  NULLS(gsec_slhdsa_sign_prehash);
  NULLS(gsec_slhdsa_sign_prehash_deterministic);
}

void rsa(void) {
  std::vector<gsectest::VecCase> cases;
  std::string error;
  ASSERT_TRUE(gsectest::read_vec("rsa_crt.vec", "rsa_crt",
      {"hash", "n", "e", "d", "dphi", "p", "q", "dp", "dq", "qinv", "msg",
          "salt", "pkcs1", "pss", "hidden_dp", "hidden_dp_d", "hidden_dq",
          "hidden_dq_d"},
      {}, &cases, &error))
      << error;
  const gsectest::VecCase * found = nullptr;
  for (const gsectest::VecCase & c : cases) {
    if (c.name == "balanced-2048") {
      found = &c;
    }
  }
  ASSERT_NE(found, nullptr);
  const Bytes n = gsectest::vec_bytes(*found, "n");
  const Bytes e = gsectest::vec_bytes(*found, "e");
  const Bytes d = gsectest::vec_bytes(*found, "d");
  const Bytes p = gsectest::vec_bytes(*found, "p");
  const Bytes q = gsectest::vec_bytes(*found, "q");
  const Bytes dp = gsectest::vec_bytes(*found, "dp");
  const Bytes dq = gsectest::vec_bytes(*found, "dq");
  const Bytes qinv = gsectest::vec_bytes(*found, "qinv");
  const GSEC_RsaPrivateParts parts = {n.data(), n.size(), e.data(), e.size(),
      d.data(), d.size(), p.data(), p.size(), q.data(), q.size(), dp.data(),
      dp.size(), dq.data(), dq.size(), qinv.data(), qinv.size()};
  const uint32_t h = GSEC_RSA_SHA256;
  const size_t k = n.size();
  Bytes out(k), pkcs1(k), oaep(k), plain(32, 0x41);
  const Bytes salt(32, 3);
  size_t len = 0;

  GSEC_RsaPublicKey * pub = nullptr;
  ASSERT_EQ(
      gsec_rsa_public_key_new(n.data(), k, e.data(), e.size(), &pub), GSEC_OK);
  CALL(gsec_rsa_public_key_pkcs1_v15_encrypt, pub, plain.data(), plain.size(),
      pkcs1.data(), k);
  CALL(gsec_rsa_public_key_oaep_encrypt, pub, h, h, nullptr, 0, plain.data(),
      plain.size(), oaep.data(), k);
  CALL(gsec_rsa_pkcs1_v15_encrypt, n.data(), k, e.data(), e.size(),
      plain.data(), plain.size(), pkcs1.data(), k);
  CALL(gsec_rsa_oaep_mgf_encrypt, h, h, n.data(), k, e.data(), e.size(),
      nullptr, 0, plain.data(), plain.size(), oaep.data(), k);
  CALL(gsec_rsa_oaep_encrypt, h, n.data(), k, e.data(), e.size(), nullptr, 0,
      plain.data(), plain.size(), oaep.data(), k);
  REFUSE(gsec_rsa_oaep_encrypt, h, n.data(), k, e.data(), e.size(), nullptr, 0,
      plain.data(), k, out.data(), k);
  gsec_rsa_public_key_free(pub);

  GSEC_RsaPrivateKey * key = nullptr;
  CALL(gsec_rsa_private_key_new, &parts, &key);
  ASSERT_NE(key, nullptr);
  CALL(gsec_rsa_private_key_pkcs1_v15_sign, key, h, "sample", 6, out.data(), k);
  CALL(gsec_rsa_private_key_pss_sign, key, h, h, "sample", 6, out.data(), k,
      salt.data(), salt.size());
  CALL(gsec_rsa_private_key_pss_sign_random, key, h, h, "sample", 6, out.data(),
      k);
  const Bytes digest(32, 0x5a);
  CALL(gsec_rsa_private_key_pkcs1_v15_sign_digest, key, h, digest.data(),
      digest.size(), out.data(), k);
  CALL(gsec_rsa_private_key_pss_sign_digest, key, h, h, digest.data(),
      digest.size(), out.data(), k, salt.data(), salt.size());
  CALL(gsec_rsa_private_key_pss_sign_digest_random, key, h, h, digest.data(),
      digest.size(), out.data(), k);
  CALL(gsec_rsa_private_pkcs1_v15_sign_digest, h, n.data(), k, e.data(),
      e.size(), d.data(), d.size(), digest.data(), digest.size(), out.data(),
      k);
  CALL(gsec_rsa_private_pss_sign_digest, h, h, n.data(), k, e.data(), e.size(),
      d.data(), d.size(), digest.data(), digest.size(), out.data(), k,
      salt.data(), salt.size());
  CALL(gsec_rsa_private_pss_sign_digest_random, h, h, n.data(), k, e.data(),
      e.size(), d.data(), d.size(), digest.data(), digest.size(), out.data(),
      k);
  CALL(gsec_rsa_private_key_pkcs1_v15_decrypt, key, pkcs1.data(), k, out.data(),
      k, &len);
  CALL(gsec_rsa_private_key_pkcs1_v15_decrypt_fixed, key, pkcs1.data(), k,
      out.data(), 32);
  CALL(gsec_rsa_private_key_pkcs1_v15_decrypt_implicit, key, pkcs1.data(), k,
      out.data(), 32);
  CALL(gsec_rsa_private_key_oaep_decrypt, key, h, h, nullptr, 0, oaep.data(), k,
      out.data(), k, &len);
  REFUSE(gsec_rsa_private_key_oaep_decrypt, key, h, h, nullptr, 0, pkcs1.data(),
      k, out.data(), k, &len);
  CALL(gsec_rsa_private_pkcs1_v15_sign, h, n.data(), k, e.data(), e.size(),
      d.data(), d.size(), "sample", 6, out.data(), k);
  CALL(gsec_rsa_private_pss_sign, h, h, n.data(), k, e.data(), e.size(),
      d.data(), d.size(), "sample", 6, out.data(), k, salt.data(), salt.size());
  CALL(gsec_rsa_private_pss_sign_random, h, h, n.data(), k, e.data(), e.size(),
      d.data(), d.size(), "sample", 6, out.data(), k);
  CALL(gsec_rsa_pkcs1_v15_decrypt, n.data(), k, e.data(), e.size(), d.data(),
      d.size(), pkcs1.data(), k, out.data(), k, &len);
  CALL(gsec_rsa_pkcs1_v15_decrypt_fixed, n.data(), k, e.data(), e.size(),
      d.data(), d.size(), pkcs1.data(), k, out.data(), 32);
  CALL(gsec_rsa_pkcs1_v15_decrypt_implicit, n.data(), k, e.data(), e.size(),
      d.data(), d.size(), pkcs1.data(), k, out.data(), 32);
  CALL(gsec_rsa_oaep_mgf_decrypt, h, h, n.data(), k, e.data(), e.size(),
      d.data(), d.size(), nullptr, 0, oaep.data(), k, out.data(), k, &len);
  CALL(gsec_rsa_oaep_decrypt, h, n.data(), k, e.data(), e.size(), d.data(),
      d.size(), nullptr, 0, oaep.data(), k, out.data(), k, &len);
  REFUSE(gsec_rsa_oaep_decrypt, h, n.data(), k, e.data(), e.size(), d.data(),
      d.size(), nullptr, 0, pkcs1.data(), k, out.data(), k, &len);
  gsec_rsa_private_key_free(key);

  key = nullptr;
  CALL(gsec_rsa_keygen, 2048, nullptr, 0, &key);
  ASSERT_NE(key, nullptr);
  Bytes exported(GSEC_RSA_PRIVATE_KEY_EXPORT_MAX);
  GSEC_RsaPrivateParts got;
  CALL(gsec_rsa_private_key_export, key, exported.data(), exported.size(),
      &got);
  REFUSE(gsec_rsa_private_key_export, key, exported.data(), 16, &got);
  gsec_rsa_private_key_free(key);
  REFUSE(gsec_rsa_keygen, 1024, nullptr, 0, &key);

  NULLS(gsec_rsa_public_key_pkcs1_v15_encrypt);
  NULLS(gsec_rsa_public_key_oaep_encrypt);
  NULLS(gsec_rsa_pkcs1_v15_encrypt);
  NULLS(gsec_rsa_oaep_mgf_encrypt);
  NULLS(gsec_rsa_oaep_encrypt);
  NULLS(gsec_rsa_keygen);
  NULLS(gsec_rsa_private_key_export);
  NULLS(gsec_rsa_private_key_new);
  NULLS(gsec_rsa_private_key_pkcs1_v15_sign);
  NULLS(gsec_rsa_private_key_pss_sign);
  NULLS(gsec_rsa_private_key_pss_sign_random);
  NULLS(gsec_rsa_private_key_pkcs1_v15_decrypt);
  NULLS(gsec_rsa_private_key_pkcs1_v15_decrypt_fixed);
  NULLS(gsec_rsa_private_key_pkcs1_v15_decrypt_implicit);
  NULLS(gsec_rsa_private_key_oaep_decrypt);
  NULLS(gsec_rsa_private_pkcs1_v15_sign);
  NULLS(gsec_rsa_private_pss_sign);
  NULLS(gsec_rsa_private_pss_sign_random);
  NULLS(gsec_rsa_private_key_pkcs1_v15_sign_digest);
  NULLS(gsec_rsa_private_key_pss_sign_digest);
  NULLS(gsec_rsa_private_key_pss_sign_digest_random);
  NULLS(gsec_rsa_private_pkcs1_v15_sign_digest);
  NULLS(gsec_rsa_private_pss_sign_digest);
  NULLS(gsec_rsa_private_pss_sign_digest_random);
  NULLS(gsec_rsa_pkcs1_v15_decrypt);
  NULLS(gsec_rsa_pkcs1_v15_decrypt_fixed);
  NULLS(gsec_rsa_pkcs1_v15_decrypt_implicit);
  NULLS(gsec_rsa_oaep_mgf_decrypt);
  NULLS(gsec_rsa_oaep_decrypt);
}

#endif /* GSEC_REGISTERS_SKIP */

} // namespace

#ifndef GSEC_REGISTERS_SKIP
#define REGISTER_TEST(name, body)                                              \
  TEST(Registers, name) {                                                      \
    body;                                                                      \
  }
#else
#define REGISTER_TEST(name, body)                                              \
  TEST(Registers, name) {                                                      \
    GTEST_SKIP() << "registers are NOT checked: " << GSEC_REGISTERS_SKIP;      \
  }
#endif

REGISTER_TEST(Control, snapshot_control())
REGISTER_TEST(Hashes, hashes())
REGISTER_TEST(MacsAndKdfs, macs_and_kdfs())
REGISTER_TEST(Aes, aes())
REGISTER_TEST(OtherCiphers, other_ciphers())
REGISTER_TEST(Curves, curve_256(); curve_384(); curve_521();
    brainpool_256(); brainpool_384(); brainpool_512())
REGISTER_TEST(Curve25519, curve25519(); curve448())
REGISTER_TEST(Mlkem, mlkem_512(); mlkem_768(); mlkem_1024())
REGISTER_TEST(Mldsa, mldsa_44(); mldsa_65(); mldsa_87())
REGISTER_TEST(Slhdsa, slhdsa())
REGISTER_TEST(Rsa, rsa())

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
#if !defined(GSEC_REGISTERS_SKIP) && (defined(__x86_64__) || defined(__i386__))
  std::printf("registers: %s\n",
      gsectest::register_level() == 2 ? "xmm, ymm, zmm0-31 and k0-7"
          : gsectest::register_level() == 1
          ? "xmm and ymm; this host has no AVX-512, so zmm16-31 and k are NOT "
            "checked"
          : "xmm only; this host has no AVX");
#endif
  return RUN_ALL_TESTS();
}
