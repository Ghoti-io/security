/**
 * @file
 *
 * Every call that takes a private key, against the stack it clears.
 *
 * The stack-residue scans look for secrets they can name, so they miss one
 * that is shorter than what they search for or that nobody computed. This
 * asks the question under them: does the clear reach past everything the call
 * used? check-burn-depth builds the library with GSEC_BURN_PROBE, where a
 * clear wipes nothing and reports how far down it would have written, with
 * each compiler at each optimization level. Here each call runs on a painted
 * stack, and the last clear it made must reach at least kMargin past the
 * deepest byte it wrote. It must also make exactly the number of clears
 * stated here: where one public function calls another, or an internal one
 * clears for itself, the inner clear reaches further down than the whole call,
 * so without the count the outer one could be removed and leave its function's
 * own frame behind with nothing failing. In a build without the probe the test
 * skips.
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

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#if defined(__linux__) || defined(_WIN32)

#include "stack_scan.h"
#include "private_stack_off.h"
#include "symmetric_calls.h"
#include "../vec_reader.h"

namespace {

uintptr_t g_reach = 0;
/* The lowest of them, and how many there were. */
uintptr_t g_lowest = 0;
unsigned g_clears = 0;

}  // namespace

extern "C" void gsec_burn_record(uintptr_t reach) {
  g_reach = reach;
  if (g_clears == 0 || reach < g_lowest) {
    g_lowest = reach;
  }
  g_clears++;
}

namespace {

using gsectest::Bytes;

/* Past the deepest byte, for the compiler nobody has tried yet. */
constexpr size_t kMargin = 1024;
constexpr size_t kStack = 512 * 1024;

bool probing() {
  return std::getenv("GSEC_BURN_DEPTH") != nullptr;
}

void trampoline(void * arg) {
  (*static_cast<std::function<GSEC_Result()> *>(arg))();
}

/* Whether a call is expected to succeed or to refuse. A refusal returns by
 * another path, which has to clear as well. */
enum class Expect { ok, refused };

/* Run one call and hold its last clear to its depth. */
void measure(gsectest::ScanStack & stack, const std::string & name,
    const std::function<GSEC_Result()> & call, Expect expect = Expect::ok,
    unsigned clears = 1, size_t clears_at_least = 0) {
  SCOPED_TRACE(name);
  GSEC_Result got = GSEC_ERR_INTERNAL;
  std::function<GSEC_Result()> wrapped = [&]() {
    got = call();
    return got;
  };
  g_reach = 0;
  g_clears = 0;
  stack.run(trampoline, &wrapped);
  ASSERT_FALSE(::testing::Test::HasFatalFailure());
  if (expect == Expect::ok) {
    ASSERT_EQ(got, GSEC_OK);
  }
  else {
    ASSERT_NE(got, GSEC_OK);
  }
  ASSERT_NE(g_reach, 0u) << "the call cleared nothing";
  const uintptr_t base = stack.base();
  const size_t used = stack.top() - stack.deepest();
  const size_t cleared = base + stack.top() - g_reach;
  /* What the call needs of its caller's stack: its own frames, or a clear
   * where one goes further down. */
  const size_t need = std::max<size_t>(used, base + stack.top() - g_lowest);
  std::printf("depth %-28s need %6zu clears %u used %6zu cleared %6zu\n",
      name.c_str(), need, g_clears, used, cleared);
  EXPECT_EQ(g_clears, clears) << name << ": a clear was removed or added";
  EXPECT_GE(cleared, clears_at_least)
      << name << ": a call that compresses cleared as one that only buffers";
  EXPECT_GE(cleared, used + kMargin)
      << name << ": the call used " << used << " bytes and its clear reaches "
      << cleared;
}

#define CURVE(C)                                                              \
  void curve_##C(gsectest::ScanStack & stack) {                               \
    const std::string p = "p" #C " ";                                         \
    Bytes d(GSEC_P##C##_LEN);                                                 \
    Bytes pub(GSEC_ECDSA_P##C##_PUBLIC_LEN);                                  \
    Bytes sig(GSEC_ECDSA_P##C##_SIG_LEN);                                     \
    Bytes out(GSEC_ECDSA_P##C##_PUBLIC_LEN);                                  \
    Bytes digest(64, 0x5c);                                                   \
    measure(stack, p + "ecdsa keygen", [&]() {                                \
      return gsec_ecdsa_p##C##_keygen(d.data(), pub.data()); });              \
    measure(stack, p + "ecdsa public", [&]() {                                \
      return gsec_ecdsa_p##C##_public(d.data(), out.data()); });              \
    measure(stack, p + "ecdsa sign", [&]() {                                  \
      return gsec_ecdsa_p##C##_sign(d.data(), "sample", 6, sig.data()); });   \
    for (uint32_t hash : {GSEC_HMAC_SHA256, GSEC_HMAC_SHA384,                 \
             GSEC_HMAC_SHA512, GSEC_HMAC_SHA224, GSEC_HMAC_SHA3_224,         \
             GSEC_HMAC_SHA3_512}) {                                           \
      const size_t n = hash == GSEC_HMAC_SHA256 ? 32u                         \
          : hash == GSEC_HMAC_SHA384 ? 48u                                    \
          : hash == GSEC_HMAC_SHA224 || hash == GSEC_HMAC_SHA3_224 ? 28u      \
          : 64u;                                                              \
      measure(stack, p + "ecdsa sign_digest " + std::to_string(n), [&]() {    \
        return gsec_ecdsa_p##C##_sign_digest(d.data(), hash, digest.data(),   \
            n, sig.data()); });                                               \
    }                                                                         \
    measure(stack, p + "ecdh keygen", [&]() {                                 \
      return gsec_ecdh_p##C##_keygen(d.data(), pub.data()); });               \
    measure(stack, p + "ecdh public", [&]() {                                 \
      return gsec_ecdh_p##C##_public(d.data(), out.data()); });               \
    measure(stack, p + "ecdh", [&]() {                                        \
      return gsec_ecdh_p##C(d.data(), pub.data(), out.data()); });            \
    const Bytes zero(GSEC_P##C##_LEN, 0);                                     \
    const Bytes off(GSEC_ECDSA_P##C##_PUBLIC_LEN, 1);                         \
    measure(stack, p + "ecdsa public refused", [&]() {                        \
      return gsec_ecdsa_p##C##_public(zero.data(), out.data()); },            \
      Expect::refused);                                                       \
    measure(stack, p + "ecdsa sign_digest refused", [&]() {                   \
      return gsec_ecdsa_p##C##_sign_digest(zero.data(), GSEC_HMAC_SHA256,     \
          digest.data(), 32, sig.data()); }, Expect::refused);                \
    measure(stack, p + "ecdh refused scalar", [&]() {                         \
      return gsec_ecdh_p##C(zero.data(), pub.data(), out.data()); },          \
      Expect::refused);                                                       \
    measure(stack, p + "ecdh refused peer", [&]() {                           \
      return gsec_ecdh_p##C(d.data(), off.data(), out.data()); },             \
      Expect::refused);                                                       \
  }

CURVE(256)
CURVE(384)
CURVE(521)

#define BRAINPOOL(B)                                                           \
  void brainpool_##B(gsectest::ScanStack & stack) {                            \
    const std::string p = "bp" #B " ";                                         \
    Bytes d(GSEC_BRAINPOOLP##B##R1_LEN);                                       \
    Bytes pub(GSEC_ECDSA_BRAINPOOLP##B##R1_PUBLIC_LEN);                        \
    Bytes sig(GSEC_ECDSA_BRAINPOOLP##B##R1_SIG_LEN);                           \
    Bytes out(GSEC_ECDSA_BRAINPOOLP##B##R1_PUBLIC_LEN);                        \
    Bytes digest(64, 0x5c);                                                    \
    measure(stack, p + "ecdsa keygen", [&]() {                                 \
      return gsec_ecdsa_brainpoolp##B##r1_keygen(d.data(), pub.data()); });    \
    measure(stack, p + "ecdsa public", [&]() {                                 \
      return gsec_ecdsa_brainpoolp##B##r1_public(d.data(), out.data()); });    \
    measure(stack, p + "ecdsa sign", [&]() {                                   \
      return gsec_ecdsa_brainpoolp##B##r1_sign(d.data(), "sample", 6, sig.data()); }); \
    for (uint32_t hash : {GSEC_HMAC_SHA256, GSEC_HMAC_SHA384,                  \
             GSEC_HMAC_SHA512, GSEC_HMAC_SHA224, GSEC_HMAC_SHA3_224,           \
             GSEC_HMAC_SHA3_512}) {                                            \
      const size_t n = hash == GSEC_HMAC_SHA256 ? 32u                          \
          : hash == GSEC_HMAC_SHA384 ? 48u                                     \
          : hash == GSEC_HMAC_SHA224 || hash == GSEC_HMAC_SHA3_224 ? 28u       \
          : 64u;                                                               \
      measure(stack, p + "ecdsa sign_digest " + std::to_string(n), [&]() {     \
        return gsec_ecdsa_brainpoolp##B##r1_sign_digest(d.data(), hash, digest.data(), \
            n, sig.data()); });                                                \
    }                                                                          \
    measure(stack, p + "ecdh keygen", [&]() {                                  \
      return gsec_ecdh_brainpoolp##B##r1_keygen(d.data(), pub.data()); });     \
    measure(stack, p + "ecdh public", [&]() {                                  \
      return gsec_ecdh_brainpoolp##B##r1_public(d.data(), out.data()); });     \
    measure(stack, p + "ecdh", [&]() {                                         \
      return gsec_ecdh_brainpoolp##B##r1(d.data(), pub.data(), out.data()); }); \
    const Bytes zero(GSEC_BRAINPOOLP##B##R1_LEN, 0);                           \
    const Bytes off(GSEC_ECDSA_BRAINPOOLP##B##R1_PUBLIC_LEN, 1);               \
    measure(stack, p + "ecdsa public refused", [&]() {                         \
      return gsec_ecdsa_brainpoolp##B##r1_public(zero.data(), out.data()); },  \
      Expect::refused);                                                        \
    measure(stack, p + "ecdsa sign_digest refused", [&]() {                    \
      return gsec_ecdsa_brainpoolp##B##r1_sign_digest(zero.data(), GSEC_HMAC_SHA256, \
          digest.data(), 32, sig.data()); }, Expect::refused);                 \
    measure(stack, p + "ecdh refused scalar", [&]() {                          \
      return gsec_ecdh_brainpoolp##B##r1(zero.data(), pub.data(), out.data()); }, \
      Expect::refused);                                                        \
    measure(stack, p + "ecdh refused peer", [&]() {                            \
      return gsec_ecdh_brainpoolp##B##r1(d.data(), off.data(), out.data()); }, \
      Expect::refused);                                                        \
  }

BRAINPOOL(256)
BRAINPOOL(384)
BRAINPOOL(512)

void curve448(gsectest::ScanStack & stack) {
  Bytes d(GSEC_X448_LEN);
  Bytes pub(GSEC_X448_LEN);
  Bytes out(GSEC_X448_LEN);
  const Bytes low_order(GSEC_X448_LEN, 0);
  Bytes seed(GSEC_ED448_LEN);
  Bytes epub(GSEC_ED448_LEN);
  Bytes sig(GSEC_ED448_SIG_LEN);
  measure(stack, "x448 keygen", [&]() {
    return gsec_x448_keygen(d.data(), pub.data()); });
  measure(stack, "x448 public", [&]() {
    return gsec_x448_public(d.data(), out.data()); });
  measure(stack, "x448", [&]() {
    return gsec_x448(d.data(), pub.data(), out.data()); });
  measure(stack, "x448 refused", [&]() {
    return gsec_x448(d.data(), low_order.data(), out.data()); },
    Expect::refused);
  measure(stack, "ed448 keygen", [&]() {
    return gsec_ed448_keygen(seed.data(), epub.data()); });
  measure(stack, "ed448 public", [&]() {
    return gsec_ed448_public(seed.data(), epub.data()); });
  measure(stack, "ed448 sign", [&]() {
    return gsec_ed448_sign(seed.data(), "sample", 6, sig.data()); });
  measure(stack, "ed448 ctx_sign", [&]() {
    return gsec_ed448_ctx_sign(seed.data(), "sample", 6, "ctx", 3,
        sig.data()); });
  measure(stack, "ed448 ph_sign", [&]() {
    return gsec_ed448_ph_sign(seed.data(), "sample", 6, nullptr, 0,
        sig.data()); });
}

void x25519(gsectest::ScanStack & stack) {
  Bytes d(GSEC_X25519_LEN);
  Bytes pub(GSEC_X25519_LEN);
  Bytes out(GSEC_X25519_LEN);
  const Bytes low_order(GSEC_X25519_LEN, 0);
  measure(stack, "x25519 keygen", [&]() {
    return gsec_x25519_keygen(d.data(), pub.data()); }, Expect::ok, 2);
  measure(stack, "x25519 public", [&]() {
    return gsec_x25519_public(d.data(), out.data()); });
  measure(stack, "x25519", [&]() {
    return gsec_x25519(d.data(), pub.data(), out.data()); });
  measure(stack, "x25519 refused", [&]() {
    return gsec_x25519(d.data(), low_order.data(), out.data()); },
    Expect::refused);
}

void ed25519(gsectest::ScanStack & stack) {
  Bytes seed(GSEC_ED25519_LEN);
  Bytes pub(GSEC_ED25519_LEN);
  Bytes sig(GSEC_ED25519_SIG_LEN);
  measure(stack, "ed25519 keygen", [&]() {
    return gsec_ed25519_keygen(seed.data(), pub.data()); });
  measure(stack, "ed25519 public", [&]() {
    return gsec_ed25519_public(seed.data(), pub.data()); });
  measure(stack, "ed25519 sign", [&]() {
    return gsec_ed25519_sign(seed.data(), "sample", 6, sig.data()); });
  measure(stack, "ed25519 ctx_sign", [&]() {
    return gsec_ed25519_ctx_sign(seed.data(), "sample", 6, "ctx", 3,
        sig.data()); });
  measure(stack, "ed25519 ph_sign", [&]() {
    return gsec_ed25519_ph_sign(seed.data(), "sample", 6, nullptr, 0,
        sig.data()); });
}

#define MLKEM(S)                                                              \
  void mlkem_##S(gsectest::ScanStack & stack) {                               \
    const std::string p = "mlkem" #S " ";                                     \
    Bytes ek(GSEC_MLKEM##S##_EK_LEN);                                         \
    Bytes dk(GSEC_MLKEM##S##_DK_LEN);                                         \
    Bytes ct(GSEC_MLKEM##S##_CT_LEN);                                         \
    Bytes ss(GSEC_MLKEM##S##_SS_LEN);                                         \
    measure(stack, p + "keygen", [&]() {                                      \
      return gsec_mlkem##S##_keygen(ek.data(), dk.data()); });                \
    Bytes seed(GSEC_MLKEM##S##_SEED_LEN, 0x6b);                               \
    measure(stack, p + "keygen from seed", [&]() {                            \
      return gsec_mlkem##S##_keygen_from_seed(seed.data(), seed.size(),       \
          ek.data(), dk.data()); });                                          \
    measure(stack, p + "encaps", [&]() {                                      \
      return gsec_mlkem##S##_encaps(ek.data(), ek.size(), ct.data(),          \
          ss.data()); });                                                     \
    measure(stack, p + "decaps", [&]() {                                      \
      return gsec_mlkem##S##_decaps(dk.data(), dk.size(), ct.data(),          \
          ct.size(), ss.data()); });                                          \
    Bytes bad_dk = dk;                                                        \
    bad_dk[bad_dk.size() - 40] ^= 1;                                          \
    measure(stack, p + "decaps refused", [&]() {                              \
      return gsec_mlkem##S##_decaps(bad_dk.data(), bad_dk.size(), ct.data(),  \
          ct.size(), ss.data()); }, Expect::refused);                         \
  }

MLKEM(512)
MLKEM(768)
MLKEM(1024)

/* ML-DSA's calls clear twice: the internal function, then the public one. */
#define MLDSA(S)                                                              \
  void mldsa_##S(gsectest::ScanStack & stack) {                               \
    const std::string p = "mldsa" #S " ";                                     \
    Bytes seed(32);                                                           \
    Bytes pk(GSEC_MLDSA##S##_PK_LEN);                                         \
    Bytes sk(GSEC_MLDSA##S##_SK_LEN);                                         \
    Bytes sig(GSEC_MLDSA##S##_SIG_LEN);                                       \
    measure(stack, p + "keygen", [&]() {                                      \
      return gsec_mldsa##S##_keygen(seed.data(), pk.data(), sk.data()); },    \
        Expect::ok, 2);                                                       \
    measure(stack, p + "keygen_from_seed", [&]() {                            \
      return gsec_mldsa##S##_keygen_from_seed(seed.data(), pk.data(),         \
          sk.data()); }, Expect::ok, 2);                                      \
    measure(stack, p + "public", [&]() {                                      \
      return gsec_mldsa##S##_public(sk.data(), sk.size(), pk.data()); },      \
        Expect::ok, 2);                                                       \
    measure(stack, p + "sign", [&]() {                                        \
      return gsec_mldsa##S##_sign(sk.data(), sk.size(), "sample", 6, nullptr, \
          0, sig.data()); }, Expect::ok, 2);                                  \
    measure(stack, p + "sign_deterministic", [&]() {                          \
      return gsec_mldsa##S##_sign_deterministic(sk.data(), sk.size(),         \
          "sample", 6, nullptr, 0, sig.data()); }, Expect::ok, 2);            \
    Bytes bad_s1 = sk;                                                        \
    bad_s1[128] = 0xff; /* a coefficient of s1 out of range */                \
    measure(stack, p + "sign refused", [&]() {                                \
      return gsec_mldsa##S##_sign(bad_s1.data(), bad_s1.size(), "sample", 6,  \
          nullptr, 0, sig.data()); }, Expect::refused, 2);                    \
    Bytes bad_sk = sk;                                                        \
    bad_sk[70] ^= 1;                                                          \
    measure(stack, p + "public refused", [&]() {                              \
      return gsec_mldsa##S##_public(bad_sk.data(), bad_sk.size(),             \
          pk.data()); }, Expect::refused, 2);                                 \
  }

MLDSA(44)
MLDSA(65)
MLDSA(87)

void slhdsa(gsectest::ScanStack & stack) {
  for (uint32_t set = 1; set <= GSEC_SLHDSA_SET_COUNT; set++) {
    const std::string p = "slhdsa" + std::to_string(set) + " ";
    Bytes seed(gsec_slhdsa_seed_len(set), 7);
    Bytes pk(gsec_slhdsa_public_key_len(set));
    Bytes sk(gsec_slhdsa_private_key_len(set));
    Bytes sig(gsec_slhdsa_signature_len(set));
    measure(stack, p + "keygen", [&]() {
      return gsec_slhdsa_keygen(set, pk.data(), pk.size(), sk.data(),
          sk.size()); });
    measure(stack, p + "keygen_from_seed", [&]() {
      return gsec_slhdsa_keygen_from_seed(set, seed.data(), seed.size(),
          pk.data(), pk.size(), sk.data(), sk.size()); });
    measure(stack, p + "public", [&]() {
      return gsec_slhdsa_public(set, sk.data(), sk.size(), pk.data(),
          pk.size()); });
    measure(stack, p + "sign", [&]() {
      return gsec_slhdsa_sign(set, sk.data(), sk.size(), "sample", 6, nullptr,
          0, sig.data(), sig.size()); });
    measure(stack, p + "sign_prehash", [&]() {
      return gsec_slhdsa_sign_prehash(set, GSEC_SLHDSA_PREHASH_SHA512,
          sk.data(), sk.size(), "sample", 6, nullptr, 0, sig.data(),
          sig.size()); });
    /* The fast sets, whose ids are even: these forms share every set's code,
     * and signing with a small set takes seconds in an unoptimized build. */
    if (set % 2 == 0) {
      measure(stack, p + "sign_deterministic", [&]() {
        return gsec_slhdsa_sign_deterministic(set, sk.data(), sk.size(),
            "sample", 6, nullptr, 0, sig.data(), sig.size()); });
      measure(stack, p + "sign_prehash_deterministic", [&]() {
        return gsec_slhdsa_sign_prehash_deterministic(set,
            GSEC_SLHDSA_PREHASH_SHA512, sk.data(), sk.size(), "sample", 6,
            nullptr, 0, sig.data(), sig.size()); });
    }
    Bytes bad_sk = sk;
    bad_sk.back() ^= 1;
    measure(stack, p + "public refused", [&]() {
      return gsec_slhdsa_public(set, bad_sk.data(), bad_sk.size(), pk.data(),
          pk.size()); }, Expect::refused);
  }
}

void rsa(gsectest::ScanStack & stack, const std::string & key_name) {
  std::vector<gsectest::VecCase> cases;
  std::string error;
  ASSERT_TRUE(gsectest::read_vec("rsa_crt.vec", "rsa_crt",
      {"hash", "n", "e", "d", "dphi", "p", "q", "dp", "dq", "qinv", "msg",
          "salt", "pkcs1", "pss", "hidden_dp", "hidden_dp_d", "hidden_dq",
          "hidden_dq_d"},
      {}, &cases, &error)) << error;
  const gsectest::VecCase * found = nullptr;
  for (const gsectest::VecCase & c : cases) {
    if (c.name == key_name) {
      found = &c;
    }
  }
  ASSERT_NE(found, nullptr) << key_name;
  const Bytes n = gsectest::vec_bytes(*found, "n");
  const Bytes e = gsectest::vec_bytes(*found, "e");
  const Bytes d = gsectest::vec_bytes(*found, "d");
  const Bytes pp = gsectest::vec_bytes(*found, "p");
  const Bytes q = gsectest::vec_bytes(*found, "q");
  const Bytes dp = gsectest::vec_bytes(*found, "dp");
  const Bytes dq = gsectest::vec_bytes(*found, "dq");
  const Bytes qinv = gsectest::vec_bytes(*found, "qinv");
  const GSEC_RsaPrivateParts parts = {n.data(), n.size(), e.data(), e.size(),
      d.data(), d.size(), pp.data(), pp.size(), q.data(), q.size(), dp.data(),
      dp.size(), dq.data(), dq.size(), qinv.data(), qinv.size()};
  const std::string p = key_name + " ";
  const uint32_t h = GSEC_RSA_SHA256;
  Bytes out(n.size());
  Bytes plain(32, 0x41);
  Bytes pkcs1(n.size());
  Bytes oaep(n.size());
  const unsigned char salt[32] = {1, 2, 3};
  size_t len = 0;
  ASSERT_EQ(gsec_rsa_pkcs1_v15_encrypt(n.data(), n.size(), e.data(), e.size(),
      plain.data(), plain.size(), pkcs1.data(), pkcs1.size()), GSEC_OK);
  ASSERT_EQ(gsec_rsa_oaep_encrypt(h, n.data(), n.size(), e.data(), e.size(),
      nullptr, 0, plain.data(), plain.size(), oaep.data(), oaep.size()),
      GSEC_OK);

  GSEC_RsaPrivateKey * key = nullptr;
  measure(stack, p + "key_new", [&]() {
    return gsec_rsa_private_key_new(&parts, &key); });
  ASSERT_NE(key, nullptr);
  measure(stack, p + "key pkcs1 sign", [&]() {
    return gsec_rsa_private_key_pkcs1_v15_sign(key, h, "sample", 6,
        out.data(), out.size()); });
  measure(stack, p + "key pss sign", [&]() {
    return gsec_rsa_private_key_pss_sign(key, h, h, "sample", 6, out.data(),
        out.size(), salt, sizeof salt); });
  measure(stack, p + "key pss sign_random", [&]() {
    return gsec_rsa_private_key_pss_sign_random(key, h, h, "sample", 6,
        out.data(), out.size()); });
  const Bytes digest(32, 0x5a);
  measure(stack, p + "key pkcs1 sign_digest", [&]() {
    return gsec_rsa_private_key_pkcs1_v15_sign_digest(key, h, digest.data(),
        digest.size(), out.data(), out.size()); });
  measure(stack, p + "key pss sign_digest", [&]() {
    return gsec_rsa_private_key_pss_sign_digest(key, h, h, digest.data(),
        digest.size(), out.data(), out.size(), salt, sizeof salt); });
  measure(stack, p + "key pss sign_digest_random", [&]() {
    return gsec_rsa_private_key_pss_sign_digest_random(key, h, h,
        digest.data(), digest.size(), out.data(), out.size()); });
  measure(stack, p + "pkcs1 sign_digest", [&]() {
    return gsec_rsa_private_pkcs1_v15_sign_digest(h, n.data(), n.size(),
        e.data(), e.size(), d.data(), d.size(), digest.data(), digest.size(),
        out.data(), out.size()); });
  measure(stack, p + "pss sign_digest", [&]() {
    return gsec_rsa_private_pss_sign_digest(h, h, n.data(), n.size(),
        e.data(), e.size(), d.data(), d.size(), digest.data(), digest.size(),
        out.data(), out.size(), salt, sizeof salt); });
  measure(stack, p + "pss sign_digest_random", [&]() {
    return gsec_rsa_private_pss_sign_digest_random(h, h, n.data(), n.size(),
        e.data(), e.size(), d.data(), d.size(), digest.data(), digest.size(),
        out.data(), out.size()); });
  measure(stack, p + "key decrypt", [&]() {
    return gsec_rsa_private_key_pkcs1_v15_decrypt(key, pkcs1.data(),
        pkcs1.size(), out.data(), out.size(), &len); });
  measure(stack, p + "key decrypt_fixed", [&]() {
    return gsec_rsa_private_key_pkcs1_v15_decrypt_fixed(key, pkcs1.data(),
        pkcs1.size(), out.data(), 32); });
  measure(stack, p + "key decrypt_implicit", [&]() {
    return gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(key, pkcs1.data(),
        pkcs1.size(), out.data(), 32); });
  measure(stack, p + "key oaep", [&]() {
    return gsec_rsa_private_key_oaep_decrypt(key, h, h, nullptr, 0,
        oaep.data(), oaep.size(), out.data(), out.size(), &len); });
  measure(stack, p + "pkcs1 sign", [&]() {
    return gsec_rsa_private_pkcs1_v15_sign(h, n.data(), n.size(), e.data(),
        e.size(), d.data(), d.size(), "sample", 6, out.data(), out.size()); });
  measure(stack, p + "pss sign", [&]() {
    return gsec_rsa_private_pss_sign(h, h, n.data(), n.size(), e.data(),
        e.size(), d.data(), d.size(), "sample", 6, out.data(), out.size(),
        salt, sizeof salt); });
  measure(stack, p + "pss sign_random", [&]() {
    return gsec_rsa_private_pss_sign_random(h, h, n.data(), n.size(),
        e.data(), e.size(), d.data(), d.size(), "sample", 6, out.data(),
        out.size()); });
  measure(stack, p + "decrypt", [&]() {
    return gsec_rsa_pkcs1_v15_decrypt(n.data(), n.size(), e.data(), e.size(),
        d.data(), d.size(), pkcs1.data(), pkcs1.size(), out.data(), out.size(),
        &len); });
  measure(stack, p + "decrypt_fixed", [&]() {
    return gsec_rsa_pkcs1_v15_decrypt_fixed(n.data(), n.size(), e.data(),
        e.size(), d.data(), d.size(), pkcs1.data(), pkcs1.size(), out.data(),
        32); });
  measure(stack, p + "decrypt_implicit", [&]() {
    return gsec_rsa_pkcs1_v15_decrypt_implicit(n.data(), n.size(), e.data(),
        e.size(), d.data(), d.size(), pkcs1.data(), pkcs1.size(), out.data(),
        32); });
  measure(stack, p + "oaep", [&]() {
    return gsec_rsa_oaep_mgf_decrypt(h, h, n.data(), n.size(), e.data(),
        e.size(), d.data(), d.size(), nullptr, 0, oaep.data(), oaep.size(),
        out.data(), out.size(), &len); });
  measure(stack, p + "oaep one hash", [&]() {
    return gsec_rsa_oaep_decrypt(h, n.data(), n.size(), e.data(), e.size(),
        d.data(), d.size(), nullptr, 0, oaep.data(), oaep.size(), out.data(),
        out.size(), &len); });
  measure(stack, p + "oaep refused", [&]() {
    return gsec_rsa_oaep_decrypt(h, n.data(), n.size(), e.data(), e.size(),
        d.data(), d.size(), nullptr, 0, pkcs1.data(), pkcs1.size(),
        out.data(), out.size(), &len); }, Expect::refused);
  measure(stack, p + "key oaep refused", [&]() {
    return gsec_rsa_private_key_oaep_decrypt(key, h, h, nullptr, 0,
        pkcs1.data(), pkcs1.size(), out.data(), out.size(), &len); },
    Expect::refused);
  Bytes exported(GSEC_RSA_PRIVATE_KEY_EXPORT_MAX);
  GSEC_RsaPrivateParts got;
  measure(stack, p + "key export", [&]() {
    return gsec_rsa_private_key_export(key, exported.data(), exported.size(),
        &got); });
  measure(stack, p + "key export refused", [&]() {
    return gsec_rsa_private_key_export(key, exported.data(), 16, &got); },
    Expect::refused);
  gsec_rsa_private_key_free(key);
}

/* The same code at every length, and the shortest is the quickest to make. */
void rsa_keygen(gsectest::ScanStack & stack) {
  GSEC_RsaPrivateKey * key = nullptr;
  measure(stack, "rsa keygen", [&]() {
    return gsec_rsa_keygen(2048, nullptr, 0, &key); });
  gsec_rsa_private_key_free(key);
  measure(stack, "rsa keygen refused", [&]() {
    return gsec_rsa_keygen(1024, nullptr, 0, &key); }, Expect::refused);
}

/* Every call of the symmetric table clears once. */
void symmetric(gsectest::ScanStack & stack) {
  static gsectest::SymmetricState state;
  const auto calls = gsectest::symmetric_calls(state);
  ASSERT_GT(calls.size(), 150u);
  for (const gsectest::SymmetricCall & call : calls) {
    call.setup(0);
    measure(stack, call.name, call.call,
        call.expect == gsectest::Expect::ok ? Expect::ok : Expect::refused,
        call.clears, call.clears_at_least);
    if (::testing::Test::HasFatalFailure()) {
      break;
    }
  }
  aes_impl_force(AES_IMPL_AUTO);
}

}  // namespace

#define DEPTH_TEST(name, body)                                                \
  TEST(BurnDepth, name) {                                                     \
    if (!probing()) {                                                         \
      GTEST_SKIP() << "check-burn-depth runs this against a probe build";     \
    }                                                                         \
    const gsectest::PrivateStackOff off;                                      \
    gsectest::ScanStack stack(kStack);                                        \
    body;                                                                     \
  }

DEPTH_TEST(Curves, curve_256(stack); curve_384(stack); curve_521(stack);
    brainpool_256(stack); brainpool_384(stack); brainpool_512(stack))
DEPTH_TEST(X25519, x25519(stack); curve448(stack))
DEPTH_TEST(Ed25519, ed25519(stack))
DEPTH_TEST(Mlkem, mlkem_512(stack); mlkem_768(stack); mlkem_1024(stack))
DEPTH_TEST(Mldsa, mldsa_44(stack); mldsa_65(stack); mldsa_87(stack))
DEPTH_TEST(Slhdsa, slhdsa(stack))
DEPTH_TEST(Rsa, rsa(stack, "balanced-2048"); rsa(stack, "p-shorter");
    rsa_keygen(stack))
DEPTH_TEST(Symmetric, symmetric(stack))

#else

TEST(BurnDepth, Curves) {
  GTEST_SKIP() << "needs a stack the test can read: Linux or Windows";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
