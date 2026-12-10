/**
 * @file
 *
 * The choice between AES implementations, and what each one leaves behind.
 *
 * The dispatcher is tested against the processor read a second way, here,
 * so a dispatcher that quietly settles for the portable code on a host with
 * the instructions fails. The decision is tested on facts no host has, so the
 * operating-system half of it is tested everywhere. Every implementation is
 * compared with the portable one on the same inputs, its schedule with
 * FIPS 197's, and its stack with the round keys it must not leave there.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "aes_impl_param.h"
#include "test_helpers.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <utility>
#include <vector>

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#endif
#if defined(__aarch64__) && defined(__AARCH64EL__) && defined(__linux__)
#include <sys/auxv.h>
#endif
#if !defined(_WIN32)
#include <pthread.h>
#endif

extern "C" {
#include "../../src/aes/aes_batch.h"
#include "../../src/aes/ghash.h"
}

#if defined(__SANITIZE_ADDRESS__)
#define GSEC_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define GSEC_TEST_ASAN 1
#endif
#endif

namespace {

using Bytes = std::vector<unsigned char>;

struct Random {
  std::mt19937 gen{20261210};

  Bytes operator()(size_t n) {
    Bytes out(n);
    for (unsigned char & b : out) {
      b = static_cast<unsigned char>(gen());
    }
    return out;
  }
};

unsigned char gf_mul(unsigned char a, unsigned char b) {
  unsigned char r = 0;
  while (b != 0) {
    if ((b & 1u) != 0) {
      r = static_cast<unsigned char>(r ^ a);
    }
    a = static_cast<unsigned char>((a << 1) ^ ((a & 0x80u) != 0 ? 0x1b : 0));
    b = static_cast<unsigned char>(b >> 1);
  }
  return r;
}

/* FIPS 197 KeyExpansion, one byte at a time, from the definition of the
 * S-box: the inverse in GF(2^8), then the affine map. */
struct Schedule {
  unsigned rounds = 0;
  unsigned char rk[15][16] = {};
  unsigned char inv[15][16] = {};

  explicit Schedule(const Bytes & key) {
    unsigned char sbox[256];
    for (unsigned x = 0; x < 256; x++) {
      unsigned char i = 0;
      for (unsigned y = 1; y < 256 && x != 0; y++) {
        if (gf_mul(static_cast<unsigned char>(x),
                static_cast<unsigned char>(y)) == 1) {
          i = static_cast<unsigned char>(y);
        }
      }
      unsigned char r = 0x63;
      for (unsigned k = 0; k < 5; k++) {
        r = static_cast<unsigned char>(r ^ ((i << k) | (i >> (8 - k))));
      }
      sbox[x] = r;
    }
    size_t nk = key.size() / 4;
    rounds = static_cast<unsigned>(nk + 6);
    unsigned char w[60][4];
    unsigned char rcon = 1;
    for (size_t i = 0; i < 4u * (rounds + 1); i++) {
      if (i < nk) {
        std::memcpy(w[i], &key[4 * i], 4);
        continue;
      }
      unsigned char t[4];
      std::memcpy(t, w[i - 1], 4);
      if (i % nk == 0) {
        unsigned char u[4] = {t[1], t[2], t[3], t[0]};
        for (int b = 0; b < 4; b++) {
          t[b] = sbox[u[b]];
        }
        t[0] = static_cast<unsigned char>(t[0] ^ rcon);
        rcon = gf_mul(rcon, 2);
      } else if (nk > 6 && i % nk == 4) {
        for (int b = 0; b < 4; b++) {
          t[b] = sbox[t[b]];
        }
      }
      for (int b = 0; b < 4; b++) {
        w[i][b] = static_cast<unsigned char>(w[i - nk][b] ^ t[b]);
      }
    }
    for (unsigned r = 0; r <= rounds; r++) {
      std::memcpy(rk[r], w[4 * r], 16);
    }
    /* InvMixColumns, FIPS 197 section 5.3.3, for the middle keys. */
    static const unsigned char M[4] = {14, 11, 13, 9};
    for (unsigned r = 1; r < rounds; r++) {
      for (int c = 0; c < 4; c++) {
        for (int row = 0; row < 4; row++) {
          unsigned char v = 0;
          for (int k = 0; k < 4; k++) {
            v = static_cast<unsigned char>(v ^ gf_mul(rk[r][4 * c + k],
                M[(k - row + 4) % 4]));
          }
          inv[r][4 * c + row] = v;
        }
      }
    }
  }
};

bool all_zero(const void * p, size_t n) {
  const unsigned char * b = static_cast<const unsigned char *>(p);
  return std::all_of(b, b + n, [](unsigned char c) { return c == 0; });
}

const unsigned char * ptr(const Bytes & v) {
  return v.empty() ? nullptr : v.data();
}

/* What the test reads from the processor itself, to hold the dispatcher to:
 * the instruction path this host should be given, or portable. */
unsigned expected_on_this_host(std::string * said) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
  unsigned a = 0;
  unsigned b = 0;
  unsigned c = 0;
  unsigned d = 0;
  if (__get_cpuid(1, &a, &b, &c, &d) == 0) {
    *said = "CPUID leaf 1 is not there";
    return AES_IMPL_PORTABLE;
  }
  bool aes = ((c >> 25) & 1u) != 0;
  bool pclmul = ((c >> 1) & 1u) != 0;
  bool ssse3 = ((c >> 9) & 1u) != 0;
  *said = std::string("CPUID says AESNI ") + (aes ? "yes" : "no") +
      ", PCLMULQDQ " + (pclmul ? "yes" : "no") + ", SSSE3 " +
      (ssse3 ? "yes" : "no");
  /* Whether the compiler was allowed VEX encodings is read from this
   * file's own flags (EXTRA_CXXFLAGS, which a VEX build sets to match
   * EXTRA_CFLAGS), not from the library, so a library that misreports it is
   * caught. */
#if defined(__AVX__)
  bool vex = true;
#else
  bool vex = false;
#endif
  bool osxsave = ((c >> 27) & 1u) != 0;
  uint64_t xcr0 = 0;
  if (osxsave) {
    uint32_t lo = 0;
    uint32_t hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0u));
    xcr0 = (static_cast<uint64_t>(hi) << 32) | lo;
  }
  bool avx_state = osxsave && (xcr0 & 6u) == 6u;
  *said += std::string(", OSXSAVE ") + (osxsave ? "yes" : "no") +
      ", XCR0 SSE and AVX state " + (avx_state ? "enabled" : "NOT enabled") +
      (vex ? ", built for VEX" : ", built for legacy SSE");
#if defined(AES_HAVE_X86)
  EXPECT_EQ(aes_x86_vex() != 0, vex) << "the library and this test were "
      "built for different encodings: give EXTRA_CXXFLAGS the -m flags "
      "EXTRA_CFLAGS has";
#endif
  if (vex && !avx_state) {
    return AES_IMPL_PORTABLE;
  }
  return aes && pclmul && ssse3 ? AES_IMPL_X86 : AES_IMPL_PORTABLE;
#elif defined(__aarch64__) && defined(__AARCH64EL__) && defined(__linux__)
  unsigned long caps = getauxval(AT_HWCAP);
  bool aes = (caps & (1ul << 3)) != 0;
  bool pmull = (caps & (1ul << 4)) != 0;
  *said = std::string("the kernel says HWCAP_AES ") + (aes ? "yes" : "no") +
      ", HWCAP_PMULL " + (pmull ? "yes" : "no");
  return aes && pmull ? AES_IMPL_ARM : AES_IMPL_PORTABLE;
#else
  *said = "this target has no instruction path";
  return AES_IMPL_PORTABLE;
#endif
}

}  /* namespace */

TEST(AesDispatch, EveryImplementationHasADistinctName) {
  std::vector<std::string> names;
  for (unsigned impl = 0; impl < AES_IMPL_COUNT; impl++) {
    std::string name = aes_impl_name(impl);
    EXPECT_NE(name, "unknown") << impl;
    EXPECT_EQ(std::count(names.begin(), names.end(), name), 0) << name;
    names.push_back(name);
  }
  EXPECT_STREQ(aes_impl_name(AES_IMPL_COUNT), "unknown");
  const char * why = nullptr;
  EXPECT_FALSE(aes_impl_usable(AES_IMPL_COUNT, &why));
  EXPECT_NE(why, nullptr);
  EXPECT_TRUE(aes_impl_usable(AES_IMPL_PORTABLE, &why));
  EXPECT_EQ(why, nullptr);
}

/* A build that lost its instruction path would otherwise compare the
 * portable code with itself and pass. */
TEST(AesDispatch, ThisTargetBuildsItsInstructionPath) {
#if defined(GSEC_AES_PORTABLE_ONLY)
  GTEST_SKIP() << "built with GSEC_AES_PORTABLE_ONLY";
#else
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
  EXPECT_TRUE(aes_impl_built(AES_IMPL_X86));
#else
  EXPECT_FALSE(aes_impl_built(AES_IMPL_X86));
#endif
#if defined(__aarch64__) && defined(__AARCH64EL__) && defined(__linux__)
  EXPECT_TRUE(aes_impl_built(AES_IMPL_ARM));
#else
  EXPECT_FALSE(aes_impl_built(AES_IMPL_ARM));
#endif
#endif
}

/* A dispatcher that always picks the portable code passes every comparison,
 * because the portable code is the oracle. This is the test that notices. */
TEST(AesDispatch, AHostWithTheInstructionsIsGivenThem) {
  std::string said;
  unsigned want = expected_on_this_host(&said);
#if defined(GSEC_AES_PORTABLE_ONLY)
  want = AES_IMPL_PORTABLE;
#endif
  std::printf("[ HOST     ] %s: init chooses %s\n", said.c_str(),
      aes_impl_name(aes_impl_current()));
  for (unsigned impl = 0; impl < AES_IMPL_COUNT; impl++) {
    const char * why = nullptr;
    bool usable = aes_impl_usable(impl, &why) != 0;
    std::printf("[ HOST     ] %s: %s\n", aes_impl_name(impl),
        usable ? "runs here" : why);
    if (impl != AES_IMPL_PORTABLE) {
      EXPECT_EQ(usable, impl == want) << aes_impl_name(impl) << "; " << said;
    }
  }
  EXPECT_EQ(aes_impl_current(), want) << said;

  GSEC_Aes aes;
  GSEC_Aes_Gcm gcm;
  const unsigned char key[16] = {1, 2, 3};
  ASSERT_EQ(gsec_aes_encrypt_init(&aes, key, sizeof key), GSEC_OK);
  EXPECT_EQ(aes.impl, want);
  ASSERT_EQ(gsec_aes_gcm_init(&gcm, key, sizeof key), GSEC_OK);
  EXPECT_EQ(gcm.aes.impl, want);
  gsec_aes_encrypt_wipe(&aes);
  gsec_aes_gcm_wipe(&gcm);
}

TEST(AesDispatch, ForcingWhatCannotRunChangesNothing) {
  unsigned before = aes_impl_current();
  for (unsigned impl = 0; impl <= AES_IMPL_COUNT; impl++) {
    if (!aes_impl_usable(impl, nullptr)) {
      EXPECT_EQ(aes_impl_force(impl), 0) << impl;
      EXPECT_EQ(aes_impl_current(), before) << impl;
    }
  }
  EXPECT_EQ(aes_impl_force(AES_IMPL_PORTABLE), 1);
  EXPECT_EQ(aes_impl_current(), AES_IMPL_PORTABLE);
  EXPECT_EQ(aes_impl_force(AES_IMPL_AUTO), 1);
  EXPECT_EQ(aes_impl_current(), before);
}

/* A context names the code that wrote its schedule. One that names
 * instructions the processor does not offer is refused, not run: running it
 * would end the process with an illegal instruction. The facts are changed
 * under a live context, which on this host still has the instructions, so a
 * check that is missing shows as a call that succeeds rather than as a
 * crash. */
TEST(AesDispatch, AContextForInstructionsTheHostLacksIsRefused) {
  const unsigned impl = aes_impl_current();
  if (impl == AES_IMPL_PORTABLE) {
    GTEST_SKIP() << "this host runs the portable code, so no context here "
        "names an instruction path";
  }
  const unsigned char key[16] = {1, 2, 3};
  const unsigned char iv[12] = {4, 5, 6};
  unsigned char block[16] = {7};
  unsigned char tag[16];
  GSEC_Aes aes;
  GSEC_Aes_Gcm gcm;
  GSEC_Aes_Ctr ctr;
  ASSERT_EQ(gsec_aes_encrypt_init(&aes, key, sizeof key), GSEC_OK);
  ASSERT_EQ(gsec_aes_gcm_init(&gcm, key, sizeof key), GSEC_OK);
  ASSERT_EQ(gsec_aes_ctr_init(&ctr, key, sizeof key, iv, GSEC_AES_CTR_BE),
      GSEC_OK);
  ASSERT_EQ(aes.impl, impl);

  AesCpuFacts none{};
  aes_impl_redetect(&none);
  EXPECT_FALSE(aes_impl_usable(impl, nullptr));
  EXPECT_EQ(aes_impl_current(), AES_IMPL_PORTABLE);
  EXPECT_EQ(gsec_aes_encrypt_block(&aes, block, block), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_decrypt_block(&aes, block, block), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_seal(&gcm, iv, sizeof iv, nullptr, 0, block,
      sizeof block, block, tag, sizeof tag), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_open(&gcm, iv, sizeof iv, nullptr, 0, block,
      sizeof block, block, tag, sizeof tag), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_ctr_update(&ctr, block, block, sizeof block),
      GSEC_ERR_INVALID);
  /* What init chooses now runs. */
  GSEC_Aes now;
  ASSERT_EQ(gsec_aes_encrypt_init(&now, key, sizeof key), GSEC_OK);
  EXPECT_EQ(now.impl, AES_IMPL_PORTABLE);
  EXPECT_EQ(gsec_aes_encrypt_block(&now, block, block), GSEC_OK);

  aes_impl_redetect(nullptr);
  EXPECT_EQ(aes_impl_current(), impl);
  EXPECT_EQ(gsec_aes_encrypt_block(&aes, block, block), GSEC_OK);
  /* CTR wipes a context it finds it cannot run, so that one stays refused. */
  EXPECT_EQ(gsec_aes_ctr_update(&ctr, block, block, sizeof block),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_seal(&gcm, iv, sizeof iv, nullptr, 0, block,
      sizeof block, block, tag, sizeof tag), GSEC_OK);
  gsec_aes_encrypt_wipe(&aes);
  gsec_aes_encrypt_wipe(&now);
  gsec_aes_gcm_wipe(&gcm);
  gsec_aes_ctr_wipe(&ctr);
}

/* A context naming an implementation this build does not contain, or no
 * implementation at all, is refused. */
TEST(AesDispatch, AContextNamingNoImplementationHereIsRefused) {
  const unsigned char key[16] = {1, 2, 3};
  unsigned char block[16] = {7};
  for (unsigned impl = 0; impl <= AES_IMPL_COUNT; impl++) {
    if (aes_impl_usable(impl, nullptr)) {
      continue;
    }
    GSEC_Aes aes;
    ASSERT_EQ(gsec_aes_encrypt_init(&aes, key, sizeof key), GSEC_OK);
    aes.impl = impl;
    EXPECT_EQ(gsec_aes_encrypt_block(&aes, block, block), GSEC_ERR_INVALID)
        << aes_impl_name(impl);
    gsec_aes_encrypt_wipe(&aes);
  }
}

/* The decision on facts no host has: the operating system's half of it is
 * otherwise tested only on a host where the operating system says no. */
TEST(AesDispatch, TheDecisionNeedsTheOperatingSystemWhereTheEncodingDoes) {
  AesCpuFacts f{};
  f.arch = AES_IMPL_X86;
  f.x86_aes = 1;
  f.x86_pclmul = 1;
  f.x86_ssse3 = 1;
  /* Legacy SSE encodings need only CR4.OSFXSR, which x86-64 has. */
  EXPECT_EQ(aes_impl_decide(&f), AES_IMPL_X86);
  f.x86_vex = 1;
  EXPECT_EQ(aes_impl_decide(&f), AES_IMPL_PORTABLE) << "VEX without OSXSAVE";
  f.x86_osxsave = 1;
  f.x86_xcr0 = 0x3;
  EXPECT_EQ(aes_impl_decide(&f), AES_IMPL_PORTABLE) << "XCR0 without AVX";
  f.x86_xcr0 = 0x5;
  EXPECT_EQ(aes_impl_decide(&f), AES_IMPL_PORTABLE) << "XCR0 without SSE";
  f.x86_xcr0 = 0x7;
  EXPECT_EQ(aes_impl_decide(&f), AES_IMPL_X86);
  f.x86_aes = 0;
  EXPECT_EQ(aes_impl_decide(&f), AES_IMPL_PORTABLE) << "no AESNI";
  f.x86_aes = 1;
  f.x86_pclmul = 0;
  EXPECT_EQ(aes_impl_decide(&f), AES_IMPL_PORTABLE) << "no PCLMULQDQ";
  f.x86_pclmul = 1;
  f.x86_ssse3 = 0;
  EXPECT_EQ(aes_impl_decide(&f), AES_IMPL_PORTABLE) << "no SSSE3";

  AesCpuFacts g{};
  g.arch = AES_IMPL_ARM;
  EXPECT_EQ(aes_impl_decide(&g), AES_IMPL_PORTABLE);
  g.arm_aes = 1;
  EXPECT_EQ(aes_impl_decide(&g), AES_IMPL_PORTABLE) << "AES without PMULL";
  g.arm_pmull = 1;
  EXPECT_EQ(aes_impl_decide(&g), AES_IMPL_ARM);
  g.arm_aes = 0;
  EXPECT_EQ(aes_impl_decide(&g), AES_IMPL_PORTABLE) << "PMULL without AES";

  AesCpuFacts none{};
  none.x86_aes = none.x86_pclmul = none.x86_ssse3 = 1;
  none.arm_aes = none.arm_pmull = 1;
  EXPECT_EQ(aes_impl_decide(&none), AES_IMPL_PORTABLE);
}

using AesScheduleOnEveryImpl = gsectest::GsecAesImpl;

/* FIPS 197 appendix A: each key and its last round key. */
TEST_P(AesScheduleOnEveryImpl, IsFips197sForTheInstructionPaths) {
  struct Example {
    const char * key;
    const char * last;
  };
  static const Example examples[] = {
    {"2b7e151628aed2a6abf7158809cf4f3c", "d014f9a8c9ee2589e13f0cc8b6630ca6"},
    {"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "e98ba06f448c773c8ecc720401002202"},
    {"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "fe4890d1e6188d0b046df344706c631e"},
  };
  auto hex = [](const char * s) {
    Bytes out;
    for (size_t i = 0; s[i] != '\0'; i += 2) {
      out.push_back(static_cast<unsigned char>(std::stoi(std::string(s + i,
          2), nullptr, 16)));
    }
    return out;
  };
  for (const Example & ex : examples) {
    Bytes key = hex(ex.key);
    Bytes last = hex(ex.last);
    Schedule want(key);
    SCOPED_TRACE(ex.key);
    ASSERT_EQ(std::memcmp(want.rk[want.rounds], last.data(), 16), 0)
        << "the test's own expansion disagrees with FIPS 197";
    GSEC_Aes ctx;
    ASSERT_EQ(gsec_aes_encrypt_init(&ctx, key.data(), key.size()), GSEC_OK);
    EXPECT_EQ(ctx.impl, GetParam());
    EXPECT_EQ(ctx.nrounds, want.rounds);
    const unsigned char * enc =
        reinterpret_cast<const unsigned char *>(ctx.round_key);
    const unsigned char * dec =
        reinterpret_cast<const unsigned char *>(ctx.inv_round_key);
    if (GetParam() == AES_IMPL_PORTABLE) {
      /* Bit planes, and no decryption schedule. */
      EXPECT_NE(std::memcmp(enc, want.rk, 16u * (want.rounds + 1)), 0);
      EXPECT_TRUE(all_zero(dec, sizeof ctx.inv_round_key));
    } else {
      EXPECT_EQ(std::memcmp(enc, want.rk, 16u * (want.rounds + 1)), 0);
      EXPECT_TRUE(all_zero(enc + 16u * (want.rounds + 1),
          sizeof ctx.round_key - 16u * (want.rounds + 1)));
      EXPECT_TRUE(all_zero(dec, 16));
      for (unsigned r = 1; r < want.rounds; r++) {
        EXPECT_EQ(std::memcmp(dec + 16u * r, want.inv[r], 16), 0) << r;
      }
      EXPECT_TRUE(all_zero(dec + 16u * want.rounds,
          sizeof ctx.inv_round_key - 16u * want.rounds));
    }
    gsec_aes_encrypt_wipe(&ctx);
  }
}

using AesWipeOnEveryImpl = gsectest::GsecAesImpl;

/* Both schedules are key material. Init wipes the whole context first, so a
 * key initialized over an instruction-path key leaves none of it behind. */
TEST_P(AesWipeOnEveryImpl, InitAndWipeLeaveNoSchedule) {
  Random random;
  for (unsigned first = 0; first < AES_IMPL_COUNT; first++) {
    if (!aes_impl_usable(first, nullptr)) {
      continue;
    }
    for (size_t key_len : {16u, 24u, 32u}) {
      Bytes key = random(key_len);
      Bytes other = random(32);
      GSEC_Aes ctx;
      GSEC_Aes_Gcm gcm;
      SCOPED_TRACE(std::string(aes_impl_name(first)) + " then " +
          aes_impl_name(GetParam()));
      gsectest::with_aes_impl(first, GetParam(), [&] {
        ASSERT_EQ(gsec_aes_encrypt_init(&ctx, key.data(), key.size()),
            GSEC_OK);
        ASSERT_EQ(gsec_aes_gcm_init(&gcm, key.data(), key.size()), GSEC_OK);
      });
      ASSERT_EQ(gsec_aes_encrypt_init(&ctx, other.data(), 16), GSEC_OK);
      EXPECT_EQ(ctx.impl, GetParam());
      /* Eleven round keys of sixteen bytes in either form; a longer first
       * key's later rounds must be gone. */
      EXPECT_TRUE(all_zero(reinterpret_cast<unsigned char *>(ctx.round_key) +
          16u * 11, sizeof ctx.round_key - 16u * 11));
      if (GetParam() == AES_IMPL_PORTABLE) {
        EXPECT_TRUE(all_zero(ctx.inv_round_key, sizeof ctx.inv_round_key));
      } else {
        EXPECT_TRUE(all_zero(reinterpret_cast<unsigned char *>(
            ctx.inv_round_key) + 16u * 10, sizeof ctx.inv_round_key - 16u * 10));
      }
      ASSERT_EQ(gsec_aes_encrypt_init(&ctx, key.data(), 15),
          GSEC_ERR_INVALID);
      EXPECT_TRUE(all_zero(&ctx, sizeof ctx));
      ASSERT_EQ(gsec_aes_encrypt_init(&ctx, key.data(), key.size()), GSEC_OK);
      EXPECT_EQ(gsec_aes_encrypt_wipe(&ctx), GSEC_OK);
      EXPECT_TRUE(all_zero(&ctx, sizeof ctx));
      EXPECT_EQ(gsec_aes_gcm_wipe(&gcm), GSEC_OK);
      EXPECT_TRUE(all_zero(&gcm, sizeof gcm));
    }
  }
}

#if !defined(_WIN32) && !defined(GSEC_TEST_ASAN)
namespace {

constexpr size_t kStack = 256 * 1024;

constexpr int kOneShots = 8;

const char * const kOneShotNames[kOneShots] = {"gsec_aes_encrypt",
    "gsec_aes_decrypt", "gsec_aes_cbc_encrypt", "gsec_aes_cbc_decrypt",
    "gsec_aes_ctr", "gsec_aes_gcm_encrypt", "gsec_aes_gcm_decrypt",
    "gsec_aes_gcm_encrypt with a 16-byte nonce"};

/* The nonce of the last call. Its J0 is GHASH of the nonce under H. */
const unsigned char kLongNonce[16] = {7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5,
    6, 7, 8};

struct Residue {
  const Bytes * key;
  int call;
  bool ok = false;
};

/* One one-shot call, which expands a schedule in a local context and must
 * wipe it before it returns. One per thread: a later call at the same depth
 * would overwrite what an earlier one left. */
void * one_shot(void * arg) {
  Residue * r = static_cast<Residue *>(arg);
  const Bytes & key = *r->key;
  unsigned char block[16] = {9};
  unsigned char iv[16] = {7};
  unsigned char data[160] = {5};
  unsigned char out[160];
  unsigned char tag[16];
  GSEC_Result result = GSEC_ERR_INVALID;
  switch (r->call) {
  case 0:
    result = gsec_aes_encrypt(key.data(), key.size(), block, out);
    break;
  case 1:
    result = gsec_aes_decrypt(key.data(), key.size(), block, out);
    break;
  case 2:
    result = gsec_aes_cbc_encrypt(key.data(), key.size(), iv, data,
        sizeof data, out);
    break;
  case 3:
    result = gsec_aes_cbc_decrypt(key.data(), key.size(), iv, data,
        sizeof data, out);
    break;
  case 4:
    result = gsec_aes_ctr(key.data(), key.size(), iv, GSEC_AES_CTR_BE, data,
        out, sizeof data);
    break;
  case 5:
    result = gsec_aes_gcm_encrypt(key.data(), key.size(), iv, 12, data, 20,
        data, sizeof data, out, tag, 16);
    break;
  case 6:
    result = gsec_aes_gcm_encrypt(key.data(), key.size(), iv, 12, data, 20,
        data, sizeof data, out, tag, 16);
    if (result == GSEC_OK) {
      result = gsec_aes_gcm_decrypt(key.data(), key.size(), iv, 12, data, 20,
          out, sizeof data, out, tag, 16);
    }
    break;
  case 7:
    result = gsec_aes_gcm_encrypt(key.data(), key.size(), kLongNonce,
        sizeof kLongNonce, data, 20, data, sizeof data, out, tag, 16);
    break;
  default:
    break;
  }
  r->ok = result == GSEC_OK;
  return nullptr;
}

bool contains(const unsigned char * hay, size_t n, const unsigned char * needle,
    size_t m) {
  return std::search(hay, hay + n, needle, needle + m) != hay + n;
}

}  /* namespace */

/* Each call runs alone on a stack this test owns, painted first, so whatever
 * it left on it is there to read afterwards. What is looked for is every
 * nonzero sixteen bytes of the schedules and the prepared hash subkey as
 * this implementation stores them, FIPS 197's round keys and their
 * InvMixColumns, each half of H in either byte order, and the first twelve
 * bytes of J0 for a nonce that is not 96 bits, which every counter block
 * shares and which is GHASH of the nonce under H. */
TEST_P(AesWipeOnEveryImpl, NoScheduleIsLeftOnTheStack) {
  Random random;
  std::vector<unsigned char> stack(kStack);
  for (size_t key_len : {16u, 24u, 32u}) {
    Bytes key = random(key_len);
    Schedule want(key);
    SCOPED_TRACE(key_len);
    std::vector<std::pair<std::string, Bytes>> needles;
    auto add = [&](const std::string & what, const void * p, size_t n,
        size_t width) {
      const unsigned char * b = static_cast<const unsigned char *>(p);
      for (size_t at = 0; at + width <= n; at += width) {
        if (!all_zero(b + at, width)) {
          needles.emplace_back(what + "@" + std::to_string(at),
              Bytes(b + at, b + at + width));
        }
      }
    };
    GSEC_Aes_Gcm gcm;
    ASSERT_EQ(gsec_aes_gcm_init(&gcm, key.data(), key.size()), GSEC_OK);
    ASSERT_EQ(gcm.aes.impl, GetParam());
    add("stored schedule", gcm.aes.round_key, sizeof gcm.aes.round_key, 16);
    add("stored decryption schedule", gcm.aes.inv_round_key,
        sizeof gcm.aes.inv_round_key, 16);
    add("stored H powers", gcm.h, sizeof gcm.h, 8);
    gsec_aes_gcm_wipe(&gcm);
    /* Round key 0 is the first sixteen bytes of the cipher key. The caller's
     * key is not on this stack, so a copy found there is residue. */
    for (unsigned round = 0; round <= want.rounds; round++) {
      add("FIPS round key " + std::to_string(round), want.rk[round], 16, 16);
      add("InvMixColumns round key " + std::to_string(round), want.inv[round],
          16, 16);
    }
    unsigned char zero[16] = {0};
    unsigned char h[16];
    ASSERT_EQ(gsec_aes_encrypt(key.data(), key.size(), zero, h), GSEC_OK);
    unsigned char rev[16];
    for (int i = 0; i < 16; i++) {
      rev[i] = h[15 - i];
    }
    add("H", h, 16, 8);
    add("H reversed", rev, 16, 8);
    uint64_t hk[GHASH_KEY_WORDS];
    Ghash y = {0, 0};
    unsigned char j0[16];
    ghash_key(hk, h, AES_IMPL_PORTABLE);
    ghash_absorb(&y, hk, AES_IMPL_PORTABLE, kLongNonce, sizeof kLongNonce);
    ghash_lengths(&y, hk, AES_IMPL_PORTABLE, 0, sizeof kLongNonce);
    ghash_store(j0, &y);
    add("J0 of the long nonce", j0, 12, 12);
    ASSERT_GT(needles.size(), 2u * want.rounds);

    for (int call = 0; call < kOneShots; call++) {
      SCOPED_TRACE(kOneShotNames[call]);
      Residue r{&key, call};
      std::fill(stack.begin(), stack.end(), 0xa5);
      pthread_attr_t attr;
      pthread_t thread;
      ASSERT_EQ(pthread_attr_init(&attr), 0);
      ASSERT_EQ(pthread_attr_setstack(&attr, stack.data(), stack.size()), 0);
      ASSERT_EQ(pthread_create(&thread, &attr, one_shot, &r), 0);
      ASSERT_EQ(pthread_join(thread, nullptr), 0);
      pthread_attr_destroy(&attr);
      ASSERT_TRUE(r.ok);
      size_t untouched = 0;
      while (untouched < stack.size() && stack[untouched] == 0xa5) {
        untouched++;
      }
      ASSERT_LT(untouched, stack.size()) << "the call did not run here";
      std::string found;
      for (const auto & needle : needles) {
        if (contains(stack.data(), stack.size(), needle.second.data(),
            needle.second.size())) {
          found += " [" + needle.first + "]";
        }
      }
      EXPECT_EQ(found, "") << "key material left on the stack, of "
          << needles.size() << " pieces looked for";
    }
  }
}
#else
TEST_P(AesWipeOnEveryImpl, NoScheduleIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a pthread stack the test owns, and ASan moves "
      "locals off the stack";
}
#endif

using AesDifferential = gsectest::GsecAesImpl;

/* Every mode, key size and length class, on buffers at every alignment and in
 * place, against the portable code run on the same inputs. The lengths reach
 * past one eight-block group, past CTR's eight-block run, and to either side
 * of 128 blocks. Each mode in place must give what it gives out of place on
 * the same path, and out of place must give what the portable code gives. */
TEST_P(AesDifferential, EveryModeMatchesThePortableCode) {
  const unsigned impl = GetParam();
  Random random;
  static const size_t lengths[] = {0, 1, 15, 16, 17, 31, 32, 48, 63, 64, 65,
      127, 128, 129, 143, 144, 255, 256, 257, 1000, 127 * 16, 128 * 16,
      128 * 16 + 1, 129 * 16};
  for (size_t key_len : {16u, 24u, 32u}) {
    Bytes key = random(key_len);
    for (size_t n : lengths) {
      for (size_t align : {0u, 1u, 7u, 15u}) {
        Bytes pt = random(n);
        Bytes aad = random((n * 3 + align) % 70);
        Bytes iv = random(align == 7 ? 1 + n % 31 : 12);
        Bytes ctr = random(16);
        SCOPED_TRACE(std::to_string(key_len) + " bytes of key, " +
            std::to_string(n) + " of data, offset " + std::to_string(align));
        /* Outputs at an offset into a larger buffer. */
        auto run = [&](Bytes * gcm_ct, Bytes * gcm_tag, Bytes * cbc_ct,
            Bytes * cbc_pt, Bytes * ctr_out, Bytes * in_place) {
          Bytes buf(n + 32 + align);
          unsigned char * o = buf.data() + align;
          /* The input at another offset than the output. */
          Bytes src(n + 32);
          unsigned char * in = src.data() + (align + 3u) % 16u;
          std::copy(pt.begin(), pt.end(), in);
          const unsigned char * pin = n ? in : nullptr;
          unsigned char tag[16];
          ASSERT_EQ(gsec_aes_gcm_encrypt(key.data(), key.size(), iv.data(),
              iv.size(), ptr(aad), aad.size(), pin, n, n ? o : nullptr,
              tag, 16), GSEC_OK);
          gcm_ct->assign(o, o + n);
          gcm_tag->assign(tag, tag + 16);
          Bytes back(n + 1);
          ASSERT_EQ(gsec_aes_gcm_decrypt(key.data(), key.size(), iv.data(),
              iv.size(), ptr(aad), aad.size(), n ? o : nullptr, n,
              n ? back.data() : nullptr, tag, 16), GSEC_OK);
          ASSERT_EQ(Bytes(back.begin(), back.begin() + n), pt);
          size_t whole = n - n % 16;
          ASSERT_EQ(gsec_aes_cbc_encrypt(key.data(), key.size(), ctr.data(),
              pin, whole, o), GSEC_OK);
          cbc_ct->assign(o, o + whole);
          ASSERT_EQ(gsec_aes_cbc_decrypt(key.data(), key.size(), ctr.data(),
              pin, whole, o), GSEC_OK);
          cbc_pt->assign(o, o + whole);
          ASSERT_EQ(gsec_aes_ctr(key.data(), key.size(), ctr.data(),
              GSEC_AES_CTR_BE, pin, n ? o : nullptr, n), GSEC_OK);
          ctr_out->assign(o, o + n);
          /* GCM in place, at the offset, both ways. */
          std::copy(pt.begin(), pt.end(), o);
          ASSERT_EQ(gsec_aes_gcm_encrypt(key.data(), key.size(), iv.data(),
              iv.size(), ptr(aad), aad.size(), n ? o : nullptr, n,
              n ? o : nullptr, tag, 16), GSEC_OK);
          in_place->assign(o, o + n);
          ASSERT_EQ(gsec_aes_gcm_decrypt(key.data(), key.size(), iv.data(),
              iv.size(), ptr(aad), aad.size(), n ? o : nullptr, n,
              n ? o : nullptr, tag, 16), GSEC_OK);
          ASSERT_EQ(Bytes(o, o + n), pt) << "GCM decrypt in place";
          /* CTR in place. */
          std::copy(pt.begin(), pt.end(), o);
          ASSERT_EQ(gsec_aes_ctr(key.data(), key.size(), ctr.data(),
              GSEC_AES_CTR_BE, n ? o : nullptr, n ? o : nullptr, n), GSEC_OK);
          ASSERT_EQ(Bytes(o, o + n), *ctr_out) << "CTR in place";
          /* CBC in place, both ways. */
          std::copy(pt.begin(), pt.begin() + whole, o);
          ASSERT_EQ(gsec_aes_cbc_encrypt(key.data(), key.size(), ctr.data(),
              whole ? o : nullptr, whole, whole ? o : nullptr), GSEC_OK);
          ASSERT_EQ(Bytes(o, o + whole), *cbc_ct) << "CBC encrypt in place";
          /* The input the out-of-place decryption read. */
          std::copy(in, in + whole, o);
          ASSERT_EQ(gsec_aes_cbc_decrypt(key.data(), key.size(), ctr.data(),
              whole ? o : nullptr, whole, whole ? o : nullptr), GSEC_OK);
          ASSERT_EQ(Bytes(o, o + whole), *cbc_pt) << "CBC decrypt in place";
        };
        Bytes w[6];
        Bytes g[6];
        gsectest::with_aes_impl(AES_IMPL_PORTABLE, impl, [&] {
          run(&w[0], &w[1], &w[2], &w[3], &w[4], &w[5]);
        });
        run(&g[0], &g[1], &g[2], &g[3], &g[4], &g[5]);
        EXPECT_EQ(g[0], w[0]) << "GCM ciphertext";
        EXPECT_EQ(g[1], w[1]) << "GCM tag";
        EXPECT_EQ(g[2], w[2]) << "CBC encrypt";
        EXPECT_EQ(g[3], w[3]) << "CBC decrypt";
        EXPECT_EQ(g[4], w[4]) << "CTR";
        EXPECT_EQ(g[5], w[0]) << "GCM in place";
        if (HasFailure()) {
          return;
        }
      }
    }
  }
}

/* inc32 wraps inside the last four bytes and never carries into the rest,
 * across the eight blocks an instruction path takes at once. */
TEST_P(AesDifferential, TheGcmCounterWrapsInItsLastFourBytes) {
  const unsigned impl = GetParam();
  Random random;
  for (size_t key_len : {16u, 24u, 32u}) {
    Bytes key = random(key_len);
    for (uint32_t start : {0xfffffff9u, 0xfffffffeu, 0xffffffffu, 0u}) {
      Bytes counter = random(16);
      counter[12] = static_cast<unsigned char>(start >> 24);
      counter[13] = static_cast<unsigned char>(start >> 16);
      counter[14] = static_cast<unsigned char>(start >> 8);
      counter[15] = static_cast<unsigned char>(start);
      Bytes in = random(16 * 19);
      Bytes want(in.size());
      Bytes got(in.size());
      Bytes cw = counter;
      Bytes cg = counter;
      GSEC_Aes ctx;
      gsectest::with_aes_impl(AES_IMPL_PORTABLE, impl, [&] {
        ASSERT_EQ(gsec_aes_encrypt_init(&ctx, key.data(), key.size()),
            GSEC_OK);
        aes_ctr32(&ctx, cw.data(), in.data(), want.data(), 19);
      });
      ASSERT_EQ(gsec_aes_encrypt_init(&ctx, key.data(), key.size()), GSEC_OK);
      ASSERT_EQ(ctx.impl, impl);
      aes_ctr32(&ctx, cg.data(), in.data(), got.data(), 19);
      EXPECT_EQ(got, want) << start;
      EXPECT_EQ(cg, cw) << start;
      EXPECT_TRUE(std::equal(cg.begin(), cg.begin() + 12, counter.begin()));
      gsec_aes_encrypt_wipe(&ctx);
    }
  }
}

/* GHASH alone: random subkeys, every length across the four-block grouping,
 * and subkeys and blocks of one bit, where a reduction that is off by a bit
 * cannot hide. */
TEST_P(AesDifferential, GhashMatchesThePortableMultiply) {
  const unsigned impl = GetParam();
  Random random;
  auto both = [&](const Bytes & h, const Bytes & data, const char * what) {
    uint64_t kp[GHASH_KEY_WORDS];
    uint64_t ki[GHASH_KEY_WORDS];
    Ghash yp = {0x0123456789abcdefu, 0xfedcba9876543210u};
    Ghash yi = yp;
    unsigned char tp[16];
    unsigned char ti[16];
    ghash_key(kp, h.data(), AES_IMPL_PORTABLE);
    ghash_key(ki, h.data(), impl);
    ghash_absorb(&yp, kp, AES_IMPL_PORTABLE, ptr(data), data.size());
    ghash_absorb(&yi, ki, impl, ptr(data), data.size());
    ghash_lengths(&yp, kp, AES_IMPL_PORTABLE, data.size(), 3);
    ghash_lengths(&yi, ki, impl, data.size(), 3);
    ghash_store(tp, &yp);
    ghash_store(ti, &yi);
    return std::memcmp(tp, ti, 16) == 0 ? std::string() :
        std::string(what) + ", " + std::to_string(data.size()) + " bytes";
  };
  for (size_t n = 0; n <= 16 * 13; n++) {
    std::string bad = both(random(16), random(n), "random");
    ASSERT_EQ(bad, "");
  }
  for (unsigned hb = 0; hb < 128; hb++) {
    Bytes h(16, 0);
    h[hb / 8] = static_cast<unsigned char>(0x80u >> (hb % 8));
    for (unsigned db = 0; db < 128; db += 9) {
      Bytes data(16 * 5, 0);
      data[16 * (db % 5) + db / 8] =
          static_cast<unsigned char>(0x80u >> (db % 8));
      std::string bad = both(h, data, "one bit");
      ASSERT_EQ(bad, "") << "subkey bit " << hb << ", data bit " << db;
    }
  }
}

GSEC_EVERY_AES_IMPL(AesScheduleOnEveryImpl);
GSEC_EVERY_AES_IMPL(AesWipeOnEveryImpl);
GSEC_EVERY_AES_IMPL(AesDifferential);

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
