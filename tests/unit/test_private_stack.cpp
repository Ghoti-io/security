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
 * The private stacks (src/core/private_stack.h): every private-key call runs
 * on one, and nothing is left on it, or anywhere a signal handler run during a
 * call could write, once the call returns. The same calls made with the
 * private stacks switched off show what a fixed clear leaves.
 *
 * make check-private-stack builds the library without the wipe, and without
 * the substitute alternate signal stack, and requires the tests here to fail.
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

extern "C" {
#include "../../src/core/private_stack.h"
}

#include "test_helpers.h"
#include "vec_reader.h"

#include <gtest/gtest.h>

#if defined(__SANITIZE_ADDRESS__)
#define GSEC_UNDER_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define GSEC_UNDER_ASAN 1
#endif
#endif
#if defined(__SANITIZE_THREAD__)
#define GSEC_UNDER_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define GSEC_UNDER_TSAN 1
#endif
#endif

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#include <vector>

#if GSEC_PRIVATE_STACK

#if defined(__has_include)
#if __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#define GSEC_TEST_MEMCHECK 1
#endif
#endif

#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#if defined(__GLIBC__)
#include <execinfo.h>
#endif

namespace {

using Bytes = std::vector<unsigned char>;

/* Run once, from inside the next draw of random bytes: the one way into the
 * middle of a call. */
void (*g_in_call)() = nullptr;

}  // namespace

#if defined(__linux__)
/* A test's way into a call: the library comes from the static archive and
 * cutil from its shared library, so these definitions are the ones called.
 * Each passes on to the real one. */
#define GSEC_NAME_OF_(x) #x
#define GSEC_NAME_OF(x) GSEC_NAME_OF_(x)

namespace {
int g_fibers_made = 0;
int g_fibers_destroyed = 0;
void (*g_in_destroy)() = nullptr;

template <class F> F next(const char * name) {
  return reinterpret_cast<F>(dlsym(RTLD_NEXT, name));
}
}  // namespace

extern "C" GCU_Fiber_Result gcu_fiber_create(GCU_Fiber ** out,
    GCU_Fiber_Entry entry, void * arg, size_t stack_size,
    const GCU_Allocator * allocator) {
  __atomic_add_fetch(&g_fibers_made, 1, __ATOMIC_RELAXED);
  return next<decltype(&gcu_fiber_create)>(GSEC_NAME_OF(gcu_fiber_create))(
      out, entry, arg, stack_size, allocator);
}

extern "C" GCU_Fiber_Result gcu_fiber_destroy(GCU_Fiber * fiber) {
  __atomic_add_fetch(&g_fibers_destroyed, 1, __ATOMIC_RELAXED);
  if (g_in_destroy != nullptr) {
    void (*then)() = g_in_destroy;
    g_in_destroy = nullptr;
    then();
  }
  return next<decltype(&gcu_fiber_destroy)>(GSEC_NAME_OF(gcu_fiber_destroy))(
      fiber);
}

/* The sanitizers have their own definitions of the signal calls, and run code
 * of theirs between the library's and these. */
#if !defined(GSEC_UNDER_ASAN) && !defined(GSEC_UNDER_TSAN)
#define GSEC_INTERPOSE 1

#if defined(__x86_64__)
#define GSEC_VECTORS 1
#define GSEC_EACH_XMM(M)                                                      \
  M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13)   \
  M(14) M(15)
#elif defined(__aarch64__)
#define GSEC_VECTORS 1
#endif

namespace {
/* Where the next call of each is to raise SIGUSR1, or read the vector
 * registers: set by a test, and cleared when done. */
volatile sig_atomic_t g_raise_at_yield = 0;
volatile sig_atomic_t g_read_at_yield = 0;
volatile sig_atomic_t g_read_at_restore = 0;
const void * volatile g_raise_at_alt = nullptr;

#if defined(GSEC_VECTORS)
/* v8 to v15 keep their low halves across a call on arm64, so only the
 * registers a callee may destroy are read and filled. */
#if defined(__x86_64__)
unsigned char g_vectors[16 * 16];
#else
unsigned char g_vectors[24 * 16];
#endif

__attribute__((always_inline)) inline void read_vectors() {
#if defined(__x86_64__)
#define GSEC_STORE(n) "movdqu %%xmm" #n ", " #n "*16(%0)\n\t"
  __asm__ __volatile__(GSEC_EACH_XMM(GSEC_STORE)::"r"(g_vectors) : "memory");
#else
  __asm__ __volatile__("stp q0, q1, [%0, #0]\n\t"
                       "stp q2, q3, [%0, #32]\n\t"
                       "stp q4, q5, [%0, #64]\n\t"
                       "stp q6, q7, [%0, #96]\n\t"
                       "stp q16, q17, [%0, #128]\n\t"
                       "stp q18, q19, [%0, #160]\n\t"
                       "stp q20, q21, [%0, #192]\n\t"
                       "stp q22, q23, [%0, #224]\n\t"
                       "stp q24, q25, [%0, #256]\n\t"
                       "stp q26, q27, [%0, #288]\n\t"
                       "stp q28, q29, [%0, #320]\n\t"
                       "stp q30, q31, [%0, #352]" ::"r"(g_vectors)
                       : "memory");
#endif
}

__attribute__((noinline)) void fill_vectors() {
#if defined(__x86_64__)
#define GSEC_SET(n) "pcmpeqd %%xmm" #n ", %%xmm" #n "\n\t"
  __asm__ __volatile__(GSEC_EACH_XMM(GSEC_SET)::
                           : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
      "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13",
      "xmm14", "xmm15");
#else
#define GSEC_SET(n) "movi v" #n ".16b, #0xff\n\t"
  __asm__ __volatile__(GSEC_SET(0) GSEC_SET(1) GSEC_SET(2) GSEC_SET(3)
          GSEC_SET(4) GSEC_SET(5) GSEC_SET(6) GSEC_SET(7) GSEC_SET(16)
              GSEC_SET(17) GSEC_SET(18) GSEC_SET(19) GSEC_SET(20) GSEC_SET(21)
                  GSEC_SET(22) GSEC_SET(23) GSEC_SET(24) GSEC_SET(25)
                      GSEC_SET(26) GSEC_SET(27) GSEC_SET(28) GSEC_SET(29)
                          GSEC_SET(30) GSEC_SET(31)::
                              : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
      "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25",
      "v26", "v27", "v28", "v29", "v30", "v31");
#endif
}
#else
inline void read_vectors() {
}
#endif
}  // namespace

extern "C" GCU_Fiber_Result gcu_fiber_yield(void) {
  if (g_read_at_yield) {
    read_vectors();
    g_read_at_yield = 0;
  }
  if (g_raise_at_yield) {
    g_raise_at_yield = 0;
    raise(SIGUSR1);
  }
  return next<decltype(&gcu_fiber_yield)>(GSEC_NAME_OF(gcu_fiber_yield))();
}

extern "C" int pthread_sigmask(
    int how, const sigset_t * set, sigset_t * old) noexcept {
  if (g_read_at_restore && how == SIG_SETMASK) {
    read_vectors();
    g_read_at_restore = 0;
  }
  return next<int (*)(int, const sigset_t *, sigset_t *)>("pthread_sigmask")(
      how, set, old);
}

extern "C" int sigaltstack(const stack_t * now, stack_t * old) noexcept {
  if (now != nullptr && g_raise_at_alt != nullptr &&
      now->ss_sp == g_raise_at_alt) {
    g_raise_at_alt = nullptr;
    raise(SIGUSR1);
  }
  return next<int (*)(const stack_t *, stack_t *)>("sigaltstack")(now, old);
}
#endif

/* The library is linked in from the static archive, so this is the getrandom
 * it calls. */
extern "C" ssize_t getrandom(void * buf, size_t n, unsigned flags) {
  if (g_in_call != nullptr) {
    void (*then)() = g_in_call;
    g_in_call = nullptr;
    then();
  }
  return syscall(SYS_getrandom, buf, n, flags);
}
#endif

namespace {

/* The tests below read stacks that nothing is running on, which is out of
 * bounds to memcheck and, where a frame was left poisoned, to
 * AddressSanitizer. */
void allow_reading(const void * from, size_t n) {
#if defined(GSEC_TEST_MEMCHECK)
  (void)VALGRIND_MAKE_MEM_DEFINED(from, n);
#else
  (void)from;
  (void)n;
#endif
}

/* The bytes of [from, from + n) that are not zero. */
__attribute__((no_sanitize_address)) size_t nonzero(const unsigned char * from, size_t n) {
  const volatile unsigned char * p = from;
  size_t count = 0;
  allow_reading(from, n);
  for (size_t i = 0; i < n; i++) {
    count += p[i] != 0;
  }
  return count;
}

::testing::AssertionResult stacks_are_clean() {
  const unsigned char * stack = nullptr;
  const unsigned char * alt = nullptr;
  size_t stack_size = 0;
  size_t alt_size = 0;
  if (!private_stack_ranges(&stack, &stack_size, &alt, &alt_size) ||
      stack == nullptr) {
    return ::testing::AssertionFailure() << "no private stack";
  }
  /* The whole of what the library says it wipes: nothing runs on the stack
   * after the wipe. */
  const size_t left = nonzero(stack, stack_size);
  if (left != 0) {
    return ::testing::AssertionFailure()
        << left << " bytes left on the private stack";
  }
  if (alt != nullptr && nonzero(alt, alt_size) != 0) {
    return ::testing::AssertionFailure()
        << "bytes left on the library's alternate signal stack";
  }
  return ::testing::AssertionSuccess();
}

/* Whether p is within [from, from + n). */
bool within(const void * p, const unsigned char * from, size_t n) {
  const unsigned char * at = static_cast<const unsigned char *>(p);
  return at >= from && at < from + n;
}

bool on_private_stack(const void * p) {
  const unsigned char * stack;
  const unsigned char * alt;
  size_t stack_size;
  size_t alt_size;
  return private_stack_ranges(&stack, &stack_size, &alt, &alt_size) &&
      within(p, stack, stack_size);
}

/* What a handler leaves deeper than any fixed clear: it takes a frame of 40
 * KiB and writes at the far end, as one that calls far down would. */
const unsigned char kMark[16] = {0x6d, 0x61, 0x72, 0x6b, 0x2d, 0x6c, 0x65,
    0x66, 0x74, 0x2d, 0x62, 0x65, 0x68, 0x69, 0x6e, 0x64};
constexpr size_t kDeep = 40 * 1024;

volatile uintptr_t g_handler_at = 0;
volatile uintptr_t g_mark_at = 0;

/* On the real stack: AddressSanitizer may give a frame's locals a place of
 * their own on the heap. */
__attribute__((noinline, no_sanitize_address)) void leave_deep() {
  volatile unsigned char deep[kDeep];
  for (size_t i = 0; i < sizeof kMark; i++) {
    deep[i] = kMark[i];
  }
  g_mark_at = reinterpret_cast<uintptr_t>(&deep[0]);
}

__attribute__((no_sanitize_address)) void deep_handler(int) {
  g_handler_at = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  leave_deep();
}

/* Read what a returned call left: the address is below every live frame or in
 * a buffer the test owns, and was taken as a number so that nothing follows it
 * as a pointer to a dead object. */
__attribute__((no_sanitize_address)) bool mark_is_at(uintptr_t at) {
  const volatile unsigned char * p =
      reinterpret_cast<const volatile unsigned char *>(at);
  allow_reading(reinterpret_cast<const void *>(at), sizeof kMark);
  for (size_t i = 0; i < sizeof kMark; i++) {
    if (p[i] != kMark[i]) {
      return false;
    }
  }
  return true;
}

void raise_usr1() {
  raise(SIGUSR1);
}

struct Handler {
  struct sigaction before;
  Handler(void (*fn)(int), int flags) {
    struct sigaction now;
    std::memset(&now, 0, sizeof now);
    now.sa_handler = fn;
    now.sa_flags = flags;
    sigemptyset(&now.sa_mask);
    sigaction(SIGUSR1, &now, &before);
    g_handler_at = 0;
    g_mark_at = 0;
  }
  ~Handler() {
    sigaction(SIGUSR1, &before, nullptr);
    g_in_call = nullptr;
  }
};

/* An alternate signal stack of the program's, for as long as it lives. */
struct AltStack {
  Bytes mem;
  stack_t before;
  bool ok;
  explicit AltStack(size_t n, int flags = 0) : mem(n, 0) {
    stack_t mine;
    std::memset(&mine, 0, sizeof mine);
    mine.ss_sp = mem.data();
    mine.ss_size = mem.size();
    mine.ss_flags = flags;
    ok = sigaltstack(&mine, &before) == 0;
    if (flags == 0) {
      EXPECT_TRUE(ok);
    }
  }
  ~AltStack() {
    if (!ok) {
      return;
    }
    stack_t off = before;
    if ((off.ss_flags & SS_DISABLE) != 0) {
      off.ss_flags = SS_DISABLE;
    }
    sigaltstack(&off, nullptr);
  }
  bool holds_mark() const {
    allow_reading(mem.data(), mem.size());
    const std::string all(mem.begin(), mem.end());
    return all.find(std::string(kMark, kMark + sizeof kMark)) !=
        std::string::npos;
  }
  bool is_current() const {
    stack_t now;
    return sigaltstack(nullptr, &now) == 0 && now.ss_sp == mem.data() &&
        now.ss_size == mem.size() && (now.ss_flags & SS_DISABLE) == 0;
  }
};

/* A call that draws random bytes while its private key is live. */
GSEC_Result keygen() {
  unsigned char scalar[GSEC_ECDSA_P256_LEN];
  unsigned char pub[GSEC_ECDSA_P256_PUBLIC_LEN];
  GSEC_Result result = gsec_ecdsa_p256_keygen(scalar, pub);
  if (result == GSEC_OK) {
    unsigned char sig[GSEC_ECDSA_P256_SIG_LEN];
    result = gsec_ecdsa_p256_sign(scalar, "x", 1, sig);
    if (result == GSEC_OK) {
      result = gsec_ecdsa_p256_verify(pub, "x", 1, sig);
    }
  }
  return result;
}

/* RFC 6979 A.2.5: the key and the signature of "sample". */
const unsigned char kScalar[32] = {0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75,
    0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93, 0x4e, 0x50, 0xc3,
    0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67,
    0x21};

bool signs_correctly() {
  unsigned char sig[GSEC_ECDSA_P256_SIG_LEN];
  unsigned char pub[GSEC_ECDSA_P256_PUBLIC_LEN];
  return gsec_ecdsa_p256_sign(kScalar, "sample", 6, sig) == GSEC_OK &&
      gsec_ecdsa_p256_public(kScalar, pub) == GSEC_OK &&
      gsec_ecdsa_p256_verify(pub, "sample", 6, sig) == GSEC_OK;
}

/* ------------------------------------------------------------------------ */
/* Every private-key call.                                                    */

struct Named {
  const char * name;
  std::function<GSEC_Result()> call;
};

struct RsaKey {
  Bytes n, e, d, p, q, dp, dq, qinv;
};

bool load_rsa(RsaKey * key) {
  std::vector<gsectest::VecCase> cases;
  std::string error;
  if (!gsectest::read_vec("rsa_crt.vec", "rsa_crt",
          {"hash", "n", "e", "d", "dphi", "p", "q", "dp", "dq", "qinv", "msg",
              "salt", "pkcs1", "pss", "hidden_dp", "hidden_dp_d",
              "hidden_dq", "hidden_dq_d"},
          {}, &cases, &error)) {
    ADD_FAILURE() << error;
    return false;
  }
  for (const gsectest::VecCase & c : cases) {
    if (c.name == "balanced-2048") {
      key->n = gsectest::vec_bytes(c, "n");
      key->e = gsectest::vec_bytes(c, "e");
      key->d = gsectest::vec_bytes(c, "d");
      key->p = gsectest::vec_bytes(c, "p");
      key->q = gsectest::vec_bytes(c, "q");
      key->dp = gsectest::vec_bytes(c, "dp");
      key->dq = gsectest::vec_bytes(c, "dq");
      key->qinv = gsectest::vec_bytes(c, "qinv");
      return true;
    }
  }
  ADD_FAILURE() << "no key";
  return false;
}

#define CURVE_CALLS(C)                                                        \
  do {                                                                        \
    static unsigned char a[GSEC_ECDSA_P##C##_LEN];                            \
    static unsigned char apub[GSEC_ECDSA_P##C##_PUBLIC_LEN];                  \
    static unsigned char b[GSEC_P##C##_LEN];                             \
    static unsigned char bpub[GSEC_P##C##_PUBLIC_LEN];                   \
    static unsigned char sig[GSEC_ECDSA_P##C##_SIG_LEN];                      \
    static unsigned char shared[GSEC_P##C##_LEN];                        \
    static unsigned char digest[32] = {1};                                    \
    calls.push_back({"ecdsa p" #C " keygen",                                  \
        [] { return gsec_ecdsa_p##C##_keygen(a, apub); }});                   \
    calls.push_back({"ecdsa p" #C " public",                                  \
        [] { return gsec_ecdsa_p##C##_public(a, apub); }});                   \
    calls.push_back({"ecdsa p" #C " sign",                                    \
        [] { return gsec_ecdsa_p##C##_sign(a, "sample", 6, sig); }});         \
    calls.push_back({"ecdsa p" #C " sign digest", [] {                        \
      return gsec_ecdsa_p##C##_sign_digest(                                   \
          a, GSEC_HMAC_SHA256, digest, sizeof digest, sig);                   \
    }});                                                                      \
    calls.push_back({"ecdh p" #C " keygen",                                   \
        [] { return gsec_ecdh_p##C##_keygen(b, bpub); }});                    \
    calls.push_back({"ecdh p" #C " public",                                   \
        [] { return gsec_ecdh_p##C##_public(b, bpub); }});                    \
    calls.push_back({"ecdh p" #C,                                             \
        [] { return gsec_ecdh_p##C(b, bpub, shared); }});                     \
  } while (0)

#define BRAINPOOL_CALLS(B)                                                     \
  do {                                                                         \
    static unsigned char a[GSEC_ECDSA_BRAINPOOLP##B##R1_LEN];                  \
    static unsigned char apub[GSEC_ECDSA_BRAINPOOLP##B##R1_PUBLIC_LEN];        \
    static unsigned char b[GSEC_BRAINPOOLP##B##R1_LEN];                        \
    static unsigned char bpub[GSEC_BRAINPOOLP##B##R1_PUBLIC_LEN];              \
    static unsigned char sig[GSEC_ECDSA_BRAINPOOLP##B##R1_SIG_LEN];            \
    static unsigned char shared[GSEC_BRAINPOOLP##B##R1_LEN];                   \
    static unsigned char digest[32] = {1};                                     \
    calls.push_back({"ecdsa bp" #B " keygen",                                  \
        [] { return gsec_ecdsa_brainpoolp##B##r1_keygen(a, apub); }});         \
    calls.push_back({"ecdsa bp" #B " public",                                  \
        [] { return gsec_ecdsa_brainpoolp##B##r1_public(a, apub); }});         \
    calls.push_back({"ecdsa bp" #B " sign",                                    \
        [] { return gsec_ecdsa_brainpoolp##B##r1_sign(a, "sample", 6, sig); }}); \
    calls.push_back({"ecdsa bp" #B " sign digest", [] {                        \
      return gsec_ecdsa_brainpoolp##B##r1_sign_digest(                         \
          a, GSEC_HMAC_SHA256, digest, sizeof digest, sig);                    \
    }});                                                                       \
    calls.push_back({"ecdh bp" #B " keygen",                                   \
        [] { return gsec_ecdh_brainpoolp##B##r1_keygen(b, bpub); }});          \
    calls.push_back({"ecdh bp" #B " public",                                   \
        [] { return gsec_ecdh_brainpoolp##B##r1_public(b, bpub); }});          \
    calls.push_back({"ecdh bp" #B,                                             \
        [] { return gsec_ecdh_brainpoolp##B##r1(b, bpub, shared); }});         \
  } while (0)

#define MLKEM_CALLS(S)                                                        \
  do {                                                                        \
    static unsigned char ek[GSEC_MLKEM##S##_EK_LEN];                          \
    static unsigned char dk[GSEC_MLKEM##S##_DK_LEN];                          \
    static unsigned char ct[GSEC_MLKEM##S##_CT_LEN];                          \
    static unsigned char ss[GSEC_MLKEM##S##_SS_LEN];                          \
    calls.push_back({"mlkem" #S " keygen", [] {                               \
      GSEC_Result r = gsec_mlkem##S##_keygen(ek, dk);                         \
      if (r == GSEC_OK) {                                                     \
        r = gsec_mlkem##S##_encaps(ek, sizeof ek, ct, ss);                    \
      }                                                                       \
      return r;                                                               \
    }});                                                                      \
    calls.push_back({"mlkem" #S " keygen from seed", [] {                     \
      static const unsigned char seed[GSEC_MLKEM##S##_SEED_LEN] = {0x6b};     \
      return gsec_mlkem##S##_keygen_from_seed(seed, sizeof seed, ek, dk);     \
    }});                                                                      \
    calls.push_back({"mlkem" #S " decaps", [] {                               \
      return gsec_mlkem##S##_decaps(dk, sizeof dk, ct, sizeof ct, ss);        \
    }});                                                                      \
  } while (0)

#define MLDSA_CALLS(S)                                                        \
  do {                                                                        \
    static unsigned char seed[GSEC_MLDSA_SEED_LEN];                           \
    static unsigned char pk[GSEC_MLDSA##S##_PK_LEN];                          \
    static unsigned char sk[GSEC_MLDSA##S##_SK_LEN];                          \
    static unsigned char sig[GSEC_MLDSA##S##_SIG_LEN];                        \
    calls.push_back({"mldsa" #S " keygen",                                    \
        [] { return gsec_mldsa##S##_keygen(seed, pk, sk); }});                \
    calls.push_back({"mldsa" #S " keygen from seed",                          \
        [] { return gsec_mldsa##S##_keygen_from_seed(seed, pk, sk); }});      \
    calls.push_back({"mldsa" #S " public",                                    \
        [] { return gsec_mldsa##S##_public(sk, sizeof sk, pk); }});           \
    calls.push_back({"mldsa" #S " sign", [] {                                 \
      return gsec_mldsa##S##_sign(sk, sizeof sk, "x", 1, nullptr, 0, sig);    \
    }});                                                                      \
    calls.push_back({"mldsa" #S " sign deterministic", [] {                   \
      return gsec_mldsa##S##_sign_deterministic(                              \
          sk, sizeof sk, "x", 1, nullptr, 0, sig);                            \
    }});                                                                      \
  } while (0)

/* In an order that makes each key before it is used. */
std::vector<Named> private_calls(const RsaKey & k) {
  std::vector<Named> calls;
  CURVE_CALLS(256);
  CURVE_CALLS(384);
  CURVE_CALLS(521);
  BRAINPOOL_CALLS(256);
  BRAINPOOL_CALLS(384);
  BRAINPOOL_CALLS(512);

  static unsigned char x4s[GSEC_X448_LEN];
  static unsigned char x4p[GSEC_X448_LEN];
  static unsigned char x4k[GSEC_X448_LEN];
  calls.push_back({"x448 keygen", [] { return gsec_x448_keygen(x4s, x4p); }});
  calls.push_back({"x448 public", [] { return gsec_x448_public(x4s, x4p); }});
  calls.push_back({"x448", [] { return gsec_x448(x4s, x4p, x4k); }});

  static unsigned char seed448[GSEC_ED448_LEN];
  static unsigned char epub448[GSEC_ED448_LEN];
  static unsigned char esig448[GSEC_ED448_SIG_LEN];
  calls.push_back({"ed448 keygen",
      [] { return gsec_ed448_keygen(seed448, epub448); }});
  calls.push_back({"ed448 public",
      [] { return gsec_ed448_public(seed448, epub448); }});
  calls.push_back({"ed448 sign",
      [] { return gsec_ed448_sign(seed448, "x", 1, esig448); }});
  calls.push_back({"ed448 ctx sign", [] {
    return gsec_ed448_ctx_sign(seed448, "x", 1, "c", 1, esig448);
  }});
  calls.push_back({"ed448 ph sign", [] {
    return gsec_ed448_ph_sign(seed448, "x", 1, nullptr, 0, esig448);
  }});

  static unsigned char xs[GSEC_X25519_LEN];
  static unsigned char xp[GSEC_X25519_LEN];
  static unsigned char shared[GSEC_X25519_LEN];
  calls.push_back({"x25519 keygen", [] { return gsec_x25519_keygen(xs, xp); }});
  calls.push_back({"x25519 public", [] { return gsec_x25519_public(xs, xp); }});
  calls.push_back({"x25519", [] { return gsec_x25519(xs, xp, shared); }});

  static unsigned char seed[GSEC_ED25519_LEN];
  static unsigned char epub[GSEC_ED25519_LEN];
  static unsigned char esig[GSEC_ED25519_SIG_LEN];
  calls.push_back({"ed25519 keygen",
      [] { return gsec_ed25519_keygen(seed, epub); }});
  calls.push_back({"ed25519 public",
      [] { return gsec_ed25519_public(seed, epub); }});
  calls.push_back({"ed25519 sign",
      [] { return gsec_ed25519_sign(seed, "x", 1, esig); }});
  calls.push_back({"ed25519 ctx sign", [] {
    return gsec_ed25519_ctx_sign(seed, "x", 1, "c", 1, esig);
  }});
  calls.push_back({"ed25519 ph sign", [] {
    return gsec_ed25519_ph_sign(seed, "x", 1, nullptr, 0, esig);
  }});

  MLKEM_CALLS(512);
  MLKEM_CALLS(768);
  MLKEM_CALLS(1024);
  MLDSA_CALLS(44);
  MLDSA_CALLS(65);
  MLDSA_CALLS(87);

  static unsigned char spk[64];
  static unsigned char ssk[128];
  static unsigned char ssd[96];
  static Bytes ssig;
  static const uint32_t set = GSEC_SLHDSA_SHAKE_128F;
  ssig.assign(gsec_slhdsa_signature_len(set), 0);
  calls.push_back({"slhdsa keygen", [] {
    return gsec_slhdsa_keygen(set, spk, gsec_slhdsa_public_key_len(set), ssk,
        gsec_slhdsa_private_key_len(set));
  }});
  calls.push_back({"slhdsa keygen from seed", [] {
    return gsec_slhdsa_keygen_from_seed(set, ssd,
        gsec_slhdsa_seed_len(set), spk, gsec_slhdsa_public_key_len(set), ssk,
        gsec_slhdsa_private_key_len(set));
  }});
  calls.push_back({"slhdsa public", [] {
    return gsec_slhdsa_public(set, ssk, gsec_slhdsa_private_key_len(set), spk,
        gsec_slhdsa_public_key_len(set));
  }});
  calls.push_back({"slhdsa sign", [] {
    return gsec_slhdsa_sign(set, ssk, gsec_slhdsa_private_key_len(set), "x", 1,
        nullptr, 0, ssig.data(), ssig.size());
  }});
  calls.push_back({"slhdsa sign deterministic", [] {
    return gsec_slhdsa_sign_deterministic(set, ssk,
        gsec_slhdsa_private_key_len(set), "x", 1, nullptr, 0, ssig.data(),
        ssig.size());
  }});
  calls.push_back({"slhdsa sign prehash", [] {
    return gsec_slhdsa_sign_prehash(set, GSEC_SLHDSA_PREHASH_SHAKE128, ssk,
        gsec_slhdsa_private_key_len(set), "x", 1, nullptr, 0, ssig.data(),
        ssig.size());
  }});
  calls.push_back({"slhdsa sign prehash deterministic", [] {
    return gsec_slhdsa_sign_prehash_deterministic(set,
        GSEC_SLHDSA_PREHASH_SHAKE128, ssk, gsec_slhdsa_private_key_len(set),
        "x", 1, nullptr, 0, ssig.data(), ssig.size());
  }});

  static GSEC_RsaPrivateKey * made = nullptr;
  static Bytes sig, cipher, oaep, out, parts_buf;
  static Bytes digest(32, 7), salt(32, 9);
  static size_t got = 0;
  sig.assign(k.n.size(), 0);
  cipher.assign(k.n.size(), 0);
  oaep.assign(k.n.size(), 0);
  out.assign(k.n.size(), 0);
  parts_buf.assign(16 * k.n.size(), 0);
  EXPECT_EQ(gsec_rsa_pkcs1_v15_encrypt(k.n.data(), k.n.size(), k.e.data(),
                k.e.size(), "secret", 6, cipher.data(), cipher.size()),
      GSEC_OK);
  EXPECT_EQ(gsec_rsa_oaep_encrypt(GSEC_RSA_SHA256, k.n.data(), k.n.size(),
                k.e.data(), k.e.size(), nullptr, 0, "secret", 6, oaep.data(),
                oaep.size()),
      GSEC_OK);
  calls.push_back({"rsa key new", [&k] {
    const GSEC_RsaPrivateParts parts = {k.n.data(), k.n.size(), k.e.data(),
        k.e.size(), k.d.data(), k.d.size(), k.p.data(), k.p.size(), k.q.data(),
        k.q.size(), k.dp.data(), k.dp.size(), k.dq.data(), k.dq.size(),
        k.qinv.data(), k.qinv.size()};
    gsec_rsa_private_key_free(made);
    return gsec_rsa_private_key_new(&parts, &made);
  }});
  calls.push_back({"rsa key export", [] {
    GSEC_RsaPrivateParts parts;
    return gsec_rsa_private_key_export(
        made, parts_buf.data(), parts_buf.size(), &parts);
  }});

#define KEY_PARTS                                                             \
  k.n.data(), k.n.size(), k.e.data(), k.e.size(), k.d.data(), k.d.size()
  calls.push_back({"rsa pkcs1 sign", [&k] {
    return gsec_rsa_private_pkcs1_v15_sign(
        GSEC_RSA_SHA256, KEY_PARTS, "x", 1, sig.data(), sig.size());
  }});
  calls.push_back({"rsa pkcs1 sign digest", [&k] {
    return gsec_rsa_private_pkcs1_v15_sign_digest(GSEC_RSA_SHA256, KEY_PARTS,
        digest.data(), digest.size(), sig.data(), sig.size());
  }});
  calls.push_back({"rsa pss sign", [&k] {
    return gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
        KEY_PARTS, "x", 1, sig.data(), sig.size(), salt.data(), salt.size());
  }});
  calls.push_back({"rsa pss sign digest", [&k] {
    return gsec_rsa_private_pss_sign_digest(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
        KEY_PARTS, digest.data(), digest.size(), sig.data(), sig.size(),
        salt.data(), salt.size());
  }});
  calls.push_back({"rsa pss sign random", [&k] {
    return gsec_rsa_private_pss_sign_random(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
        KEY_PARTS, "x", 1, sig.data(), sig.size());
  }});
  calls.push_back({"rsa pss sign digest random", [&k] {
    return gsec_rsa_private_pss_sign_digest_random(GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, KEY_PARTS, digest.data(), digest.size(), sig.data(),
        sig.size());
  }});
  calls.push_back({"rsa pkcs1 decrypt", [&k] {
    return gsec_rsa_pkcs1_v15_decrypt(KEY_PARTS, cipher.data(), cipher.size(),
        out.data(), out.size(), &got);
  }});
  calls.push_back({"rsa pkcs1 decrypt fixed", [&k] {
    return gsec_rsa_pkcs1_v15_decrypt_fixed(
        KEY_PARTS, cipher.data(), cipher.size(), out.data(), 6);
  }});
  calls.push_back({"rsa pkcs1 decrypt implicit", [&k] {
    return gsec_rsa_pkcs1_v15_decrypt_implicit(
        KEY_PARTS, cipher.data(), cipher.size(), out.data(), 6);
  }});
  calls.push_back({"rsa oaep decrypt", [&k] {
    return gsec_rsa_oaep_decrypt(GSEC_RSA_SHA256, KEY_PARTS, nullptr, 0,
        oaep.data(), oaep.size(), out.data(), out.size(), &got);
  }});
  calls.push_back({"rsa oaep mgf decrypt", [&k] {
    return gsec_rsa_oaep_mgf_decrypt(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
        KEY_PARTS, nullptr, 0, oaep.data(), oaep.size(), out.data(),
        out.size(), &got);
  }});
#undef KEY_PARTS
  calls.push_back({"rsa key pkcs1 sign", [] {
    return gsec_rsa_private_key_pkcs1_v15_sign(
        made, GSEC_RSA_SHA256, "x", 1, sig.data(), sig.size());
  }});
  calls.push_back({"rsa key pkcs1 sign digest", [] {
    return gsec_rsa_private_key_pkcs1_v15_sign_digest(made, GSEC_RSA_SHA256,
        digest.data(), digest.size(), sig.data(), sig.size());
  }});
  calls.push_back({"rsa key pss sign", [] {
    return gsec_rsa_private_key_pss_sign(made, GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, "x", 1, sig.data(), sig.size(), salt.data(),
        salt.size());
  }});
  calls.push_back({"rsa key pss sign digest", [] {
    return gsec_rsa_private_key_pss_sign_digest(made, GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, digest.data(), digest.size(), sig.data(),
        sig.size(), salt.data(), salt.size());
  }});
  calls.push_back({"rsa key pss sign random", [] {
    return gsec_rsa_private_key_pss_sign_random(made, GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, "x", 1, sig.data(), sig.size());
  }});
  calls.push_back({"rsa key pss sign digest random", [] {
    return gsec_rsa_private_key_pss_sign_digest_random(made, GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, digest.data(), digest.size(), sig.data(),
        sig.size());
  }});
  calls.push_back({"rsa key pkcs1 decrypt", [] {
    return gsec_rsa_private_key_pkcs1_v15_decrypt(
        made, cipher.data(), cipher.size(), out.data(), out.size(), &got);
  }});
  calls.push_back({"rsa key pkcs1 decrypt fixed", [] {
    return gsec_rsa_private_key_pkcs1_v15_decrypt_fixed(
        made, cipher.data(), cipher.size(), out.data(), 6);
  }});
  calls.push_back({"rsa key pkcs1 decrypt implicit", [] {
    return gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(
        made, cipher.data(), cipher.size(), out.data(), 6);
  }});
  calls.push_back({"rsa key oaep decrypt", [] {
    return gsec_rsa_private_key_oaep_decrypt(made, GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, nullptr, 0, oaep.data(), oaep.size(), out.data(),
        out.size(), &got);
  }});
  /* Last: a key generation is by far the slowest of them. */
  calls.push_back({"rsa keygen", [] {
    GSEC_RsaPrivateKey * fresh = nullptr;
    const GSEC_Result r = gsec_rsa_keygen(2048, nullptr, 0, &fresh);
    gsec_rsa_private_key_free(fresh);
    return r;
  }});
  return calls;
}

#define NEEDS_PRIVATE_STACK()                                                 \
  ASSERT_EQ(gsec_private_stack_prepare(), GSEC_OK)

}  // namespace

TEST(PrivateStack, NothingIsLeftOnTheStack) {
  NEEDS_PRIVATE_STACK();
  RsaKey key;
  ASSERT_TRUE(load_rsa(&key));
  for (const Named & call : private_calls(key)) {
    SCOPED_TRACE(call.name);
    const unsigned long before = private_stack_runs();
    ASSERT_EQ(call.call(), GSEC_OK);
    /* The ML-KEM keygen row also encapsulates, which uses no private key. */
    ASSERT_EQ(private_stack_runs(), before + 1) << "not on the private stack";
    ASSERT_TRUE(stacks_are_clean());
  }
}

TEST(PrivateStack, APublicKeyCallStaysOnTheCallersStack) {
  NEEDS_PRIVATE_STACK();
  unsigned char pub[GSEC_ECDSA_P256_PUBLIC_LEN];
  unsigned char sig[GSEC_ECDSA_P256_SIG_LEN];
  ASSERT_EQ(gsec_ecdsa_p256_public(kScalar, pub), GSEC_OK);
  ASSERT_EQ(gsec_ecdsa_p256_sign(kScalar, "sample", 6, sig), GSEC_OK);
  const unsigned long before = private_stack_runs();
  ASSERT_EQ(gsec_ecdsa_p256_verify(pub, "sample", 6, sig), GSEC_OK);
  ASSERT_EQ(private_stack_runs(), before);
}

#if defined(__linux__)
/* A handler run in the middle of a call goes deeper than any fixed clear.
 * With the private stacks it runs on one, and what it wrote is gone; without
 * them the call returns and it is still there. */
TEST(PrivateStack, WhatAHandlerLeftDuringACallIsGone) {
  NEEDS_PRIVATE_STACK();
  const Handler handler(deep_handler, 0);

  g_in_call = raise_usr1;
  ASSERT_EQ(keygen(), GSEC_OK);
  ASSERT_NE(g_mark_at, 0u) << "the handler did not run during the call";
  ASSERT_TRUE(on_private_stack(reinterpret_cast<void *>(g_handler_at)));
  EXPECT_FALSE(mark_is_at(g_mark_at));
  EXPECT_TRUE(stacks_are_clean());

#if !defined(GSEC_UNDER_ASAN) && !defined(GSEC_UNDER_TSAN)
  /* The control, on a thread of its own so that nothing runs below the call
   * between it and the look. */
  struct Seen {
    GSEC_Result result;
    bool there;
  } seen = {GSEC_ERR_INTERNAL, false};
  private_stack_set_off(1);
  g_in_call = raise_usr1;
  g_mark_at = 0;
  pthread_attr_t attr;
  pthread_t thread;
  Bytes memory(512 * 1024);
  ASSERT_EQ(pthread_attr_init(&attr), 0);
  ASSERT_EQ(pthread_attr_setstack(&attr, memory.data(), memory.size()), 0);
  ASSERT_EQ(pthread_create(&thread, &attr, [](void * p) -> void * {
    Seen * s = static_cast<Seen *>(p);
    unsigned char scalar[GSEC_ECDSA_P256_LEN];
    unsigned char pub[GSEC_ECDSA_P256_PUBLIC_LEN];
    s->result = gsec_ecdsa_p256_keygen(scalar, pub);
    s->there = g_mark_at != 0 && mark_is_at(g_mark_at);
    return nullptr;
  }, &seen), 0);
  ASSERT_EQ(pthread_join(thread, nullptr), 0);
  pthread_attr_destroy(&attr);
  private_stack_set_off(0);
  EXPECT_EQ(seen.result, GSEC_OK);
  EXPECT_TRUE(seen.there) << "the control: a fixed clear should not reach this";
#endif
}

TEST(PrivateStack, AHandlerOnAnAlternateStackLeavesTheProgramsStackAlone) {
  NEEDS_PRIVATE_STACK();
  /* One no larger than the library's own, and one that is. */
  for (const size_t size : {size_t(64 * 1024), size_t(256 * 1024)}) {
    SCOPED_TRACE(size);
    const AltStack app(size);
    const Handler handler(deep_handler, SA_ONSTACK);

    g_in_call = raise_usr1;
    ASSERT_EQ(keygen(), GSEC_OK);
    ASSERT_NE(g_handler_at, 0u) << "the handler did not run during the call";
    const unsigned char * stack;
    const unsigned char * alt;
    size_t stack_size;
    size_t alt_size;
    ASSERT_TRUE(private_stack_ranges(&stack, &stack_size, &alt, &alt_size));
    ASSERT_NE(alt, nullptr);
    EXPECT_GE(alt_size, size);
    EXPECT_TRUE(within(reinterpret_cast<void *>(g_handler_at), alt, alt_size))
        << "the handler did not run on the library's alternate stack";
    EXPECT_FALSE(app.holds_mark());
    EXPECT_EQ(nonzero(app.mem.data(), app.mem.size()), 0u);
    EXPECT_TRUE(stacks_are_clean());
    EXPECT_TRUE(app.is_current()) << "the program's alternate stack is not back";

    /* The control. */
    private_stack_set_off(1);
    g_in_call = raise_usr1;
    g_handler_at = 0;
    ASSERT_EQ(keygen(), GSEC_OK);
    private_stack_set_off(0);
    EXPECT_TRUE(app.holds_mark())
        << "the control: without it the handler's stack is the program's";
  }
}

namespace {
volatile sig_atomic_t g_handler_signed = 0;
void signing_handler(int) {
  g_handler_signed = signs_correctly() ? 1 : -1;
}
}  // namespace

TEST(PrivateStack, AHandlerDuringACallMaySign) {
  NEEDS_PRIVATE_STACK();
  for (const int flags : {0, SA_ONSTACK}) {
    SCOPED_TRACE(flags);
    const AltStack app(128 * 1024);
    const Handler handler(signing_handler, flags);
    g_handler_signed = 0;
    g_in_call = raise_usr1;
    const unsigned long before = private_stack_runs();
    ASSERT_EQ(keygen(), GSEC_OK);
    EXPECT_EQ(g_handler_signed, 1);
    /* keygen(), the helper, makes two calls; the handler's two ran inside
     * the first. */
    EXPECT_EQ(private_stack_runs(), before + 2);
    EXPECT_TRUE(stacks_are_clean());
    EXPECT_TRUE(app.is_current());
  }
}

/* On the alternate stack already: moving to another stack would let the next
 * handler be given the top of the one the caller is on. */
TEST(PrivateStack, ACallFromTheAlternateStackStaysThere) {
  NEEDS_PRIVATE_STACK();
  const AltStack app(128 * 1024);
  const Handler handler(signing_handler, SA_ONSTACK);
  g_handler_signed = 0;
  const unsigned long before = private_stack_runs();
  raise(SIGUSR1);
  EXPECT_EQ(g_handler_signed, 1);
  EXPECT_EQ(private_stack_runs(), before);
  EXPECT_TRUE(app.is_current());
}

/* A cancel that arrives during a call acts after it: unwinding stops at the
 * first frame of a private stack. */
TEST(PrivateStack, ACancelWaitsForTheCall) {
  static GSEC_Result result;
  static int finished;
  result = GSEC_ERR_INTERNAL;
  finished = 0;
  pthread_t thread;
  ASSERT_EQ(pthread_create(&thread, nullptr, [](void *) -> void * {
    unsigned char scalar[GSEC_ECDSA_P256_LEN];
    unsigned char pub[GSEC_ECDSA_P256_PUBLIC_LEN];
    g_in_call = [] {
      pthread_cancel(pthread_self());
      pthread_testcancel();
      finished = 1;
    };
    result = gsec_ecdsa_p256_keygen(scalar, pub);
    pthread_testcancel();
    finished = 2;
    return nullptr;
  }, nullptr), 0);
  void * how = nullptr;
  ASSERT_EQ(pthread_join(thread, &how), 0);
  EXPECT_EQ(how, PTHREAD_CANCELED);
  EXPECT_EQ(finished, 1);
  EXPECT_EQ(result, GSEC_OK);
}

#if defined(__GLIBC__)
TEST(PrivateStack, ABacktraceFromInsideACallEnds) {
  NEEDS_PRIVATE_STACK();
  static int frames;
  frames = 0;
  g_in_call = [] {
    void * trace[64];
    frames = backtrace(trace, 64);
  };
  ASSERT_EQ(keygen(), GSEC_OK);
  EXPECT_GT(frames, 0);
  EXPECT_LT(frames, 64);
}
#endif
#endif /* __linux__ */

TEST(PrivateStack, EveryThreadHasItsOwn) {
  std::vector<pthread_t> threads(8);
  static int failed;
  failed = 0;
  for (pthread_t & t : threads) {
    ASSERT_EQ(pthread_create(&t, nullptr, [](void *) -> void * {
      for (int i = 0; i < 8; i++) {
        if (!signs_correctly() || !stacks_are_clean()) {
          __atomic_store_n(&failed, 1, __ATOMIC_RELAXED);
        }
      }
      return nullptr;
    }, nullptr), 0);
  }
  for (const pthread_t t : threads) {
    ASSERT_EQ(pthread_join(t, nullptr), 0);
  }
  EXPECT_EQ(failed, 0);
}

#if defined(__linux__) && !defined(GSEC_UNDER_ASAN) && !defined(GSEC_UNDER_TSAN)
namespace {
size_t mappings() {
  std::ifstream maps("/proc/self/maps");
  std::string line;
  size_t n = 0;
  while (std::getline(maps, line)) {
    n++;
  }
  return n;
}
}  // namespace

TEST(PrivateStack, AThreadsStacksAreFreedWithIt) {
  const auto sign_on_a_thread = [] {
    pthread_t t;
    ASSERT_EQ(pthread_create(&t, nullptr, [](void *) -> void * {
      const AltStack app(64 * 1024);
      EXPECT_TRUE(signs_correctly());
      return nullptr;
    }, nullptr), 0);
    ASSERT_EQ(pthread_join(t, nullptr), 0);
  };
  for (int i = 0; i < 8; i++) {
    sign_on_a_thread();
  }
  const size_t before = mappings();
  for (int i = 0; i < 200; i++) {
    sign_on_a_thread();
  }
  /* Each leaked thread would add at least two. */
  EXPECT_LT(mappings(), before + 100);
}
#endif

/* Not under ThreadSanitizer, which reports a race in the child between the two
 * sides of a fiber switch, one thread. */
#if !defined(GSEC_UNDER_TSAN)
TEST(PrivateStack, AForkedChildSigns) {
  ASSERT_TRUE(signs_correctly());
  const pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    _exit(signs_correctly() && stacks_are_clean() ? 0 : 1);
  }
  int status = 0;
  ASSERT_EQ(waitpid(child, &status, 0), child);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
  EXPECT_TRUE(signs_correctly());
}
#endif

#if defined(__linux__) && !defined(GSEC_UNDER_ASAN) && !defined(GSEC_UNDER_TSAN)
/* No memory for a stack: the call runs on the caller's and succeeds, and
 * gsec_private_stack_prepare says why. */
TEST(PrivateStack, ACallWithoutMemoryForAStackStillSucceeds) {
  if (std::getenv("GSEC_TEST_SLOW_TOOL") != nullptr) {
    GTEST_SKIP() << "an address-space limit stops Valgrind itself";
  }
  static int status;
  status = -1;
  /* A new thread, which has no stack yet, and a child of it, so that the
   * limit is that child's alone. */
  pthread_t thread;
  ASSERT_EQ(pthread_create(&thread, nullptr, [](void *) -> void * {
    const pid_t child = fork();
    if (child == 0) {
      struct rlimit limit;
      getrlimit(RLIMIT_AS, &limit);
      const rlim_t was = limit.rlim_cur;
      limit.rlim_cur = 0;
      if (setrlimit(RLIMIT_AS, &limit) != 0) {
        _exit(10);
      }
      if (gsec_private_stack_prepare() != GSEC_ERR_OOM) {
        _exit(11);
      }
      if (!signs_correctly() || private_stack_runs() != 0) {
        _exit(12);
      }
      limit.rlim_cur = was;
      if (setrlimit(RLIMIT_AS, &limit) != 0 ||
          gsec_private_stack_prepare() != GSEC_OK || !signs_correctly() ||
          private_stack_runs() == 0) {
        _exit(13);
      }
      _exit(0);
    }
    if (child > 0) {
      waitpid(child, &status, 0);
    }
    return nullptr;
  }, nullptr), 0);
  ASSERT_EQ(pthread_join(thread, nullptr), 0);
  ASSERT_TRUE(WIFEXITED(status)) << status;
  EXPECT_EQ(WEXITSTATUS(status), 0);
}
#endif

TEST(PrivateStack, ACallFromAProgramsOwnFiberUsesIt) {
  NEEDS_PRIVATE_STACK();
  static bool good;
  good = false;
  GCU_Fiber * fiber = nullptr;
  ASSERT_EQ(gcu_fiber_create(&fiber,
                [](void *) { good = signs_correctly(); }, nullptr,
                GCU_FIBER_DEFAULT_STACK_SIZE, nullptr),
      GCU_FIBER_OK);
  const unsigned long before = private_stack_runs();
  ASSERT_EQ(gcu_fiber_switch_to(fiber), GCU_FIBER_OK);
  EXPECT_TRUE(good);
  EXPECT_GT(private_stack_runs(), before);
  EXPECT_TRUE(gcu_fiber_is_finished(fiber));
  EXPECT_EQ(gcu_fiber_destroy(fiber), GCU_FIBER_OK);
}

/* What the operation runs in is below what the wipe leaves alone. */
namespace {
uintptr_t g_probe_frame = 0;
GSEC_Result probe(void *) {
  g_probe_frame = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  return GSEC_OK;
}
}  // namespace

TEST(PrivateStack, AnOperationRunsWhollyInWhatIsWiped) {
  NEEDS_PRIVATE_STACK();
  ASSERT_EQ(private_stack_run(probe, nullptr), GSEC_OK);
  const unsigned char * stack;
  const unsigned char * alt;
  size_t stack_size;
  size_t alt_size;
  ASSERT_TRUE(private_stack_ranges(&stack, &stack_size, &alt, &alt_size));
  EXPECT_GT(g_probe_frame, reinterpret_cast<uintptr_t>(stack));
  EXPECT_LE(g_probe_frame, reinterpret_cast<uintptr_t>(stack) + stack_size)
      << "the operation's first frame is above the wiped part";
}

TEST(PrivateStack, PrepareReservesTheAlternateStackToo) {
  pthread_t t;
  ASSERT_EQ(pthread_create(&t, nullptr, [](void *) -> void * {
    const AltStack app(256 * 1024);
    const unsigned char * stack;
    const unsigned char * alt = nullptr;
    size_t stack_size;
    size_t alt_size = 0;
    EXPECT_EQ(gsec_private_stack_prepare(), GSEC_OK);
    EXPECT_TRUE(private_stack_ranges(&stack, &stack_size, &alt, &alt_size));
    EXPECT_NE(alt, nullptr);
    EXPECT_GE(alt_size, size_t(256 * 1024));
    return nullptr;
  }, nullptr), 0);
  ASSERT_EQ(pthread_join(t, nullptr), 0);
}

#if defined(__linux__)
namespace {
#if !defined(SS_AUTODISARM)
#define SS_AUTODISARM (1U << 31)
#endif
stack_t g_during;
void look_at_alt_stack() {
  sigaltstack(nullptr, &g_during);
}
/* Whether the page holding p has memory behind it. */
bool resident(const unsigned char * p) {
  const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  unsigned char in = 0;
  const uintptr_t at = reinterpret_cast<uintptr_t>(p) & ~(page - 1);
  EXPECT_EQ(mincore(reinterpret_cast<void *>(at), page, &in), 0);
  return (in & 1) != 0;
}
}  // namespace

TEST(PrivateStack, TheSubstituteKeepsAutodisarm) {
  NEEDS_PRIVATE_STACK();
  const AltStack app(128 * 1024, static_cast<int>(SS_AUTODISARM));
  if (!app.ok) {
    GTEST_SKIP() << "no SS_AUTODISARM here";
  }
  std::memset(&g_during, 0, sizeof g_during);
  g_in_call = look_at_alt_stack;
  ASSERT_EQ(keygen(), GSEC_OK);
  EXPECT_NE(g_during.ss_sp, static_cast<const void *>(app.mem.data()));
  EXPECT_NE(static_cast<unsigned>(g_during.ss_flags) & SS_AUTODISARM, 0u);
}

/* A large alternate stack costs a call nothing until a signal is taken. */
TEST(PrivateStack, AnAlternateStackNothingRanOnIsNotReadThrough) {
  if (std::getenv("GSEC_TEST_SLOW_TOOL") != nullptr) {
    GTEST_SKIP() << "Valgrind has its own idea of what is in memory";
  }
  pthread_t t;
  ASSERT_EQ(pthread_create(&t, nullptr, [](void *) -> void * {
    const AltStack app(32 * 1024 * 1024);
    const unsigned char * stack;
    const unsigned char * alt = nullptr;
    size_t stack_size;
    size_t alt_size = 0;
    EXPECT_TRUE(signs_correctly());
    EXPECT_TRUE(private_stack_ranges(&stack, &stack_size, &alt, &alt_size));
    if (alt == nullptr) {
      ADD_FAILURE() << "no substitute stack";
      return nullptr;
    }
    EXPECT_FALSE(resident(alt + alt_size / 2));
    /* The control, and a signal taken is still wiped after. */
    const Handler handler(deep_handler, SA_ONSTACK);
    g_in_call = raise_usr1;
    EXPECT_EQ(keygen(), GSEC_OK);
    EXPECT_NE(g_handler_at, 0u);
    EXPECT_TRUE(resident(alt + alt_size / 2));
    EXPECT_TRUE(stacks_are_clean());
    return nullptr;
  }, nullptr), 0);
  ASSERT_EQ(pthread_join(t, nullptr), 0);
}
#endif

#if defined(GSEC_INTERPOSE)
namespace {
volatile sig_atomic_t g_wiped_when_delivered = 0;
void note_whether_wiped(int) {
  g_wiped_when_delivered = stacks_are_clean() ? 1 : -1;
}
}  // namespace

/* A signal raised between the operation and the end of the wipe is taken after
 * it: a handler run before would save registers that the wipe holds. */
TEST(PrivateStack, ASignalDuringTheWipeWaitsForIt) {
  NEEDS_PRIVATE_STACK();
  const Handler handler(note_whether_wiped, 0);
  g_wiped_when_delivered = 0;
  g_raise_at_yield = 1;
  ASSERT_EQ(keygen(), GSEC_OK);
  EXPECT_EQ(g_wiped_when_delivered, 1) << "raised as the fiber switched away";

  /* As the program's alternate stack is put back, before either wipe. */
  const AltStack app(128 * 1024);
  g_wiped_when_delivered = 0;
  g_raise_at_alt = app.mem.data();
  ASSERT_EQ(keygen(), GSEC_OK);
  g_raise_at_alt = nullptr;
  EXPECT_EQ(g_wiped_when_delivered, 1) << "raised before the wipes";
}

#if defined(GSEC_VECTORS)
namespace {
bool vectors_are_zero() {
  for (const unsigned char byte : g_vectors) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}
}  // namespace

/* What the operation and the wipe left in the registers is gone before
 * anything could save it: before the switch back, and before the mask that
 * holds signals off is lifted. */
TEST(PrivateStack, TheRegistersAreClearedBeforeAnythingCanSaveThem) {
  NEEDS_PRIVATE_STACK();
  unsigned char scalar[GSEC_ECDSA_P256_LEN];
  unsigned char pub[GSEC_ECDSA_P256_PUBLIC_LEN];

  /* The control: the reading sees what is there. */
  fill_vectors();
  read_vectors();
  ASSERT_FALSE(vectors_are_zero());

  std::memset(g_vectors, 0x5a, sizeof g_vectors);
  g_in_call = fill_vectors;
  g_read_at_yield = 1;
  ASSERT_EQ(gsec_ecdsa_p256_keygen(scalar, pub), GSEC_OK);
  EXPECT_TRUE(vectors_are_zero()) << "as the fiber switched away";

  std::memset(g_vectors, 0x5a, sizeof g_vectors);
  g_in_call = fill_vectors;
  g_read_at_restore = 1;
  ASSERT_EQ(gsec_ecdsa_p256_keygen(scalar, pub), GSEC_OK);
  EXPECT_TRUE(vectors_are_zero()) << "as the signal mask was restored";
}
#endif
#endif /* GSEC_INTERPOSE */

#if defined(__linux__) && !defined(GSEC_UNDER_ASAN) && !defined(GSEC_UNDER_TSAN)
/* A handler that ends its thread in the middle of a call leaves a fiber that
 * cutil will not destroy. The library unmaps its stacks all the same, and puts
 * the program's alternate stack back. */
namespace {
pthread_key_t g_after_key;
unsigned char g_exit_alt[64 * 1024];
int g_alt_was_back = 0;
void after_the_library(void *) {
  stack_t now;
  g_alt_was_back += sigaltstack(nullptr, &now) == 0 &&
      now.ss_sp == static_cast<void *>(g_exit_alt);
}
void exit_the_thread(int) {
  pthread_exit(nullptr);
}
void * end_in_a_call(void * with_alt) {
  if (with_alt != nullptr) {
    stack_t mine;
    std::memset(&mine, 0, sizeof mine);
    mine.ss_sp = g_exit_alt;
    mine.ss_size = sizeof g_exit_alt;
    sigaltstack(&mine, nullptr);
  }
  /* Its key is older than this one, so its destructor runs first. */
  if (gsec_private_stack_prepare() != GSEC_OK ||
      pthread_setspecific(g_after_key, with_alt) != 0) {
    return nullptr;
  }
  unsigned char scalar[GSEC_ECDSA_P256_LEN];
  unsigned char pub[GSEC_ECDSA_P256_PUBLIC_LEN];
  g_in_call = raise_usr1;
  (void)gsec_ecdsa_p256_keygen(scalar, pub);
  return &g_alt_was_back; /* Not reached. */
}
}  // namespace

TEST(PrivateStack, AThreadEndedByAHandlerDuringACallFreesItsStacks) {
  /* The slow tools' runs skip it for another reason too: qemu-user cannot
   * unwind pthread_exit out of a signal handler on any thread, and crashes
   * (i386) or hangs (s390x). */
  if (std::getenv("GSEC_TEST_SLOW_TOOL") != nullptr) {
    GTEST_SKIP() << "cutil's record of the fiber stays allocated";
  }
  NEEDS_PRIVATE_STACK();
  ASSERT_EQ(pthread_key_create(&g_after_key, after_the_library), 0);
  for (const bool with_alt : {false, true}) {
    SCOPED_TRACE(with_alt);
    const Handler handler(exit_the_thread, with_alt ? SA_ONSTACK : 0);
    const auto one = [with_alt] {
      pthread_t t;
      void * how = &g_exit_alt;
      ASSERT_EQ(pthread_create(&t, nullptr, end_in_a_call,
                    with_alt ? static_cast<void *>(g_exit_alt) : nullptr),
          0);
      ASSERT_EQ(pthread_join(t, &how), 0);
      ASSERT_EQ(how, nullptr) << "the handler did not end the thread";
    };
    for (int i = 0; i < 8; i++) {
      one();
    }
    g_alt_was_back = 0;
    const size_t before = mappings();
    for (int i = 0; i < 200; i++) {
      one();
    }
    /* Each stack left behind would add at least two. */
    EXPECT_LT(mappings(), before + 100);
    if (with_alt) {
      EXPECT_EQ(g_alt_was_back, 200);
    }
    EXPECT_TRUE(signs_correctly());
  }
  pthread_key_delete(g_after_key);
}
#endif

#if defined(__linux__) && !defined(GSEC_UNDER_TSAN)
/* What the library's destructor does, and the one-way switch: each in a child,
 * since neither can be undone. */
namespace {
/* The exit status of fn run in a child, or -1. */
int in_a_child(int (*fn)()) {
  const pid_t child = fork();
  if (child == 0) {
    _exit(fn());
  }
  int status = 0;
  if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)) {
    return -1;
  }
  return WEXITSTATUS(status);
}

volatile sig_atomic_t g_during_free = 0;
void sign_while_freeing(int) {
  const unsigned char * stack;
  const unsigned char * alt;
  size_t stack_size;
  size_t alt_size;
  const unsigned long before = private_stack_runs();
  const bool had = private_stack_ranges(&stack, &stack_size, &alt, &alt_size);
  g_during_free =
      !had && signs_correctly() && private_stack_runs() == before ? 1 : -1;
}

pthread_barrier_t g_barrier;
}  // namespace

TEST(PrivateStack, AHandlerWhileTheStacksAreFreedDoesNotUseThem) {
  NEEDS_PRIVATE_STACK();
  ASSERT_TRUE(signs_correctly());
  EXPECT_EQ(in_a_child([]() -> int {
    const Handler handler(sign_while_freeing, 0);
    g_in_destroy = raise_usr1;
    private_stack_close();
    return g_during_free == 1 ? 0 : 1;
  }), 0);
}

TEST(PrivateStack, AfterTheDestructorNoStackIsMadeOrFreed) {
  NEEDS_PRIVATE_STACK();
  EXPECT_EQ(in_a_child([]() -> int {
    pthread_t t;
    pthread_barrier_init(&g_barrier, nullptr, 2);
    if (pthread_create(&t, nullptr, [](void *) -> void * {
          (void)signs_correctly();
          pthread_barrier_wait(&g_barrier);
          pthread_barrier_wait(&g_barrier);
          return nullptr;
        }, nullptr) != 0) {
      return 2;
    }
    pthread_barrier_wait(&g_barrier);
    private_stack_close();
    g_fibers_made = 0;
    g_fibers_destroyed = 0;
    pthread_barrier_wait(&g_barrier);
    pthread_join(t, nullptr);
    if (g_fibers_destroyed != 0) {
      return 3; /* A destructor of the unloaded library ran. */
    }
    const unsigned long before = private_stack_runs();
    if (gsec_private_stack_prepare() == GSEC_OK || !signs_correctly() ||
        private_stack_runs() != before) {
      return 4;
    }
    return g_fibers_made == 0 ? 0 : 5;
  }), 0);
}

TEST(PrivateStack, DisabledCallsStayOnTheCallersStack) {
  EXPECT_EQ(in_a_child([]() -> int {
    if (gsec_private_stack_disable() != GSEC_OK) {
      return 2;
    }
    g_fibers_made = 0;
    const unsigned long before = private_stack_runs();
    if (!signs_correctly() || private_stack_runs() != before) {
      return 3;
    }
    if (gsec_private_stack_prepare() != GSEC_ERR_UNSUPPORTED) {
      return 4;
    }
    /* The program's alternate stack is the one a handler gets. */
    const AltStack app(64 * 1024);
    const Handler handler(deep_handler, SA_ONSTACK);
    g_in_call = raise_usr1;
    if (keygen() != GSEC_OK || !app.holds_mark()) {
      return 5;
    }
    return g_fibers_made == 0 ? 0 : 6;
  }), 0);
  /* The parent's are as they were. */
  EXPECT_EQ(gsec_private_stack_prepare(), GSEC_OK);
}
#endif

#else /* !GSEC_PRIVATE_STACK */

/* Windows, macOS and processors without cutil fibers. */
TEST(PrivateStack, NothingIsLeftOnTheStack) {
  unsigned char scalar[GSEC_ECDSA_P256_LEN];
  unsigned char pub[GSEC_ECDSA_P256_PUBLIC_LEN];
  EXPECT_EQ(gsec_private_stack_prepare(), GSEC_ERR_UNSUPPORTED);
  EXPECT_EQ(gsec_ecdsa_p256_keygen(scalar, pub), GSEC_OK);
  EXPECT_EQ(private_stack_runs(), 0u);
  EXPECT_EQ(gsec_private_stack_disable(), GSEC_OK);
  EXPECT_EQ(gsec_ecdsa_p256_keygen(scalar, pub), GSEC_OK);
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
