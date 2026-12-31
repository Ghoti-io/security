/**
 * @file
 *
 * ML-DSA-44, -65 and -87 (FIPS 204): NIST's ACVP sets, the arithmetic against
 * the definitions, the bounds every signature has to meet, each way a public
 * key, signature or private key is refused, the aliasing rules the header
 * states, and the wipes of the outputs, the working memory and the stack.
 *
 * The functions of section 6 are internal (src/mldsa/mldsa.h), reached
 * through the static archive the tests link.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "vec_reader.h"

#include <ghoti.io/security/mldsa.h>

extern "C" {
#include "../../src/mldsa/mldsa.h"
#include "../../src/sha3/sha3.h"
}

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <map>
#include <random>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

#if !defined(GSEC_TEST_ASAN)
#include "stack_scan.h"
#include "private_stack_off.h"
#endif

using gsectest::Bytes;
using gsectest::VecCase;

#if defined(__linux__)
namespace {
bool g_fail_random = false;
}

/* The kernel generator, made to fail on request. The tests link the static
 * archive, so this definition is the getrandom the library calls. */
extern "C" ssize_t getrandom(void * buf, size_t n, unsigned flags) {
  if (g_fail_random) {
    errno = EIO;
    return -1;
  }
  return static_cast<ssize_t>(syscall(SYS_getrandom, buf, n, flags));
}
#endif

namespace {

constexpr uint32_t kQ = MLDSA_Q;
constexpr size_t kSeed = GSEC_MLDSA_SEED_LEN;

/* One parameter set's public functions, so that every test runs on each. */
struct Set {
  const char * name;
  const MldsaParams * p;
  size_t pk, sk, sig;
  GSEC_Result (*keygen)(void *, void *, void *);
  GSEC_Result (*from_seed)(const void *, void *, void *);
  GSEC_Result (*public_key)(const void *, size_t, void *);
  GSEC_Result (*sign)(const void *, size_t, const void *, size_t,
      const void *, size_t, void *);
  GSEC_Result (*sign_det)(const void *, size_t, const void *, size_t,
      const void *, size_t, void *);
  GSEC_Result (*verify)(const void *, size_t, const void *, size_t,
      const void *, size_t, const void *, size_t);
};

#define SET(n)                                                               \
  {"mldsa" #n, &mldsa##n##_params, GSEC_MLDSA##n##_PK_LEN,                  \
      GSEC_MLDSA##n##_SK_LEN, GSEC_MLDSA##n##_SIG_LEN, gsec_mldsa##n##_keygen, \
      gsec_mldsa##n##_keygen_from_seed, gsec_mldsa##n##_public,              \
      gsec_mldsa##n##_sign, gsec_mldsa##n##_sign_deterministic,              \
      gsec_mldsa##n##_verify}

const Set kSets[] = {SET(44), SET(65), SET(87)};

/* A key pair from a fixed seed. */
struct Key {
  Bytes seed, pk, sk;
  Key(const Set & s, uint8_t fill) : seed(kSeed, fill), pk(s.pk), sk(s.sk) {
    EXPECT_EQ(s.from_seed(seed.data(), pk.data(), sk.data()), GSEC_OK);
  }
};

Bytes message(size_t n, uint32_t seed) {
  std::mt19937 rng(seed);
  Bytes out(n);
  for (auto & b : out) {
    b = static_cast<uint8_t>(rng());
  }
  return out;
}

Bytes sha3(const Bytes & in) {
  Bytes out(32);
  sha3_256(in.data(), in.size(), out.data());
  return out;
}

bool all_zero(const void * p, size_t n) {
  const unsigned char * b = static_cast<const unsigned char *>(p);
  return std::all_of(b, b + n, [](unsigned char c) { return c == 0; });
}

GSEC_Result verify(const Set & s, const Bytes & pk, const Bytes & msg,
    const Bytes & sig, const Bytes & ctx = Bytes()) {
  return s.verify(pk.data(), pk.size(), msg.data(), msg.size(), sig.data(),
      sig.size(), ctx.data(), ctx.size());
}

Bytes sign_det(const Set & s, const Bytes & sk, const Bytes & msg,
    const Bytes & ctx = Bytes()) {
  Bytes sig(s.sig);
  EXPECT_EQ(s.sign_det(sk.data(), sk.size(), msg.data(), msg.size(),
      ctx.data(), ctx.size(), sig.data()), GSEC_OK);
  return sig;
}

const GSEC_Allocator * alloc() {
  return gsec_allocator_default();
}

/* ---- ACVP ------------------------------------------------------------- */

struct Counts {
  size_t keygen = 0;
  size_t sign = 0;
  size_t verify = 0;
  size_t refused = 0;
};

void run_vectors(const Set & s, Counts * n) {
  std::vector<VecCase> cases;
  std::string error;
  ASSERT_TRUE(gsectest::read_vec(std::string(s.name) + ".vec", s.name,
      {"kind", "seed", "pk_sha3", "sk_sha3", "sk", "pk", "mu", "msg", "ctx",
          "rnd", "sig_sha3", "sig", "expect"}, {}, &cases, &error)) << error;
  for (const VecCase & c : cases) {
    SCOPED_TRACE(c.name);
    const std::string & kind = c.one("kind");
    if (kind == "keygen") {
      Bytes seed = gsectest::vec_bytes(c, "seed");
      ASSERT_EQ(seed.size(), kSeed);
      Bytes pk(s.pk);
      Bytes sk(s.sk);
      ASSERT_EQ(s.from_seed(seed.data(), pk.data(), sk.data()), GSEC_OK);
      EXPECT_EQ(sha3(pk), gsectest::vec_bytes(c, "pk_sha3"));
      EXPECT_EQ(sha3(sk), gsectest::vec_bytes(c, "sk_sha3"));
      Bytes again(s.pk);
      EXPECT_EQ(s.public_key(sk.data(), sk.size(), again.data()), GSEC_OK);
      EXPECT_EQ(again, pk);
      n->keygen++;
      continue;
    }
    bool mu_form = kind.size() > 3 && kind.compare(kind.size() - 3, 3,
        "-mu") == 0;
    bool internal = kind.find("-internal") != std::string::npos;
    Bytes data = gsectest::vec_bytes(c, mu_form ? "mu" : "msg");
    Bytes ctx = c.has("ctx") ? gsectest::vec_bytes(c, "ctx") : Bytes();
    if (kind.rfind("sign", 0) == 0) {
      Bytes sk = gsectest::vec_bytes(c, "sk");
      ASSERT_EQ(sk.size(), s.sk);
      Bytes rnd = c.has("rnd") ? gsectest::vec_bytes(c, "rnd") : Bytes(32);
      ASSERT_EQ(rnd.size(), 32u);
      Bytes sig(s.sig);
      if (mu_form) {
        ASSERT_EQ(data.size(), MLDSA_MU_LEN);
        ASSERT_EQ(mldsa_sign_mu(s.p, alloc(), sk.data(), data.data(),
            rnd.data(), sig.data()), GSEC_OK);
      } else {
        /* M' is the message alone on the internal interface, and 0, the
         * context's length, the context and the message on the other. */
        Bytes pre;
        if (!internal) {
          pre = {0, static_cast<uint8_t>(ctx.size())};
          pre.insert(pre.end(), ctx.begin(), ctx.end());
        }
        ASSERT_EQ(mldsa_sign_internal(s.p, alloc(), sk.data(), pre.data(),
            pre.size(), data.data(), data.size(), rnd.data(), sig.data()),
            GSEC_OK);
        /* The public deterministic call is the same function. */
        if (!internal && !c.has("rnd")) {
          EXPECT_EQ(sign_det(s, sk, data, ctx), sig);
        }
      }
      EXPECT_EQ(sha3(sig), gsectest::vec_bytes(c, "sig_sha3"));
      n->sign++;
      continue;
    }
    Bytes pk = gsectest::vec_bytes(c, "pk");
    Bytes sig = gsectest::vec_bytes(c, "sig");
    bool ok = c.one("expect") == "ok";
    GSEC_Result got;
    if (mu_form || internal) {
      ASSERT_EQ(pk.size(), s.pk);
      if (sig.size() != s.sig) {
        got = GSEC_ERR_INVALID;
      } else if (mu_form) {
        got = mldsa_verify_mu(s.p, alloc(), pk.data(), data.data(),
            sig.data());
      } else {
        got = mldsa_verify_internal(s.p, alloc(), pk.data(), nullptr, 0,
            data.data(), data.size(), sig.data());
      }
    } else {
      got = verify(s, pk, data, sig, ctx);
    }
    if (ok) {
      EXPECT_EQ(got, GSEC_OK);
    } else {
      EXPECT_NE(got, GSEC_OK);
      EXPECT_NE(got, GSEC_ERR_OOM);
      n->refused++;
    }
    n->verify++;
  }
}

void vectors(const Set & s) {
  Counts n;
  run_vectors(s, &n);
  EXPECT_EQ(n.keygen, 25u);
  EXPECT_EQ(n.sign, 90u);
  EXPECT_EQ(n.verify, 45u);
  EXPECT_EQ(n.refused, 36u);
}

/* ---- arithmetic -------------------------------------------------------- */

uint32_t power(uint64_t base, uint32_t e) {
  uint64_t out = 1;
  for (; e != 0; e >>= 1) {
    if ((e & 1u) != 0) {
      out = out * base % kQ;
    }
    base = base * base % kQ;
  }
  return static_cast<uint32_t>(out);
}

}  /* namespace */

TEST(Mldsa, AcvpVectors44) { vectors(kSets[0]); }
TEST(Mldsa, AcvpVectors65) { vectors(kSets[1]); }
TEST(Mldsa, AcvpVectors87) { vectors(kSets[2]); }

TEST(Mldsa, ZetasAreThePowersOfTheRootInMontgomeryForm) {
  uint64_t r = (UINT64_C(1) << 32) % kQ;
  for (unsigned i = 0; i < 256; i++) {
    unsigned reversed = 0;
    for (unsigned b = 0; b < 8; b++) {
      reversed |= ((i >> b) & 1u) << (7 - b);
    }
    EXPECT_EQ(mldsa_zetas[i], power(1753, reversed) * r % kQ) << i;
  }
  EXPECT_EQ(power(1753, 256), kQ - 1) << "1753 is a 512th root of unity";
}

TEST(Mldsa, MontgomeryReductionIsDivisionByTwoToThe32) {
  std::mt19937_64 rng(1);
  uint32_t inverse = power((UINT64_C(1) << 32) % kQ, kQ - 2);
  uint64_t top = static_cast<uint64_t>(kQ) << 32;
  std::vector<uint64_t> values = {0, 1, kQ - 1, kQ, top - 1, top - kQ,
      static_cast<uint64_t>(kQ - 1) * (kQ - 1) * 7};
  for (int i = 0; i < 100000; i++) {
    values.push_back(rng() % top);
  }
  for (uint64_t x : values) {
    ASSERT_EQ(mldsa_mont_reduce(x), (x % kQ) * inverse % kQ) << x;
  }
}

TEST(Mldsa, TheTransformMultipliesInTheRing) {
  std::mt19937 rng(2);
  for (int round = 0; round < 20; round++) {
    MldsaPoly a;
    MldsaPoly b;
    for (unsigned i = 0; i < 256; i++) {
      a.c[i] = round == 0 ? kQ - 1 : rng() % kQ;
      b.c[i] = round == 0 ? kQ - 1 : rng() % kQ;
    }
    uint32_t want[256] = {0};
    for (unsigned i = 0; i < 256; i++) {
      for (unsigned j = 0; j < 256; j++) {
        uint64_t product = static_cast<uint64_t>(a.c[i]) * b.c[j] % kQ;
        unsigned at = (i + j) % 256;
        if (i + j >= 256) {
          product = (kQ - product) % kQ;
        }
        want[at] = static_cast<uint32_t>((want[at] + product) % kQ);
      }
    }
    MldsaPoly back = a;
    mldsa_ntt(&back);
    mldsa_invntt(&back);
    ASSERT_EQ(std::memcmp(back.c, a.c, sizeof a.c), 0);
    MldsaPoly r = {{0}};
    mldsa_ntt(&a);
    mldsa_ntt(&b);
    mldsa_to_mont(&b);
    mldsa_pointwise_acc(&r, &a, &b);
    mldsa_invntt(&r);
    ASSERT_EQ(std::memcmp(r.c, want, sizeof want), 0) << round;
  }
}

/* Algorithms 35 and 36 written from the definition of mod plus-minus, over
 * every r there is. */
TEST(Mldsa, Power2RoundAndDecomposeOfEveryValue) {
  auto mod_centered = [](int64_t x, int64_t m) {
    int64_t r = x % m;
    return r > m / 2 ? r - m : r;
  };
  size_t wrong = 0;
  for (uint32_t r = 0; r < kQ; r++) {
    uint32_t r1;
    uint32_t r0;
    int64_t low = mod_centered(r, 8192);
    mldsa_power2round(r, &r1, &r0);
    wrong += r1 != static_cast<uint32_t>((r - low) / 8192);
    wrong += r0 != static_cast<uint32_t>((low + kQ) % kQ);
    for (uint32_t gamma2 : {(kQ - 1) / 32, (kQ - 1) / 88}) {
      int64_t alpha = 2 * static_cast<int64_t>(gamma2);
      int64_t small = mod_centered(r, alpha);
      int64_t high;
      if (r - small == kQ - 1) {
        high = 0;
        small -= 1;
      } else {
        high = (r - small) / alpha;
      }
      mldsa_decompose(r, gamma2, &r1, &r0);
      wrong += r1 != static_cast<uint32_t>(high);
      wrong += r0 != static_cast<uint32_t>((small + kQ) % kQ);
      /* Algorithm 40. */
      uint32_t m = (kQ - 1) / (2 * gamma2);
      uint32_t up = static_cast<uint32_t>(small > 0 ? (high + 1) % m
          : (high + m - 1) % m);
      wrong += mldsa_use_hint(1, r, gamma2) != up;
      wrong += mldsa_use_hint(0, r, gamma2) != static_cast<uint32_t>(high);
    }
  }
  EXPECT_EQ(wrong, 0u);
}

TEST(Mldsa, TheNormCheckAtItsBound) {
  const uint32_t bounds[] = {3, 5, (1u << 17) - 78, (1u << 19) - 196,
      (kQ - 1) / 88 - 78, (kQ - 1) / 32};
  for (uint32_t bound : bounds) {
    for (unsigned at : {0u, 128u, 255u}) {
      MldsaPoly p = {{0}};
      p.c[at] = bound - 1;
      EXPECT_EQ(mldsa_exceeds(&p, bound), 0u) << bound;
      p.c[at] = kQ - (bound - 1);
      EXPECT_EQ(mldsa_exceeds(&p, bound), 0u) << bound;
      p.c[at] = bound;
      EXPECT_EQ(mldsa_exceeds(&p, bound), 1u) << bound;
      p.c[at] = kQ - bound;
      EXPECT_EQ(mldsa_exceeds(&p, bound), 1u) << bound;
      p.c[at] = kQ / 2;
      EXPECT_EQ(mldsa_exceeds(&p, bound), 1u) << bound;
    }
  }
}

TEST(Mldsa, TheChallengeHasTauSignedOnes) {
  for (unsigned tau : {39u, 49u, 60u}) {
    for (uint8_t seed = 0; seed < 50; seed++) {
      Bytes s(64, seed);
      MldsaPoly c;
      mldsa_sample_in_ball(&c, s.data(), s.size(), tau);
      unsigned ones = 0;
      unsigned minus = 0;
      for (uint32_t v : c.c) {
        ASSERT_TRUE(v == 0 || v == 1 || v == kQ - 1);
        ones += v != 0;
        minus += v == kQ - 1;
      }
      EXPECT_EQ(ones, tau);
      EXPECT_GT(minus, 0u);
      EXPECT_LT(minus, tau);
    }
  }
}

TEST(Mldsa, BitPackingRoundTripsEveryWidth) {
  struct Form {
    unsigned bits;
    uint32_t offset;
    uint32_t values;
  };
  const Form forms[] = {{3, 2, 5}, {4, 4, 9}, {13, 4096, 8192},
      {18, 1u << 17, 1u << 18}, {20, 1u << 19, 1u << 20}, {10, kQ, 1024},
      {6, kQ, 44}, {4, kQ, 16}};
  std::mt19937 rng(3);
  for (const Form & f : forms) {
    MldsaPoly p;
    Bytes want(32 * f.bits, 0);
    for (unsigned i = 0; i < 256; i++) {
      uint32_t v = i < 2 ? i * (f.values - 1) : rng() % f.values;
      p.c[i] = f.offset == kQ ? v : (f.offset + kQ - v) % kQ;
      for (unsigned b = 0; b < f.bits; b++) {
        size_t at = static_cast<size_t>(i) * f.bits + b;
        want[at / 8] |= static_cast<uint8_t>(((v >> b) & 1u) << (at % 8));
      }
    }
    Bytes out(32 * f.bits);
    mldsa_pack(out.data(), &p, f.bits, f.offset);
    EXPECT_EQ(out, want) << f.bits;
    MldsaPoly back;
    mldsa_unpack(&back, out.data(), f.bits, f.offset);
    EXPECT_EQ(std::memcmp(back.c, p.c, sizeof p.c), 0) << f.bits;
  }
}

/* Algorithm 21: one encoding for each hint, and every other string refused. */
TEST(Mldsa, AHintHasOneEncoding) {
  const unsigned k = 4;
  const unsigned omega = 80;
  MldsaPoly h[4];
  Bytes base(omega + k, 0);
  base[0] = 3;
  base[1] = 9;
  base[2] = 200;
  base[omega] = 2;
  base[omega + 1] = 3;
  base[omega + 2] = 3;
  base[omega + 3] = 3;
  ASSERT_EQ(mldsa_hint_unpack(h, base.data(), k, omega), 1);
  EXPECT_EQ(h[0].c[3] + h[0].c[9] + h[1].c[200], 3u);
  Bytes out(omega + k);
  mldsa_hint_pack(out.data(), h, k, omega);
  EXPECT_EQ(out, base);

  auto refused = [&](Bytes bad, const char * what) {
    EXPECT_EQ(mldsa_hint_unpack(h, bad.data(), k, omega), 0) << what;
  };
  Bytes bad = base;
  bad[1] = 3;
  refused(bad, "a position given twice");
  bad = base;
  bad[1] = 2;
  refused(bad, "positions out of order");
  bad = base;
  bad[omega + 1] = 1;
  refused(bad, "a count below the one before");
  bad = base;
  bad[omega + 3] = omega + 1;
  refused(bad, "a count above omega");
  bad = base;
  bad[omega + 3] = 255;
  refused(bad, "a count of 255");
  bad = base;
  bad[3] = 1;
  refused(bad, "a byte after the last position");
  bad = base;
  bad[omega - 1] = 1;
  refused(bad, "the last position byte not zero");

  /* A full encoding: omega ones is allowed. */
  Bytes full(omega + k, 0);
  for (unsigned i = 0; i < omega; i++) {
    full[i] = static_cast<uint8_t>(i);
  }
  for (unsigned i = 0; i < k; i++) {
    full[omega + i] = omega;
  }
  EXPECT_EQ(mldsa_hint_unpack(h, full.data(), k, omega), 1);
}

/* ---- the public calls -------------------------------------------------- */

TEST(Mldsa, SignAndVerify) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Bytes seed(kSeed);
    Bytes pk(s.pk);
    Bytes sk(s.sk);
    ASSERT_EQ(s.keygen(seed.data(), pk.data(), sk.data()), GSEC_OK);
    Bytes pk2(s.pk);
    Bytes sk2(s.sk);
    ASSERT_EQ(s.from_seed(seed.data(), pk2.data(), sk2.data()), GSEC_OK);
    EXPECT_EQ(pk2, pk) << "keygen returns the seed it used";
    EXPECT_EQ(sk2, sk);
    Bytes other_seed(kSeed);
    ASSERT_EQ(s.keygen(other_seed.data(), pk2.data(), sk2.data()), GSEC_OK);
    EXPECT_NE(other_seed, seed);
    EXPECT_NE(pk2, pk);

    for (size_t n : {size_t{0}, size_t{1}, size_t{135}, size_t{136},
             size_t{100000}}) {
      Bytes msg = message(n, 4);
      for (size_t c : {size_t{0}, size_t{1}, size_t{255}}) {
        Bytes ctx = message(c, 5);
        Bytes sig(s.sig);
        ASSERT_EQ(s.sign(sk.data(), sk.size(), msg.data(), n, ctx.data(), c,
            sig.data()), GSEC_OK);
        EXPECT_EQ(verify(s, pk, msg, sig, ctx), GSEC_OK) << n << " " << c;
        Bytes again(s.sig);
        ASSERT_EQ(s.sign(sk.data(), sk.size(), msg.data(), n, ctx.data(), c,
            again.data()), GSEC_OK);
        EXPECT_NE(again, sig) << "a hedged signature repeats";
        Bytes det = sign_det(s, sk, msg, ctx);
        EXPECT_EQ(det, sign_det(s, sk, msg, ctx));
        EXPECT_NE(det, sig);
        EXPECT_EQ(verify(s, pk, msg, det, ctx), GSEC_OK);
      }
    }
    /* NULL is the empty message and the empty context. */
    Bytes sig(s.sig);
    ASSERT_EQ(s.sign_det(sk.data(), sk.size(), nullptr, 0, nullptr, 0,
        sig.data()), GSEC_OK);
    EXPECT_EQ(s.verify(pk.data(), pk.size(), nullptr, 0, sig.data(),
        sig.size(), nullptr, 0), GSEC_OK);
  }
}

TEST(Mldsa, AnythingChangedDoesNotVerify) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 7);
    Bytes msg = message(64, 6);
    Bytes ctx = message(8, 7);
    Bytes sig = sign_det(s, key.sk, msg, ctx);
    ASSERT_EQ(verify(s, key.pk, msg, sig, ctx), GSEC_OK);
    /* Every part of the signature: c-tilde, z, hint positions and counts. */
    for (size_t at = 0; at < sig.size(); at += at < sig.size() - 100 ? 97 : 1) {
      Bytes bad = sig;
      bad[at] ^= static_cast<uint8_t>(1u << (at % 8));
      GSEC_Result r = verify(s, key.pk, msg, bad, ctx);
      EXPECT_TRUE(r == GSEC_ERR_MISMATCH || r == GSEC_ERR_CORRUPT)
          << at << " " << r;
    }
    for (size_t at : {size_t{0}, size_t{31}, size_t{32}, s.pk - 1}) {
      Bytes bad = key.pk;
      bad[at] ^= 1;
      EXPECT_EQ(verify(s, bad, msg, sig, ctx), GSEC_ERR_MISMATCH) << at;
    }
    Bytes other = msg;
    other[0] ^= 1;
    EXPECT_EQ(verify(s, key.pk, other, sig, ctx), GSEC_ERR_MISMATCH);
    other = ctx;
    other[0] ^= 1;
    EXPECT_EQ(verify(s, key.pk, msg, sig, other), GSEC_ERR_MISMATCH);
    EXPECT_EQ(verify(s, key.pk, msg, sig), GSEC_ERR_MISMATCH);
    /* The context is bound apart from the message. */
    Bytes joined = ctx;
    joined.insert(joined.end(), msg.begin(), msg.end());
    EXPECT_EQ(verify(s, key.pk, joined, sig), GSEC_ERR_MISMATCH);
    /* A hint that is not validly encoded is told apart. */
    Bytes bad = sig;
    bad[bad.size() - 1] = 0xff;
    EXPECT_EQ(verify(s, key.pk, msg, bad, ctx), GSEC_ERR_CORRUPT);
  }
}

/* A signature whose z has a coefficient at or above gamma1 - beta, and which
 * is otherwise a good one: made by signing with beta taken as zero. The hash
 * agrees, so the norm check alone refuses it (algorithm 8 line 13). */
TEST(Mldsa, AResponseAboveItsBoundIsRefused) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 9);
    MldsaParams loose = *s.p;
    loose.beta = 0;
    size_t found = 0;
    for (uint32_t i = 0; i < 400 && found < 3; i++) {
      Bytes msg = message(32, 1000 + i);
      Bytes sig(s.sig);
      Bytes rnd(32);
      ASSERT_EQ(mldsa_sign_internal(&loose, alloc(), key.sk.data(), nullptr,
          0, msg.data(), msg.size(), rnd.data(), sig.data()), GSEC_OK);
      if (mldsa_verify_internal(&loose, alloc(), key.pk.data(), nullptr, 0,
              msg.data(), msg.size(), sig.data()) != GSEC_OK) {
        continue;
      }
      bool over = false;
      for (unsigned j = 0; j < s.p->l; j++) {
        MldsaPoly z;
        unsigned bits = s.p->gamma1_bits + 1;
        mldsa_unpack(&z, sig.data() + s.p->ctilde_len + j * 32 * bits, bits,
            1u << s.p->gamma1_bits);
        over |= mldsa_exceeds(&z, (1u << s.p->gamma1_bits) - s.p->beta) != 0;
      }
      if (!over) {
        continue;
      }
      found++;
      EXPECT_EQ(mldsa_verify_internal(s.p, alloc(), key.pk.data(), nullptr, 0,
          msg.data(), msg.size(), sig.data()), GSEC_ERR_MISMATCH);
    }
    EXPECT_EQ(found, 3u);
  }
}

/* ---- the bounds a signature has to meet -------------------------------- */

namespace {

/* What the signer's loop refuses (algorithm 7 lines 23 and 28), computed from
 * a signature and the private key it was made with: the norms of z, of c t0
 * and of LowBits(w - c s2). w - c s2 is A z - c (A s1 + s2), whatever t0 the
 * key holds. */
void check_bounds(const Set & s, const Bytes & sk, const Bytes & sig) {
  const MldsaParams & p = *s.p;
  unsigned eta_bits = p.eta == 2 ? 3 : 4;
  size_t eta_len = 32 * eta_bits;
  std::vector<MldsaPoly> s1(p.l);
  std::vector<MldsaPoly> z(p.l);
  MldsaPoly c;
  mldsa_sample_in_ball(&c, sig.data(), p.ctilde_len, p.tau);
  mldsa_ntt(&c);
  mldsa_to_mont(&c);
  for (unsigned j = 0; j < p.l; j++) {
    mldsa_unpack(&s1[j], sk.data() + 128 + j * eta_len, eta_bits, p.eta);
    mldsa_ntt(&s1[j]);
    mldsa_to_mont(&s1[j]);
    mldsa_unpack(&z[j], sig.data() + p.ctilde_len +
        j * 32 * (p.gamma1_bits + 1), p.gamma1_bits + 1,
        1u << p.gamma1_bits);
    EXPECT_EQ(mldsa_exceeds(&z[j], (1u << p.gamma1_bits) - p.beta), 0u);
    mldsa_ntt(&z[j]);
    mldsa_to_mont(&z[j]);
  }
  for (unsigned i = 0; i < p.k; i++) {
    MldsaPoly az = {{0}};
    MldsaPoly t = {{0}};
    MldsaPoly a;
    for (unsigned j = 0; j < p.l; j++) {
      mldsa_rej_ntt_poly(&a, sk.data(), static_cast<uint8_t>(j),
          static_cast<uint8_t>(i));
      mldsa_pointwise_acc(&az, &a, &z[j]);
      mldsa_pointwise_acc(&t, &a, &s1[j]);
    }
    MldsaPoly s2;
    mldsa_unpack(&s2, sk.data() + 128 + (p.l + i) * eta_len, eta_bits, p.eta);
    mldsa_invntt(&t);
    for (unsigned n = 0; n < 256; n++) {
      t.c[n] = (t.c[n] + s2.c[n]) % kQ;
    }
    mldsa_ntt(&t);
    MldsaPoly ct = {{0}};
    mldsa_pointwise_acc(&ct, &t, &c);
    for (unsigned n = 0; n < 256; n++) {
      az.c[n] = (az.c[n] + kQ - ct.c[n]) % kQ;
    }
    mldsa_invntt(&az);
    MldsaPoly r0;
    for (unsigned n = 0; n < 256; n++) {
      uint32_t r1;
      mldsa_decompose(az.c[n], p.gamma2, &r1, &r0.c[n]);
    }
    EXPECT_EQ(mldsa_exceeds(&r0, p.gamma2 - p.beta), 0u);
    MldsaPoly t0;
    mldsa_unpack(&t0, sk.data() + 128 + (p.l + p.k) * eta_len + i * 416, 13,
        4096);
    mldsa_ntt(&t0);
    MldsaPoly ct0 = {{0}};
    mldsa_pointwise_acc(&ct0, &t0, &c);
    mldsa_invntt(&ct0);
    EXPECT_EQ(mldsa_exceeds(&ct0, p.gamma2), 0u);
  }
}

}  /* namespace */

TEST(Mldsa, EverySignatureMeetsTheBounds) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 11);
    for (uint32_t i = 0; i < 60; i++) {
      Bytes msg = message(48, i);
      Bytes sig = sign_det(s, key.sk, msg);
      ASSERT_EQ(verify(s, key.pk, msg, sig), GSEC_OK) << i;
      check_bounds(s, key.sk, sig);
    }
  }
}

/* The check on c t0 almost never fires for a key that was generated. A key
 * whose t0 is all 4095, which signing accepts, makes c t0 large enough to
 * fire often. */
TEST(Mldsa, AKeyWithALargeT0IsStillHeldToTheBound) {
  const Set & s = kSets[0];
  Key key(s, 12);
  Bytes sk = key.sk;
  size_t at = 128 + (s.p->l + s.p->k) * 96;
  MldsaPoly t0;
  for (uint32_t & v : t0.c) {
    v = 4095;
  }
  for (unsigned i = 0; i < s.p->k; i++) {
    mldsa_pack(sk.data() + at + i * 416, &t0, 13, 4096);
  }
  for (uint32_t i = 0; i < 40; i++) {
    Bytes msg = message(48, i);
    check_bounds(s, sk, sign_det(s, sk, msg));
  }
}

/* The two checks of line 28 almost never decide an attempt on their own, so
 * the messages that make them are pinned. Each index was found by searching
 * from zero for an attempt that passes every other check: for the hint count,
 * one with exactly omega + 1 ones, with a key made from the seed below; for
 * c t0, one past gamma2, with ML-DSA-44 and a t0 that is 4096 throughout its
 * first polynomial and zero in the rest, which makes it happen. A signer
 * without the check returns that attempt. */
TEST(Mldsa, TheAttemptsOnlyTheHintCountOrCt0Refuses) {
  const uint32_t at_omega[3] = {82, 1378, 1064};
  auto numbered = [](uint32_t i) {
    return Bytes{static_cast<uint8_t>(i), static_cast<uint8_t>(i >> 8),
        static_cast<uint8_t>(i >> 16), static_cast<uint8_t>(i >> 24)};
  };
  for (size_t n = 0; n < 3; n++) {
    const Set & s = kSets[n];
    SCOPED_TRACE(s.name);
    Key key(s, 0x21);
    Bytes msg = numbered(at_omega[n]);
    Bytes sig = sign_det(s, key.sk, msg);
    EXPECT_EQ(verify(s, key.pk, msg, sig), GSEC_OK);
    check_bounds(s, key.sk, sig);
  }
  const Set & s = kSets[0];
  Key key(s, 0x21);
  Bytes sk = key.sk;
  size_t t0_at = 128 + (s.p->l + s.p->k) * 96;
  for (unsigned i = 0; i < s.p->k; i++) {
    MldsaPoly t0;
    for (uint32_t & v : t0.c) {
      v = i == 0 ? 4096 : 0;
    }
    mldsa_pack(sk.data() + t0_at + i * 416, &t0, 13, 4096);
  }
  check_bounds(s, sk, sign_det(s, sk, numbered(805)));
}

/* ---- refusals ----------------------------------------------------------- */

TEST(Mldsa, APrivateKeyThatDoesNotHoldTogetherIsRefused) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 13);
    Bytes pk(s.pk, 0xee);
    ASSERT_EQ(s.public_key(key.sk.data(), key.sk.size(), pk.data()), GSEC_OK);
    EXPECT_EQ(pk, key.pk);
    size_t eta_len = s.p->eta == 2 ? 96 : 128;
    size_t s2_at = 128 + s.p->l * eta_len;
    size_t t0_at = s2_at + s.p->k * eta_len;
    /* rho, tr, s1, s2 and t0, first and last byte of each. K is not tied to
     * anything else in the key, so no check can see it change. */
    for (size_t at : {size_t{0}, size_t{31}, size_t{64}, size_t{127},
             size_t{128}, s2_at - 1, s2_at, t0_at - 1, t0_at, s.sk - 1}) {
      Bytes bad = key.sk;
      bad[at] ^= 1;
      Bytes out(s.pk, 0xee);
      EXPECT_EQ(s.public_key(bad.data(), bad.size(), out.data()),
          GSEC_ERR_CORRUPT) << at;
      EXPECT_TRUE(all_zero(out.data(), out.size())) << at;
    }
    /* A coefficient of s1 or s2 outside [-eta, eta] also stops a signature,
     * in the first and the last of each vector. */
    for (size_t at : {size_t{128}, s2_at - eta_len, s2_at, t0_at - eta_len}) {
      Bytes bad = key.sk;
      bad[at] = 0xff;
      Bytes sig(s.sig, 0xee);
      EXPECT_EQ(s.sign(bad.data(), bad.size(), nullptr, 0, nullptr, 0,
          sig.data()), GSEC_ERR_CORRUPT) << at;
      EXPECT_TRUE(all_zero(sig.data(), sig.size())) << at;
      EXPECT_EQ(s.public_key(bad.data(), bad.size(), pk.data()),
          GSEC_ERR_CORRUPT) << at;
    }
  }
}

/* The values one past the range, each on its own: 5 to 7 for eta 2 and 9 to
 * 15 for eta 4 are not coefficients, and every value below them is. */
TEST(Mldsa, EveryOutOfRangeEncodingOfACoefficient) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 14);
    unsigned bits = s.p->eta == 2 ? 3 : 4;
    for (unsigned v = 0; v < (1u << bits); v++) {
      Bytes sk = key.sk;
      sk[128] = static_cast<uint8_t>((sk[128] & ~((1u << bits) - 1)) | v);
      Bytes sig(s.sig);
      EXPECT_EQ(s.sign_det(sk.data(), sk.size(), nullptr, 0, nullptr, 0,
          sig.data()), v <= 2 * s.p->eta ? GSEC_OK : GSEC_ERR_CORRUPT) << v;
    }
  }
}

TEST(Mldsa, WrongLengthsAndNullsAreRefused) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 15);
    Bytes msg = message(10, 1);
    Bytes ctx(256, 1);
    Bytes sig = sign_det(s, key.sk, msg);
    Bytes long_pk = key.pk;
    long_pk.push_back(0);
    Bytes long_sig = sig;
    long_sig.push_back(0);
    for (size_t n : {size_t{0}, s.pk - 1, s.pk + 1}) {
      EXPECT_EQ(s.verify(long_pk.data(), n, msg.data(), msg.size(),
          sig.data(), sig.size(), nullptr, 0), GSEC_ERR_INVALID);
    }
    for (size_t n : {size_t{0}, s.sig - 1, s.sig + 1}) {
      EXPECT_EQ(s.verify(key.pk.data(), s.pk, msg.data(), msg.size(),
          long_sig.data(), n, nullptr, 0), GSEC_ERR_INVALID);
    }
    EXPECT_EQ(verify(s, key.pk, msg, sig, ctx), GSEC_ERR_INVALID);
    EXPECT_EQ(s.verify(nullptr, s.pk, msg.data(), msg.size(), sig.data(),
        s.sig, nullptr, 0), GSEC_ERR_INVALID);
    EXPECT_EQ(s.verify(key.pk.data(), s.pk, nullptr, 1, sig.data(), s.sig,
        nullptr, 0), GSEC_ERR_INVALID);
    EXPECT_EQ(s.verify(key.pk.data(), s.pk, msg.data(), msg.size(), nullptr,
        s.sig, nullptr, 0), GSEC_ERR_INVALID);
    EXPECT_EQ(s.verify(key.pk.data(), s.pk, msg.data(), msg.size(),
        sig.data(), s.sig, nullptr, 1), GSEC_ERR_INVALID);

    auto refused_sign = [&](const void * sk, size_t sk_len, const void * data,
        size_t n, const void * c, size_t c_len) {
      Bytes out(s.sig, 0xee);
      EXPECT_EQ(s.sign(sk, sk_len, data, n, c, c_len, out.data()),
          GSEC_ERR_INVALID);
      EXPECT_TRUE(all_zero(out.data(), out.size()));
    };
    refused_sign(nullptr, s.sk, msg.data(), msg.size(), nullptr, 0);
    refused_sign(key.sk.data(), s.sk - 1, msg.data(), msg.size(), nullptr, 0);
    refused_sign(key.sk.data(), s.sk, nullptr, 1, nullptr, 0);
    refused_sign(key.sk.data(), s.sk, msg.data(), msg.size(), nullptr, 1);
    refused_sign(key.sk.data(), s.sk, msg.data(), msg.size(), ctx.data(), 256);
    EXPECT_EQ(s.sign(key.sk.data(), s.sk, nullptr, 0, nullptr, 0, nullptr),
        GSEC_ERR_INVALID);

    Bytes pk(s.pk, 0xee);
    EXPECT_EQ(s.public_key(key.sk.data(), s.sk + 1, pk.data()),
        GSEC_ERR_INVALID);
    EXPECT_TRUE(all_zero(pk.data(), pk.size()));
    EXPECT_EQ(s.public_key(nullptr, s.sk, pk.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(s.public_key(key.sk.data(), s.sk, nullptr), GSEC_ERR_INVALID);

    Bytes seed(kSeed, 0xee);
    Bytes sk(s.sk, 0xee);
    EXPECT_EQ(s.keygen(nullptr, pk.data(), sk.data()), GSEC_ERR_INVALID);
    EXPECT_TRUE(all_zero(pk.data(), pk.size()));
    EXPECT_TRUE(all_zero(sk.data(), sk.size()));
    EXPECT_EQ(s.keygen(seed.data(), nullptr, sk.data()), GSEC_ERR_INVALID);
    EXPECT_TRUE(all_zero(seed.data(), seed.size()));
    EXPECT_EQ(s.from_seed(nullptr, pk.data(), sk.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(s.from_seed(seed.data(), pk.data(), nullptr), GSEC_ERR_INVALID);
  }
}

/* An output over an input is refused before anything is written, and the
 * input is left as it was. */
TEST(Mldsa, OverlapsAreRefusedAndTheInputSurvives) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 16);
    Bytes sk = key.sk;
    EXPECT_EQ(s.sign(sk.data(), s.sk, nullptr, 0, nullptr, 0,
        sk.data() + s.sk - 1), GSEC_ERR_INVALID);
    EXPECT_EQ(sk, key.sk);
    Bytes buf = message(s.sig + 64, 2);
    Bytes kept = buf;
    EXPECT_EQ(s.sign(sk.data(), s.sk, buf.data(), 64, nullptr, 0,
        buf.data() + 63), GSEC_ERR_INVALID);
    EXPECT_EQ(buf, kept);
    EXPECT_EQ(s.sign(sk.data(), s.sk, nullptr, 0, buf.data(), 16,
        buf.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(buf, kept);
    EXPECT_EQ(s.public_key(sk.data(), s.sk, sk.data() + 100),
        GSEC_ERR_INVALID);
    EXPECT_EQ(sk, key.sk);

    Bytes big(s.pk + s.sk + kSeed, 0x11);
    EXPECT_EQ(s.from_seed(big.data(), big.data(), big.data() + s.pk),
        GSEC_ERR_INVALID);
    EXPECT_TRUE(std::all_of(big.begin(), big.begin() + kSeed,
        [](uint8_t b) { return b == 0x11; }));
    EXPECT_TRUE(all_zero(big.data() + s.pk, s.sk));
    EXPECT_EQ(s.from_seed(key.seed.data(), big.data(), big.data() + 1),
        GSEC_ERR_INVALID);
    EXPECT_EQ(s.keygen(big.data(), big.data() + 1, big.data() + s.pk + 1),
        GSEC_ERR_INVALID);
    EXPECT_EQ(s.keygen(big.data() + s.pk + s.sk, big.data(),
        big.data() + s.pk - 1), GSEC_ERR_INVALID);
  }
}

#if defined(__linux__)
TEST(Mldsa, AGeneratorFailureWipesEveryOutput) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 17);
    Bytes seed(kSeed, 0xee);
    Bytes pk(s.pk, 0xee);
    Bytes sk(s.sk, 0xee);
    Bytes sig(s.sig, 0xee);
    g_fail_random = true;
    GSEC_Result made = s.keygen(seed.data(), pk.data(), sk.data());
    GSEC_Result hedged = s.sign(key.sk.data(), s.sk, nullptr, 0, nullptr, 0,
        sig.data());
    Bytes det(s.sig);
    GSEC_Result deterministic = s.sign_det(key.sk.data(), s.sk, nullptr, 0,
        nullptr, 0, det.data());
    g_fail_random = false;
    EXPECT_EQ(made, GSEC_ERR_IO);
    EXPECT_EQ(hedged, GSEC_ERR_IO);
    EXPECT_EQ(deterministic, GSEC_OK) << "no randomness is drawn";
    EXPECT_TRUE(all_zero(seed.data(), seed.size()));
    EXPECT_TRUE(all_zero(pk.data(), pk.size()));
    EXPECT_TRUE(all_zero(sk.data(), sk.size()));
    EXPECT_TRUE(all_zero(sig.data(), sig.size()));
  }
}
#else
TEST(Mldsa, AGeneratorFailureWipesEveryOutput) {
  GTEST_SKIP() << "the generator is replaced through the Linux getrandom";
}
#endif

/* ---- working memory ------------------------------------------------------ */

namespace {

struct Ledger {
  std::map<void *, size_t> live;
  size_t taken = 0;
  size_t dirty = 0;
  bool fail = false;
};

void * ledger_malloc(void * ctx, size_t n) {
  Ledger * l = static_cast<Ledger *>(ctx);
  if (l->fail) {
    return nullptr;
  }
  void * p = std::malloc(n != 0 ? n : 1);
  l->live[p] = n;
  l->taken++;
  return p;
}

void * ledger_calloc(void * ctx, size_t count, size_t n) {
  void * p = ledger_malloc(ctx, count * n);
  if (p != nullptr) {
    std::memset(p, 0, count * n);
  }
  return p;
}

void * ledger_realloc(void *, void *, size_t) {
  return nullptr;
}

void ledger_free(void * ctx, void * p) {
  Ledger * l = static_cast<Ledger *>(ctx);
  if (p == nullptr) {
    return;
  }
  l->dirty += !all_zero(p, l->live[p]);
  l->live.erase(p);
  std::free(p);
}

}  /* namespace */

TEST(Mldsa, WorkingMemoryIsWipedFreedAndItsAbsenceReported) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 18);
    Ledger ledger;
    GSEC_Allocator a = *gsec_allocator_default();
    a.ctx = &ledger;
    a.malloc_fn = ledger_malloc;
    a.calloc_fn = ledger_calloc;
    a.realloc_fn = ledger_realloc;
    a.free_fn = ledger_free;
    Bytes xi(32, 18);
    Bytes pk(s.pk);
    Bytes sk(s.sk);
    Bytes sig(s.sig);
    Bytes rnd(32);
    Bytes mu(64, 3);
    auto each = [&](GSEC_Result want) {
      EXPECT_EQ(mldsa_keygen_internal(s.p, &a, xi.data(), pk.data(),
          sk.data()), want);
      EXPECT_EQ(mldsa_public_internal(s.p, &a, key.sk.data(), pk.data()),
          want);
      EXPECT_EQ(mldsa_sign_mu(s.p, &a, key.sk.data(), mu.data(), rnd.data(),
          sig.data()), want);
      EXPECT_EQ(mldsa_verify_mu(s.p, &a, key.pk.data(), mu.data(),
          sig.data()), want);
    };
    each(GSEC_OK);
    EXPECT_EQ(ledger.taken, 4u);
    Bytes bad_hint = sig;
    bad_hint.back() = 0xff;
    EXPECT_EQ(mldsa_verify_mu(s.p, &a, key.pk.data(), mu.data(),
        bad_hint.data()), GSEC_ERR_CORRUPT);
    Bytes bad_z = sig;
    std::fill(bad_z.begin() + s.p->ctilde_len,
        bad_z.begin() + s.p->ctilde_len + 8, 0);
    EXPECT_EQ(mldsa_verify_mu(s.p, &a, key.pk.data(), mu.data(),
        bad_z.data()), GSEC_ERR_MISMATCH);
    Bytes bad_sk = key.sk;
    bad_sk[128] = 0xff;
    EXPECT_EQ(mldsa_sign_mu(s.p, &a, bad_sk.data(), mu.data(), rnd.data(),
        sig.data()), GSEC_ERR_CORRUPT);
    EXPECT_EQ(mldsa_public_internal(s.p, &a, bad_sk.data(), pk.data()),
        GSEC_ERR_CORRUPT);

    /* A loop that runs out leaves the signature unwritten. */
    MldsaParams none = *s.p;
    none.max_attempts = 0;
    Bytes untouched(s.sig, 0xee);
    EXPECT_EQ(mldsa_sign_mu(&none, &a, key.sk.data(), mu.data(), rnd.data(),
        untouched.data()), GSEC_ERR_INTERNAL);
    EXPECT_EQ(untouched, Bytes(s.sig, 0xee));

    EXPECT_TRUE(ledger.live.empty());
    EXPECT_EQ(ledger.dirty, 0u);
    ledger.fail = true;
    each(GSEC_ERR_OOM);
  }
}

/* ---- the stack ----------------------------------------------------------- */

#if !defined(GSEC_TEST_ASAN)

namespace {

struct Residue {
  const Set * set;
  const Key * key;
  int call;
  bool ok = false;
};

/* Outputs live off the painted stack, so a copy of a secret found on it is
 * residue. */
void one_call(void * arg) {
  Residue * r = static_cast<Residue *>(arg);
  static unsigned char pk[GSEC_MLDSA87_PK_LEN];
  static unsigned char sk[GSEC_MLDSA87_SK_LEN];
  static unsigned char sig[GSEC_MLDSA87_SIG_LEN];
  const Set & s = *r->set;
  switch (r->call) {
  case 0:
    r->ok = s.from_seed(r->key->seed.data(), pk, sk) == GSEC_OK;
    break;
  case 1:
    r->ok = s.sign_det(r->key->sk.data(), s.sk, nullptr, 0, nullptr, 0,
        sig) == GSEC_OK;
    break;
  default:
    r->ok = s.public_key(r->key->sk.data(), s.sk, pk) == GSEC_OK;
    break;
  }
}

}  /* namespace */

/* Each call runs alone on a stack this test owns, painted first. What is
 * looked for, sixteen bytes at a time and 32 for s1[0]: the seed, rho', K, the private seed
 * rho'' of a deterministic signature, the packed s1 and s2, and the first
 * polynomials of s1 and of the mask y as they are held in memory. */
TEST(Mldsa, NoSecretIsLeftOnTheStack) {
  const gsectest::PrivateStackOff off;
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 19);
    std::vector<std::pair<std::string, Bytes>> needles;
    auto add = [&](const std::string & what, const void * p, size_t n,
        size_t width = 16) {
      const unsigned char * b = static_cast<const unsigned char *>(p);
      for (size_t at = 0; at + width <= n; at += width) {
        if (!all_zero(b + at, width)) {
          needles.emplace_back(what + "@" + std::to_string(at),
              Bytes(b + at, b + at + width));
        }
      }
    };
    Bytes in = key.seed;
    in.push_back(static_cast<uint8_t>(s.p->k));
    in.push_back(static_cast<uint8_t>(s.p->l));
    unsigned char expanded[128];
    shake256(in.data(), in.size(), expanded, sizeof expanded);
    auto fragments = [&](const std::string & what, const void * p, size_t n) {
      const unsigned char * b = static_cast<const unsigned char *>(p);
      gsectest::add_fragments(needles, what, Bytes(b, b + n));
    };
    fragments("xi", key.seed.data(), 32);
    fragments("rho'", expanded + 32, 64);
    fragments("K", expanded + 96, 32);
    size_t eta_len = s.p->eta == 2 ? 96 : 128;
    add("s1 and s2", key.sk.data() + 128, (s.p->k + s.p->l) * eta_len);
    /* rho'' = H(K || rnd || mu), mu = H(tr || 0 || 0). */
    Bytes m(key.sk.begin() + 64, key.sk.begin() + 128);
    m.push_back(0);
    m.push_back(0);
    unsigned char mu[64];
    shake256(m.data(), m.size(), mu, sizeof mu);
    /* K, 32 zero bytes of rnd, mu. Built at its full length: GCC 16 reports
     * an out-of-bounds write that is not there when a vector grows here. */
    Bytes kk(128, 0);
    std::copy(expanded + 96, expanded + 128, kk.begin());
    std::copy(mu, mu + 64, kk.begin() + 64);
    unsigned char rho2[64];
    shake256(kk.data(), kk.size(), rho2, sizeof rho2);
    fragments("rho''", rho2, 64);
    MldsaPoly poly;
    mldsa_rej_bounded_poly(&poly, expanded + 32, 0, s.p->eta);
    /* Coefficients of s1 are 0, 1, 2 or their negations, so a short run of
     * them can turn up by chance: eight at a time. */
    add("s1[0]", poly.c, sizeof poly.c, 32);
    /* A run that is mostly zeros is also what any frame holds. */
    needles.erase(std::remove_if(needles.begin(), needles.end(),
        [](const std::pair<std::string, Bytes> & needle) {
          const Bytes & b = needle.second;
          return needle.first.rfind("s1[0]", 0) == 0 &&
              std::count(b.begin(), b.end(), 0) > 26;
        }), needles.end());
    mldsa_expand_mask_poly(&poly, rho2, 0, s.p->gamma1_bits);
    fragments("y[0]", poly.c, sizeof poly.c);
    ASSERT_GT(needles.size(), 100u);

    gsectest::ScanStack stack(512 * 1024);
    stack.run(gsectest::leave_on_stack, &needles.front().second);
    ASSERT_TRUE(stack.holds(needles.front().second))
        << "the scan cannot see what a call leaves";
    const char * names[] = {"keygen_from_seed", "sign_deterministic",
        "public"};
    for (int call = 0; call < 3; call++) {
      SCOPED_TRACE(names[call]);
      Residue r{&s, &key, call};
      stack.run(one_call, &r);
      ASSERT_TRUE(r.ok);
      for (const auto & needle : needles) {
        EXPECT_FALSE(stack.holds(needle.second)) << needle.first;
      }
    }
  }
}
#else
TEST(Mldsa, NoSecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a stack the test can read, and ASan moves "
      "locals off the stack";
}
#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
