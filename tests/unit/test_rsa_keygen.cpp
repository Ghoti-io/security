/**
 * @file
 *
 * RSA key generation: the keys NIST's ACVP sets give for chosen primes, which
 * candidates are kept, the edges of each condition on a prime, and the failures
 * of the call. The generator is given its candidates through
 * rsa_keygen_internal; the public call is held to the properties of its keys.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>

#include <gtest/gtest.h>

#include "../keygen_source.h"
#include "../vec_reader.h"

#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

using gsectest::Bytes;
using gsectest::KeygenSource;

/* The numbers of a key, without leading zeros. */
struct Numbers {
  Bytes n, e, d, p, q, dp, dq, qinv;
};

Bytes stripped(const void * data, size_t len) {
  const unsigned char * p = static_cast<const unsigned char *>(data);
  while (len > 0 && p[0] == 0) {
    p++;
    len--;
  }
  return Bytes(p, p + len);
}

/* Export a key, hold the export to its lengths, and make a key of it again:
 * the constructor checks every relation between the numbers. */
Numbers numbers_of(const GSEC_RsaPrivateKey * key) {
  Bytes buf(GSEC_RSA_PRIVATE_KEY_EXPORT_MAX);
  GSEC_RsaPrivateParts parts;
  EXPECT_EQ(
      gsec_rsa_private_key_export(key, buf.data(), buf.size(), &parts),
      GSEC_OK);
  const size_t k = gsec_rsa_private_key_size(key);
  EXPECT_EQ(parts.n_len, k);
  EXPECT_EQ(parts.d_len, k);
  EXPECT_EQ(parts.dp_len, parts.p_len);
  EXPECT_EQ(parts.dq_len, parts.q_len);
  EXPECT_EQ(parts.qinv_len, parts.p_len);
  GSEC_RsaPrivateKey * again = nullptr;
  EXPECT_EQ(gsec_rsa_private_key_new(&parts, &again), GSEC_OK);
  gsec_rsa_private_key_free(again);
  return {stripped(parts.n, parts.n_len), stripped(parts.e, parts.e_len),
      stripped(parts.d, parts.d_len), stripped(parts.p, parts.p_len),
      stripped(parts.q, parts.q_len), stripped(parts.dp, parts.dp_len),
      stripped(parts.dq, parts.dq_len),
      stripped(parts.qinv, parts.qinv_len)};
}

GSEC_Result generate(KeygenSource & source, size_t bits, const Bytes & e,
    GSEC_RsaPrivateKey ** key) {
  return rsa_keygen_internal(gsec_allocator_default(), KeygenSource::draw,
      &source, bits, e.data(), e.size(), key);
}

size_t rounds(size_t bits) {
  return bits == 2048 ? 5 : 4;
}

/* The offers that passed every round. */
size_t kept(const KeygenSource & source, size_t bits) {
  return static_cast<size_t>(std::count(source.bases.begin(),
      source.bases.end(), rounds(bits)));
}

std::vector<gsectest::VecCase> cases_of(const std::string & file,
    const std::string & primitive) {
  std::vector<gsectest::VecCase> cases;
  std::string error;
  EXPECT_TRUE(gsectest::read_vec(file, primitive,
                  {"bits", "e", "p", "q", "n", "d", "dp", "dq", "qinv",
                      "offer", "expect", "liar", "witness"},
                  {"offer"}, &cases, &error))
      << error;
  return cases;
}

/* rsa_keygen_acvp writes no number as "-". */
Bytes field(const gsectest::VecCase & c, const char * key) {
  return gsectest::vec_bytes(c, key);
}

size_t bits_of(const gsectest::VecCase & c) {
  return std::strtoul(c.one("bits").c_str(), nullptr, 10);
}

TEST(RsaKeygen, NistKeysFromTheirPrimes) {
  size_t derived = 0;
  for (const auto & c : cases_of("rsa_keygen_acvp.vec", "rsa_keygen_acvp")) {
    if (c.name.rfind("derive-", 0) != 0) {
      continue;
    }
    SCOPED_TRACE(c.name);
    KeygenSource source;
    source.offers = {field(c, "p"), field(c, "q")};
    GSEC_RsaPrivateKey * key = nullptr;
    ASSERT_EQ(generate(source, bits_of(c), field(c, "e"), &key), GSEC_OK);
    const Numbers got = numbers_of(key);
    gsec_rsa_private_key_free(key);
    EXPECT_EQ(got.n, field(c, "n"));
    EXPECT_EQ(got.e, field(c, "e"));
    EXPECT_EQ(got.d, field(c, "d"));
    EXPECT_EQ(got.p, field(c, "p"));
    EXPECT_EQ(got.q, field(c, "q"));
    EXPECT_EQ(got.dp, field(c, "dp"));
    EXPECT_EQ(got.dq, field(c, "dq"));
    EXPECT_EQ(got.qinv, field(c, "qinv"));
    EXPECT_EQ(kept(source, bits_of(c)), 2u);
    derived++;
  }
  EXPECT_EQ(derived, 30u);
}

TEST(RsaKeygen, NistPairsAreKeptOrRefused) {
  size_t accepted = 0;
  size_t refused = 0;
  for (const auto & c : cases_of("rsa_keygen_acvp.vec", "rsa_keygen_acvp")) {
    if (c.name.rfind("accept-", 0) != 0) {
      continue;
    }
    SCOPED_TRACE(c.name);
    const size_t bits = bits_of(c);
    KeygenSource source;
    source.offers = {field(c, "p")};
    const bool has_q = !field(c, "q").empty();
    if (has_q) {
      source.offers.push_back(field(c, "q"));
    }
    GSEC_RsaPrivateKey * key = nullptr;
    const GSEC_Result result = generate(source, bits, field(c, "e"), &key);
    if (c.one("expect") == "ok") {
      ASSERT_EQ(result, GSEC_OK);
      const Numbers got = numbers_of(key);
      EXPECT_EQ(got.p, field(c, "p"));
      EXPECT_EQ(got.q, field(c, "q"));
      accepted++;
    }
    else {
      /* The candidates ran out before two were kept. */
      EXPECT_EQ(result, GSEC_ERR_IO);
      EXPECT_EQ(key, nullptr);
      EXPECT_LT(kept(source, bits), has_q ? 2u : 1u);
      refused++;
    }
    gsec_rsa_private_key_free(key);
  }
  EXPECT_EQ(accepted, 8u);
  EXPECT_EQ(refused, 40u);
}

TEST(RsaKeygen, TheEdgesOfEveryConditionOnAPrime) {
  size_t seen = 0;
  for (const auto & c : cases_of("rsa_keygen.vec", "rsa_keygen")) {
    SCOPED_TRACE(c.name);
    KeygenSource source;
    for (const std::string & text : c.fields.at("offer")) {
      Bytes offer;
      ASSERT_TRUE(gsectest::vec_hex(text, &offer));
      source.offers.push_back(offer);
    }
    GSEC_RsaPrivateKey * key = nullptr;
    ASSERT_EQ(generate(source, 2048, field(c, "e"), &key), GSEC_OK);
    const Numbers got = numbers_of(key);
    gsec_rsa_private_key_free(key);
    EXPECT_EQ(got.p, field(c, "p"));
    EXPECT_EQ(got.q, field(c, "q"));
    EXPECT_EQ(got.d, field(c, "d"));
    EXPECT_EQ(source.next, source.offers.size());
    /* What trial division refuses gets no round at all, and 8209, the first
     * prime past it, gets a round. */
    if (c.name == "factor-3" || c.name == "factor-8191") {
      EXPECT_EQ(source.bases.front(), 0u);
    }
    if (c.name == "factor-8209" || c.name == "carmichael") {
      EXPECT_GT(source.bases.front(), 0u);
      EXPECT_LT(source.bases.front(), 5u);
    }
    seen++;
  }
  EXPECT_EQ(seen, 10u);
}

/* The square of x has its top bit set at twice the width: x is at least the
 * square root of two times 2^(bits of x - 1). */
bool top_of_square(const Bytes & x) {
  std::vector<uint32_t> sum(2 * x.size(), 0);
  for (size_t i = 0; i < x.size(); i++) {
    for (size_t j = 0; j < x.size(); j++) {
      sum[i + j + 1] += static_cast<uint32_t>(x[i]) * x[j];
    }
    for (size_t at = sum.size() - 1; at > 0; at--) {
      sum[at - 1] += sum[at] >> 8;
      sum[at] &= 0xff;
    }
  }
  /* sum[0] is the most significant byte of the product. */
  return (sum[0] & 0x80) != 0;
}

/* |a - b| > 2^bit, for two numbers of one length. */
bool apart(const Bytes & a, const Bytes & b, size_t bit) {
  const Bytes & big = a > b ? a : b;
  const Bytes & small = a > b ? b : a;
  Bytes diff(a.size(), 0);
  int borrow = 0;
  for (size_t i = a.size(); i-- > 0;) {
    const int t = big[i] - small[i] - borrow;
    diff[i] = static_cast<unsigned char>(t);
    borrow = t < 0;
  }
  Bytes bound(a.size(), 0);
  bound[a.size() - 1 - bit / 8] = static_cast<unsigned char>(1u << (bit % 8));
  return diff > bound;
}

void use(const GSEC_RsaPrivateKey * key, const Numbers & numbers) {
  const size_t k = gsec_rsa_private_key_size(key);
  GSEC_RsaPublicKey * pub = nullptr;
  ASSERT_EQ(gsec_rsa_public_key_new(numbers.n.data(), numbers.n.size(),
                numbers.e.data(), numbers.e.size(), &pub),
      GSEC_OK);
  Bytes sig(k);
  ASSERT_EQ(gsec_rsa_private_key_pss_sign_random(key, GSEC_RSA_SHA256,
                GSEC_RSA_SHA256, "message", 7, sig.data(), sig.size()),
      GSEC_OK);
  EXPECT_EQ(gsec_rsa_public_key_pss_verify(pub, GSEC_RSA_SHA256,
                GSEC_RSA_SHA256, "message", 7, sig.data(), sig.size(), 32),
      GSEC_OK);
  Bytes cipher(k);
  Bytes plain(32);
  size_t len = 0;
  ASSERT_EQ(gsec_rsa_public_key_oaep_encrypt(pub, GSEC_RSA_SHA256,
                GSEC_RSA_SHA256, nullptr, 0, "message", 7, cipher.data(),
                cipher.size()),
      GSEC_OK);
  EXPECT_EQ(gsec_rsa_private_key_oaep_decrypt(key, GSEC_RSA_SHA256,
                GSEC_RSA_SHA256, nullptr, 0, cipher.data(), cipher.size(),
                plain.data(), plain.size(), &len),
      GSEC_OK);
  EXPECT_EQ(std::string(plain.begin(), plain.begin() + len), "message");
  gsec_rsa_public_key_free(pub);
}

TEST(RsaKeygen, EveryLengthMakesAKeyThatWorks) {
  const struct {
    size_t bits;
    Bytes given;
    Bytes e;
  } shapes[] = {
      {2048, {}, {0x01, 0x00, 0x01}},
      {3072, {0x00, 0x01, 0x00, 0x03}, {0x01, 0x00, 0x03}},
      {4096, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc5},
          {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc5}},
      /* The product of the odd primes through 53, which leaves the fewest
       * primes usable. */
      {2048, {0xe2, 0x21, 0xf9, 0x7c, 0x30, 0xe9, 0x4e, 0x1d},
          {0xe2, 0x21, 0xf9, 0x7c, 0x30, 0xe9, 0x4e, 0x1d}},
  };
  for (const auto & shape : shapes) {
    SCOPED_TRACE(shape.bits);
    GSEC_RsaPrivateKey * key = nullptr;
    ASSERT_EQ(gsec_rsa_keygen(shape.bits,
                  shape.given.empty() ? nullptr : shape.given.data(),
                  shape.given.size(), &key),
        GSEC_OK);
    ASSERT_EQ(gsec_rsa_private_key_size(key), shape.bits / 8);
    const Numbers got = numbers_of(key);
    EXPECT_EQ(got.e, shape.e);
    ASSERT_EQ(got.n.size(), shape.bits / 8);
    EXPECT_NE(got.n[0] & 0x80, 0);
    ASSERT_EQ(got.p.size(), shape.bits / 16);
    ASSERT_EQ(got.q.size(), shape.bits / 16);
    EXPECT_TRUE(top_of_square(got.p));
    EXPECT_TRUE(top_of_square(got.q));
    EXPECT_TRUE(apart(got.p, got.q, shape.bits / 2 - 100));
    /* d above 2^(bits/2). */
    EXPECT_GT(got.d.size(), shape.bits / 16);
    use(key, got);
    gsec_rsa_private_key_free(key);
  }
}

TEST(RsaKeygen, TwoKeysAreNotTheSame) {
  GSEC_RsaPrivateKey * first = nullptr;
  GSEC_RsaPrivateKey * second = nullptr;
  ASSERT_EQ(gsec_rsa_keygen(2048, nullptr, 0, &first), GSEC_OK);
  ASSERT_EQ(gsec_rsa_keygen(2048, nullptr, 0, &second), GSEC_OK);
  const Numbers a = numbers_of(first);
  const Numbers b = numbers_of(second);
  EXPECT_NE(a.p, b.p);
  EXPECT_NE(a.q, b.q);
  EXPECT_NE(a.p, b.q);
  gsec_rsa_private_key_free(first);
  gsec_rsa_private_key_free(second);
}

TEST(RsaKeygen, ArgumentsThatAreRefused) {
  GSEC_RsaPrivateKey * const unset =
      reinterpret_cast<GSEC_RsaPrivateKey *>(1);
  GSEC_RsaPrivateKey * key = unset;
  EXPECT_EQ(gsec_rsa_keygen(2048, nullptr, 0, nullptr), GSEC_ERR_INVALID);
  for (size_t bits : {0u, 512u, 1024u, 2047u, 2049u, 2560u, 3584u, 4097u,
           8192u}) {
    key = unset;
    EXPECT_EQ(gsec_rsa_keygen(bits, nullptr, 0, &key), GSEC_ERR_UNSUPPORTED)
        << bits;
    EXPECT_EQ(key, nullptr);
  }
  const struct {
    Bytes e;
    GSEC_Result result;
  } exponents[] = {
      {{0x03}, GSEC_ERR_INVALID},
      {{0x00}, GSEC_ERR_INVALID},
      {{0xff, 0xff}, GSEC_ERR_INVALID},
      {{0x00, 0x00, 0xff, 0xff}, GSEC_ERR_INVALID},
      {{0x01, 0x00, 0x00}, GSEC_ERR_INVALID},
      {{0x01, 0x00, 0x02}, GSEC_ERR_INVALID},
      {{1, 0, 0, 0, 0, 0, 0, 0, 1}, GSEC_ERR_LIMIT},
      {Bytes(40, 1), GSEC_ERR_LIMIT},
  };
  for (const auto & x : exponents) {
    key = unset;
    EXPECT_EQ(gsec_rsa_keygen(2048, x.e.data(), x.e.size(), &key), x.result);
    EXPECT_EQ(key, nullptr);
  }
  const unsigned char e[3] = {1, 0, 1};
  EXPECT_EQ(gsec_rsa_keygen(2048, nullptr, 3, &key), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_keygen(2048, e, 0, &key), GSEC_ERR_INVALID);
}

/* A good pair from the NIST set, at 2048 bits with its exponent. */
struct Good {
  Bytes e, p, q;
};

Good good_pair() {
  for (const auto & c : cases_of("rsa_keygen.vec", "rsa_keygen")) {
    if (c.name == "sqrt2-bound") {
      return {field(c, "e"), field(c, "p"), field(c, "q")};
    }
  }
  ADD_FAILURE() << "no pair";
  return {};
}

/* A source that fails at one draw and works again after it. */
struct Failing {
  KeygenSource inner;
  size_t left;

  static GSEC_Result draw(void * ctx, rsa_draw_kind kind, void * out,
      size_t n) {
    Failing * f = static_cast<Failing *>(ctx);
    /* Past zero the count wraps, so no later draw fails. */
    if (f->left-- == 0) {
      return GSEC_ERR_IO;
    }
    return KeygenSource::draw(&f->inner, kind, out, n);
  }
};

TEST(RsaKeygen, AFailedDrawAtAnyPointFailsTheCall) {
  const Good good = good_pair();
  /* p, its five bases, q, its five bases. */
  for (size_t left = 0; left <= 12; left++) {
    SCOPED_TRACE(left);
    Failing source;
    /* A second pair, so that a generator that went on after the failure would
     * make a key. */
    source.inner.offers = {good.p, good.q, good.p, good.q};
    source.left = left;
    GSEC_RsaPrivateKey * key = nullptr;
    const GSEC_Result result = rsa_keygen_internal(gsec_allocator_default(),
        Failing::draw, &source, 2048, good.e.data(), good.e.size(), &key);
    EXPECT_EQ(result, left < 12 ? GSEC_ERR_IO : GSEC_OK);
    EXPECT_EQ(key == nullptr, left < 12);
    gsec_rsa_private_key_free(key);
  }
}

/* A prime's candidates reaching the standard's limit fails that run of the
 * procedure and not the call: a second run starts again at p. */
TEST(RsaKeygen, ARunThatUsesUpItsCandidatesIsRunAgain) {
  const Good good = good_pair();
  const Good other = [] {
    for (const auto & c : cases_of("rsa_keygen.vec", "rsa_keygen")) {
      if (c.name == "d-too-small") {
        return Good{field(c, "e"), field(c, "p"), field(c, "q")};
      }
    }
    ADD_FAILURE() << "no pair";
    return Good{};
  }();
  const Bytes composite(128, 0xff);
  const Bytes usual = {0x01, 0x00, 0x01};
  {
    SCOPED_TRACE("p");
    KeygenSource source;
    source.offers.assign(5 * 2048, composite);
    source.offers.push_back(good.p);
    source.offers.push_back(good.q);
    GSEC_RsaPrivateKey * key = nullptr;
    ASSERT_EQ(generate(source, 2048, good.e, &key), GSEC_OK);
    EXPECT_EQ(numbers_of(key).p, good.p);
    EXPECT_EQ(source.next, source.offers.size());
    gsec_rsa_private_key_free(key);
  }
  {
    /* After 10 nlen refusals for q, the next offer is a new p and not the q
     * that goes with the first. */
    SCOPED_TRACE("q");
    KeygenSource source;
    source.offers = {good.p};
    source.offers.insert(source.offers.end(), 10 * 2048, composite);
    source.offers.push_back(other.p);
    source.offers.push_back(other.q);
    GSEC_RsaPrivateKey * key = nullptr;
    /* The other pair was made for another exponent; 65537 takes it too. */
    ASSERT_EQ(generate(source, 2048, usual, &key), GSEC_OK);
    const Numbers got = numbers_of(key);
    EXPECT_EQ(got.p, other.p);
    EXPECT_EQ(got.q, other.q);
    EXPECT_EQ(source.next, source.offers.size());
    gsec_rsa_private_key_free(key);
  }
}

/* A source that gives, for each kind, the same bytes every time. With first
 * set, it gives that prime and then `after` others, over and over. */
struct Stuck {
  Bytes prime;
  Bytes base;
  Bytes first;
  size_t after = 0;
  size_t primes = 0;
  bool gave_first = false;
  size_t bases = 0;

  static GSEC_Result draw(void * ctx, rsa_draw_kind kind, void * out,
      size_t n) {
    Stuck * s = static_cast<Stuck *>(ctx);
    const Bytes * from = &s->base;
    if (kind == RSA_DRAW_PRIME) {
      s->gave_first =
          !s->first.empty() && s->primes % (s->after + 1) == 0;
      from = s->gave_first ? &s->first : &s->prime;
      s->primes++;
    }
    else {
      s->bases++;
      if (s->gave_first) {
        /* A base that passes the first prime's rounds. */
        std::memset(out, 0, n);
        static_cast<unsigned char *>(out)[n - 1] = 3;
        return GSEC_OK;
      }
    }
    std::memcpy(out, from->data(), n);
    return GSEC_OK;
  }

  GSEC_Result run() {
    GSEC_RsaPrivateKey * key = nullptr;
    const unsigned char e[3] = {1, 0, 1};
    const GSEC_Result result = rsa_keygen_internal(gsec_allocator_default(),
        draw, this, 2048, e, sizeof e, &key);
    EXPECT_EQ(key, nullptr);
    gsec_rsa_private_key_free(key);
    return result;
  }
};

TEST(RsaKeygen, ABrokenSourceEndsTheSearch) {
  const Good good = good_pair();
  {
    /* Never in range. */
    Stuck s;
    s.prime = Bytes(128, 0);
    EXPECT_EQ(s.run(), GSEC_ERR_INTERNAL);
    EXPECT_EQ(s.primes, 512u);
  }
  {
    /* In range and never prime: 2^1024 - 1. 32 runs of 5 nlen candidates
     * for p. */
    Stuck s;
    s.prime = Bytes(128, 0xff);
    EXPECT_EQ(s.run(), GSEC_ERR_INTERNAL);
    EXPECT_EQ(s.primes, 32u * 10240u);
  }
  {
    /* The same for q, which has 10 nlen. */
    Stuck s;
    s.first = good.p;
    s.prime = Bytes(128, 0xff);
    s.after = 20480;
    EXPECT_EQ(s.run(), GSEC_ERR_INTERNAL);
    EXPECT_EQ(s.primes, 32u * (1u + 20480u));
  }
  {
    /* q never far enough from p. */
    Stuck s;
    s.first = good.p;
    s.prime = good.p;
    s.after = 512;
    EXPECT_EQ(s.run(), GSEC_ERR_INTERNAL);
    EXPECT_EQ(s.primes, 1u + 512u);
  }
  {
    /* No base in range. */
    Stuck s;
    s.prime = good.p;
    s.base = Bytes(128, 0);
    EXPECT_EQ(s.run(), GSEC_ERR_INTERNAL);
    EXPECT_EQ(s.bases, 512u);
  }
}

/* FIPS 186-5 A.1.3 steps 4.4, 5.4 and 5.5: an offer that is too small, or for
 * q too close to p, is drawn again and is not one of the candidates the limit
 * counts. */
TEST(RsaKeygen, AnOfferOutOfRangeIsNotCountedAgainstTheLimit) {
  const Good good = good_pair();
  const Bytes composite(128, 0xff);
  const Bytes small(128, 0);
  {
    /* A run that gives up on p starts again at p, so an early end of one shows
     * only in the number of draws: every other offer is too small, and each of
     * the 32 runs still takes 5 nlen composites. */
    SCOPED_TRACE("p");
    Stuck s;
    s.first = small;
    s.prime = composite;
    s.after = 1;
    EXPECT_EQ(s.run(), GSEC_ERR_INTERNAL);
    EXPECT_EQ(s.primes, 32u * 2u * 10240u);
  }
  /* For q, each way of being out of range on its own: with one fewer than the
   * limit refused besides, the next offer is still taken in the same run. */
  for (const Bytes & outside : {small, good.p}) {
    SCOPED_TRACE(outside == small ? "q too small" : "q too close to p");
    KeygenSource source;
    source.offers = {good.p, outside};
    source.offers.insert(source.offers.end(), 10 * 2048 - 1, composite);
    source.offers.push_back(good.q);
    GSEC_RsaPrivateKey * key = nullptr;
    ASSERT_EQ(generate(source, 2048, good.e, &key), GSEC_OK);
    const Numbers got = numbers_of(key);
    gsec_rsa_private_key_free(key);
    EXPECT_EQ(got.p, good.p);
    EXPECT_EQ(got.q, good.q);
    EXPECT_EQ(source.next, source.offers.size());
  }
}

TEST(RsaKeygen, NoMemory) {
  GSEC_Allocator none = *gsec_allocator_default();
  none.calloc_fn = [](void *, size_t, size_t) -> void * { return nullptr; };
  KeygenSource source;
  GSEC_RsaPrivateKey * key = nullptr;
  EXPECT_EQ(rsa_keygen_internal(&none, KeygenSource::draw, &source, 2048,
                nullptr, 0, &key),
      GSEC_ERR_OOM);
  EXPECT_EQ(key, nullptr);
  EXPECT_EQ(source.next, 0u);
}

/* FIPS 186-5 B.3.1 steps 4.1 and 4.2: a base is in 2 .. w - 2. 1 and w - 1
 * pass every odd w, so a generator that let them in would test less. */
TEST(RsaKeygen, ABaseOutsideTwoToWMinusTwoIsDrawnAgain) {
  const Good good = good_pair();
  /* p is odd, so the last byte takes these small changes with no borrow. */
  ASSERT_GE(good.p.back(), 3);
  auto small = [&](unsigned char v) {
    Bytes b(good.p.size(), 0);
    b.back() = v;
    return b;
  };
  auto less = [&](unsigned char by) {
    Bytes b = good.p;
    b.back() = static_cast<unsigned char>(b.back() - by);
    return b;
  };
  KeygenSource source;
  source.offers = {good.p, good.q};
  /* Five that are refused, then the two ends of the range, which count as
   * rounds. */
  source.base_offers = {small(0), small(1), less(1), good.p,
      Bytes(good.p.size(), 0xff), small(2), less(2)};
  GSEC_RsaPrivateKey * key = nullptr;
  ASSERT_EQ(generate(source, 2048, good.e, &key), GSEC_OK);
  gsec_rsa_private_key_free(key);
  EXPECT_EQ(source.next_base, source.base_offers.size());
  EXPECT_EQ(source.bases, (std::vector<size_t>{5 + rounds(2048),
                              rounds(2048)}));
}

/* A composite that passes some bases is refused by the first that shows it,
 * in whichever round that is. */
TEST(RsaKeygen, EveryRoundCanRefuseACandidate) {
  const Good good = good_pair();
  Bytes composite, liar, witness;
  for (const auto & c : cases_of("rsa_keygen.vec", "rsa_keygen")) {
    if (c.name == "strong-liar") {
      std::vector<Bytes> offers;
      for (const std::string & text : c.fields.at("offer")) {
        offers.emplace_back();
        ASSERT_TRUE(gsectest::vec_hex(text, &offers.back()));
      }
      composite = offers.front();
      liar = field(c, "liar");
      witness = field(c, "witness");
    }
  }
  ASSERT_EQ(composite.size(), good.p.size());
  ASSERT_EQ(liar.size(), good.p.size());
  ASSERT_EQ(witness.size(), good.p.size());
  for (size_t before = 0; before < rounds(2048); before++) {
    SCOPED_TRACE(before);
    KeygenSource source;
    source.offers = {composite, good.p, good.q};
    source.base_offers.assign(before, liar);
    source.base_offers.push_back(witness);
    GSEC_RsaPrivateKey * key = nullptr;
    ASSERT_EQ(generate(source, 2048, good.e, &key), GSEC_OK);
    EXPECT_EQ(numbers_of(key).p, good.p);
    gsec_rsa_private_key_free(key);
    EXPECT_EQ(source.bases.front(), before + 1);
  }
}

/* An allocator that looks at a block as it is freed. */
struct Looking {
  size_t size = 0;
  size_t freed = 0;
  size_t left_over = 0;

  static void * calloc_one(void * ctx, size_t n, size_t size) {
    static_cast<Looking *>(ctx)->size = n * size;
    return std::calloc(n, size);
  }
  static void free_one(void * ctx, void * block) {
    Looking * l = static_cast<Looking *>(ctx);
    const unsigned char * p = static_cast<unsigned char *>(block);
    l->freed++;
    for (size_t i = 0; i < l->size; i++) {
      l->left_over += p[i] != 0;
    }
    std::free(block);
  }
};

/* A generation that fails after d has been written into the key: the pair
 * whose d is too small, and then no more candidates. */
TEST(RsaKeygen, AFailedGenerationWipesTheKeyBeforeFreeingIt) {
  std::vector<Bytes> offers;
  Bytes e;
  for (const auto & c : cases_of("rsa_keygen.vec", "rsa_keygen")) {
    if (c.name == "d-too-small") {
      for (const std::string & text : c.fields.at("offer")) {
        offers.emplace_back();
        ASSERT_TRUE(gsectest::vec_hex(text, &offers.back()));
      }
      e = field(c, "e");
    }
  }
  ASSERT_EQ(offers.size(), 4u);
  offers.resize(2);
  Looking looking;
  GSEC_Allocator alloc = *gsec_allocator_default();
  alloc.ctx = &looking;
  alloc.calloc_fn = Looking::calloc_one;
  alloc.free_fn = Looking::free_one;
  KeygenSource source;
  source.offers = offers;
  GSEC_RsaPrivateKey * key = nullptr;
  EXPECT_EQ(rsa_keygen_internal(&alloc, KeygenSource::draw, &source, 2048,
                e.data(), e.size(), &key),
      GSEC_ERR_IO);
  EXPECT_EQ(key, nullptr);
  EXPECT_EQ(looking.freed, 1u);
  EXPECT_EQ(looking.left_over, 0u);
}

TEST(RsaKeygen, ExportRefusals) {
  const Good good = good_pair();
  KeygenSource source;
  source.offers = {good.p, good.q};
  GSEC_RsaPrivateKey * key = nullptr;
  ASSERT_EQ(generate(source, 2048, good.e, &key), GSEC_OK);
  Bytes buf(GSEC_RSA_PRIVATE_KEY_EXPORT_MAX, 0x5a);
  GSEC_RsaPrivateParts parts;
  /* 2 k, e, and five numbers of a prime's length. */
  const size_t need = 2 * 256 + 3 + 5 * 128;
  EXPECT_EQ(gsec_rsa_private_key_export(key, buf.data(), need - 1, &parts),
      GSEC_ERR_LIMIT);
  EXPECT_EQ(parts.n, nullptr);
  EXPECT_EQ(parts.d_len, 0u);
  EXPECT_EQ(std::count(buf.begin(), buf.end(), 0x5a),
      static_cast<std::ptrdiff_t>(buf.size()));
  EXPECT_EQ(gsec_rsa_private_key_export(key, buf.data(), need, &parts),
      GSEC_OK);
  EXPECT_EQ(std::count(buf.begin() + need, buf.end(), 0x5a),
      static_cast<std::ptrdiff_t>(buf.size() - need));
  EXPECT_EQ(gsec_rsa_private_key_export(nullptr, buf.data(), need, &parts),
      GSEC_ERR_INVALID);
  EXPECT_EQ(parts.n, nullptr);
  EXPECT_EQ(gsec_rsa_private_key_export(key, nullptr, need, &parts),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_key_export(key, buf.data(), need, nullptr),
      GSEC_ERR_INVALID);
  gsec_rsa_private_key_free(key);
}

/* Keys that were not made here, one with primes of two lengths. */
TEST(RsaKeygen, AnImportedKeyExportsItsNumbers) {
  std::vector<gsectest::VecCase> cases;
  std::string error;
  ASSERT_TRUE(gsectest::read_vec("rsa_crt.vec", "rsa_crt",
      {"hash", "n", "e", "d", "dphi", "p", "q", "dp", "dq", "qinv", "msg",
          "salt", "pkcs1", "pss", "hidden_dp", "hidden_dp_d", "hidden_dq",
          "hidden_dq_d"},
      {}, &cases, &error))
      << error;
  size_t seen = 0;
  for (const auto & c : cases) {
    SCOPED_TRACE(c.name);
    const Bytes n = field(c, "n"), e = field(c, "e"), d = field(c, "d"),
                p = field(c, "p"), q = field(c, "q"), dp = field(c, "dp"),
                dq = field(c, "dq"), qinv = field(c, "qinv");
    const GSEC_RsaPrivateParts parts = {n.data(), n.size(), e.data(), e.size(),
        d.data(), d.size(), p.data(), p.size(), q.data(), q.size(), dp.data(),
        dp.size(), dq.data(), dq.size(), qinv.data(), qinv.size()};
    GSEC_RsaPrivateKey * key = nullptr;
    if (gsec_rsa_private_key_new(&parts, &key) != GSEC_OK) {
      continue;
    }
    const Numbers got = numbers_of(key);
    gsec_rsa_private_key_free(key);
    EXPECT_EQ(got.n, stripped(n.data(), n.size()));
    EXPECT_EQ(got.e, stripped(e.data(), e.size()));
    EXPECT_EQ(got.d, stripped(d.data(), d.size()));
    EXPECT_EQ(got.p, stripped(p.data(), p.size()));
    EXPECT_EQ(got.q, stripped(q.data(), q.size()));
    EXPECT_EQ(got.dp, stripped(dp.data(), dp.size()));
    EXPECT_EQ(got.dq, stripped(dq.data(), dq.size()));
    EXPECT_EQ(got.qinv, stripped(qinv.data(), qinv.size()));
    seen++;
  }
  EXPECT_GT(seen, 3u);
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
