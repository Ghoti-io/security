/**
 * @file
 *
 * SLH-DSA (FIPS 205), the twelve parameter sets: NIST's ACVP sets, the hash
 * functions against their definitions in section 11, round trips, everything
 * that must not verify, every way an argument or a private key is refused, the
 * aliasing rules the header states, and the wipes of the outputs and of the
 * stack.
 *
 * The functions of section 9 and of section 4.1 are internal
 * (src/slhdsa/slhdsa.h), reached through the static archive the tests link.
 *
 * `vectors/slhdsa.vec` is a selection of the ACVP cases. To run all of them,
 * point GSEC_TEST_DATA at a directory holding the whole conversion
 * (tools/acvp_vec.py slhdsa_all) under the same name.
 *
 * GSEC_TEST_SLOW_TOOL, set by a run under an instrument that slows the code by
 * a large factor, leaves signing with the `s` sets out.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "vec_reader.h"

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/slhdsa.h>

extern "C" {
#include "../../src/sha256/sha256_rounds.h"
#include "../../src/sha3/sha3.h"
#include "../../src/slhdsa/slhdsa.h"
}

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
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

/* One row of table 2, written out again, with the lengths it gives. */
struct Set {
  uint32_t id;
  const char * name; /**< ACVP's name. */
  size_t n, h, d, a, k, m, pk, sig;
  bool slow; /**< An `s` set: signing is slow. */
  bool sha2;
};

const Set kSets[] = {
  {GSEC_SLHDSA_SHA2_128S, "SLH-DSA-SHA2-128s", 16, 63, 7, 12, 14, 30, 32,
      7856, true, true},
  {GSEC_SLHDSA_SHA2_128F, "SLH-DSA-SHA2-128f", 16, 66, 22, 6, 33, 34, 32,
      17088, false, true},
  {GSEC_SLHDSA_SHA2_192S, "SLH-DSA-SHA2-192s", 24, 63, 7, 14, 17, 39, 48,
      16224, true, true},
  {GSEC_SLHDSA_SHA2_192F, "SLH-DSA-SHA2-192f", 24, 66, 22, 8, 33, 42, 48,
      35664, false, true},
  {GSEC_SLHDSA_SHA2_256S, "SLH-DSA-SHA2-256s", 32, 64, 8, 14, 22, 47, 64,
      29792, true, true},
  {GSEC_SLHDSA_SHA2_256F, "SLH-DSA-SHA2-256f", 32, 68, 17, 9, 35, 49, 64,
      49856, false, true},
  {GSEC_SLHDSA_SHAKE_128S, "SLH-DSA-SHAKE-128s", 16, 63, 7, 12, 14, 30, 32,
      7856, true, false},
  {GSEC_SLHDSA_SHAKE_128F, "SLH-DSA-SHAKE-128f", 16, 66, 22, 6, 33, 34, 32,
      17088, false, false},
  {GSEC_SLHDSA_SHAKE_192S, "SLH-DSA-SHAKE-192s", 24, 63, 7, 14, 17, 39, 48,
      16224, true, false},
  {GSEC_SLHDSA_SHAKE_192F, "SLH-DSA-SHAKE-192f", 24, 66, 22, 8, 33, 42, 48,
      35664, false, false},
  {GSEC_SLHDSA_SHAKE_256S, "SLH-DSA-SHAKE-256s", 32, 64, 8, 14, 22, 47, 64,
      29792, true, false},
  {GSEC_SLHDSA_SHAKE_256F, "SLH-DSA-SHAKE-256f", 32, 68, 17, 9, 35, 49, 64,
      49856, false, false},
};

bool slow_tool() {
  return std::getenv("GSEC_TEST_SLOW_TOOL") != nullptr;
}

/* Signing with this set is left out of a run under a slow instrument. */
bool skip_signing(const Set & s) {
  return s.slow && slow_tool();
}

bool all_zero(const void * p, size_t n) {
  const unsigned char * b = static_cast<const unsigned char *>(p);
  return std::all_of(b, b + n, [](unsigned char c) { return c == 0; });
}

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

/* A key pair from a fixed seed. */
struct Key {
  Bytes seed, pk, sk;
  Key(const Set & s, uint8_t fill)
      : seed(3 * s.n, fill), pk(s.pk), sk(2 * s.pk) {
    EXPECT_EQ(gsec_slhdsa_keygen_from_seed(s.id, seed.data(), seed.size(),
        pk.data(), pk.size(), sk.data(), sk.size()), GSEC_OK);
  }
};

GSEC_Result verify(const Set & s, const Bytes & pk, const Bytes & msg,
    const Bytes & sig, const Bytes & ctx = Bytes()) {
  return gsec_slhdsa_verify(s.id, pk.data(), pk.size(), msg.data(),
      msg.size(), sig.data(), sig.size(), ctx.data(), ctx.size());
}

Bytes sign_det(const Set & s, const Bytes & sk, const Bytes & msg,
    const Bytes & ctx = Bytes()) {
  Bytes sig(s.sig);
  EXPECT_EQ(gsec_slhdsa_sign_deterministic(s.id, sk.data(), sk.size(),
      msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(),
      sig.size()), GSEC_OK);
  return sig;
}

/* ---- ACVP ------------------------------------------------------------- */

struct Hash {
  const char * name;
  uint32_t id;
  unsigned char oid;
  size_t len;
};

const Hash kHashes[] = {
  {"sha256", GSEC_SLHDSA_PREHASH_SHA256, 0x01, 32},
  {"sha512", GSEC_SLHDSA_PREHASH_SHA512, 0x03, 64},
  {"shake128", GSEC_SLHDSA_PREHASH_SHAKE128, 0x0b, 32},
  {"shake256", GSEC_SLHDSA_PREHASH_SHAKE256, 0x0c, 64},
};

const Hash * find_hash(const std::string & name) {
  for (const Hash & h : kHashes) {
    if (name == h.name) {
      return &h;
    }
  }
  return nullptr;
}

/* M' as algorithms 22 to 25 write it, built here and not by the library. */
Bytes m_prime(const std::string & interface, const Bytes & msg,
    const Bytes & ctx) {
  const Hash * h = find_hash(interface);
  Bytes out = {static_cast<uint8_t>(h != nullptr ? 1 : 0),
      static_cast<uint8_t>(ctx.size())};
  out.insert(out.end(), ctx.begin(), ctx.end());
  if (h == nullptr) {
    out.insert(out.end(), msg.begin(), msg.end());
    return out;
  }
  const uint8_t oid[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
      0x02, h->oid};
  out.insert(out.end(), std::begin(oid), std::end(oid));
  Bytes digest(h->len);
  if (h->id == GSEC_SLHDSA_PREHASH_SHA256) {
    EXPECT_EQ(gsec_sha256(msg.data(), msg.size(), digest.data()), GSEC_OK);
  }
  else if (h->id == GSEC_SLHDSA_PREHASH_SHA512) {
    EXPECT_EQ(gsec_sha512(msg.data(), msg.size(), digest.data()), GSEC_OK);
  }
  else if (h->id == GSEC_SLHDSA_PREHASH_SHAKE128) {
    shake128(msg.data(), msg.size(), digest.data(), digest.size());
  }
  else {
    shake256(msg.data(), msg.size(), digest.data(), digest.size());
  }
  out.insert(out.end(), digest.begin(), digest.end());
  return out;
}

void keygen_vector(const Set & s, const VecCase & c) {
  Bytes seed = gsectest::vec_bytes(c, "seed");
  Bytes pk(s.pk);
  Bytes sk(2 * s.pk);
  ASSERT_EQ(gsec_slhdsa_keygen_from_seed(s.id, seed.data(), seed.size(),
      pk.data(), pk.size(), sk.data(), sk.size()), GSEC_OK);
  EXPECT_EQ(pk, gsectest::vec_bytes(c, "pk"));
  EXPECT_EQ(sk, gsectest::vec_bytes(c, "sk"));
  Bytes again(s.pk);
  ASSERT_EQ(gsec_slhdsa_public(s.id, sk.data(), sk.size(), again.data(),
      again.size()), GSEC_OK);
  EXPECT_EQ(again, pk);
}

void sign_vector(const Set & s, const VecCase & c) {
  if (skip_signing(s)) {
    return;
  }
  const std::string interface = c.one("interface");
  const Hash * h = find_hash(interface);
  Bytes sk = gsectest::vec_bytes(c, "sk");
  Bytes msg = gsectest::vec_bytes(c, "msg");
  Bytes ctx = c.has("ctx") ? gsectest::vec_bytes(c, "ctx") : Bytes();
  Bytes sig(s.sig, 0xee);
  GSEC_Result got;
  if (c.one("expect") == "invalid") {
    ASSERT_NE(h, nullptr);
    got = gsec_slhdsa_sign_prehash(s.id, h->id, sk.data(), sk.size(),
        msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(),
        sig.size());
    EXPECT_EQ(got, GSEC_ERR_INVALID);
    EXPECT_TRUE(all_zero(sig.data(), sig.size()));
    return;
  }
  if (c.has("addrnd") || interface == "internal") {
    /* The public functions draw their own randomness. */
    Bytes addrnd = c.has("addrnd") ? gsectest::vec_bytes(c, "addrnd")
        : Bytes();
    Bytes whole = interface == "internal" ? msg : m_prime(interface, msg, ctx);
    SlhdsaPart part = {whole.data(), whole.size()};
    got = slhdsa_sign_internal(slhdsa_lookup(s.id), sk.data(), &part, 1,
        addrnd.empty() ? nullptr : addrnd.data(), sig.data());
  }
  else if (h != nullptr) {
    got = gsec_slhdsa_sign_prehash_deterministic(s.id, h->id, sk.data(),
        sk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(),
        sig.size());
  }
  else {
    got = gsec_slhdsa_sign_deterministic(s.id, sk.data(), sk.size(),
        msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(),
        sig.size());
  }
  ASSERT_EQ(got, GSEC_OK);
  EXPECT_EQ(sha3(sig), gsectest::vec_bytes(c, "sig_sha3"));
}

void verify_vector(const Set & s, const VecCase & c) {
  const std::string interface = c.one("interface");
  const std::string expect = c.one("expect");
  const Hash * h = find_hash(interface);
  Bytes pk = gsectest::vec_bytes(c, "pk");
  Bytes msg = gsectest::vec_bytes(c, "msg");
  Bytes sig = gsectest::vec_bytes(c, "sig");
  Bytes ctx = c.has("ctx") ? gsectest::vec_bytes(c, "ctx") : Bytes();
  GSEC_Result got;
  if (interface == "internal") {
    /* The internal function takes a signature of the set's length. */
    if (sig.size() != s.sig) {
      EXPECT_EQ(expect, "refused");
      return;
    }
    SlhdsaPart part = {msg.data(), msg.size()};
    got = slhdsa_verify_internal(slhdsa_lookup(s.id), pk.data(), &part, 1,
        sig.data());
  }
  else if (h != nullptr) {
    got = gsec_slhdsa_verify_prehash(s.id, h->id, pk.data(), pk.size(),
        msg.data(), msg.size(), sig.data(), sig.size(), ctx.data(),
        ctx.size());
  }
  else {
    got = verify(s, pk, msg, sig, ctx);
  }
  if (expect == "ok") {
    EXPECT_EQ(got, GSEC_OK);
  }
  else if (expect == "invalid") {
    EXPECT_EQ(got, GSEC_ERR_INVALID);
  }
  else {
    EXPECT_EQ(expect, "refused");
    EXPECT_EQ(got, sig.size() == s.sig ? GSEC_ERR_MISMATCH : GSEC_ERR_INVALID);
  }
}

void vectors(const Set & s) {
  static std::vector<VecCase> cases;
  if (cases.empty()) {
    std::string error;
    ASSERT_TRUE(gsectest::read_vec("slhdsa.vec", "slhdsa",
        {"kind", "set", "interface", "seed", "pk", "sk", "msg", "ctx",
            "addrnd", "sig", "sig_sha3", "expect"}, {}, &cases, &error))
        << error;
  }
  std::map<std::string, int> seen;
  for (const VecCase & c : cases) {
    if (c.one("set") != s.name) {
      continue;
    }
    SCOPED_TRACE(c.name);
    const std::string kind = c.one("kind");
    seen[kind]++;
    if (kind == "keygen") {
      keygen_vector(s, c);
    }
    else if (kind == "sign") {
      sign_vector(s, c);
    }
    else {
      ASSERT_EQ(kind, "verify");
      verify_vector(s, c);
    }
  }
  EXPECT_GE(seen["keygen"], 3);
  EXPECT_GE(seen["sign"], 3);
  EXPECT_GE(seen["verify"], 3);
}

}  /* namespace */

#define VECTORS(name, index)                                                 \
  TEST(Slhdsa, AcvpVectors##name) { vectors(kSets[index]); }
VECTORS(Sha2_128s, 0)
VECTORS(Sha2_128f, 1)
VECTORS(Sha2_192s, 2)
VECTORS(Sha2_192f, 3)
VECTORS(Sha2_256s, 4)
VECTORS(Sha2_256f, 5)
VECTORS(Shake_128s, 6)
VECTORS(Shake_128f, 7)
VECTORS(Shake_192s, 8)
VECTORS(Shake_192f, 9)
VECTORS(Shake_256s, 10)
VECTORS(Shake_256f, 11)

TEST(Slhdsa, TheParametersAreTable2) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    const SlhdsaParams * p = slhdsa_lookup(s.id);
    ASSERT_NE(p, nullptr);
    EXPECT_EQ(p->n, s.n);
    EXPECT_EQ(p->h, s.h);
    EXPECT_EQ(p->d, s.d);
    EXPECT_EQ(p->hp * p->d, p->h);
    EXPECT_EQ(p->a, s.a);
    EXPECT_EQ(p->k, s.k);
    EXPECT_EQ(p->m, s.m);
    /* m is the bytes of the three things taken from the digest. */
    EXPECT_EQ(p->m, (p->k * p->a + 7) / 8 + (p->h - p->hp + 7) / 8 +
        (p->hp + 7) / 8);
    EXPECT_EQ(p->sha2, s.sha2 ? 1u : 0u);
    EXPECT_EQ(gsec_slhdsa_public_key_len(s.id), s.pk);
    EXPECT_EQ(gsec_slhdsa_private_key_len(s.id), 2 * s.pk);
    EXPECT_EQ(gsec_slhdsa_seed_len(s.id), 3 * s.n);
    EXPECT_EQ(gsec_slhdsa_signature_len(s.id), s.sig);
    EXPECT_LE(s.pk, GSEC_SLHDSA_PUBLIC_KEY_MAX);
    EXPECT_LE(2 * s.pk, GSEC_SLHDSA_PRIVATE_KEY_MAX);
    EXPECT_LE(3 * s.n, GSEC_SLHDSA_SEED_MAX);
    EXPECT_LE(s.sig, GSEC_SLHDSA_SIGNATURE_MAX);
  }
  for (uint32_t set : {0u, 13u, 0xffffffffu}) {
    EXPECT_EQ(slhdsa_lookup(set), nullptr);
    EXPECT_EQ(gsec_slhdsa_public_key_len(set), 0u);
    EXPECT_EQ(gsec_slhdsa_private_key_len(set), 0u);
    EXPECT_EQ(gsec_slhdsa_seed_len(set), 0u);
    EXPECT_EQ(gsec_slhdsa_signature_len(set), 0u);
  }
}

/* The keyed functions start from saved chaining values and build their blocks
 * and lanes themselves. Each is compared with section 11 written over the
 * whole input, at every length of T around the padding boundaries. */
TEST(Slhdsa, TheHashFunctionsAreSection11) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    const SlhdsaParams * p = slhdsa_lookup(s.id);
    Bytes pk_seed = message(s.n, 1);
    Bytes adrs = message(32, 2);
    Bytes long_input = message(2 * 35 * 67 + 300, 3);

    auto define = [&](const Bytes & tail, bool wide) {
      if (!s.sha2) {
        Bytes in = pk_seed;
        in.insert(in.end(), adrs.begin(), adrs.end());
        in.insert(in.end(), tail.begin(), tail.end());
        Bytes out(s.n);
        shake256(in.data(), in.size(), out.data(), out.size());
        return out;
      }
      Bytes in = pk_seed;
      in.resize(wide ? 128 : 64, 0);
      in.push_back(adrs[3]);
      in.insert(in.end(), adrs.begin() + 8, adrs.begin() + 16);
      in.push_back(adrs[19]);
      in.insert(in.end(), adrs.begin() + 20, adrs.end());
      in.insert(in.end(), tail.begin(), tail.end());
      Bytes out(64);
      if (wide) {
        EXPECT_EQ(gsec_sha512(in.data(), in.size(), out.data()), GSEC_OK);
      }
      else {
        EXPECT_EQ(gsec_sha256(in.data(), in.size(), out.data()), GSEC_OK);
      }
      out.resize(s.n);
      return out;
    };

    SlhdsaHash h;
    slhdsa_hash_init(&h, p, pk_seed.data());
    Bytes one(long_input.begin(), long_input.begin() + s.n);
    Bytes two(long_input.begin() + s.n, long_input.begin() + 2 * s.n);
    Bytes pair(long_input.begin(), long_input.begin() + 2 * s.n);
    Bytes out(s.n);
    slhdsa_f(&h, adrs.data(), one.data(), out.data());
    EXPECT_EQ(out, define(one, false));
    slhdsa_prf(&h, adrs.data(), one.data(), out.data());
    EXPECT_EQ(out, define(one, false));
    slhdsa_h(&h, adrs.data(), one.data(), two.data(), out.data());
    EXPECT_EQ(out, define(pair, s.n > 16));
    std::vector<size_t> lengths = {size_t{(2 * s.n + 3) * s.n},
        size_t{p->k * s.n}};
    for (size_t n = 0; n <= 300; n++) {
      lengths.push_back(n);
    }
    for (size_t n : lengths) {
      Bytes in(long_input.begin(), long_input.begin() + n);
      slhdsa_t(&h, adrs.data(), in.data(), in.size(), out.data());
      ASSERT_EQ(out, define(in, s.n > 16)) << n;
    }
    /* An output may be an input. */
    Bytes alias = one;
    slhdsa_h(&h, adrs.data(), alias.data(), two.data(), alias.data());
    EXPECT_EQ(alias, define(pair, s.n > 16));
    slhdsa_hash_wipe(&h);
    EXPECT_TRUE(all_zero(&h, sizeof h));
  }
}

/* ---- round trips -------------------------------------------------------- */

TEST(Slhdsa, SignAndVerify) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    /* The vectors sign with the `s` sets; a second round of them here
     * would add minutes and no line of code. */
    if (s.slow) {
      continue;
    }
    Bytes pk(s.pk);
    Bytes sk(2 * s.pk);
    ASSERT_EQ(gsec_slhdsa_keygen(s.id, pk.data(), pk.size(), sk.data(),
        sk.size()), GSEC_OK);
    Bytes pk2(s.pk);
    Bytes sk2(2 * s.pk);
    ASSERT_EQ(gsec_slhdsa_keygen(s.id, pk2.data(), pk2.size(), sk2.data(),
        sk2.size()), GSEC_OK);
    EXPECT_NE(pk, pk2);
    EXPECT_NE(sk, sk2);

    Bytes msg = message(100000, 4);
    Bytes ctx = message(255, 5);
    Bytes sig(s.sig);
    ASSERT_EQ(gsec_slhdsa_sign(s.id, sk.data(), sk.size(), msg.data(),
        msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size()), GSEC_OK);
    EXPECT_EQ(verify(s, pk, msg, sig, ctx), GSEC_OK);
    EXPECT_EQ(verify(s, pk2, msg, sig, ctx), GSEC_ERR_MISMATCH);
    Bytes again(s.sig);
    ASSERT_EQ(gsec_slhdsa_sign(s.id, sk.data(), sk.size(), msg.data(),
        msg.size(), ctx.data(), ctx.size(), again.data(), again.size()),
        GSEC_OK);
    EXPECT_NE(again, sig) << "a hedged signature repeats";
    Bytes det = sign_det(s, sk, msg, ctx);
    EXPECT_EQ(det, sign_det(s, sk, msg, ctx));
    EXPECT_NE(det, sig);
    EXPECT_EQ(verify(s, pk, msg, det, ctx), GSEC_OK);
    /* NULL is the empty message and the empty context. */
    ASSERT_EQ(gsec_slhdsa_sign_deterministic(s.id, sk.data(), sk.size(),
        nullptr, 0, nullptr, 0, det.data(), det.size()), GSEC_OK);
    EXPECT_EQ(gsec_slhdsa_verify(s.id, pk.data(), pk.size(), nullptr, 0,
        det.data(), det.size(), nullptr, 0), GSEC_OK);
  }
}

TEST(Slhdsa, HashSignAndVerify) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    if (s.slow) {
      continue;
    }
    Key key(s, 6);
    Bytes msg = message(1000, 6);
    for (const Hash & h : kHashes) {
      SCOPED_TRACE(h.name);
      bool fits = 2 * s.n <= h.len;
      Bytes sig(s.sig, 0xee);
      GSEC_Result r = gsec_slhdsa_sign_prehash(s.id, h.id, key.sk.data(),
          key.sk.size(), msg.data(), msg.size(), nullptr, 0, sig.data(),
          sig.size());
      if (!fits) {
        EXPECT_EQ(r, GSEC_ERR_INVALID);
        EXPECT_TRUE(all_zero(sig.data(), sig.size()));
        EXPECT_EQ(gsec_slhdsa_verify_prehash(s.id, h.id, key.pk.data(),
            key.pk.size(), msg.data(), msg.size(), sig.data(), sig.size(),
            nullptr, 0), GSEC_ERR_INVALID);
        continue;
      }
      ASSERT_EQ(r, GSEC_OK);
      EXPECT_EQ(gsec_slhdsa_verify_prehash(s.id, h.id, key.pk.data(),
          key.pk.size(), msg.data(), msg.size(), sig.data(), sig.size(),
          nullptr, 0), GSEC_OK);
      /* The two forms do not verify as each other. */
      EXPECT_EQ(verify(s, key.pk, msg, sig), GSEC_ERR_MISMATCH);
      for (const Hash & other : kHashes) {
        if (other.id != h.id && 2 * s.n <= other.len) {
          EXPECT_EQ(gsec_slhdsa_verify_prehash(s.id, other.id, key.pk.data(),
              key.pk.size(), msg.data(), msg.size(), sig.data(), sig.size(),
              nullptr, 0), GSEC_ERR_MISMATCH) << other.name;
        }
      }
    }
  }
}

TEST(Slhdsa, AnythingChangedDoesNotVerify) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    if (s.slow) {
      continue;
    }
    Key key(s, 7);
    Bytes msg = message(64, 6);
    Bytes ctx = message(8, 7);
    Bytes sig = sign_det(s, key.sk, msg, ctx);
    ASSERT_EQ(verify(s, key.pk, msg, sig, ctx), GSEC_OK);
    /* A byte of R, of each FORS tree's value and path, and of each layer's
     * WOTS+ signature and path, first and last. */
    const SlhdsaParams * p = slhdsa_lookup(s.id);
    std::vector<size_t> at = {0, s.n - 1};
    size_t off = s.n;
    for (size_t i = 0; i < p->k; i++) {
      at.push_back(off);
      at.push_back(off + (1 + p->a) * s.n - 1);
      off += (1 + p->a) * s.n;
    }
    for (size_t i = 0; i < p->d; i++) {
      at.push_back(off);
      at.push_back(off + (2 * s.n + 3) * s.n - 1);
      off += (2 * s.n + 3 + p->hp) * s.n;
      at.push_back(off - 1);
    }
    ASSERT_EQ(off, s.sig);
    for (size_t i : at) {
      Bytes bad = sig;
      bad[i] ^= static_cast<uint8_t>(1u << (i % 8));
      EXPECT_EQ(verify(s, key.pk, msg, bad, ctx), GSEC_ERR_MISMATCH) << i;
    }
    for (size_t i : {size_t{0}, s.n - 1, s.n, s.pk - 1}) {
      Bytes bad = key.pk;
      bad[i] ^= 1;
      EXPECT_EQ(verify(s, bad, msg, sig, ctx), GSEC_ERR_MISMATCH) << i;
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
    /* The set with the same lengths and the other hash. */
    uint32_t twin = s.id > 6 ? s.id - 6 : s.id + 6;
    EXPECT_EQ(gsec_slhdsa_verify(twin, key.pk.data(), key.pk.size(),
        msg.data(), msg.size(), sig.data(), sig.size(), ctx.data(),
        ctx.size()), GSEC_ERR_MISMATCH);
  }
}

/* ---- refusals ----------------------------------------------------------- */

TEST(Slhdsa, AKeyThatDoesNotHoldTogetherIsRefused) {
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    Key key(s, 13);
    Bytes pk(s.pk, 0xee);
    ASSERT_EQ(gsec_slhdsa_public(s.id, key.sk.data(), key.sk.size(),
        pk.data(), pk.size()), GSEC_OK);
    EXPECT_EQ(pk, key.pk);
    /* SK.seed, PK.seed and PK.root, first and last byte of each. */
    std::vector<size_t> flips = {0, 4 * s.n - 1};
    if (!s.slow) {
      /* Each costs a key generation, which an `s` set is slow at. */
      flips = {0, s.n - 1, 2 * s.n, 3 * s.n - 1, 3 * s.n, 4 * s.n - 1};
    }
    for (size_t at : flips) {
      Bytes bad = key.sk;
      bad[at] ^= 1;
      Bytes out(s.pk, 0xee);
      EXPECT_EQ(gsec_slhdsa_public(s.id, bad.data(), bad.size(), out.data(),
          out.size()), GSEC_ERR_CORRUPT) << at;
      EXPECT_TRUE(all_zero(out.data(), out.size())) << at;
      if (s.slow) {
        continue;
      }
      Bytes sig(s.sig, 0xee);
      EXPECT_EQ(gsec_slhdsa_sign(s.id, bad.data(), bad.size(), nullptr, 0,
          nullptr, 0, sig.data(), sig.size()), GSEC_ERR_CORRUPT) << at;
      EXPECT_TRUE(all_zero(sig.data(), sig.size())) << at;
    }
    if (s.slow) {
      continue;
    }
    /* SK.prf is tied to nothing: it only chooses the randomizer. */
    Bytes other = key.sk;
    other[s.n] ^= 1;
    Bytes msg = message(8, 1);
    Bytes sig = sign_det(s, other, msg);
    EXPECT_NE(sig, sign_det(s, key.sk, msg));
    EXPECT_EQ(verify(s, key.pk, msg, sig), GSEC_OK);
  }
}

TEST(Slhdsa, WrongArgumentsAreRefused) {
  const Set & s = kSets[1];
  Key key(s, 15);
  Bytes msg = message(16, 1);
  Bytes ctx(256, 1);
  Bytes sig(s.sig, 0xee);
  auto sign = [&](uint32_t set, const void * sk, size_t sk_len,
      const void * data, size_t n, const void * c, size_t c_len, void * out,
      size_t out_len) {
    return gsec_slhdsa_sign(set, sk, sk_len, data, n, c, c_len, out, out_len);
  };
  auto refused_and_wiped = [&](GSEC_Result r, size_t wiped) {
    EXPECT_EQ(r, GSEC_ERR_INVALID);
    EXPECT_TRUE(all_zero(sig.data(), wiped));
    std::fill(sig.begin(), sig.end(), 0xee);
  };
  refused_and_wiped(sign(0, key.sk.data(), 64, msg.data(), 16, nullptr, 0,
      sig.data(), s.sig), s.sig);
  refused_and_wiped(sign(13, key.sk.data(), 64, msg.data(), 16, nullptr, 0,
      sig.data(), s.sig), s.sig);
  refused_and_wiped(sign(s.id, nullptr, 64, msg.data(), 16, nullptr, 0,
      sig.data(), s.sig), s.sig);
  refused_and_wiped(sign(s.id, key.sk.data(), 63, msg.data(), 16, nullptr, 0,
      sig.data(), s.sig), s.sig);
  refused_and_wiped(sign(s.id, key.sk.data(), 65, msg.data(), 16, nullptr, 0,
      sig.data(), s.sig), s.sig);
  refused_and_wiped(sign(s.id, key.sk.data(), 64, nullptr, 16, nullptr, 0,
      sig.data(), s.sig), s.sig);
  refused_and_wiped(sign(s.id, key.sk.data(), 64, msg.data(), 16, nullptr, 1,
      sig.data(), s.sig), s.sig);
  refused_and_wiped(sign(s.id, key.sk.data(), 64, msg.data(), 16, ctx.data(),
      256, sig.data(), s.sig), s.sig);
  /* A wrong output length is refused, and the length given is wiped. */
  refused_and_wiped(sign(s.id, key.sk.data(), 64, msg.data(), 16, nullptr, 0,
      sig.data(), s.sig - 1), s.sig - 1);
  EXPECT_EQ(sign(s.id, key.sk.data(), 64, msg.data(), 16, nullptr, 0, nullptr,
      s.sig), GSEC_ERR_INVALID);
  for (uint32_t prehash : {0u, 5u}) {
    refused_and_wiped(gsec_slhdsa_sign_prehash(s.id, prehash, key.sk.data(),
        64, msg.data(), 16, nullptr, 0, sig.data(), s.sig), s.sig);
    refused_and_wiped(gsec_slhdsa_sign_prehash_deterministic(s.id, prehash,
        key.sk.data(), 64, msg.data(), 16, nullptr, 0, sig.data(), s.sig),
        s.sig);
    EXPECT_EQ(gsec_slhdsa_verify_prehash(s.id, prehash, key.pk.data(), 32,
        msg.data(), 16, sig.data(), s.sig, nullptr, 0), GSEC_ERR_INVALID);
  }

  auto check = [&](uint32_t set, const void * pk, size_t pk_len,
      const void * data, size_t n, const void * in, size_t in_len,
      const void * c, size_t c_len) {
    return gsec_slhdsa_verify(set, pk, pk_len, data, n, in, in_len, c, c_len);
  };
  const void * pk = key.pk.data();
  EXPECT_EQ(check(0, pk, 32, msg.data(), 16, sig.data(), s.sig, nullptr, 0),
      GSEC_ERR_INVALID);
  EXPECT_EQ(check(s.id, nullptr, 32, msg.data(), 16, sig.data(), s.sig,
      nullptr, 0), GSEC_ERR_INVALID);
  EXPECT_EQ(check(s.id, pk, 31, msg.data(), 16, sig.data(), s.sig, nullptr,
      0), GSEC_ERR_INVALID);
  EXPECT_EQ(check(s.id, pk, 32, nullptr, 16, sig.data(), s.sig, nullptr, 0),
      GSEC_ERR_INVALID);
  EXPECT_EQ(check(s.id, pk, 32, msg.data(), 16, nullptr, s.sig, nullptr, 0),
      GSEC_ERR_INVALID);
  EXPECT_EQ(check(s.id, pk, 32, msg.data(), 16, sig.data(), s.sig - 1,
      nullptr, 0), GSEC_ERR_INVALID);
  EXPECT_EQ(check(s.id, pk, 32, msg.data(), 16, sig.data(), s.sig, nullptr,
      1), GSEC_ERR_INVALID);
  EXPECT_EQ(check(s.id, pk, 32, msg.data(), 16, sig.data(), s.sig, ctx.data(),
      256), GSEC_ERR_INVALID);

  Bytes out(32, 0xee);
  Bytes sk(64, 0xee);
  Bytes seed(48, 0xee);
  EXPECT_EQ(gsec_slhdsa_public(s.id, key.sk.data(), 65, out.data(), 32),
      GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(out.data(), 32));
  EXPECT_EQ(gsec_slhdsa_public(s.id, nullptr, 64, out.data(), 32),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_slhdsa_public(s.id, key.sk.data(), 64, nullptr, 32),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_slhdsa_public(s.id, key.sk.data(), 64, out.data(), 31),
      GSEC_ERR_INVALID);
  auto fill = [&]() {
    std::fill(out.begin(), out.end(), 0xee);
    std::fill(sk.begin(), sk.end(), 0xee);
  };
  auto wiped = [&](size_t pk_len, size_t sk_len) {
    EXPECT_TRUE(all_zero(out.data(), pk_len));
    EXPECT_TRUE(all_zero(sk.data(), sk_len));
    fill();
  };
  fill();
  EXPECT_EQ(gsec_slhdsa_keygen(0, out.data(), 32, sk.data(), 64),
      GSEC_ERR_INVALID);
  wiped(32, 64);
  EXPECT_EQ(gsec_slhdsa_keygen(s.id, out.data(), 31, sk.data(), 64),
      GSEC_ERR_INVALID);
  wiped(31, 64);
  EXPECT_EQ(gsec_slhdsa_keygen(s.id, out.data(), 32, sk.data(), 63),
      GSEC_ERR_INVALID);
  wiped(32, 63);
  EXPECT_EQ(gsec_slhdsa_keygen(s.id, nullptr, 32, sk.data(), 64),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_slhdsa_keygen(s.id, out.data(), 32, nullptr, 64),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_slhdsa_keygen_from_seed(s.id, nullptr, 48, out.data(), 32,
      sk.data(), 64), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_slhdsa_keygen_from_seed(s.id, seed.data(), 47, out.data(),
      32, sk.data(), 64), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_slhdsa_keygen_from_seed(s.id, seed.data(), 49, out.data(),
      32, sk.data(), 64), GSEC_ERR_INVALID);
}

/* An output over an input is refused before anything is written, and the
 * input is left as it was. */
TEST(Slhdsa, OverlapsAreRefusedAndTheInputSurvives) {
  const Set & s = kSets[1];
  Key key(s, 16);
  Bytes sk = key.sk;
  sk.resize(s.sig + 64, 0x33);
  Bytes kept = sk;
  EXPECT_EQ(gsec_slhdsa_sign(s.id, sk.data(), 64, nullptr, 0, nullptr, 0,
      sk.data() + 63, s.sig), GSEC_ERR_INVALID);
  EXPECT_EQ(sk, kept);
  /* A length given too short still spans the key. */
  EXPECT_EQ(gsec_slhdsa_sign(s.id, sk.data(), 1, nullptr, 0, nullptr, 0,
      sk.data() + 32, s.sig), GSEC_ERR_INVALID);
  EXPECT_EQ(sk, kept);
  Bytes buf = message(s.sig + 64, 2);
  kept = buf;
  EXPECT_EQ(gsec_slhdsa_sign(s.id, key.sk.data(), 64, buf.data(), 64, nullptr,
      0, buf.data() + 63, s.sig), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_slhdsa_sign(s.id, key.sk.data(), 64, nullptr, 0, buf.data(),
      16, buf.data() + 15, s.sig), GSEC_ERR_INVALID);
  EXPECT_EQ(buf, kept);
  Bytes work = key.sk;
  EXPECT_EQ(gsec_slhdsa_public(s.id, work.data(), 64, work.data() + 32, 32),
      GSEC_ERR_INVALID);
  EXPECT_EQ(work, key.sk);
  Bytes big(32 + 64 + 48, 0x11);
  EXPECT_EQ(gsec_slhdsa_keygen_from_seed(s.id, big.data(), 48, big.data(), 32,
      big.data() + 48, 64), GSEC_ERR_INVALID);
  EXPECT_TRUE(std::all_of(big.begin(), big.begin() + 48,
      [](uint8_t b) { return b == 0x11; }));
  EXPECT_TRUE(all_zero(big.data() + 48, 64));
  EXPECT_EQ(gsec_slhdsa_keygen(s.id, big.data(), 32, big.data() + 31, 64),
      GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(big.data(), 95));
}

#if defined(__linux__)
TEST(Slhdsa, AGeneratorFailureWipesEveryOutput) {
  const Set & s = kSets[1];
  Key key(s, 17);
  Bytes pk(s.pk, 0xee);
  Bytes sk(2 * s.pk, 0xee);
  Bytes sig(s.sig, 0xee);
  Bytes prehashed(s.sig, 0xee);
  Bytes det(s.sig);
  g_fail_random = true;
  GSEC_Result made = gsec_slhdsa_keygen(s.id, pk.data(), pk.size(),
      sk.data(), sk.size());
  GSEC_Result hedged = gsec_slhdsa_sign(s.id, key.sk.data(), 64, nullptr, 0,
      nullptr, 0, sig.data(), sig.size());
  GSEC_Result hashed = gsec_slhdsa_sign_prehash(s.id,
      GSEC_SLHDSA_PREHASH_SHA256, key.sk.data(), 64, nullptr, 0, nullptr, 0,
      prehashed.data(), prehashed.size());
  GSEC_Result deterministic = gsec_slhdsa_sign_deterministic(s.id,
      key.sk.data(), 64, nullptr, 0, nullptr, 0, det.data(), det.size());
  g_fail_random = false;
  EXPECT_EQ(made, GSEC_ERR_IO);
  EXPECT_EQ(hedged, GSEC_ERR_IO);
  EXPECT_EQ(hashed, GSEC_ERR_IO);
  EXPECT_EQ(deterministic, GSEC_OK) << "no randomness is drawn";
  EXPECT_TRUE(all_zero(pk.data(), pk.size()));
  EXPECT_TRUE(all_zero(sk.data(), sk.size()));
  EXPECT_TRUE(all_zero(sig.data(), sig.size()));
  EXPECT_TRUE(all_zero(prehashed.data(), prehashed.size()));
}
#else
TEST(Slhdsa, AGeneratorFailureWipesEveryOutput) {
  GTEST_SKIP() << "the generator is replaced through the Linux getrandom";
}
#endif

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
  static unsigned char pk[GSEC_SLHDSA_PUBLIC_KEY_MAX];
  static unsigned char sk[GSEC_SLHDSA_PRIVATE_KEY_MAX];
  static unsigned char sig[GSEC_SLHDSA_SIGNATURE_MAX];
  const Set & s = *r->set;
  switch (r->call) {
  case 0:
    r->ok = gsec_slhdsa_keygen_from_seed(s.id, r->key->seed.data(), 3 * s.n,
        pk, s.pk, sk, 2 * s.pk) == GSEC_OK;
    break;
  case 1:
    r->ok = gsec_slhdsa_sign_deterministic(s.id, r->key->sk.data(), 2 * s.pk,
        nullptr, 0, nullptr, 0, sig, s.sig) == GSEC_OK;
    break;
  default:
    r->ok = gsec_slhdsa_public(s.id, r->key->sk.data(), 2 * s.pk, pk,
        s.pk) == GSEC_OK;
    break;
  }
}

/* A secret of n bytes, as bytes and as the hashes hold it: SHA-256 and SHA-512
 * load their message into words, which puts each word's bytes the other way
 * round. SHAKE's lanes are the bytes as they are. */
void add_secret(gsectest::Needles & out, const std::string & what,
    const Bytes & secret) {
  for (size_t word : {size_t{1}, size_t{4}, size_t{8}}) {
    Bytes held = secret;
    for (size_t at = 0; at + word <= held.size(); at += word) {
      std::reverse(held.begin() + at, held.begin() + at + word);
    }
    for (size_t at : {size_t{0}, held.size() - 16}) {
      out.emplace_back(what + " words of " + std::to_string(word) + " @" +
          std::to_string(at), Bytes(held.begin() + at,
          held.begin() + at + 16));
    }
  }
}

}  /* namespace */

/* The last FORS secret of the last tree for the empty message's M', signed
 * deterministically: PRF makes it, the signature does not reveal it, and no
 * later leaf of a FORS tree writes over it. */
Bytes last_fors_secret(const Set & s, const Key & key) {
  const SlhdsaParams * p = slhdsa_lookup(s.id);
  static const unsigned char empty[2] = {0, 0};
  SlhdsaPart part = {empty, sizeof empty};
  Bytes sig(s.sig);
  EXPECT_EQ(slhdsa_sign_internal(p, key.sk.data(), &part, 1, nullptr,
      sig.data()), GSEC_OK);
  unsigned char digest[SLHDSA_M_MAX];
  EXPECT_EQ(slhdsa_h_msg(p, sig.data(), key.pk.data(),
      key.pk.data() + s.n, &part, 1, digest), GSEC_OK);
  /* Algorithm 19, lines 7 to 10. */
  size_t md_len = (p->k * p->a + 7) / 8;
  size_t tree_len = (p->h - p->hp + 7) / 8;
  size_t leaf_len = (p->hp + 7) / 8;
  uint64_t tree = 0;
  for (size_t i = 0; i < tree_len; i++) {
    tree = (tree << 8) | digest[md_len + i];
  }
  if (p->h - p->hp < 64) {
    tree &= (UINT64_C(1) << (p->h - p->hp)) - 1;
  }
  uint32_t leaf = 0;
  for (size_t i = 0; i < leaf_len; i++) {
    leaf = (leaf << 8) | digest[md_len + tree_len + i];
  }
  leaf &= (1u << p->hp) - 1;
  uint32_t index = (p->k << p->a) - 1;
  Bytes adrs(32, 0);
  for (unsigned i = 0; i < 8; i++) {
    adrs[8 + i] = static_cast<uint8_t>(tree >> (56 - 8 * i));
  }
  adrs[19] = SLHDSA_FORS_PRF;
  adrs[22] = static_cast<uint8_t>(leaf >> 8);
  adrs[23] = static_cast<uint8_t>(leaf);
  adrs[29] = static_cast<uint8_t>(index >> 16);
  adrs[30] = static_cast<uint8_t>(index >> 8);
  adrs[31] = static_cast<uint8_t>(index);
  Bytes secret(s.n);
  SlhdsaHash h;
  slhdsa_hash_init(&h, p, key.pk.data());
  slhdsa_prf(&h, adrs.data(), key.sk.data(), secret.data());
  /* What the signature reveals of that tree is another leaf's. */
  const unsigned char * revealed =
      sig.data() + s.n + (p->k - 1) * (1 + p->a) * s.n;
  EXPECT_NE(secret, Bytes(revealed, revealed + s.n));
  return secret;
}

/* Signing without the public call around it, so that nothing but the wipes by
 * name stands between a secret and the stack. */
void internal_sign(void * arg) {
  Residue * r = static_cast<Residue *>(arg);
  static unsigned char sig[GSEC_SLHDSA_SIGNATURE_MAX];
  static const unsigned char empty[2] = {0, 0};
  static const SlhdsaPart part = {empty, sizeof empty};
  r->ok = slhdsa_sign_internal(slhdsa_lookup(r->set->id), r->key->sk.data(),
      &part, 1, nullptr, sig) == GSEC_OK;
}

struct PrfMsg {
  const SlhdsaParams * p;
  const unsigned char * sk_prf;
  const unsigned char * opt_rand;
  SlhdsaPart part;
  GSEC_Result result;
};

void prf_msg_call(void * arg) {
  PrfMsg * m = static_cast<PrfMsg *>(arg);
  static unsigned char r[SLHDSA_N_MAX];
  m->result = slhdsa_prf_msg(m->p, m->sk_prf, m->opt_rand, &m->part, 1, r);
}

/* HMAC-SHA-256's state after the block of the key under a pad: with it, anyone
 * computes PRF_msg's HMAC without the key. */
Bytes keyed_state(const Bytes & sk_prf, uint8_t pad) {
  uint32_t state[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  unsigned char block[64];
  uint32_t w[64];
  uint32_t work[8];
  for (size_t i = 0; i < sizeof block; i++) {
    block[i] = static_cast<uint8_t>((i < sk_prf.size() ? sk_prf[i] : 0) ^ pad);
  }
  sha256_rounds(state, block, w, work);
  Bytes out(sizeof state);
  memcpy(out.data(), state, sizeof state);
  return out;
}

/* Each call runs alone on a stack this test owns, painted first. What is
 * looked for: SK.seed and SK.prf, SK.prf under HMAC's two pads, the last
 * WOTS+ secret of the last key pair of the top tree, which key generation,
 * signing and gsec_slhdsa_public all compute, and the last FORS secret. */
TEST(Slhdsa, NoSecretIsLeftOnTheStack) {
  const gsectest::PrivateStackOff off;
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    if (skip_signing(s)) {
      continue;
    }
    /* A seed with no byte repeated, so that no run of it is a pattern. */
    Key key(s, 0);
    Bytes seed = message(3 * s.n, 19);
    ASSERT_EQ(gsec_slhdsa_keygen_from_seed(s.id, seed.data(), seed.size(),
        key.pk.data(), s.pk, key.sk.data(), 2 * s.pk), GSEC_OK);
    key.seed = seed;
    const SlhdsaParams * p = slhdsa_lookup(s.id);
    gsectest::Needles needles;
    Bytes sk_seed(seed.begin(), seed.begin() + s.n);
    Bytes sk_prf(seed.begin() + s.n, seed.begin() + 2 * s.n);
    add_secret(needles, "SK.seed", sk_seed);
    add_secret(needles, "SK.prf", sk_prf);
    for (uint8_t pad : {uint8_t{0x36}, uint8_t{0x5c}}) {
      Bytes held = sk_prf;
      for (uint8_t & b : held) {
        b ^= pad;
      }
      add_secret(needles, "SK.prf under HMAC", held);
    }
    Bytes adrs(32, 0);
    adrs[3] = static_cast<uint8_t>(p->d - 1);
    adrs[19] = SLHDSA_WOTS_PRF;
    uint32_t leaf = (1u << p->hp) - 1;
    adrs[22] = static_cast<uint8_t>(leaf >> 8);
    adrs[23] = static_cast<uint8_t>(leaf);
    adrs[27] = static_cast<uint8_t>(2 * s.n + 2);
    Bytes wots(s.n);
    SlhdsaHash h;
    slhdsa_hash_init(&h, p, seed.data() + 2 * s.n);
    slhdsa_prf(&h, adrs.data(), sk_seed.data(), wots.data());
    add_secret(needles, "a WOTS+ secret", wots);
    add_secret(needles, "a FORS secret", last_fors_secret(s, key));

    gsectest::ScanStack stack(512 * 1024);
    stack.run(gsectest::leave_on_stack, &needles.front().second);
    ASSERT_TRUE(stack.holds(needles.front().second))
        << "the scan cannot see what a call leaves";
    const char * names[] = {"keygen_from_seed", "sign_deterministic",
        "public", "slhdsa_sign_internal"};
    for (int call = 0; call < 4; call++) {
      SCOPED_TRACE(names[call]);
      Residue r{&s, &key, call};
      stack.run(call < 3 ? one_call : internal_sign, &r);
      ASSERT_TRUE(r.ok);
      for (const auto & needle : needles) {
        EXPECT_FALSE(stack.holds(needle.second)) << needle.first;
      }
    }
    if (!s.sha2 || s.n != 16) {
      continue;
    }

    /* PRF_msg through HMAC-SHA-256. Its output past n bytes is in no
     * signature. */
    Bytes opt_rand(seed.begin() + 2 * s.n, seed.end());
    Bytes data = message(40, 5);
    Bytes covered = opt_rand;
    covered.insert(covered.end(), data.begin(), data.end());
    Bytes mac(GSEC_SHA256_DIGEST_LEN);
    ASSERT_EQ(gsec_hmac(GSEC_HMAC_SHA256, sk_prf.data(), sk_prf.size(),
        covered.data(), covered.size(), mac.data()), GSEC_OK);
    PrfMsg m = {p, sk_prf.data(), opt_rand.data(), {data.data(), data.size()},
        GSEC_ERR_INTERNAL};
    stack.run(prf_msg_call, &m);
    ASSERT_EQ(m.result, GSEC_OK);
    EXPECT_FALSE(stack.holds(Bytes(mac.begin() + s.n, mac.end())))
        << "the unpublished part of PRF_msg's HMAC";

#if SIZE_MAX > (UINT64_MAX >> 3)
    /* A message past SHA-256's length limit is refused before it is read, with
     * the HMAC context part way through: its outer state is still keyed. */
    m.part.n = static_cast<size_t>(UINT64_C(1) << 61);
    stack.run(prf_msg_call, &m);
    ASSERT_EQ(m.result, GSEC_ERR_LIMIT);
    for (uint8_t pad : {uint8_t{0x36}, uint8_t{0x5c}}) {
      EXPECT_FALSE(stack.holds(keyed_state(sk_prf, pad)))
          << "HMAC's state after the pad " << int{pad};
    }
#endif
  }
}

/* Key generation, signing and gsec_slhdsa_public clear 12 KiB below their own
 * frames. No secret is known to be left there for the clear to remove, so what
 * is looked for is the clear itself: that many zero bytes in a row. */
TEST(Slhdsa, ASecretCallClearsTheStackBelowIt) {
  const gsectest::PrivateStackOff off;
  for (const Set & s : kSets) {
    SCOPED_TRACE(s.name);
    if (skip_signing(s)) {
      continue;
    }
    Key key(s, 0);
    Bytes seed = message(3 * s.n, 19);
    ASSERT_EQ(gsec_slhdsa_keygen_from_seed(s.id, seed.data(), seed.size(),
        key.pk.data(), s.pk, key.sk.data(), 2 * s.pk), GSEC_OK);
    key.seed = seed;
    gsectest::ScanStack stack(512 * 1024);
    const char * names[] = {"keygen_from_seed", "sign_deterministic",
        "public"};
    for (int call = 0; call < 3; call++) {
      SCOPED_TRACE(names[call]);
      Residue r{&s, &key, call};
      stack.run(one_call, &r);
      ASSERT_TRUE(r.ok);
      Bytes left(stack.data(), stack.data() + stack.top());
#if defined(__sparc__) && defined(__arch64__)
      /* registers_clear_then zeroes the register windows after the clear, in
       * frames that lie in the cleared bytes, and each holds its caller's
       * frame pointer: an address in this stack, less the 2047 of the bias.
       * Such a word is not something the call left. */
      const uint64_t bottom = reinterpret_cast<uintptr_t>(stack.data());
      for (size_t at = (8 - bottom % 8) % 8; at + 8 <= left.size(); at += 8) {
        uint64_t word;
        std::memcpy(&word, left.data() + at, 8);
        if (word + 2047 >= bottom && word + 2047 <= bottom + left.size()) {
          std::memset(left.data() + at, 0, 8);
        }
      }
#endif
      size_t longest = 0;
      size_t run = 0;
      for (size_t at = stack.deepest(); at < stack.top(); at++) {
        run = left[at] == 0 ? run + 1 : 0;
        longest = std::max(longest, run);
      }
      EXPECT_GE(longest, size_t{12288});
    }
  }
}
#else
TEST(Slhdsa, NoSecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a stack the test can read, and ASan moves "
      "locals off the stack";
}
TEST(Slhdsa, ASecretCallClearsTheStackBelowIt) {
  GTEST_SKIP() << "needs a stack the test can read, and ASan moves "
      "locals off the stack";
}
#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
