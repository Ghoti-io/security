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
 * What the RSA private key constructor and private operations leave on the
 * stack. Each call runs alone on a stack this test owns, painted first. The
 * numbers of the key, what the constructor and the operations compute from
 * them, and the message of a decryption are looked for there, sixteen bytes
 * at a time, big-endian and as limbs.
 *
 * The blinding factor and what is computed from it are drawn inside the call,
 * so they are not looked for.
 *
 * make check-stack-levels runs it with the library at -O0, -O1 and -O3.
 */

#include <ghoti.io/security/rsa.h>

#include <gtest/gtest.h>

#if defined(__SANITIZE_ADDRESS__)
#define GSEC_UNDER_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define GSEC_UNDER_ASAN 1
#endif
#endif

#if !defined(_WIN32) && !defined(GSEC_UNDER_ASAN)

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/sha256.h>

extern "C" {
#include "../../src/rsa/rsa_key.h"
}

#include "stack_scan.h"
#include "../vec_reader.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

using gsectest::Bytes;
using gsectest::Needles;

constexpr size_t kStack = 256 * 1024;

struct Key {
  Bytes n, e, d, p, q, dp, dq, qinv;

  GSEC_RsaPrivateParts parts() const {
    GSEC_RsaPrivateParts out = {n.data(), n.size(), e.data(), e.size(),
        d.data(), d.size(), p.data(), p.size(), q.data(), q.size(), dp.data(),
        dp.size(), dq.data(), dq.size(), qinv.data(), qinv.size()};
    return out;
  }
};

bool load(const std::string & name, Key * key) {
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
    if (c.name == name) {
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
  ADD_FAILURE() << "no key " << name;
  return false;
}

/* a times e, big-endian, both short enough to do it by the byte. */
Bytes times(const Bytes & a, const Bytes & e) {
  Bytes out(a.size() + e.size(), 0);
  for (size_t j = 0; j < e.size(); j++) {
    unsigned carry = 0;
    for (size_t i = 0; i < a.size() + 1; i++) {
      const size_t at = out.size() - 1 - i - j;
      carry += out[at] +
          (i < a.size() ? a[a.size() - 1 - i] * e[e.size() - 1 - j] : 0);
      out[at] = static_cast<unsigned char>(carry);
      carry >>= 8;
    }
  }
  return out;
}

void add_limbs(Needles & out, const std::string & what, const bn & a) {
  gsectest::add_number(out, what, a.v,
      static_cast<size_t>(a.n) * sizeof a.v[0]);
}

/* The secrets of a key: its numbers, and what is made of them. */
Needles secrets_of(const Key & k, const GSEC_RsaPrivateKey * made) {
  Needles out;
  const struct {
    const char * name;
    const Bytes * bytes;
  } numbers[] = {{"d", &k.d}, {"p", &k.p}, {"q", &k.q}, {"dP", &k.dp},
      {"dQ", &k.dq}, {"qInv", &k.qinv}};
  for (const auto & x : numbers) {
    gsectest::add_number(out, x.name, x.bytes->data(), x.bytes->size());
  }
  const Bytes edp = times(k.dp, k.e);
  const Bytes edq = times(k.dq, k.e);
  gsectest::add_number(out, "e dP", edp.data(), edp.size());
  gsectest::add_number(out, "e dQ", edq.data(), edq.size());
  add_limbs(out, "qInv in Montgomery form", made->crt.qinv);
  add_limbs(out, "R mod p", made->crt.p.one);
  add_limbs(out, "R^2 mod p", made->crt.p.rr);
  add_limbs(out, "R mod q", made->crt.q.one);
  add_limbs(out, "R^2 mod q", made->crt.q.rr);
  /* The hash of d, which the message of a bad padding is made from. */
  Bytes d(k.n.size(), 0);
  std::copy(k.d.begin(), k.d.end(), d.end() - k.d.size());
  Bytes hash(GSEC_SHA256_DIGEST_LEN, 0);
  EXPECT_EQ(gsec_sha256(d.data(), d.size(), hash.data()), GSEC_OK);
  gsectest::add_number(out, "hash of d", hash.data(), hash.size());
  /* A value modulo the shorter prime is held at the wider one's width, so its
   * top limbs are zero, and zeros are on every stack. */
  out.erase(std::remove_if(out.begin(), out.end(),
                [](const auto & piece) {
                  return std::count(piece.second.begin(), piece.second.end(),
                             0) > 8;
                }),
      out.end());
  return out;
}

enum What {
  kMake,
  kRefuse,
  kSignPkcs1,
  kSignPss,
  kSignOneShot,
  kDecrypt,
  kDecryptBad,
  kDecryptFixed,
  kDecryptOaep,
  kDecryptOneShot,
  kCalls
};

struct Call {
  What what;
  const Key * k;
  GSEC_RsaPrivateKey * made;
  const Bytes * cipher;
  Bytes * out;
  GSEC_Result result;
};

/* What it writes to is the heap's, and was made before it ran. */
void one_call(void * arg) {
  Call * c = static_cast<Call *>(arg);
  const Key & k = *c->k;
  static const char message[] = "sample";
  unsigned char * out = c->out->data();
  size_t len = 0;
  switch (c->what) {
  case kMake:
  case kRefuse: {
    const GSEC_RsaPrivateParts parts = k.parts();
    GSEC_RsaPrivateKey * key = nullptr;
    c->result = gsec_rsa_private_key_new(&parts, &key);
    gsec_rsa_private_key_free(key);
    break;
  }
  case kSignPkcs1:
    c->result = gsec_rsa_private_key_pkcs1_v15_sign(c->made, GSEC_RSA_SHA256,
        message, 6, out, k.n.size());
    break;
  case kSignPss:
    c->result = gsec_rsa_private_key_pss_sign_random(c->made, GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, message, 6, out, k.n.size());
    break;
  case kSignOneShot:
    c->result = gsec_rsa_private_pkcs1_v15_sign(GSEC_RSA_SHA256, k.n.data(),
        k.n.size(), k.e.data(), k.e.size(), k.d.data(), k.d.size(), message, 6,
        out, k.n.size());
    break;
  case kDecrypt:
  case kDecryptBad:
    c->result = gsec_rsa_private_key_pkcs1_v15_decrypt(c->made,
        c->cipher->data(), c->cipher->size(), out, c->out->size(), &len);
    break;
  case kDecryptFixed:
    c->result = gsec_rsa_private_key_pkcs1_v15_decrypt_fixed(c->made,
        c->cipher->data(), c->cipher->size(), out, 32);
    break;
  case kDecryptOaep:
    c->result = gsec_rsa_private_key_oaep_decrypt(c->made, GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, nullptr, 0, c->cipher->data(), c->cipher->size(), out,
        c->out->size(), &len);
    break;
  default:
    c->result = gsec_rsa_pkcs1_v15_decrypt(k.n.data(), k.n.size(),
        k.e.data(), k.e.size(), k.d.data(), k.d.size(), c->cipher->data(),
        c->cipher->size(), out, c->out->size(), &len);
    break;
  }
}

void check(gsectest::ScanStack & stack, const std::string & name) {
  SCOPED_TRACE(name);
  Key k;
  ASSERT_TRUE(load(name, &k));
  const GSEC_RsaPrivateParts parts = k.parts();
  GSEC_RsaPrivateKey * made = nullptr;
  ASSERT_EQ(gsec_rsa_private_key_new(&parts, &made), GSEC_OK);
  const Needles secrets = secrets_of(k, made);

  Bytes plain(32);
  for (size_t i = 0; i < plain.size(); i++) {
    plain[i] = static_cast<unsigned char>(0x41 + i * 7);
  }
  Bytes pkcs1(k.n.size());
  Bytes oaep(k.n.size());
  ASSERT_EQ(gsec_rsa_pkcs1_v15_encrypt(k.n.data(), k.n.size(), k.e.data(),
                k.e.size(), plain.data(), plain.size(), pkcs1.data(),
                pkcs1.size()),
      GSEC_OK);
  ASSERT_EQ(gsec_rsa_oaep_encrypt(GSEC_RSA_SHA256, k.n.data(), k.n.size(),
                k.e.data(), k.e.size(), nullptr, 0, plain.data(),
                plain.size(), oaep.data(), oaep.size()),
      GSEC_OK);
  Bytes bad = pkcs1;
  bad.back() ^= 1u;
  Key refused = k;
  refused.dq.back() ^= 2u;

  stack.run(gsectest::leave_on_stack,
      const_cast<Bytes *>(&secrets.front().second));
  ASSERT_TRUE(stack.holds(secrets.front().second))
      << "the scan cannot see what a call leaves";

  for (int what = 0; what < kCalls; what++) {
    SCOPED_TRACE(what);
    Bytes out(k.n.size(), 0);
    Call call{static_cast<What>(what), what == kRefuse ? &refused : &k, made,
        what == kDecryptOaep ? &oaep
                             : what == kDecryptBad ? &bad : &pkcs1,
        &out, GSEC_ERR_INTERNAL};
    stack.run(one_call, &call);
    ASSERT_FALSE(::testing::Test::HasFatalFailure());
    ASSERT_EQ(call.result, what == kRefuse ? GSEC_ERR_INVALID : GSEC_OK);

    Needles wanted = secrets;
    if (what == kDecrypt || what == kDecryptFixed || what == kDecryptOaep ||
        what == kDecryptOneShot) {
      ASSERT_TRUE(std::equal(plain.begin(), plain.end(), out.begin()));
      gsectest::add_number(wanted, "message", plain.data(), plain.size());
    }
    std::string found;
    for (const auto & needle : wanted) {
      if (stack.holds(needle.second)) {
        found += " [" + needle.first + "]";
      }
    }
    EXPECT_EQ(found, "") << "secret left on the stack, of " << wanted.size()
        << " pieces looked for";
  }
  gsec_rsa_private_key_free(made);
}

}  // namespace

/* One test, which is what check-stack-levels counts. The second key has
 * primes of two widths. */
TEST(RsaStack, NoSecretIsLeftOnTheStack) {
  gsectest::ScanStack stack(kStack);
  check(stack, "balanced-2048");
  check(stack, "p-shorter");
}

#else

TEST(RsaStack, NoSecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a pthread stack the test owns, and ASan moves "
      "locals off the stack";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
