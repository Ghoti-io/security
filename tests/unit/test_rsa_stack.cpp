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
 * What RSA key generation, key export, the private key constructor and the
 * private operations leave on the stack. Each call runs alone on a stack this test owns, painted first. The
 * numbers of the key, what the constructor and the operations compute from
 * them, and the message of a decryption are looked for there, eight bytes
 * at a time, big-endian and as limbs.
 *
 * On Linux the generator is replaced while a call runs, so the blinding
 * factor is known, and it and what is computed from it are looked for too: its
 * inverse, the blinded result, and the two halves of the remainder theorem.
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

#if !defined(GSEC_UNDER_ASAN)

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/sha256.h>

extern "C" {
#include "../../src/rsa/rsa_key.h"
}

#include "stack_scan.h"
#include "private_stack_off.h"
#include "../keygen_source.h"
#include "../vec_reader.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace {

/* While set, the generator gives the same bytes on every draw. */
bool g_known_random = false;

unsigned char known_byte(size_t i) {
  return static_cast<unsigned char>(i * 37 + 11);
}

}  // namespace

#if defined(__linux__)
/* The library under test is linked in from the static archive, so this
 * definition is the getrandom it calls. */
extern "C" ssize_t getrandom(void * buf, size_t n, unsigned flags) {
  if (g_known_random) {
    for (size_t i = 0; i < n; i++) {
      static_cast<unsigned char *>(buf)[i] = known_byte(i);
    }
    return static_cast<ssize_t>(n);
  }
  return syscall(SYS_getrandom, buf, n, flags);
}
#endif

namespace {

using gsectest::Bytes;
using gsectest::Needles;

constexpr size_t kStack = 256 * 1024;
/* The frames above the clear: the one that makes the call and the public
 * function's own, which on s390x, 64-bit PowerPC and 64-bit Windows can pass
 * 1 KiB. On SPARC V9
 * registers_clear_then zeroes the register windows from the public function
 * down, 5,456 bytes, after the clear, and each frame it takes there has a
 * frame pointer in it, which is not zero. A frame more for each public
 * function, which chooses the stack its body runs on; the PSS calls that draw
 * their salt are one public call inside another. */
#if defined(__sparc__) && defined(__arch64__)
constexpr size_t kAbove = 7168;
#elif defined(__s390x__)
constexpr size_t kAbove = 2304;
#elif defined(__powerpc64__) || defined(_WIN64)
constexpr size_t kAbove = 2048;
#else
constexpr size_t kAbove = 1536;
#endif
#if defined(__sparc__) && defined(__arch64__)
/* The clear zeroes the register windows last, in frames below its bytes, 5,456
 * of them, each with a frame pointer in it, which is not zero. */
constexpr size_t kBelow = 6144;
#elif defined(__s390x__) || defined(__powerpc64__)
/* The frames below it: those of the clear's own call to gsec_wipe, over a
 * hundred bytes each here. */
constexpr size_t kBelow = 320;
#else
/* The frames below it: those of the clear's own call to gsec_wipe. */
constexpr size_t kBelow = 128;
#endif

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
  kSignPssOneShot,
  kDecryptFixedOneShot,
  kDecryptOaepOneShot,
  kDecryptImplicit,
  kDecryptImplicitBad,
  kDecryptImplicitOneShot,
  kDecryptImplicitBadOneShot,
  kExport,
  kSignPkcs1Digest,
  kSignPssDigest,
  kSignOneShotDigest,
  kSignPssOneShotDigest,
  kCalls
};

struct Call {
  What what;
  const Key * k;
  GSEC_RsaPrivateKey * made;
  const Bytes * cipher;
  Bytes * out;
  GSEC_Result result;
  GSEC_RsaPrivateKey * built = nullptr;
};

/* What it writes to is the heap's, and was made before it ran. */
void one_call(void * arg) {
  Call * c = static_cast<Call *>(arg);
  const Key & k = *c->k;
  static const char message[] = "sample";
  static const unsigned char digest[GSEC_SHA256_DIGEST_LEN] = {9, 8, 7};
  unsigned char * out = c->out->data();
  size_t len = 0;
  switch (c->what) {
  case kMake:
  case kRefuse: {
    const GSEC_RsaPrivateParts parts = k.parts();
    /* Freed by the caller: a free after the call would run in the stack the
     * call cleared. */
    c->result = gsec_rsa_private_key_new(&parts, &c->built);
    break;
  }
  case kExport: {
    GSEC_RsaPrivateParts parts;
    c->result = gsec_rsa_private_key_export(c->made, out, c->out->size(),
        &parts);
    break;
  }
  case kSignPkcs1:
    c->result = gsec_rsa_private_key_pkcs1_v15_sign(c->made, GSEC_RSA_SHA256,
        message, 6, out, k.n.size());
    break;
  case kSignPkcs1Digest:
    c->result = gsec_rsa_private_key_pkcs1_v15_sign_digest(c->made,
        GSEC_RSA_SHA256, digest, sizeof digest, out, k.n.size());
    break;
  case kSignPssDigest:
    c->result = gsec_rsa_private_key_pss_sign_digest_random(c->made,
        GSEC_RSA_SHA256, GSEC_RSA_SHA256, digest, sizeof digest, out,
        k.n.size());
    break;
  case kSignOneShotDigest:
    c->result = gsec_rsa_private_pkcs1_v15_sign_digest(GSEC_RSA_SHA256,
        k.n.data(), k.n.size(), k.e.data(), k.e.size(), k.d.data(),
        k.d.size(), digest, sizeof digest, out, k.n.size());
    break;
  case kSignPssOneShotDigest:
    c->result = gsec_rsa_private_pss_sign_digest_random(GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, k.n.data(), k.n.size(), k.e.data(), k.e.size(),
        k.d.data(), k.d.size(), digest, sizeof digest, out, k.n.size());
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
  case kSignPssOneShot: {
    static const unsigned char salt[32] = {1, 2, 3};
    c->result = gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
        k.n.data(), k.n.size(), k.e.data(), k.e.size(), k.d.data(),
        k.d.size(), message, 6, out, k.n.size(), salt, sizeof salt);
    break;
  }
  case kDecryptFixedOneShot:
    c->result = gsec_rsa_pkcs1_v15_decrypt_fixed(k.n.data(), k.n.size(),
        k.e.data(), k.e.size(), k.d.data(), k.d.size(), c->cipher->data(),
        c->cipher->size(), out, 32);
    break;
  case kDecryptOaepOneShot:
    c->result = gsec_rsa_oaep_mgf_decrypt(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
        k.n.data(), k.n.size(), k.e.data(), k.e.size(), k.d.data(),
        k.d.size(), nullptr, 0, c->cipher->data(), c->cipher->size(), out,
        c->out->size(), &len);
    break;
  case kDecryptImplicit:
  case kDecryptImplicitBad:
    c->result = gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(c->made,
        c->cipher->data(), c->cipher->size(), out, 32);
    break;
  case kDecryptImplicitOneShot:
  case kDecryptImplicitBadOneShot:
    c->result = gsec_rsa_pkcs1_v15_decrypt_implicit(k.n.data(), k.n.size(),
        k.e.data(), k.e.size(), k.d.data(), k.d.size(), c->cipher->data(),
        c->cipher->size(), out, 32);
    break;
  default:
    c->result = gsec_rsa_pkcs1_v15_decrypt(k.n.data(), k.n.size(),
        k.e.data(), k.e.size(), k.d.data(), k.d.size(), c->cipher->data(),
        c->cipher->size(), out, c->out->size(), &len);
    break;
  }
}

/* A needle that is mostly zeros is on every stack. A value modulo the shorter
 * prime is held at the wider one's width, so its top limbs are zero. */
void drop_the_zeros(Needles & needles) {
  needles.erase(std::remove_if(needles.begin(), needles.end(),
                    [](const auto & piece) {
                      return std::count(piece.second.begin(),
                                 piece.second.end(), 0) > 8;
                    }),
      needles.end());
}

#if defined(__linux__)
/* What a private operation on m computes on the way, with the blinding factor
 * the replaced generator gives. */
void add_blinded(Needles & out, const GSEC_RsaPrivateKey * made,
    const Bytes & m_bytes) {
  const bn_mont * n = &made->pub.n;
  const size_t k = made->pub.k;
  unsigned char cover = 0xff;
  while (static_cast<unsigned>(cover) + 1u > made->pub.top) {
    cover = static_cast<unsigned char>(cover >> 1);
  }
  Bytes r_bytes(k);
  for (size_t i = 0; i < k; i++) {
    r_bytes[i] = known_byte(i);
  }
  r_bytes[0] &= cover;

  bn m, r, re, base, raised, inverse, half, m1, m2, h;
  ASSERT_EQ(bn_from_be(&m, m_bytes.data(), m_bytes.size()), 1);
  ASSERT_EQ(bn_from_be(&r, r_bytes.data(), r_bytes.size()), 1);
  bn_modexp(&re, &r, made->pub.e, made->pub.e_len, n);
  bn_modmul(&base, &m, &re, n);
  const rsa_private priv = {&made->pub, &made->d, &made->crt};
  rsa_private_exp(&raised, &base, &priv);
  bn_modinv_ct(&inverse, &r, n);
  add_limbs(out, "blinding factor", r);
  add_limbs(out, "its inverse", inverse);
  add_limbs(out, "blinded result", raised);

  bn_reduce(&half, base.v, base.n, &made->crt.p);
  add_limbs(out, "blinded input mod p", half);
  bn_modexp_ct(&m1, &half, &made->crt.dp, &made->crt.p);
  add_limbs(out, "half result mod p", m1);
  bn_reduce(&half, base.v, base.n, &made->crt.q);
  add_limbs(out, "blinded input mod q", half);
  bn_modexp_ct(&m2, &half, &made->crt.dq, &made->crt.q);
  add_limbs(out, "half result mod q", m2);
  bn_reduce(&h, m2.v, m2.n, &made->crt.p);
  bn_modsub(&h, &m1, &h, &made->crt.p);
  bn_mont_mul(&h, &h, &made->crt.qinv, &made->crt.p);
  add_limbs(out, "Garner's h", h);

  /* m2 + h q is the blinded result, so the halves looked for are its own. */
  bn whole = raised;
  bn_mul_add(whole.v, n->mod.n, &h, &made->crt.q.mod, &m2);
  EXPECT_EQ(bn_same(&whole, &raised), 1u);
}
#endif

void check(gsectest::ScanStack & stack, const std::string & name) {
  SCOPED_TRACE(name);
  Key k;
  ASSERT_TRUE(load(name, &k));
  const GSEC_RsaPrivateParts parts = k.parts();
  GSEC_RsaPrivateKey * made = nullptr;
  ASSERT_EQ(gsec_rsa_private_key_new(&parts, &made), GSEC_OK);
  Needles secrets = secrets_of(k, made);
  drop_the_zeros(secrets);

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
  /* What an implicit rejection of the bad ciphertext derives on the way. */
  Bytes d(k.n.size(), 0);
  std::copy(k.d.begin(), k.d.end(), d.end() - k.d.size());
  Bytes hash(GSEC_SHA256_DIGEST_LEN, 0);
  Bytes kdk(GSEC_SHA256_DIGEST_LEN, 0);
  ASSERT_EQ(gsec_sha256(d.data(), d.size(), hash.data()), GSEC_OK);
  ASSERT_EQ(gsec_hmac(GSEC_HMAC_SHA256, hash.data(), hash.size(), bad.data(),
                bad.size(), kdk.data()),
      GSEC_OK);
  Bytes stand_in(32);
  ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt_implicit(k.n.data(), k.n.size(),
                k.e.data(), k.e.size(), k.d.data(), k.d.size(), bad.data(),
                bad.size(), stand_in.data(), stand_in.size()),
      GSEC_OK);
  ASSERT_NE(stand_in, plain);
  Key refused = k;
  refused.dq.back() ^= 2u;

  stack.run(gsectest::leave_on_stack,
      const_cast<Bytes *>(&secrets.front().second));
  ASSERT_TRUE(stack.holds(secrets.front().second))
      << "the scan cannot see what a call leaves";

  for (int what = 0; what < kCalls; what++) {
    SCOPED_TRACE(what);
    /* An export writes all the numbers, which fit in this. */
    Bytes out(what == kExport ? GSEC_RSA_PRIVATE_KEY_EXPORT_MAX : k.n.size(),
        0);
    Call call{static_cast<What>(what), what == kRefuse ? &refused : &k, made,
        what == kDecryptOaep || what == kDecryptOaepOneShot ? &oaep
                             : what == kDecryptBad || what == kDecryptImplicitBad ||
                                     what == kDecryptImplicitBadOneShot
                                 ? &bad : &pkcs1,
        &out, GSEC_ERR_INTERNAL};
    g_known_random = true;
    stack.run(one_call, &call);
    g_known_random = false;
    ASSERT_FALSE(::testing::Test::HasFatalFailure());
    ASSERT_EQ(call.result, what == kRefuse ? GSEC_ERR_INVALID : GSEC_OK);
    gsec_rsa_private_key_free(call.built);

    /* Everything the call used below its entry point was cleared. This holds
     * the clear in place where a compiler happens to leave no secret. */
    ASSERT_GT(stack.top() - stack.deepest(), kAbove + kBelow);
    size_t residue = 0;
    for (size_t at = stack.deepest() + kBelow; at < stack.top() - kAbove;
        at++) {
      residue += stack.data()[at] != 0;
    }
    EXPECT_EQ(residue, 0u) << "nonzero bytes below the entry point, "
        << stack.top() - stack.deepest() << " bytes deep";

    Needles wanted = secrets;
    if (what == kDecrypt || what == kDecryptFixed || what == kDecryptOaep ||
        what == kDecryptOneShot || what == kDecryptFixedOneShot ||
        what == kDecryptOaepOneShot) {
      ASSERT_TRUE(std::equal(plain.begin(), plain.end(), out.begin()));
      gsectest::add_number(wanted, "message", plain.data(), plain.size());
    }
    if (what == kDecryptImplicit || what == kDecryptImplicitOneShot) {
      ASSERT_TRUE(std::equal(plain.begin(), plain.end(), out.begin()));
      gsectest::add_number(wanted, "message", plain.data(), plain.size());
    }
    if (what == kDecryptImplicitBad || what == kDecryptImplicitBadOneShot) {
      ASSERT_TRUE(std::equal(stand_in.begin(), stand_in.end(), out.begin()));
      gsectest::add_number(wanted, "substitute", stand_in.data(),
          stand_in.size());
      gsectest::add_number(wanted, "its key", kdk.data(), kdk.size());
    }
#if defined(__linux__)
    if (what != kMake && what != kRefuse && what != kExport) {
      /* The number the private operation was given: the encoded message of a
       * signature, taken back from it, or the ciphertext. */
      Bytes m = *call.cipher;
      if (what == kSignPkcs1 || what == kSignPss || what == kSignOneShot ||
          what == kSignPssOneShot || what >= kSignPkcs1Digest) {
        bn s, back;
        ASSERT_EQ(bn_from_be(&s, out.data(), out.size()), 1);
        bn_modexp(&back, &s, made->pub.e, made->pub.e_len, &made->pub.n);
        bn_to_be(m.data(), m.size(), &back);
      }
      add_blinded(wanted, made, m);
    }
#endif
    drop_the_zeros(wanted);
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

/* lcm(p - 1, q - 1), and the numbers on the way to it. */
void add_order(Needles & out, const Bytes & p, const Bytes & q) {
  bn p1, q1, common, rest, reduced, lambda;
  bn_limb wide[2 * BN_LIMBS];
  ASSERT_EQ(bn_from_be(&p1, p.data(), p.size()), 1);
  ASSERT_EQ(bn_from_be(&q1, q.data(), q.size()), 1);
  p1.v[0] ^= 1u;
  q1.v[0] ^= 1u;
  add_limbs(out, "p - 1", p1);
  add_limbs(out, "q - 1", q1);
  bn_gcd_ct(&common, &p1, &q1);
  memset(&reduced, 0, sizeof reduced);
  reduced.n = p1.n;
  bn_divrem_ct(reduced.v, &rest, p1.v, p1.n, &common);
  add_limbs(out, "(p - 1) / gcd", reduced);
  memset(&lambda, 0, sizeof lambda);
  lambda.n = 2 * p1.n;
  memset(wide, 0, sizeof wide);
  memset(rest.v, 0, sizeof rest.v);
  rest.n = p1.n;
  bn_mul_add(wide, lambda.n, &reduced, &q1, &rest);
  memcpy(lambda.v, wide, sizeof wide[0] * static_cast<size_t>(lambda.n));
  add_limbs(out, "lambda(n)", lambda);
}

struct Generation {
  gsectest::KeygenSource source;
  const Bytes * e;
  GSEC_RsaPrivateKey * built = nullptr;
  GSEC_Result result = GSEC_ERR_INTERNAL;
};

void one_generation(void * arg) {
  Generation * g = static_cast<Generation *>(arg);
  g->result = rsa_keygen_internal(gsec_allocator_default(),
      gsectest::KeygenSource::draw, &g->source, 2048, g->e->data(),
      g->e->size(), &g->built);
}

/* A generation that is given the primes of a key and makes that key, with the
 * d that goes with lambda(n). */
void check_generation(gsectest::ScanStack & stack) {
  SCOPED_TRACE("generation");
  Key k;
  ASSERT_TRUE(load("balanced-2048", &k));
  /* What the call has to make, from a run off the scanned stack. */
  Generation first;
  first.source.offers = {k.p, k.q};
  first.source.offers.reserve(2);
  first.source.bases.reserve(2);
  first.e = &k.e;
  one_generation(&first);
  ASSERT_EQ(first.result, GSEC_OK);
  Bytes buf(GSEC_RSA_PRIVATE_KEY_EXPORT_MAX);
  GSEC_RsaPrivateParts parts;
  ASSERT_EQ(gsec_rsa_private_key_export(
                first.built, buf.data(), buf.size(), &parts),
      GSEC_OK);
  const unsigned char * d = static_cast<const unsigned char *>(parts.d);
  k.d.assign(d, d + parts.d_len);
  Needles secrets = secrets_of(k, first.built);
  add_order(secrets, k.p, k.q);
  drop_the_zeros(secrets);
  gsec_rsa_private_key_free(first.built);

  Generation again;
  again.source.offers = {k.p, k.q};
  again.source.bases.reserve(2);
  again.e = &k.e;
  stack.run(one_generation, &again);
  ASSERT_EQ(again.result, GSEC_OK);
  gsec_rsa_private_key_free(again.built);
  ASSERT_GT(stack.top() - stack.deepest(), kAbove + kBelow);
  size_t residue = 0;
  for (size_t at = stack.deepest() + kBelow; at < stack.top() - kAbove; at++) {
    residue += stack.data()[at] != 0;
  }
  EXPECT_EQ(residue, 0u) << "nonzero bytes below the entry point, "
      << stack.top() - stack.deepest() << " bytes deep";
  std::string found;
  for (const auto & needle : secrets) {
    if (stack.holds(needle.second)) {
      found += " [" + needle.first + "]";
    }
  }
  EXPECT_EQ(found, "") << "secret left on the stack, of " << secrets.size()
      << " pieces looked for";
}

}  // namespace

/* One test, which is what check-stack-levels counts. The second key has
 * primes of two widths. */
TEST(RsaStack, NoSecretIsLeftOnTheStack) {
  gsectest::ScanStack stack(kStack);
  const gsectest::PrivateStackOff off;
  check(stack, "balanced-2048");
  check(stack, "p-shorter");
  check_generation(stack);
}

#else

TEST(RsaStack, NoSecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a stack the test can read, and ASan moves "
      "locals off the stack";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
