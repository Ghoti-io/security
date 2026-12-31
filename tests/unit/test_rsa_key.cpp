/**
 * @file
 *
 * The RSA key objects: the answers of the one-shot functions, through the
 * Chinese remainder theorem. The keys and signatures are
 * tests/data/vectors/rsa_crt.vec, which Python's integers computed.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/rsa.h>

#include <gtest/gtest.h>

#include "../test_helpers.h"
#include "../vec_reader.h"

/* The inside of a key, to damage one and to sign a chosen encoding with. */
extern "C" {
#include "../../src/rsa/rsa_key.h"
#include "../../src/rsa/rsa_pad.h"
}

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <vector>

namespace {

using gsectest::Bytes;
using gsectest::VecCase;

struct Key {
  std::string name;
  uint32_t hash;
  Bytes n, e, d, dphi, p, q, dp, dq, qinv, msg, salt, pkcs1, pss;
  /* A wrong dP or dQ with a d to match, for the keys that have one. */
  Bytes hidden_dp, hidden_dp_d, hidden_dq, hidden_dq_d;

  GSEC_RsaPrivateParts parts() const {
    GSEC_RsaPrivateParts out = {n.data(), n.size(), e.data(), e.size(),
        d.data(), d.size(), p.data(), p.size(), q.data(), q.size(), dp.data(),
        dp.size(), dq.data(), dq.size(), qinv.data(), qinv.size()};
    return out;
  }
};

const std::vector<Key> & keys() {
  static const std::vector<Key> loaded = [] {
    std::vector<Key> out;
    std::vector<VecCase> cases;
    std::string error;
    if (!gsectest::read_vec("rsa_crt.vec", "rsa_crt",
            {"hash", "n", "e", "d", "dphi", "p", "q", "dp", "dq", "qinv", "msg",
                "salt", "pkcs1", "pss", "hidden_dp", "hidden_dp_d",
                "hidden_dq", "hidden_dq_d"},
            {}, &cases, &error)) {
      ADD_FAILURE() << error;
      return out;
    }
    for (const VecCase & c : cases) {
      Key k;
      k.name = c.name;
      k.hash = c.one("hash") == "sha512" ? GSEC_RSA_SHA512 : GSEC_RSA_SHA256;
      k.n = gsectest::vec_bytes(c, "n");
      k.e = gsectest::vec_bytes(c, "e");
      k.d = gsectest::vec_bytes(c, "d");
      k.dphi = gsectest::vec_bytes(c, "dphi");
      k.p = gsectest::vec_bytes(c, "p");
      k.q = gsectest::vec_bytes(c, "q");
      k.dp = gsectest::vec_bytes(c, "dp");
      k.dq = gsectest::vec_bytes(c, "dq");
      k.qinv = gsectest::vec_bytes(c, "qinv");
      k.msg = gsectest::vec_bytes(c, "msg");
      k.salt = gsectest::vec_bytes(c, "salt");
      k.pkcs1 = gsectest::vec_bytes(c, "pkcs1");
      k.pss = gsectest::vec_bytes(c, "pss");
      if (c.fields.count("hidden_dp") != 0) {
        k.hidden_dp = gsectest::vec_bytes(c, "hidden_dp");
        k.hidden_dp_d = gsectest::vec_bytes(c, "hidden_dp_d");
      }
      if (c.fields.count("hidden_dq") != 0) {
        k.hidden_dq = gsectest::vec_bytes(c, "hidden_dq");
        k.hidden_dq_d = gsectest::vec_bytes(c, "hidden_dq_d");
      }
      out.push_back(k);
    }
    return out;
  }();
  return loaded;
}

const Key & named(const std::string & name) {
  for (const Key & k : keys()) {
    if (k.name == name) {
      return k;
    }
  }
  ADD_FAILURE() << "no key " << name;
  static const Key none = {};
  return none;
}

struct Private {
  GSEC_RsaPrivateKey * key = nullptr;
  GSEC_Result made;
  explicit Private(const Key & k) {
    GSEC_RsaPrivateParts parts = k.parts();
    made = gsec_rsa_private_key_new(&parts, &key);
  }
  ~Private() { gsec_rsa_private_key_free(key); }
};

struct Public {
  GSEC_RsaPublicKey * key = nullptr;
  GSEC_Result made;
  explicit Public(const Key & k) {
    made = gsec_rsa_public_key_new(k.n.data(), k.n.size(), k.e.data(),
        k.e.size(), &key);
  }
  ~Public() { gsec_rsa_public_key_free(key); }
};

TEST(RsaKey, SignsAndVerifiesWhatTheVectorsSay) {
  ASSERT_GE(keys().size(), 15u);
  for (const Key & k : keys()) {
    SCOPED_TRACE(k.name);
    Private priv(k);
    Public pub(k);
    ASSERT_EQ(priv.made, GSEC_OK);
    ASSERT_EQ(pub.made, GSEC_OK);
    ASSERT_EQ(gsec_rsa_private_key_size(priv.key), k.n.size());
    ASSERT_EQ(gsec_rsa_public_key_size(pub.key), k.n.size());

    Bytes sig(k.n.size(), 0);
    ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(priv.key, k.hash,
                  k.msg.data(), k.msg.size(), sig.data(), sig.size()),
        GSEC_OK);
    EXPECT_EQ(sig, k.pkcs1);
    ASSERT_EQ(gsec_rsa_private_key_pss_sign(priv.key, k.hash, k.hash,
                  k.msg.data(), k.msg.size(), sig.data(), sig.size(),
                  k.salt.data(), k.salt.size()),
        GSEC_OK);
    EXPECT_EQ(sig, k.pss);
    EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify(pub.key, k.hash,
                  k.msg.data(), k.msg.size(), k.pkcs1.data(), k.pkcs1.size()),
        GSEC_OK);
    EXPECT_EQ(gsec_rsa_public_key_pss_verify(pub.key, k.hash, k.hash,
                  k.msg.data(), k.msg.size(), k.pss.data(), k.pss.size(),
                  k.salt.size()),
        GSEC_OK);
    Bytes bad = k.pkcs1;
    bad[bad.size() / 2] ^= 1u;
    EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify(pub.key, k.hash,
                  k.msg.data(), k.msg.size(), bad.data(), bad.size()),
        GSEC_ERR_MISMATCH);

    /* The one-shot functions have only d. They agree. */
    ASSERT_EQ(gsec_rsa_private_pkcs1_v15_sign(k.hash, k.n.data(), k.n.size(),
                  k.e.data(), k.e.size(), k.d.data(), k.d.size(),
                  k.msg.data(), k.msg.size(), sig.data(), sig.size()),
        GSEC_OK);
    EXPECT_EQ(sig, k.pkcs1);

    ASSERT_EQ(gsec_rsa_private_key_pss_sign_random(priv.key, k.hash, k.hash,
                  k.msg.data(), k.msg.size(), sig.data(), sig.size()),
        GSEC_OK);
    EXPECT_EQ(gsec_rsa_public_key_pss_verify(pub.key, k.hash, k.hash,
                  k.msg.data(), k.msg.size(), sig.data(), sig.size(),
                  k.hash == GSEC_RSA_SHA512 ? 64u : 32u),
        GSEC_OK);
  }
}

TEST(RsaKey, ImplicitRejectionBelongsToTheKey) {
  std::vector<Bytes> seen;
  std::vector<Bytes> moduli;
  for (const Key & k : keys()) {
    SCOPED_TRACE(k.name);
    Private priv(k);
    ASSERT_EQ(priv.made, GSEC_OK);
    /* The ciphertext 1, below every modulus, with no padding behind it. */
    Bytes cipher(k.n.size(), 0);
    cipher.back() = 1;
    Bytes a(32, 0);
    Bytes b(32, 0);
    Bytes c(32, 0);
    ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(priv.key,
                  cipher.data(), cipher.size(), a.data(), a.size()),
        GSEC_OK);
    ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(priv.key,
                  cipher.data(), cipher.size(), b.data(), b.size()),
        GSEC_OK);
    ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt_implicit(k.n.data(), k.n.size(),
                  k.e.data(), k.e.size(), k.d.data(), k.d.size(),
                  cipher.data(), cipher.size(), c.data(), c.size()),
        GSEC_OK);
    EXPECT_EQ(a, b);
    EXPECT_EQ(a, c);
    /* A key listed twice is one key. */
    if (std::find(moduli.begin(), moduli.end(), k.n) == moduli.end()) {
      EXPECT_EQ(std::find(seen.begin(), seen.end(), a), seen.end());
      seen.push_back(a);
      moduli.push_back(k.n);
    }
  }
  EXPECT_GT(seen.size(), 1u);
}

TEST(RsaKey, DecryptsWhatThePublicKeyEncrypted) {
  for (const Key & k : keys()) {
    SCOPED_TRACE(k.name);
    Private priv(k);
    Public pub(k);
    ASSERT_EQ(priv.made, GSEC_OK);
    ASSERT_EQ(pub.made, GSEC_OK);
    const size_t size = k.n.size();
    const Bytes plain = {'s', 'e', 'c', 'r', 'e', 't'};
    Bytes cipher(size, 0);
    Bytes out(size, 0);
    size_t got = 0;

    ASSERT_EQ(gsec_rsa_public_key_pkcs1_v15_encrypt(pub.key, plain.data(),
                  plain.size(), cipher.data(), cipher.size()),
        GSEC_OK);
    ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_decrypt(priv.key, cipher.data(),
                  cipher.size(), out.data(), out.size(), &got),
        GSEC_OK);
    EXPECT_EQ(Bytes(out.begin(), out.begin() + got), plain);
    Bytes fixed(plain.size(), 0);
    ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_decrypt_fixed(priv.key,
                  cipher.data(), cipher.size(), fixed.data(), fixed.size()),
        GSEC_OK);
    EXPECT_EQ(fixed, plain);
    ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt(k.n.data(), k.n.size(), k.e.data(),
                  k.e.size(), k.d.data(), k.d.size(), cipher.data(),
                  cipher.size(), out.data(), out.size(), &got),
        GSEC_OK);
    EXPECT_EQ(Bytes(out.begin(), out.begin() + got), plain);

    /* A bad padding gives the same substitute message from both forms. It is
     * made from d and the ciphertext. */
    Bytes wrong = cipher;
    wrong[size - 1] ^= 1u;
    Bytes a(size, 0);
    Bytes b(size, 0);
    size_t na = 0;
    size_t nb = 0;
    const GSEC_Result ra = gsec_rsa_private_key_pkcs1_v15_decrypt(priv.key,
        wrong.data(), wrong.size(), a.data(), a.size(), &na);
    const GSEC_Result rb = gsec_rsa_pkcs1_v15_decrypt(k.n.data(), k.n.size(),
        k.e.data(), k.e.size(), k.d.data(), k.d.size(), wrong.data(),
        wrong.size(), b.data(), b.size(), &nb);
    EXPECT_EQ(ra, rb);
    EXPECT_EQ(na, nb);
    EXPECT_EQ(a, b);

    if (size < 2u * 32u + 2u + plain.size()) {
      continue;
    }
    ASSERT_EQ(gsec_rsa_public_key_oaep_encrypt(pub.key, GSEC_RSA_SHA256,
                  GSEC_RSA_SHA1, nullptr, 0, plain.data(), plain.size(),
                  cipher.data(), cipher.size()),
        GSEC_OK);
    ASSERT_EQ(gsec_rsa_private_key_oaep_decrypt(priv.key, GSEC_RSA_SHA256,
                  GSEC_RSA_SHA1, nullptr, 0, cipher.data(), cipher.size(),
                  out.data(), out.size(), &got),
        GSEC_OK);
    EXPECT_EQ(Bytes(out.begin(), out.begin() + got), plain);
    ASSERT_EQ(gsec_rsa_oaep_mgf_decrypt(GSEC_RSA_SHA256, GSEC_RSA_SHA1,
                  k.n.data(), k.n.size(), k.e.data(), k.e.size(), k.d.data(),
                  k.d.size(), nullptr, 0, cipher.data(), cipher.size(),
                  out.data(), out.size(), &got),
        GSEC_OK);
    EXPECT_EQ(Bytes(out.begin(), out.begin() + got), plain);
  }
}

/* Big-endian arithmetic, for making numbers that are nearly a key's. */
Bytes add(const Bytes & a, const Bytes & b) {
  Bytes out(std::max(a.size(), b.size()) + 1, 0);
  unsigned carry = 0;
  for (size_t i = 0; i < out.size(); i++) {
    if (i < a.size()) {
      carry += a[a.size() - 1 - i];
    }
    if (i < b.size()) {
      carry += b[b.size() - 1 - i];
    }
    out[out.size() - 1 - i] = static_cast<uint8_t>(carry);
    carry >>= 8;
  }
  return out;
}

/* Without leading zeros. */
Bytes trim(const Bytes & a) {
  size_t i = 0;
  while (i < a.size() && a[i] == 0) {
    i++;
  }
  return Bytes(a.begin() + i, a.end());
}

bool less(const Bytes & a, const Bytes & b) {
  const Bytes x = trim(a);
  const Bytes y = trim(b);
  return x.size() != y.size() ? x.size() < y.size() : x < y;
}

/* a - b, for a at least b. */
Bytes sub(const Bytes & a, const Bytes & b) {
  Bytes out(a.size(), 0);
  int borrow = 0;
  for (size_t i = 0; i < out.size(); i++) {
    int v = a[a.size() - 1 - i] - borrow -
        (i < b.size() ? b[b.size() - 1 - i] : 0);
    borrow = v < 0;
    out[out.size() - 1 - i] = static_cast<uint8_t>(v + (borrow << 8));
  }
  return out;
}

/* d agrees with the wrong exponent, so only e shows that it is wrong. A test
 * run of the key on 2 does not: 2 is a square modulo that prime, and the
 * exponent is off by half of the prime less one. */
TEST(RsaKey, ACrtExponentThatIsNotTheInverseOfEIsRefused) {
  int of_p = 0;
  int of_q = 0;
  for (const Key & k : keys()) {
    SCOPED_TRACE(k.name);
    if (!k.hidden_dp.empty()) {
      of_p++;
      Key bad = k;
      bad.dp = k.hidden_dp;
      bad.d = k.hidden_dp_d;
      Private priv(bad);
      EXPECT_EQ(priv.made, GSEC_ERR_INVALID);
      EXPECT_EQ(priv.key, nullptr);
    }
    if (!k.hidden_dq.empty()) {
      of_q++;
      Key bad = k;
      bad.dq = k.hidden_dq;
      bad.d = k.hidden_dq_d;
      Private priv(bad);
      EXPECT_EQ(priv.made, GSEC_ERR_INVALID);
      EXPECT_EQ(priv.key, nullptr);
    }
  }
  EXPECT_GT(of_p, 0);
  EXPECT_GT(of_q, 0);
}

/* Each number wrong by itself, and the pairs that could cover for each other. */
TEST(RsaKey, NumbersThatAreNotOneKeyAreRefused) {
  const Key & good = named("balanced-1024");
  const Key & other = named("p-above-q");
  struct Field {
    const char * name;
    Bytes Key::* member;
  };
  const Field fields[] = {{"n", &Key::n}, {"e", &Key::e}, {"p", &Key::p},
      {"q", &Key::q}, {"dp", &Key::dp}, {"dq", &Key::dq},
      {"qinv", &Key::qinv}};
  for (const Field & f : fields) {
    SCOPED_TRACE(f.name);
    for (int how = 0; how < 3; how++) {
      Key k = good;
      Bytes & v = k.*(f.member);
      if (how == 0) {
        v[v.size() - 1] ^= 2u;
      } else if (how == 1) {
        v = std::string(f.name) == "e" ? Bytes{3} : other.*(f.member);
      } else {
        v = Bytes(v.size(), 0);
      }
      Private priv(k);
      EXPECT_EQ(priv.made, GSEC_ERR_INVALID) << how;
      EXPECT_EQ(priv.key, nullptr) << how;
    }
  }
  /* d has to be a number below n. */
  for (const Bytes & d : {Bytes{0}, good.n}) {
    Key k = good;
    k.d = d;
    Private priv(k);
    EXPECT_EQ(priv.made, GSEC_ERR_INVALID);
  }
  /* The primes the other way round need their own qInv. */
  Key swapped = good;
  std::swap(swapped.p, swapped.q);
  std::swap(swapped.dp, swapped.dq);
  EXPECT_EQ(Private(swapped).made, GSEC_ERR_INVALID);
  /* qInv + p is an inverse, and not below p. */
  Key big = good;
  big.qinv = good.p;
  EXPECT_EQ(Private(big).made, GSEC_ERR_INVALID);
}

/* The message a bad PKCS#1 v1.5 padding stands for is made from d. With a d
 * that can be guessed, so can the message, and the two cases are told apart. */
TEST(RsaKey, ADThatDoesNotGoWithDpAndDqIsRefused) {
  for (const Key & k : keys()) {
    SCOPED_TRACE(k.name);
    const Bytes p1 = sub(k.p, Bytes{1});
    const Bytes q1 = sub(k.q, Bytes{1});
    Bytes flipped = k.d;
    flipped.back() ^= 2u;
    std::vector<Bytes> wrong = {Bytes{1}, Bytes{2}, flipped};
    /* Right modulo one of p - 1 and q - 1, and wrong modulo the other. */
    for (const Bytes * order : {&p1, &q1}) {
      Bytes moved = add(k.d, *order);
      if (!less(moved, k.n)) {
        moved = sub(k.d, *order);
      }
      wrong.push_back(trim(moved));
    }
    for (size_t i = 0; i < wrong.size(); i++) {
      SCOPED_TRACE(i);
      Key bad = k;
      bad.d = wrong[i];
      Private priv(bad);
      EXPECT_EQ(priv.made, GSEC_ERR_INVALID);
      EXPECT_EQ(priv.key, nullptr);
    }
  }
}

TEST(RsaKey, DReducedEitherWayIsAccepted) {
  int differ = 0;
  for (const Key & k : keys()) {
    SCOPED_TRACE(k.name);
    differ += k.d != k.dphi;
    Key other = k;
    other.d = k.dphi;
    Private priv(other);
    ASSERT_EQ(priv.made, GSEC_OK);
    Bytes sig(k.n.size(), 0);
    ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(priv.key, k.hash,
                  k.msg.data(), k.msg.size(), sig.data(), sig.size()),
        GSEC_OK);
    EXPECT_EQ(sig, k.pkcs1);
  }
  EXPECT_GT(differ, 0);
}

/* The raw signature of an encoded message whose DB, unmasked, is zero:
 * maskedDB is the mask itself, with the bits above the modulus cleared as the
 * encoding has them. */
Bytes signature_with_an_empty_db(const GSEC_RsaPrivateKey * key) {
  const size_t k = key->pub.k;
  const size_t hlen = 32;
  size_t em_len = 0;
  unsigned unused = 0;
  rsa_em_shape(&key->pub.top, k, &em_len, &unused);
  Bytes em(k, 0);
  unsigned char * body = em.data() + (k - em_len);
  const size_t db_len = em_len - hlen - 1;
  const Bytes h(hlen, 0x5a);
  EXPECT_EQ(rsa_mgf1(GSEC_RSA_SHA256, h.data(), h.size(), body, db_len),
      GSEC_OK);
  if (unused > 0) {
    body[0] &= static_cast<unsigned char>(0xffu >> unused);
  }
  std::copy(h.begin(), h.end(), body + db_len);
  body[em_len - 1] = 0xbc;
  const rsa_private priv = {&key->pub, &key->d, &key->crt};
  Bytes sig(k, 0);
  EXPECT_EQ(rsa_blinded(sig.data(), &priv, em.data()), GSEC_OK);
  return sig;
}

/* The salt length is the caller's, and any size_t may be given. One that no
 * signature of this key can have is refused before anything is made of it.
 * memcheck judges the reads. */
TEST(RsaKey, APssSaltLengthThatCannotBeIsRefused) {
  const Key & k = named("balanced-1024");
  Private priv(k);
  Public pub(k);
  ASSERT_EQ(priv.made, GSEC_OK);
  ASSERT_EQ(pub.made, GSEC_OK);
  const size_t hlen = 32;
  const size_t most = k.n.size() - hlen - 2;
  const size_t lengths[] = {most + 1, k.n.size(), SIZE_MAX / 2,
      SIZE_MAX - hlen - 2, SIZE_MAX - hlen - 1, SIZE_MAX - hlen,
      SIZE_MAX - 1, SIZE_MAX};
  ASSERT_EQ(k.hash, GSEC_RSA_SHA256);
  Bytes salt(k.n.size(), 0);
  Bytes sig(k.n.size(), 0);
  for (size_t len : lengths) {
    SCOPED_TRACE(len);
    EXPECT_EQ(gsec_rsa_public_key_pss_verify(pub.key, k.hash, k.hash,
                  k.msg.data(), k.msg.size(), k.pss.data(), k.pss.size(), len),
        GSEC_ERR_MISMATCH);
    EXPECT_EQ(gsec_rsa_pss_verify(k.hash, k.hash, k.n.data(), k.n.size(),
                  k.e.data(), k.e.size(), k.msg.data(), k.msg.size(),
                  k.pss.data(), k.pss.size(), len),
        GSEC_ERR_MISMATCH);
    EXPECT_EQ(gsec_rsa_private_key_pss_sign(priv.key, k.hash, k.hash,
                  k.msg.data(), k.msg.size(), sig.data(), sig.size(),
                  salt.data(), len),
        GSEC_ERR_INVALID);
  }
  /* A signature whose DB is all zero has no 0x01 to stop the search for the
   * salt, which then ends wherever salt_len puts it. */
  const Bytes empty = signature_with_an_empty_db(priv.key);
  for (size_t len : lengths) {
    SCOPED_TRACE(len);
    EXPECT_EQ(gsec_rsa_public_key_pss_verify(pub.key, k.hash, k.hash,
                  k.msg.data(), k.msg.size(), empty.data(), empty.size(), len),
        GSEC_ERR_MISMATCH);
  }

  /* The longest that fits still works. */
  ASSERT_EQ(gsec_rsa_private_key_pss_sign(priv.key, k.hash, k.hash,
                k.msg.data(), k.msg.size(), sig.data(), sig.size(),
                salt.data(), most),
      GSEC_OK);
  EXPECT_EQ(gsec_rsa_public_key_pss_verify(pub.key, k.hash, k.hash,
                k.msg.data(), k.msg.size(), sig.data(), sig.size(), most),
      GSEC_OK);
}

/* 2^bit + 1, in length bytes. */
Bytes power_and_one(size_t bit, size_t length) {
  Bytes out(length, 0);
  out[length - 1 - bit / 8] = static_cast<uint8_t>(1u << (bit % 8));
  out.back() |= 1u;
  return out;
}

/* With primes over 2048 bits, p q is longer than the largest modulus, and a
 * number that agrees with it that far is still not it. A whole key built so is
 * refused by the test run of it whatever this says, so this asks directly. */
TEST(RsaKey, PTimesQIsComparedInFull) {
  bn n;
  bn p;
  bn q;
  /* (2^2100 + 1)^2 = 2^4200 + 2^2101 + 1, and n is its low 4096 bits. */
  const Bytes wide = power_and_one(2100, 263);
  const Bytes low = power_and_one(2101, 263);
  ASSERT_EQ(bn_from_be(&p, wide.data(), wide.size()), 1);
  ASSERT_EQ(bn_from_be(&n, low.data(), low.size()), 1);
  EXPECT_EQ(rsa_is_product(&n, &p, &p), 0u);

  /* (2^3000 + 1) (2^1000 + 1), which fits and is right. */
  const Bytes a = power_and_one(3000, 376);
  const Bytes b = power_and_one(1000, 126);
  Bytes product(501, 0);
  for (size_t bit : {4000u, 3000u, 1000u, 0u}) {
    product[product.size() - 1 - bit / 8] |=
        static_cast<uint8_t>(1u << (bit % 8));
  }
  ASSERT_EQ(bn_from_be(&p, a.data(), a.size()), 1);
  ASSERT_EQ(bn_from_be(&q, b.data(), b.size()), 1);
  ASSERT_EQ(bn_from_be(&n, product.data(), product.size()), 1);
  q.n = p.n;
  EXPECT_EQ(rsa_is_product(&n, &p, &q), 1u);
  n.v[0] ^= 2u;
  EXPECT_EQ(rsa_is_product(&n, &p, &q), 0u);
}

TEST(RsaKey, LeadingZerosAreIgnored) {
  Key k = named("p-shorter");
  for (Bytes Key::* m : {&Key::n, &Key::e, &Key::d, &Key::p, &Key::q,
           &Key::dp, &Key::dq, &Key::qinv}) {
    Bytes & v = k.*m;
    v.insert(v.begin(), 2, 0);
  }
  Private priv(k);
  ASSERT_EQ(priv.made, GSEC_OK);
  Bytes sig(gsec_rsa_private_key_size(priv.key), 0);
  ASSERT_EQ(sig.size(), k.n.size() - 2);
  ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(priv.key, k.hash, k.msg.data(),
                k.msg.size(), sig.data(), sig.size()),
      GSEC_OK);
  EXPECT_EQ(sig, k.pkcs1);
}

TEST(RsaKey, MissingAndOversizedArgumentsAreRefused) {
  const Key & k = named("balanced-1024");
  GSEC_RsaPrivateParts parts = k.parts();
  GSEC_RsaPrivateKey * priv = reinterpret_cast<GSEC_RsaPrivateKey *>(1);
  GSEC_RsaPublicKey * pub = reinterpret_cast<GSEC_RsaPublicKey *>(1);

  EXPECT_EQ(gsec_rsa_private_key_new(&parts, nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_key_new(nullptr, &priv), GSEC_ERR_INVALID);
  EXPECT_EQ(priv, nullptr);
  EXPECT_EQ(gsec_rsa_public_key_new(k.n.data(), k.n.size(), k.e.data(),
                k.e.size(), nullptr),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_public_key_new(nullptr, 0, k.e.data(), k.e.size(), &pub),
      GSEC_ERR_INVALID);
  EXPECT_EQ(pub, nullptr);
  const Bytes even = {4};
  const Bytes one = {1};
  const Bytes three = {3};
  EXPECT_EQ(gsec_rsa_public_key_new(even.data(), 1, three.data(), 1, &pub),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_public_key_new(one.data(), 1, three.data(), 1, &pub),
      GSEC_ERR_INVALID);
  const Bytes wide(GSEC_RSA_MODULUS_MAX + 1, 0xff);
  EXPECT_EQ(gsec_rsa_public_key_new(wide.data(), wide.size(), three.data(), 1,
                &pub),
      GSEC_ERR_LIMIT);

  const Bytes huge(GSEC_RSA_MODULUS_MAX + 9, 1);
  struct Slot {
    const void ** at;
    size_t * len;
  };
  const Slot slots[] = {{&parts.n, &parts.n_len}, {&parts.e, &parts.e_len},
      {&parts.d, &parts.d_len}, {&parts.p, &parts.p_len},
      {&parts.q, &parts.q_len}, {&parts.dp, &parts.dp_len},
      {&parts.dq, &parts.dq_len}, {&parts.qinv, &parts.qinv_len}};
  int i = 0;
  for (const Slot & s : slots) {
    SCOPED_TRACE(i++);
    const void * at = *s.at;
    const size_t len = *s.len;
    *s.at = nullptr;
    EXPECT_EQ(gsec_rsa_private_key_new(&parts, &priv), GSEC_ERR_INVALID);
    *s.at = at;
    *s.len = 0;
    EXPECT_EQ(gsec_rsa_private_key_new(&parts, &priv), GSEC_ERR_INVALID);
    *s.at = huge.data();
    *s.len = huge.size();
    const GSEC_Result r = gsec_rsa_private_key_new(&parts, &priv);
    EXPECT_TRUE(r == GSEC_ERR_INVALID || r == GSEC_ERR_LIMIT) << r;
    EXPECT_EQ(priv, nullptr);
    *s.at = at;
    *s.len = len;
  }

  gsec_rsa_private_key_free(nullptr);
  gsec_rsa_public_key_free(nullptr);
  EXPECT_EQ(gsec_rsa_private_key_size(nullptr), 0u);
  EXPECT_EQ(gsec_rsa_public_key_size(nullptr), 0u);
}

TEST(RsaKey, OperationsRefuseWhatTheOneShotFunctionsRefuse) {
  const Key & k = named("balanced-1024");
  Private priv(k);
  Public pub(k);
  ASSERT_EQ(priv.made, GSEC_OK);
  ASSERT_EQ(pub.made, GSEC_OK);
  Bytes sig(k.n.size(), 0xa5);
  Bytes out(k.n.size(), 0);
  size_t n = 0;

  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(nullptr, k.hash, k.msg.data(),
                k.msg.size(), sig.data(), sig.size()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(priv.key, k.hash, nullptr, 1,
                sig.data(), sig.size()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(priv.key, k.hash, k.msg.data(),
                k.msg.size(), sig.data(), sig.size() - 1),
      GSEC_ERR_INVALID);
  EXPECT_EQ(sig, Bytes(k.n.size(), 0xa5));
  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(priv.key, GSEC_RSA_MD5,
                k.msg.data(), k.msg.size(), sig.data(), sig.size()),
      GSEC_ERR_UNSUPPORTED);
  EXPECT_EQ(sig, Bytes(k.n.size(), 0));
  EXPECT_EQ(gsec_rsa_private_key_pss_sign(priv.key, 99, k.hash, k.msg.data(),
                k.msg.size(), sig.data(), sig.size(), nullptr, 0),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify(nullptr, k.hash,
                k.msg.data(), k.msg.size(), sig.data(), sig.size()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify(pub.key, k.hash,
                k.msg.data(), k.msg.size(), sig.data(), sig.size() - 1),
      GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify(pub.key, k.hash,
                k.msg.data(), k.msg.size(), k.n.data(), k.n.size()),
      GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_decrypt(priv.key, k.n.data(),
                k.n.size(), out.data(), out.size(), &n),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_decrypt(priv.key, sig.data(),
                sig.size() - 1, out.data(), out.size(), &n),
      GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_rsa_private_key_oaep_decrypt(nullptr, GSEC_RSA_SHA256,
                GSEC_RSA_SHA256, nullptr, 0, sig.data(), sig.size(),
                out.data(), out.size(), &n),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_public_key_oaep_encrypt(nullptr, GSEC_RSA_SHA256,
                GSEC_RSA_SHA256, nullptr, 0, nullptr, 0, out.data(),
                out.size()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_encrypt(nullptr, nullptr, 0,
                out.data(), out.size()),
      GSEC_ERR_INVALID);
}

/* A wrong number in either half of the remainder theorem, as a fault in the
 * arithmetic would make one, gives an error and no bytes. Returning it would
 * give away a prime. */
TEST(RsaKey, AFaultInOneHalfIsCaughtRatherThanReturned) {
  const Key & k = named("balanced-1024");
  for (int which = 0; which < 5; which++) {
    SCOPED_TRACE(which);
    Private priv(k);
    ASSERT_EQ(priv.made, GSEC_OK);
    bn * const numbers[] = {&priv.key->crt.dp, &priv.key->crt.dq,
        &priv.key->crt.qinv, &priv.key->crt.p.one, &priv.key->crt.q.one};
    numbers[which]->v[0] ^= 4u;
    Bytes sig(k.n.size(), 0xa5);
    EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(priv.key, k.hash,
                  k.msg.data(), k.msg.size(), sig.data(), sig.size()),
        GSEC_ERR_INTERNAL);
    EXPECT_EQ(sig, Bytes(k.n.size(), 0));
    Bytes out(k.n.size(), 0xa5);
    size_t n = 99;
    EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_decrypt(priv.key, k.pkcs1.data(),
                  k.pkcs1.size(), out.data(), out.size(), &n),
        GSEC_ERR_INTERNAL);
  }
}

/* An allocator that keeps count, sees what is in a block as it is freed, and
 * can be told to have nothing. */
struct Ledger {
  std::map<void *, size_t> live;
  size_t taken = 0;
  size_t dirty = 0;
  bool fail = false;
};

void * ledger_calloc(void * ctx, size_t count, size_t n) {
  Ledger * l = static_cast<Ledger *>(ctx);
  if (l->fail) {
    return nullptr;
  }
  void * p = std::calloc(count, n);
  l->live[p] = count * n;
  l->taken++;
  return p;
}

void ledger_free(void * ctx, void * p) {
  Ledger * l = static_cast<Ledger *>(ctx);
  if (p == nullptr) {
    return;
  }
  const unsigned char * bytes = static_cast<const unsigned char *>(p);
  l->dirty += !std::all_of(bytes, bytes + l->live[p],
      [](unsigned char c) { return c == 0; });
  l->live.erase(p);
  std::free(p);
}

TEST(RsaKey, AKeyIsWipedWhenFreedAndAMissingOneReported) {
  const Key & k = named("balanced-1024");
  Ledger ledger;
  GSEC_Allocator alloc = *gsec_allocator_default();
  alloc.ctx = &ledger;
  alloc.malloc_fn = nullptr;
  alloc.realloc_fn = nullptr;
  alloc.calloc_fn = ledger_calloc;
  alloc.free_fn = ledger_free;
  const GSEC_RsaPrivateParts parts = k.parts();
  GSEC_RsaPrivateKey * priv = nullptr;
  GSEC_RsaPublicKey * pub = nullptr;

  ASSERT_EQ(rsa_private_key_new_internal(&alloc, &parts, &priv), GSEC_OK);
  ASSERT_EQ(rsa_public_key_new_internal(&alloc, k.n.data(), k.n.size(),
                k.e.data(), k.e.size(), &pub),
      GSEC_OK);
  EXPECT_EQ(ledger.taken, 2u);
  EXPECT_EQ(ledger.live.size(), 2u);
  gsec_rsa_private_key_free(priv);
  gsec_rsa_public_key_free(pub);
  EXPECT_TRUE(ledger.live.empty());
  EXPECT_EQ(ledger.dirty, 0u);

  /* A key refused after it was allocated, by the last of the checks. */
  Key bad = k;
  bad.d.back() ^= 2u;
  const GSEC_RsaPrivateParts refused = bad.parts();
  priv = reinterpret_cast<GSEC_RsaPrivateKey *>(1);
  EXPECT_EQ(rsa_private_key_new_internal(&alloc, &refused, &priv),
      GSEC_ERR_INVALID);
  EXPECT_EQ(priv, nullptr);
  EXPECT_EQ(ledger.taken, 3u);
  EXPECT_TRUE(ledger.live.empty());
  EXPECT_EQ(ledger.dirty, 0u);

  ledger.fail = true;
  priv = reinterpret_cast<GSEC_RsaPrivateKey *>(1);
  pub = reinterpret_cast<GSEC_RsaPublicKey *>(1);
  EXPECT_EQ(rsa_private_key_new_internal(&alloc, &parts, &priv), GSEC_ERR_OOM);
  EXPECT_EQ(rsa_public_key_new_internal(&alloc, k.n.data(), k.n.size(),
                k.e.data(), k.e.size(), &pub),
      GSEC_ERR_OOM);
  EXPECT_EQ(priv, nullptr);
  EXPECT_EQ(pub, nullptr);
}

/* A key is only read once it is made. ThreadSanitizer judges this. */
TEST(RsaKey, ThreadsShareOneKey) {
  const Key & k = named("balanced-1024");
  Private priv(k);
  ASSERT_EQ(priv.made, GSEC_OK);
  std::vector<std::thread> threads;
  std::vector<int> right(4, 0);
  for (size_t t = 0; t < right.size(); t++) {
    threads.emplace_back([&, t] {
      Bytes sig(k.n.size(), 0);
      for (int i = 0; i < 4; i++) {
        right[t] += gsec_rsa_private_key_pkcs1_v15_sign(priv.key, k.hash,
                        k.msg.data(), k.msg.size(), sig.data(),
                        sig.size()) == GSEC_OK &&
            sig == k.pkcs1;
      }
    });
  }
  for (std::thread & t : threads) {
    t.join();
  }
  EXPECT_EQ(right, std::vector<int>(4, 4));
}

} /* namespace */

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
