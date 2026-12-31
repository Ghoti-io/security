/**
 * @file
 *
 * The ANSI X9.63 KDF against the NIST CAVP vectors, and its contract.
 *
 * Copyright 2026 by Corey Pennycuff
 */

/* brainpoolP256r1, P384r1 and P512r1: ECDSA and ECDH against the vectors in
 * tests/data/vectors, and what a bad call gets. */

#include "../vec_reader.h"

#include <cstring>

using gsectest::Bytes;
using gsectest::VecCase;

namespace {

typedef GSEC_Result (*TwoFn)(const void *, void *);
typedef GSEC_Result (*KeygenFn)(void *, void *);
typedef GSEC_Result (*SignFn)(const void *, const void *, size_t, void *);
typedef GSEC_Result (*VerifyFn)(
    const void *, const void *, size_t, const void *);
typedef GSEC_Result (*SignDigestFn)(
    const void *, uint32_t, const void *, size_t, void *);
typedef GSEC_Result (*VerifyDigestFn)(
    const void *, const void *, size_t, const void *);
typedef GSEC_Result (*EcdhFn)(const void *, const void *, void *);

struct Curve {
  const char * name;
  size_t len;
  const unsigned char * order;
  TwoFn pub;
  KeygenFn keygen;
  SignFn sign;
  VerifyFn verify;
  SignDigestFn sign_digest;
  VerifyDigestFn verify_digest;
  TwoFn dh_pub;
  KeygenFn dh_keygen;
  EcdhFn dh;
};

const unsigned char kOrder256[] = {
  0xa9, 0xfb, 0x57, 0xdb, 0xa1, 0xee, 0xa9, 0xbc, 0x3e, 0x66, 0x0a, 0x90,
  0x9d, 0x83, 0x8d, 0x71, 0x8c, 0x39, 0x7a, 0xa3, 0xb5, 0x61, 0xa6, 0xf7,
  0x90, 0x1e, 0x0e, 0x82, 0x97, 0x48, 0x56, 0xa7};

const unsigned char kOrder384[] = {
  0x8c, 0xb9, 0x1e, 0x82, 0xa3, 0x38, 0x6d, 0x28, 0x0f, 0x5d, 0x6f, 0x7e,
  0x50, 0xe6, 0x41, 0xdf, 0x15, 0x2f, 0x71, 0x09, 0xed, 0x54, 0x56, 0xb3,
  0x1f, 0x16, 0x6e, 0x6c, 0xac, 0x04, 0x25, 0xa7, 0xcf, 0x3a, 0xb6, 0xaf,
  0x6b, 0x7f, 0xc3, 0x10, 0x3b, 0x88, 0x32, 0x02, 0xe9, 0x04, 0x65, 0x65};

const unsigned char kOrder512[] = {
  0xaa, 0xdd, 0x9d, 0xb8, 0xdb, 0xe9, 0xc4, 0x8b, 0x3f, 0xd4, 0xe6, 0xae,
  0x33, 0xc9, 0xfc, 0x07, 0xcb, 0x30, 0x8d, 0xb3, 0xb3, 0xc9, 0xd2, 0x0e,
  0xd6, 0x63, 0x9c, 0xca, 0x70, 0x33, 0x08, 0x70, 0x55, 0x3e, 0x5c, 0x41,
  0x4c, 0xa9, 0x26, 0x19, 0x41, 0x86, 0x61, 0x19, 0x7f, 0xac, 0x10, 0x47,
  0x1d, 0xb1, 0xd3, 0x81, 0x08, 0x5d, 0xda, 0xdd, 0xb5, 0x87, 0x96, 0x82,
  0x9c, 0xa9, 0x00, 0x69};

const Curve kCurves[] = {
  {"brainpoolp256r1", 32, kOrder256, gsec_ecdsa_brainpoolp256r1_public,
      gsec_ecdsa_brainpoolp256r1_keygen, gsec_ecdsa_brainpoolp256r1_sign,
      gsec_ecdsa_brainpoolp256r1_verify, gsec_ecdsa_brainpoolp256r1_sign_digest,
      gsec_ecdsa_brainpoolp256r1_verify_digest, gsec_ecdh_brainpoolp256r1_public,
      gsec_ecdh_brainpoolp256r1_keygen, gsec_ecdh_brainpoolp256r1},
  {"brainpoolp384r1", 48, kOrder384, gsec_ecdsa_brainpoolp384r1_public,
      gsec_ecdsa_brainpoolp384r1_keygen, gsec_ecdsa_brainpoolp384r1_sign,
      gsec_ecdsa_brainpoolp384r1_verify, gsec_ecdsa_brainpoolp384r1_sign_digest,
      gsec_ecdsa_brainpoolp384r1_verify_digest, gsec_ecdh_brainpoolp384r1_public,
      gsec_ecdh_brainpoolp384r1_keygen, gsec_ecdh_brainpoolp384r1},
  {"brainpoolp512r1", 64, kOrder512, gsec_ecdsa_brainpoolp512r1_public,
      gsec_ecdsa_brainpoolp512r1_keygen, gsec_ecdsa_brainpoolp512r1_sign,
      gsec_ecdsa_brainpoolp512r1_verify, gsec_ecdsa_brainpoolp512r1_sign_digest,
      gsec_ecdsa_brainpoolp512r1_verify_digest, gsec_ecdh_brainpoolp512r1_public,
      gsec_ecdh_brainpoolp512r1_keygen, gsec_ecdh_brainpoolp512r1},
};

TEST(Brainpool, EcdsaVectors) {
  for (const Curve & c : kCurves) {
    std::vector<VecCase> cases;
    std::string error;
    size_t signs = 0;
    size_t valid = 0;
    size_t invalid = 0;
    ASSERT_TRUE(gsectest::read_vec(std::string("ecdsa_") + c.name + ".vec",
        std::string("ecdsa_") + c.name,
        {"scalar", "msg", "public", "sig", "high", "vsig", "result"}, {},
        &cases, &error)) << error;
    for (const VecCase & v : cases) {
      const Bytes pub = gsectest::vec_bytes(v, "public");
      const Bytes msg = gsectest::vec_bytes(v, "msg");
      ASSERT_EQ(pub.size(), 2 * c.len) << c.name << " " << v.name;
      if (v.has("scalar")) {
        const Bytes scalar = gsectest::vec_bytes(v, "scalar");
        const Bytes sig = gsectest::vec_bytes(v, "sig");
        const Bytes high = gsectest::vec_bytes(v, "high");
        Bytes got_pub(2 * c.len);
        Bytes got(2 * c.len);
        signs++;
        ASSERT_EQ(c.pub(scalar.data(), got_pub.data()), GSEC_OK) << v.name;
        EXPECT_EQ(got_pub, pub) << c.name << " " << v.name;
        ASSERT_EQ(c.sign(scalar.data(), msg.data(), msg.size(), got.data()),
            GSEC_OK) << v.name;
        EXPECT_EQ(got, sig) << c.name << " " << v.name;
        EXPECT_EQ(c.verify(pub.data(), msg.data(), msg.size(), sig.data()),
            GSEC_OK) << c.name << " " << v.name;
        EXPECT_EQ(c.verify(pub.data(), msg.data(), msg.size(), high.data()),
            GSEC_OK) << c.name << " " << v.name;
      } else {
        const Bytes sig = gsectest::vec_bytes(v, "vsig");
        const bool want = v.one("result") == "valid";
        ASSERT_EQ(sig.size(), 2 * c.len) << v.name;
        (want ? valid : invalid)++;
        EXPECT_EQ(c.verify(pub.data(), msg.data(), msg.size(), sig.data()),
            want ? GSEC_OK : GSEC_ERR_MISMATCH) << c.name << " " << v.name;
      }
    }
    EXPECT_EQ(signs, 5u) << c.name;
    EXPECT_EQ(valid, 30u) << c.name;
    EXPECT_GE(invalid, 68u) << c.name;
  }
}

TEST(Brainpool, EcdhVectors) {
  for (const Curve & c : kCurves) {
    std::vector<VecCase> cases;
    std::string error;
    size_t good = 0;
    size_t bad = 0;
    ASSERT_TRUE(gsectest::read_vec(std::string("ecdh_") + c.name + ".vec",
        std::string("ecdh_") + c.name, {"scalar", "public", "peer", "shared"},
        {}, &cases, &error)) << error;
    for (const VecCase & v : cases) {
      const Bytes scalar = gsectest::vec_bytes(v, "scalar");
      const Bytes peer = gsectest::vec_bytes(v, "peer");
      const Bytes want = gsectest::vec_bytes(v, "shared");
      Bytes got(c.len, 0xaa);
      ASSERT_EQ(scalar.size(), c.len) << v.name;
      ASSERT_EQ(peer.size(), 2 * c.len) << v.name;
      if (v.has("public")) {
        Bytes got_pub(2 * c.len);
        ASSERT_EQ(c.dh_pub(scalar.data(), got_pub.data()), GSEC_OK) << v.name;
        EXPECT_EQ(got_pub, gsectest::vec_bytes(v, "public")) << v.name;
      }
      if (want.empty()) {
        bad++;
        EXPECT_EQ(c.dh(scalar.data(), peer.data(), got.data()),
            GSEC_ERR_INVALID) << c.name << " " << v.name;
        EXPECT_EQ(got, Bytes(c.len, 0)) << c.name << " " << v.name;
      } else {
        good++;
        EXPECT_EQ(c.dh(scalar.data(), peer.data(), got.data()), GSEC_OK)
            << c.name << " " << v.name;
        EXPECT_EQ(got, want) << c.name << " " << v.name;
      }
    }
    EXPECT_EQ(good, 42u) << c.name;
    EXPECT_GE(bad, 20u) << c.name;
  }
}

TEST(Brainpool, KeysDigestsAndBadCalls) {
  for (const Curve & c : kCurves) {
    const size_t n = c.len;
    Bytes a(n);
    Bytes a_pub(2 * n);
    Bytes b(n);
    Bytes b_pub(2 * n);
    Bytes s1(n);
    Bytes s2(n);
    Bytes sig(2 * n);
    Bytes order(c.order, c.order + n);
    Bytes zero(n, 0);
    unsigned char digest[64];
    ASSERT_EQ(c.keygen(a.data(), a_pub.data()), GSEC_OK) << c.name;
    ASSERT_EQ(c.dh_keygen(b.data(), b_pub.data()), GSEC_OK) << c.name;
    ASSERT_EQ(c.dh(a.data(), b_pub.data(), s1.data()), GSEC_OK) << c.name;
    ASSERT_EQ(c.dh(b.data(), a_pub.data(), s2.data()), GSEC_OK) << c.name;
    EXPECT_EQ(s1, s2) << c.name;

    std::memset(digest, 0xff, sizeof digest);
    for (uint32_t hash : {GSEC_HMAC_SHA224, GSEC_HMAC_SHA256,
             GSEC_HMAC_SHA384, GSEC_HMAC_SHA512}) {
      size_t len = hash == GSEC_HMAC_SHA224 ? 28
          : hash == GSEC_HMAC_SHA256       ? 32
          : hash == GSEC_HMAC_SHA384       ? 48
                                           : 64;
      ASSERT_EQ(c.sign_digest(a.data(), hash, digest, len, sig.data()),
          GSEC_OK) << c.name;
      EXPECT_EQ(c.verify_digest(a_pub.data(), digest, len, sig.data()),
          GSEC_OK) << c.name;
      EXPECT_EQ(c.verify_digest(b_pub.data(), digest, len, sig.data()),
          GSEC_ERR_MISMATCH) << c.name;
      EXPECT_EQ(c.sign_digest(a.data(), hash, digest, len - 1, sig.data()),
          GSEC_ERR_INVALID) << c.name;
    }
    EXPECT_EQ(c.verify_digest(a_pub.data(), digest, 19, sig.data()),
        GSEC_ERR_INVALID) << c.name;
    EXPECT_EQ(c.verify_digest(a_pub.data(), digest, 65, sig.data()),
        GSEC_ERR_INVALID) << c.name;

    /* n - 1 is the largest key, and n is not one. */
    Bytes top = order;
    top[n - 1]--;
    EXPECT_EQ(c.pub(top.data(), b_pub.data()), GSEC_OK) << c.name;
    for (const Bytes & bad : {zero, order, Bytes(n, 0xff)}) {
      Bytes out(2 * n, 0xaa);
      Bytes dh(n, 0xaa);
      EXPECT_EQ(c.pub(bad.data(), out.data()), GSEC_ERR_INVALID) << c.name;
      EXPECT_EQ(out, Bytes(2 * n, 0)) << c.name;
      EXPECT_EQ(c.sign(bad.data(), digest, 1, sig.data()), GSEC_ERR_INVALID)
          << c.name;
      EXPECT_EQ(sig, Bytes(2 * n, 0)) << c.name;
      EXPECT_EQ(c.dh(bad.data(), a_pub.data(), dh.data()), GSEC_ERR_INVALID)
          << c.name;
      EXPECT_EQ(dh, Bytes(n, 0)) << c.name;
    }
    EXPECT_EQ(c.pub(nullptr, a_pub.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(c.pub(a.data(), nullptr), GSEC_ERR_INVALID);
    EXPECT_EQ(c.keygen(nullptr, a_pub.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(c.sign(a.data(), nullptr, 1, sig.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(c.verify(nullptr, digest, 1, sig.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(c.dh(a.data(), nullptr, s1.data()), GSEC_ERR_INVALID);
  }
}

} /* namespace */

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
