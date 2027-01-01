/**
 * @file
 *
 * The ANSI X9.63 KDF against the NIST CAVP vectors, and its contract.
 *
 * Copyright 2026 by Corey Pennycuff
 */

/* Ed448, Ed448ph and X448 against the vectors in tests/data/vectors, and what
 * a bad call gets. */

#include "../vec_reader.h"

#include <algorithm>
#include <cstring>

using gsectest::Bytes;
using gsectest::VecCase;

namespace {

TEST(Ed448, Vectors) {
  std::vector<VecCase> cases;
  std::string error;
  size_t signs = 0;
  size_t valid = 0;
  size_t invalid = 0;
  ASSERT_TRUE(gsectest::read_vec("ed448.vec", "ed448",
      {"mode", "seed", "public", "msg", "ctx", "sig", "vsig", "result"}, {},
      &cases, &error)) << error;
  for (const VecCase & v : cases) {
    const Bytes pub = gsectest::vec_bytes(v, "public");
    const Bytes msg = gsectest::vec_bytes(v, "msg");
    ASSERT_EQ(pub.size(), GSEC_ED448_LEN) << v.name;
    if (v.has("seed")) {
      const Bytes seed = gsectest::vec_bytes(v, "seed");
      const Bytes ctx = gsectest::vec_bytes(v, "ctx");
      const Bytes sig = gsectest::vec_bytes(v, "sig");
      const bool ph = v.one("mode") == "ph";
      Bytes got_pub(GSEC_ED448_LEN);
      Bytes got(GSEC_ED448_SIG_LEN);
      signs++;
      ASSERT_EQ(gsec_ed448_public(seed.data(), got_pub.data()), GSEC_OK);
      EXPECT_EQ(got_pub, pub) << v.name;
      ASSERT_EQ((ph ? gsec_ed448_ph_sign : gsec_ed448_ctx_sign)(seed.data(),
          msg.data(), msg.size(), ctx.data(), ctx.size(), got.data()),
          GSEC_OK) << v.name;
      EXPECT_EQ(got, sig) << v.name;
      EXPECT_EQ((ph ? gsec_ed448_ph_verify : gsec_ed448_ctx_verify)(
          pub.data(), msg.data(), msg.size(), sig.data(), ctx.data(),
          ctx.size()), GSEC_OK) << v.name;
      if (!ph && ctx.empty()) {
        ASSERT_EQ(gsec_ed448_sign(seed.data(), msg.data(), msg.size(),
            got.data()), GSEC_OK);
        EXPECT_EQ(got, sig) << v.name;
        EXPECT_EQ(gsec_ed448_verify(pub.data(), msg.data(), msg.size(),
            sig.data()), GSEC_OK) << v.name;
      }
      /* Every part of what was signed is bound. */
      Bytes other = ctx;
      other.push_back(1);
      EXPECT_EQ((ph ? gsec_ed448_ph_verify : gsec_ed448_ctx_verify)(
          pub.data(), msg.data(), msg.size(), sig.data(), other.data(),
          other.size()), GSEC_ERR_MISMATCH) << v.name;
      EXPECT_EQ((ph ? gsec_ed448_ctx_verify : gsec_ed448_ph_verify)(
          pub.data(), msg.data(), msg.size(), sig.data(), ctx.data(),
          ctx.size()), GSEC_ERR_MISMATCH) << v.name;
    } else {
      const Bytes sig = gsectest::vec_bytes(v, "vsig");
      const bool want = v.one("result") == "valid";
      ASSERT_EQ(sig.size(), GSEC_ED448_SIG_LEN) << v.name;
      (want ? valid : invalid)++;
      GSEC_Result got = gsec_ed448_verify(
          pub.data(), msg.data(), msg.size(), sig.data());
      if (want) {
        EXPECT_EQ(got, GSEC_OK) << v.name;
      } else {
        EXPECT_NE(got, GSEC_OK) << v.name;
      }
    }
  }
  EXPECT_EQ(signs, 11u);
  EXPECT_EQ(valid, 17u);
  EXPECT_EQ(invalid, 58u);
}

TEST(Ed448, BadCalls) {
  Bytes seed(GSEC_ED448_LEN);
  Bytes pub(GSEC_ED448_LEN);
  Bytes sig(GSEC_ED448_SIG_LEN);
  const Bytes ctx(256, 1);
  ASSERT_EQ(gsec_ed448_keygen(seed.data(), pub.data()), GSEC_OK);
  ASSERT_EQ(gsec_ed448_sign(seed.data(), "abc", 3, sig.data()), GSEC_OK);
  ASSERT_EQ(gsec_ed448_verify(pub.data(), "abc", 3, sig.data()), GSEC_OK);
  EXPECT_EQ(gsec_ed448_verify(pub.data(), "abd", 3, sig.data()),
      GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_ed448_ctx_sign(seed.data(), "a", 1, ctx.data(), 255,
      sig.data()), GSEC_OK);
  EXPECT_EQ(gsec_ed448_ctx_sign(seed.data(), "a", 1, ctx.data(), 256,
      sig.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed448_ctx_verify(pub.data(), "a", 1, sig.data(), ctx.data(),
      256), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed448_public(nullptr, pub.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed448_public(seed.data(), nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed448_keygen(nullptr, pub.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed448_sign(seed.data(), nullptr, 1, sig.data()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed448_sign(seed.data(), "a", 1, nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed448_verify(nullptr, "a", 1, sig.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed448_verify(pub.data(), nullptr, 1, sig.data()),
      GSEC_ERR_INVALID);

  /* y at or above the prime, and stray bits beside x's sign, are not points. */
  Bytes bad(GSEC_ED448_LEN, 0xff);
  bad[56] = 0;
  EXPECT_EQ(gsec_ed448_verify(bad.data(), "a", 1, sig.data()),
      GSEC_ERR_INVALID);

  /* Each refusal of the decoder on its own, beside a signature that would
   * otherwise reach the equation: R is the identity and S is zero. */
  Bytes forged(GSEC_ED448_SIG_LEN, 0);
  forged[0] = 1;
  /* y = p + 1, which reduced is the identity's y. */
  bad.assign(GSEC_ED448_LEN, 0);
  std::fill(bad.begin() + 28, bad.begin() + 56, 0xff);
  EXPECT_EQ(gsec_ed448_verify(bad.data(), "a", 1, forged.data()),
      GSEC_ERR_INVALID);
  /* y = 2, below p and on no point of the curve. */
  bad.assign(GSEC_ED448_LEN, 0);
  bad[0] = 2;
  EXPECT_EQ(gsec_ed448_verify(bad.data(), "a", 1, forged.data()),
      GSEC_ERR_INVALID);
  /* The identity itself is a point, and this signature verifies under it. */
  bad.assign(GSEC_ED448_LEN, 0);
  bad[0] = 1;
  EXPECT_EQ(gsec_ed448_verify(bad.data(), "a", 1, forged.data()), GSEC_OK);
  bad = pub;
  bad[56] |= 1;
  EXPECT_EQ(gsec_ed448_verify(bad.data(), "a", 1, sig.data()),
      GSEC_ERR_INVALID);
  /* x = 0 has no negative: y = 1 with the sign bit set. */
  bad.assign(GSEC_ED448_LEN, 0);
  bad[0] = 1;
  bad[56] = 0x80;
  EXPECT_EQ(gsec_ed448_verify(bad.data(), "a", 1, sig.data()),
      GSEC_ERR_INVALID);
}

TEST(X448, Vectors) {
  std::vector<VecCase> cases;
  std::string error;
  size_t agreed = 0;
  size_t refused = 0;
  ASSERT_TRUE(gsectest::read_vec("x448.vec", "x448",
      {"scalar", "public", "peer", "shared", "iterated1", "iterated1000"}, {},
      &cases, &error)) << error;
  for (const VecCase & v : cases) {
    Bytes out(GSEC_X448_LEN, 0xaa);
    if (v.has("iterated1")) {
      Bytes k(GSEC_X448_LEN, 0);
      k[0] = 5;
      Bytes u = k;
      for (int i = 1; i <= 1000; i++) {
        ASSERT_EQ(gsec_x448(k.data(), u.data(), out.data()), GSEC_OK);
        u = k;
        k = out;
        if (i == 1) {
          EXPECT_EQ(k, gsectest::vec_bytes(v, "iterated1"));
        }
      }
      EXPECT_EQ(k, gsectest::vec_bytes(v, "iterated1000"));
      continue;
    }
    const Bytes scalar = gsectest::vec_bytes(v, "scalar");
    const Bytes peer = gsectest::vec_bytes(v, "peer");
    const Bytes want = gsectest::vec_bytes(v, "shared");
    if (v.has("public")) {
      Bytes pub(GSEC_X448_LEN);
      ASSERT_EQ(gsec_x448_public(scalar.data(), pub.data()), GSEC_OK);
      EXPECT_EQ(pub, gsectest::vec_bytes(v, "public")) << v.name;
    }
    if (want.empty()) {
      refused++;
      EXPECT_EQ(gsec_x448(scalar.data(), peer.data(), out.data()),
          GSEC_ERR_INVALID) << v.name;
      EXPECT_EQ(out, Bytes(GSEC_X448_LEN, 0)) << v.name;
    } else {
      agreed++;
      EXPECT_EQ(gsec_x448(scalar.data(), peer.data(), out.data()), GSEC_OK)
          << v.name;
      EXPECT_EQ(out, want) << v.name;
    }
  }
  EXPECT_GE(agreed, 40u);
  EXPECT_GE(refused, 1u);
}

/* A public key is made from edwards448's table and a shared secret by the
 * ladder: the two agree on the point u = 5. */
TEST(X448, PublicIsTheLadderOnTheBasePoint) {
  std::vector<uint8_t> five(GSEC_X448_LEN, 0);
  five[0] = 5;
  std::vector<std::vector<uint8_t>> scalars;
  for (unsigned byte : {0x00, 0xff, 0x01, 0x80, 0x55, 0xaa, 0x21, 0x84, 0x7f}) {
    scalars.emplace_back(GSEC_X448_LEN, static_cast<uint8_t>(byte));
  }
  for (unsigned bit = 0; bit < 448; bit++) {
    std::vector<uint8_t> one(GSEC_X448_LEN, 0);
    one[bit / 8] = static_cast<uint8_t>(1u << (bit % 8));
    scalars.push_back(one);
  }
  for (const auto & scalar : scalars) {
    std::vector<uint8_t> table(GSEC_X448_LEN);
    std::vector<uint8_t> ladder(GSEC_X448_LEN);
    ASSERT_EQ(gsec_x448_public(scalar.data(), table.data()), GSEC_OK);
    ASSERT_EQ(gsec_x448(scalar.data(), five.data(), ladder.data()), GSEC_OK);
    ASSERT_EQ(table, ladder);
  }

  /* Four times the order of u = 5 is a scalar clamping leaves alone, and it
   * gives the identity: zero from both, which the shared secret refuses. */
  const std::vector<uint8_t> four_l = {
      0xcc, 0x13, 0x61, 0xad, 0x4a, 0x0a, 0xe3, 0x8d, 0x54, 0x3d, 0x16, 0x37,
      0xca, 0x09, 0xb3, 0x85, 0x40, 0xda, 0x58, 0xbb, 0x26, 0x6d, 0x3b, 0x11,
      0xa7, 0x8f, 0x28, 0xf3, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  std::vector<uint8_t> table(GSEC_X448_LEN, 0xa5);
  std::vector<uint8_t> ladder(GSEC_X448_LEN, 0xa5);
  ASSERT_EQ(gsec_x448_public(four_l.data(), table.data()), GSEC_OK);
  EXPECT_EQ(table, std::vector<uint8_t>(GSEC_X448_LEN, 0));
  EXPECT_EQ(gsec_x448(four_l.data(), five.data(), ladder.data()),
      GSEC_ERR_INVALID);
}

TEST(X448, KeysAndBadCalls) {
  Bytes a(GSEC_X448_LEN);
  Bytes a_pub(GSEC_X448_LEN);
  Bytes b(GSEC_X448_LEN);
  Bytes b_pub(GSEC_X448_LEN);
  Bytes s1(GSEC_X448_LEN);
  Bytes s2(GSEC_X448_LEN);
  ASSERT_EQ(gsec_x448_keygen(a.data(), a_pub.data()), GSEC_OK);
  ASSERT_EQ(gsec_x448_keygen(b.data(), b_pub.data()), GSEC_OK);
  ASSERT_EQ(gsec_x448(a.data(), b_pub.data(), s1.data()), GSEC_OK);
  ASSERT_EQ(gsec_x448(b.data(), a_pub.data(), s2.data()), GSEC_OK);
  EXPECT_EQ(s1, s2);
  EXPECT_EQ(gsec_x448_public(nullptr, s1.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x448_public(a.data(), nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x448_keygen(nullptr, a_pub.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x448(a.data(), nullptr, s1.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x448(a.data(), b_pub.data(), nullptr), GSEC_ERR_INVALID);
}

} /* namespace */

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
