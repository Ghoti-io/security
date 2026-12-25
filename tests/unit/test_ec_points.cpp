/**
 * @file
 *
 * P-256 and P-384 point multiplication and ECDSA verification against a
 * second implementation. tools/gen-ec-vectors.py writes the cases: scalars at
 * the ends of the range and at every bit position, and signatures whose two
 * products are equal, opposite, zero, or small enough to meet on the way.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

extern "C" {
#include "../../src/p256/p256_point.h"
#include "../../src/p384/p384_point.h"
}

namespace {

using Bytes = std::vector<unsigned char>;

Bytes unhex(const std::string & text) {
  Bytes out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) {
    out.push_back(static_cast<unsigned char>(
        std::stoul(text.substr(i, 2), nullptr, 16)));
  }
  return out;
}

struct Curve {
  const char * file;
  size_t len;
  GSEC_Result (*make_public)(const void *, void *);
  GSEC_Result (*agree_public)(const void *, void *);
  GSEC_Result (*agree)(const void *, const void *, void *);
  GSEC_Result (*verify_digest)(const void *, const void *, size_t,
      const void *);
  bool (*multiply)(const Bytes & scalar, const Bytes & point, Bytes * out);
};

/* The internal multiplication gives y too, which ECDH does not publish. */
bool multiply_p256(const Bytes & scalar, const Bytes & point, Bytes * out) {
  p256_point base;
  fe_p256 x;
  fe_p256 y;
  if (!p256_point_decode(&base, point.data()) ||
      !p256_scalarmult(&x, &y, scalar.data(), &base)) {
    return false;
  }
  out->resize(64);
  fe_p256_to_bytes(out->data(), &x);
  fe_p256_to_bytes(out->data() + 32, &y);
  return true;
}

bool multiply_p384(const Bytes & scalar, const Bytes & point, Bytes * out) {
  p384_point base;
  fe_p384 x;
  fe_p384 y;
  if (!p384_point_decode(&base, point.data()) ||
      !p384_scalarmult(&x, &y, scalar.data(), &base)) {
    return false;
  }
  out->resize(96);
  fe_p384_to_bytes(out->data(), &x);
  fe_p384_to_bytes(out->data() + 48, &y);
  return true;
}

const Curve kP256 = {"ec_p256_edge.vec", 32, gsec_ecdsa_p256_public,
    gsec_ecdh_p256_public, gsec_ecdh_p256, gsec_ecdsa_p256_verify_digest,
    multiply_p256};
const Curve kP384 = {"ec_p384_edge.vec", 48, gsec_ecdsa_p384_public,
    gsec_ecdh_p384_public, gsec_ecdh_p384, gsec_ecdsa_p384_verify_digest,
    multiply_p384};

/* The words after the first, on every line that starts with it. */
std::vector<std::vector<std::string>> cases(const Curve & c,
    const std::string & kind) {
  std::ifstream in(gsectest::data_dir() + "/vectors/" + c.file);
  std::vector<std::vector<std::string>> out;
  std::string line;
  while (std::getline(in, line)) {
    std::istringstream row(line);
    std::string word;
    if (!(row >> word) || word != kind) {
      continue;
    }
    std::vector<std::string> fields;
    while (row >> word) {
      fields.push_back(word);
    }
    out.push_back(fields);
  }
  return out;
}

void base_multiples(const Curve & c) {
  auto all = cases(c, "gmul");
  ASSERT_GT(all.size(), 600u);
  Bytes g;
  for (const auto & f : all) {
    ASSERT_EQ(f.size(), 2u);
    Bytes k = unhex(f[0]);
    Bytes want = unhex(f[1]);
    ASSERT_EQ(k.size(), c.len);
    ASSERT_EQ(want.size(), 2 * c.len);
    if (g.empty()) {
      g = want; /* The first case is 1 * G. */
    }
    Bytes out(2 * c.len);
    ASSERT_EQ(c.make_public(k.data(), out.data()), GSEC_OK) << f[0];
    ASSERT_EQ(out, want) << f[0];
    ASSERT_EQ(c.agree_public(k.data(), out.data()), GSEC_OK) << f[0];
    ASSERT_EQ(out, want) << f[0];
    /* The same multiple by way of the variable base. */
    ASSERT_TRUE(c.multiply(k, g, &out)) << f[0];
    ASSERT_EQ(out, want) << f[0];
  }
}

void point_multiples(const Curve & c) {
  auto all = cases(c, "mul");
  ASSERT_GT(all.size(), 200u);
  for (const auto & f : all) {
    ASSERT_EQ(f.size(), 3u);
    Bytes k = unhex(f[0]);
    Bytes point = unhex(f[1]);
    Bytes want = unhex(f[2]);
    Bytes out;
    ASSERT_TRUE(c.multiply(k, point, &out)) << f[0];
    ASSERT_EQ(out, want) << f[0];
    Bytes shared(c.len);
    ASSERT_EQ(c.agree(k.data(), point.data(), shared.data()), GSEC_OK);
    ASSERT_EQ(shared, Bytes(want.begin(), want.begin() + c.len)) << f[0];
  }
}

void verifications(const Curve & c) {
  auto all = cases(c, "verify");
  ASSERT_GT(all.size(), 700u);
  size_t accepted = 0;
  size_t number = 0;
  for (const auto & f : all) {
    ASSERT_EQ(f.size(), 4u);
    Bytes pub = unhex(f[1]);
    Bytes digest = unhex(f[2]);
    Bytes sig = unhex(f[3]);
    GSEC_Result want = f[0] == "1" ? GSEC_OK : GSEC_ERR_MISMATCH;
    accepted += want == GSEC_OK ? 1u : 0u;
    ASSERT_EQ(c.verify_digest(pub.data(), digest.data(), digest.size(),
        sig.data()), want) << "verify case " << number;
    number++;
  }
  EXPECT_GT(accepted, 500u);
  EXPECT_GT(all.size() - accepted, 50u);
}

}  /* namespace */

TEST(EcPoints, P256BaseMultiples) { base_multiples(kP256); }
TEST(EcPoints, P384BaseMultiples) { base_multiples(kP384); }
TEST(EcPoints, P256PointMultiples) { point_multiples(kP256); }
TEST(EcPoints, P384PointMultiples) { point_multiples(kP384); }
TEST(EcPoints, P256Verifications) { verifications(kP256); }
TEST(EcPoints, P384Verifications) { verifications(kP384); }

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
