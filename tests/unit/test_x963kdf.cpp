/**
 * @file
 *
 * The ANSI X9.63 KDF against the NIST CAVP vectors, and its contract.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "vec_reader.h"

#include <cstring>
#include <map>

using gsectest::Bytes;
using gsectest::VecCase;

namespace {

TEST(X963Kdf, Cavp) {
  const std::map<std::string, uint32_t> ids = {
      {"sha1", GSEC_X963KDF_SHA1}, {"sha224", GSEC_X963KDF_SHA224},
      {"sha256", GSEC_X963KDF_SHA256}, {"sha384", GSEC_X963KDF_SHA384},
      {"sha512", GSEC_X963KDF_SHA512}};
  std::vector<VecCase> cases;
  std::string error;
  ASSERT_TRUE(gsectest::read_vec("x963kdf.vec", "x963kdf",
      {"hash", "z", "info", "out"}, {}, &cases, &error)) << error;
  ASSERT_EQ(cases.size(), 100u);
  for (const auto & c : cases) {
    ASSERT_EQ(ids.count(c.one("hash")), 1u) << c.name;
    const Bytes z = gsectest::vec_bytes(c, "z");
    const Bytes info = gsectest::vec_bytes(c, "info");
    const Bytes want = gsectest::vec_bytes(c, "out");
    Bytes got(want.size());
    ASSERT_EQ(gsec_x963kdf(ids.at(c.one("hash")), z.data(), z.size(),
        info.empty() ? nullptr : info.data(), info.size(), got.data(),
        got.size()), GSEC_OK) << c.name;
    EXPECT_EQ(got, want) << c.name;
  }
}

TEST(X963Kdf, TheContract) {
  const unsigned char z[4] = {1, 2, 3, 4};
  unsigned char out[8];
  EXPECT_EQ(gsec_x963kdf(GSEC_X963KDF_SHA256, z, 4, nullptr, 0, out, 8),
      GSEC_OK);
  EXPECT_EQ(gsec_x963kdf(GSEC_X963KDF_SHA256, z, 4, nullptr, 0, nullptr, 0),
      GSEC_OK);
  EXPECT_EQ(gsec_x963kdf(0, z, 4, nullptr, 0, out, 8), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x963kdf(GSEC_HMAC_SHA3_256, z, 4, nullptr, 0, out, 8),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x963kdf(GSEC_X963KDF_SHA256, nullptr, 4, nullptr, 0, out, 8),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x963kdf(GSEC_X963KDF_SHA256, z, 0, nullptr, 0, out, 8),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x963kdf(GSEC_X963KDF_SHA256, z, 4, nullptr, 1, out, 8),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x963kdf(GSEC_X963KDF_SHA256, z, 4, nullptr, 0, nullptr, 8),
      GSEC_ERR_INVALID);
#if SIZE_MAX > 0xffffffffu
  EXPECT_EQ(gsec_x963kdf(GSEC_X963KDF_SHA1, z, 4, nullptr, 0, out,
      (size_t)20 * 0xffffffffu + 1), GSEC_ERR_LIMIT);
#endif
}

/* Block 65537 is the first whose counter has a third byte, past the CAVP
 * vectors' lengths. */
TEST(X963Kdf, TheCounterIsFourBytes) {
  const unsigned char z[4] = {1, 2, 3, 4};
  const unsigned char input[8] = {1, 2, 3, 4, 0x00, 0x01, 0x00, 0x01};
  Bytes out(size_t{65537} * 20);
  Bytes want(20);
  ASSERT_EQ(gsec_x963kdf(GSEC_X963KDF_SHA1, z, sizeof z, nullptr, 0,
      out.data(), out.size()), GSEC_OK);
  ASSERT_EQ(gsec_sha1(input, sizeof input, want.data()), GSEC_OK);
  EXPECT_EQ(Bytes(out.end() - 20, out.end()), want);
}

} /* namespace */

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
