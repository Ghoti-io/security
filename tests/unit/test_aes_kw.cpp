/**
 * @file
 *
 * AES-KW and AES-KWP: the RFC known answers, the length contract, and every
 * way an integrity check can fail.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "vec_reader.h"

#include <cstring>

using gsectest::Bytes;
using gsectest::VecCase;

namespace {

std::vector<VecCase> load(const char * file, const char * primitive) {
  std::vector<VecCase> cases;
  std::string error;
  EXPECT_TRUE(gsectest::read_vec(
      file, primitive, {"kek", "pt", "ct"}, {}, &cases, &error)) << error;
  return cases;
}

const unsigned char KEK[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

TEST(AesKw, Rfc3394) {
  const auto cases = load("aes_kw.vec", "aes_kw");
  ASSERT_EQ(cases.size(), 6u);
  for (const auto & c : cases) {
    const Bytes kek = gsectest::vec_bytes(c, "kek");
    const Bytes pt = gsectest::vec_bytes(c, "pt");
    const Bytes ct = gsectest::vec_bytes(c, "ct");
    Bytes out(pt.size() + 8), back(pt.size());
    ASSERT_EQ(gsec_aes_kw_wrap(kek.data(), kek.size(), pt.data(), pt.size(),
        out.data(), out.size()), GSEC_OK) << c.name;
    EXPECT_EQ(out, ct) << c.name;
    ASSERT_EQ(gsec_aes_kw_unwrap(kek.data(), kek.size(), ct.data(), ct.size(),
        back.data(), back.size()), GSEC_OK) << c.name;
    EXPECT_EQ(back, pt) << c.name;
    /* In place, both ways. */
    Bytes buf = pt;
    buf.resize(pt.size() + 8);
    ASSERT_EQ(gsec_aes_kw_wrap(kek.data(), kek.size(), buf.data(), pt.size(),
        buf.data(), buf.size()), GSEC_OK);
    EXPECT_EQ(buf, ct);
    ASSERT_EQ(gsec_aes_kw_unwrap(kek.data(), kek.size(), buf.data(),
        buf.size(), buf.data(), pt.size()), GSEC_OK);
    EXPECT_EQ(0, std::memcmp(buf.data(), pt.data(), pt.size()));
  }
}

TEST(AesKwp, Rfc5649) {
  const auto cases = load("aes_kwp.vec", "aes_kwp");
  ASSERT_EQ(cases.size(), 2u);
  for (const auto & c : cases) {
    const Bytes kek = gsectest::vec_bytes(c, "kek");
    const Bytes pt = gsectest::vec_bytes(c, "pt");
    const Bytes ct = gsectest::vec_bytes(c, "ct");
    Bytes out(GSEC_AES_KWP_WRAPPED_LEN(pt.size())), back(ct.size() - 8);
    size_t n = 0;
    ASSERT_EQ(gsec_aes_kwp_wrap(kek.data(), kek.size(), pt.data(), pt.size(),
        out.data(), out.size()), GSEC_OK) << c.name;
    EXPECT_EQ(out, ct) << c.name;
    ASSERT_EQ(gsec_aes_kwp_unwrap(kek.data(), kek.size(), ct.data(),
        ct.size(), back.data(), back.size(), &n), GSEC_OK) << c.name;
    back.resize(n);
    EXPECT_EQ(back, pt) << c.name;
  }
}

TEST(AesKw, EveryFlippedBitIsRefusedAndTheOutputWiped) {
  const unsigned char pt[24] = {9, 8, 7};
  unsigned char ct[32];
  ASSERT_EQ(gsec_aes_kw_wrap(KEK, 32, pt, 24, ct, 32), GSEC_OK);
  for (size_t bit = 0; bit < 32 * 8; bit++) {
    unsigned char bad[32], out[24];
    std::memcpy(bad, ct, 32);
    bad[bit / 8] ^= (unsigned char)(1u << (bit % 8));
    std::memset(out, 0x55, sizeof out);
    ASSERT_EQ(gsec_aes_kw_unwrap(KEK, 32, bad, 32, out, 24),
        GSEC_ERR_MISMATCH) << bit;
    for (unsigned char b : out) {
      ASSERT_EQ(b, 0) << bit;
    }
  }
}

TEST(AesKwp, EveryLengthRoundTripsAndAFlippedBitIsRefused) {
  unsigned char pt[41];
  for (size_t i = 0; i < sizeof pt; i++) {
    pt[i] = (unsigned char)(i + 1);
  }
  for (size_t kek_len : {16u, 24u, 32u}) {
    for (size_t len = 1; len <= 40; len++) {
      Bytes ct(GSEC_AES_KWP_WRAPPED_LEN(len)), out(ct.size() - 8, 0x55);
      size_t n = 0;
      ASSERT_EQ(gsec_aes_kwp_wrap(KEK, kek_len, pt, len, ct.data(),
          ct.size()), GSEC_OK);
      ASSERT_EQ(gsec_aes_kwp_unwrap(KEK, kek_len, ct.data(), ct.size(),
          out.data(), out.size(), &n), GSEC_OK) << len;
      ASSERT_EQ(n, len);
      ASSERT_EQ(0, std::memcmp(out.data(), pt, len));
      for (size_t i = len; i < out.size(); i++) {
        ASSERT_EQ(out[i], 0);
      }
      ct[len % ct.size()] ^= 0x80;
      n = 99;
      std::memset(out.data(), 0x55, out.size());
      ASSERT_EQ(gsec_aes_kwp_unwrap(KEK, kek_len, ct.data(), ct.size(),
          out.data(), out.size(), &n), GSEC_ERR_MISMATCH) << len;
      EXPECT_EQ(n, 99u);
      EXPECT_EQ(out, Bytes(out.size(), 0));
    }
  }
}

/* The single-block form, with every length indicator and each padding byte
 * set in turn: only 1 to 8 with zeros after it is a message. */
TEST(AesKwp, LengthAndPaddingOfOneBlock) {
  for (unsigned mli = 0; mli <= 10; mli++) {
    for (int dirty = -1; dirty < 8; dirty++) {
      unsigned char plain[16] = {0xa6, 0x59, 0x59, 0xa6, 0, 0, 0,
          (unsigned char)mli};
      unsigned char ct[16], out[8];
      size_t n = 0;
      if (dirty >= 0) {
        plain[8 + dirty] = 1;
      }
      ASSERT_EQ(gsec_aes_encrypt(KEK, 16, plain, ct), GSEC_OK);
      const bool good = mli >= 1 && mli <= 8 &&
          (dirty < 0 || (unsigned)dirty < mli);
      EXPECT_EQ(gsec_aes_kwp_unwrap(KEK, 16, ct, 16, out, 8, &n),
          good ? GSEC_OK : GSEC_ERR_MISMATCH) << mli << " " << dirty;
    }
  }
  /* A high byte of the indicator, and each byte of the constant. */
  for (int at : {0, 1, 2, 3, 4, 5, 6}) {
    unsigned char plain[16] = {0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, 8};
    unsigned char ct[16], out[8];
    size_t n = 0;
    plain[at] ^= 0x80;
    ASSERT_EQ(gsec_aes_encrypt(KEK, 16, plain, ct), GSEC_OK);
    EXPECT_EQ(gsec_aes_kwp_unwrap(KEK, 16, ct, 16, out, 8, &n),
        GSEC_ERR_MISMATCH) << at;
  }
}

TEST(AesKw, TheTwoFormatsRefuseEachOther) {
  unsigned char pt[16] = {1};
  unsigned char kw[24], kwp[24], out[16];
  size_t n = 0;
  ASSERT_EQ(gsec_aes_kw_wrap(KEK, 16, pt, 16, kw, 24), GSEC_OK);
  ASSERT_EQ(gsec_aes_kwp_wrap(KEK, 16, pt, 16, kwp, 24), GSEC_OK);
  EXPECT_EQ(gsec_aes_kw_unwrap(KEK, 16, kwp, 24, out, 16), GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_aes_kwp_unwrap(KEK, 16, kw, 24, out, 16, &n),
      GSEC_ERR_MISMATCH);
}

TEST(AesKw, RejectsABadCall) {
  unsigned char b[64] = {0};
  size_t n = 0;
  EXPECT_EQ(gsec_aes_kw_wrap(nullptr, 16, b, 16, b, 24), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kw_wrap(KEK, 17, b, 16, b, 24), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kw_wrap(KEK, 16, b, 8, b, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kw_wrap(KEK, 16, b, 20, b, 28), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kw_wrap(KEK, 16, b, 16, b, 32), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kw_wrap(KEK, 16, nullptr, 16, b, 24), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kw_wrap(KEK, 16, b, 16, nullptr, 24), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kw_unwrap(KEK, 16, b, 16, b, 8), GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_aes_kw_unwrap(KEK, 16, b, 25, b, 17), GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_aes_kw_unwrap(KEK, 16, b, 24, b, 8), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kw_unwrap(KEK, 0, b, 24, b, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kwp_wrap(KEK, 16, b, 0, b, 8), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kwp_wrap(KEK, 16, b, 9, b, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_kwp_unwrap(KEK, 16, b, 8, b, 64, &n), GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_aes_kwp_unwrap(KEK, 16, b, 17, b, 64, &n),
      GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_aes_kwp_unwrap(KEK, 16, b, 24, b, 15, &n), GSEC_ERR_LIMIT);
  EXPECT_EQ(gsec_aes_kwp_unwrap(KEK, 16, b, 24, b, 16, nullptr),
      GSEC_ERR_INVALID);
}

} /* namespace */

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
