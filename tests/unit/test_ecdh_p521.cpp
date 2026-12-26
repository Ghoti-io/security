/**
 * @file
 *
 * P-521 ECDH against one OpenSSL shared secret.
 *
 * A peer that is not on the curve is rejected and the output is wiped.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstring>

namespace {

int nibble(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  return -1;
}

void unhex(const char * text, unsigned char * out, size_t n) {
  size_t i;
  ASSERT_EQ(std::strlen(text), n * 2);
  for (i = 0; i < n; i++) {
    int hi = nibble(text[i * 2]);
    int lo = nibble(text[i * 2 + 1]);
    ASSERT_GE(hi, 0);
    ASSERT_GE(lo, 0);
    out[i] = static_cast<unsigned char>((hi << 4) | lo);
  }
}

} /* namespace */

TEST(EcdhP521, MatchesOpenSsl) {
  unsigned char scalar[GSEC_P521_LEN];
  unsigned char peer[GSEC_P521_PUBLIC_LEN];
  unsigned char want[GSEC_P521_LEN];
  unsigned char pub[GSEC_P521_PUBLIC_LEN];
  unsigned char shared[GSEC_P521_LEN];
  /* OpenSSL 3.5.10, secp521r1. The public key omits the 0x04 prefix. */
  unhex(
    "00952e5bf0bab611442d5f59e43a7d8c7a42f3942002018e9ca691cb2bdcd035"
    "b09651fe7c3f6dbd38321fe223ab9c1581b2b25b1e857fe169247926a89487cd"
    "3eaf", scalar, sizeof scalar);
  unhex(
    "005b9b16bc2c114f4c2ac2e04091272c9bd97f3cb40eaa1d42ca6998ff4e94bc"
    "3a5a7c62eb8591605815e2baaef1db79042b8624d57bb0ab6590961af0380e25"
    "a27f00b057a078576c42372b3e38de1035465e6e46855d7a023688644278e141"
    "043168fa89722c4c62c30229e9b854f4314c4e91e2f3310da7b2979f7a9b5d95"
    "5d4be3b7", peer, sizeof peer);
  unhex(
    "000d8c0e9645b74183a5ede34fb4d8c8044ba71d870ae9f7aa152e068ea849f2"
    "b383a32f21abdb760e709a7c9320fad84b0151f5552045f4076d8030884ea1b4"
    "1cf8", want, sizeof want);
  ASSERT_EQ(gsec_ecdh_p521(scalar, peer, shared), GSEC_OK);
  EXPECT_EQ(std::memcmp(shared, want, sizeof want), 0);
  ASSERT_EQ(gsec_ecdh_p521_public(scalar, pub), GSEC_OK);
  unhex(
    "01c2d9d4db43da97ca7d2a7174276e8e225aa57b7af5bba256685ca1b0be9c51"
    "db764c8766ed6edea76df45e55823a83b1beb2e66dbb86a0c9ef7e0188234a45"
    "f18e014ec5e8a9adc300c5a99a1508631c110eab23e9cf06e74575a3f4803c75"
    "d450cf3b96684b2f45fbd62ce1355e5f0304ee41f62094b9d38a58378b411d68"
    "f99cfe41", peer, sizeof peer);
  EXPECT_EQ(std::memcmp(pub, peer, sizeof pub), 0);
}

TEST(EcdhP521, RejectsABadPeer) {
  unsigned char scalar[GSEC_P521_LEN];
  unsigned char peer[GSEC_P521_PUBLIC_LEN];
  unsigned char out[GSEC_P521_LEN];
  std::memset(scalar, 0x3c, sizeof scalar);
  scalar[0] = 0;
  std::memset(peer, 0x02, sizeof peer);
  std::memset(out, 0xa5, sizeof out);
  EXPECT_EQ(gsec_ecdh_p521(scalar, peer, out), GSEC_ERR_INVALID);
  EXPECT_EQ(out[0], 0);
  EXPECT_EQ(gsec_ecdh_p521(nullptr, peer, out), GSEC_ERR_INVALID);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
