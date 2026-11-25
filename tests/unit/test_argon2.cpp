/**
 * @file
 *
 * Argon2 against RFC 9106.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static void rfc_inputs(unsigned char password[32], unsigned char salt[16],
    unsigned char secret[8], unsigned char ad[12]) {
  unsigned i;

  for (i = 0; i < 32; i++) {
    password[i] = 0x01;
  }
  for (i = 0; i < 16; i++) {
    salt[i] = 0x02;
  }
  for (i = 0; i < 8; i++) {
    secret[i] = 0x03;
  }
  for (i = 0; i < 12; i++) {
    ad[i] = 0x04;
  }
}

TEST(Argon2, Rfc9106) {
  unsigned char password[32];
  unsigned char salt[16];
  unsigned char secret[8];
  unsigned char ad[12];
  unsigned char tag[32];
  static const unsigned char d[32] = {
    0x51, 0x2b, 0x39, 0x1b, 0x6f, 0x11, 0x62, 0x97,
    0x53, 0x71, 0xd3, 0x09, 0x19, 0x73, 0x42, 0x94,
    0xf8, 0x68, 0xe3, 0xbe, 0x39, 0x84, 0xf3, 0xc1,
    0xa1, 0x3a, 0x4d, 0xb9, 0xfa, 0xbe, 0x4a, 0xcb
  };
  static const unsigned char i[32] = {
    0xc8, 0x14, 0xd9, 0xd1, 0xdc, 0x7f, 0x37, 0xaa,
    0x13, 0xf0, 0xd7, 0x7f, 0x24, 0x94, 0xbd, 0xa1,
    0xc8, 0xde, 0x6b, 0x01, 0x6d, 0xd3, 0x88, 0xd2,
    0x99, 0x52, 0xa4, 0xc4, 0x67, 0x2b, 0x6c, 0xe8
  };
  static const unsigned char id[32] = {
    0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c,
    0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9,
    0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e,
    0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59
  };

  rfc_inputs(password, salt, secret, ad);
  ASSERT_EQ(gsec_argon2(GSEC_ARGON2_D, password, sizeof password, salt,
      sizeof salt, secret, sizeof secret, ad, sizeof ad, 32, 3, 4, tag,
      sizeof tag, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_equal(tag, d, sizeof tag), GSEC_OK);
  ASSERT_EQ(gsec_argon2(GSEC_ARGON2_I, password, sizeof password, salt,
      sizeof salt, secret, sizeof secret, ad, sizeof ad, 32, 3, 4, tag,
      sizeof tag, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_equal(tag, i, sizeof tag), GSEC_OK);
  ASSERT_EQ(gsec_argon2(GSEC_ARGON2_ID, password, sizeof password, salt,
      sizeof salt, secret, sizeof secret, ad, sizeof ad, 32, 3, 4, tag,
      sizeof tag, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_equal(tag, id, sizeof tag), GSEC_OK);
}

TEST(Argon2, RejectsABadCall) {
  unsigned char salt[8];
  unsigned char tag[4];
  unsigned i;

  for (i = 0; i < sizeof salt; i++) {
    salt[i] = 1;
  }
  tag[0] = 0xa5;
  EXPECT_EQ(gsec_argon2(3, nullptr, 0, salt, sizeof salt, nullptr, 0, nullptr,
      0, 8, 1, 1, tag, sizeof tag, nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(tag[0], 0xa5);
  EXPECT_EQ(gsec_argon2(GSEC_ARGON2_ID, nullptr, 0, salt, 7, nullptr, 0,
      nullptr, 0, 8, 1, 1, tag, sizeof tag, nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_argon2(GSEC_ARGON2_ID, nullptr, 0, salt, sizeof salt, nullptr,
      0, nullptr, 0, 7, 1, 1, tag, sizeof tag, nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_argon2_version(0x12, GSEC_ARGON2_ID, nullptr, 0, salt,
      sizeof salt, nullptr, 0, nullptr, 0, 8, 1, 1, tag, sizeof tag, nullptr),
      GSEC_ERR_INVALID);
  EXPECT_EQ(tag[0], 0xa5);
}

TEST(Argon2, MemoryAndWorkAreCapped) {
  unsigned char salt[8] = {1, 1, 1, 1, 1, 1, 1, 1};
  unsigned char tag[4] = {0xa5, 0xa5, 0xa5, 0xa5};
  GSEC_Limits limits;
  auto call = [&](uint32_t kib, uint32_t passes) {
    return gsec_argon2(GSEC_ARGON2_ID, nullptr, 0, salt, sizeof salt, nullptr,
        0, nullptr, 0, kib, passes, 1, tag, sizeof tag, &limits);
  };

  /* At the cap is accepted and one past it is not, for each cap alone. */
  gsec_limits_default(&limits);
  limits.max_password_memory = 64u * 1024u;
  EXPECT_EQ(call(65, 1), GSEC_ERR_LIMIT);
  EXPECT_EQ(tag[0], 0xa5);
  EXPECT_EQ(call(64, 1), GSEC_OK);
  gsec_limits_default(&limits);
  limits.max_argon2_work = 64u * 3u;
  EXPECT_EQ(call(64, 4), GSEC_ERR_LIMIT);
  EXPECT_EQ(call(64, 3), GSEC_OK);
  /* The product is 64 bits, so a pass count that wraps 32 is still past it. */
  EXPECT_EQ(call(64, 0x4000000u), GSEC_ERR_LIMIT);

  /* The defaults take RFC 9106's second recommended choice, whose memory is
   * 64 MiB. Refused until the cap became a limit. */
  EXPECT_EQ(gsec_argon2(GSEC_ARGON2_ID, "p", 1, salt, sizeof salt, nullptr, 0,
      nullptr, 0, 65536, 1, 4, tag, sizeof tag, nullptr), GSEC_OK);
  gsec_limits_default(&limits);
  EXPECT_EQ(call(256u * 1024u + 1u, 1), GSEC_ERR_LIMIT);

  /* The verifier reads the cost from the string. */
  const char text[] = "$argon2id$v=19$m=32,t=4294967295,p=1$c29tZXNhbHQ$"
      "MREcwFO6CnmcCIQUj9fsncNjHz6M9HbMqVIdTMxRNug";
  EXPECT_EQ(gsec_argon2_phc_verify(text, std::strlen(text), "password", 8,
      nullptr, 0, nullptr, 0, nullptr), GSEC_ERR_LIMIT);
}

TEST(Argon2, APhcStringHasOneSpelling) {
  auto verify = [](const std::string & text) {
    return gsec_argon2_phc_verify(text.data(), text.size(), "password", 8,
        nullptr, 0, nullptr, 0, nullptr);
  };
  const std::string salt = "$c29tZXNhbHQ$";
  const std::string tag = "MREcwFO6CnmcCIQUj9fsncNjHz6M9HbMqVIdTMxRNug";
  EXPECT_EQ(verify("$argon2id$v=19$m=32,t=2,p=1" + salt + tag), GSEC_OK);
  EXPECT_EQ(verify("$argon2id$v=019$m=32,t=2,p=1" + salt + tag),
      GSEC_ERR_CORRUPT);
  EXPECT_EQ(verify("$argon2id$v=19$m=032,t=2,p=1" + salt + tag),
      GSEC_ERR_CORRUPT);
  EXPECT_EQ(verify("$argon2id$v=19$m=32,t=02,p=1" + salt + tag),
      GSEC_ERR_CORRUPT);
  EXPECT_EQ(verify("$argon2id$v=19$m=32,t=2,p=01" + salt + tag),
      GSEC_ERR_CORRUPT);
  /* 'g' is 100000 and the last two bits are past the 32nd byte; 'h' sets one
   * of them. 'Q' and 'R' are the salt's. */
  EXPECT_EQ(verify("$argon2id$v=19$m=32,t=2,p=1" + salt +
      tag.substr(0, tag.size() - 1) + "h"), GSEC_ERR_CORRUPT);
  EXPECT_EQ(verify("$argon2id$v=19$m=32,t=2,p=1$c29tZXNhbHR$" + tag),
      GSEC_ERR_CORRUPT);
  /* A zero is one digit and is not a leading zero. */
  EXPECT_EQ(verify("$argon2id$v=19$m=32,t=0,p=1" + salt + tag),
      GSEC_ERR_INVALID);
}

TEST(Argon2, APhcSaltThatCouldNotBeReadIsNotWritten) {
  std::vector<unsigned char> salt(GSEC_ARGON2_PHC_SALT_MAX + 1u, 7);
  char out[512];
  size_t n = 0;
  auto write = [&](size_t salt_len) {
    return gsec_argon2_phc(GSEC_ARGON2_VERSION_13, GSEC_ARGON2_ID, "password",
        8, salt.data(), salt_len, nullptr, 0, nullptr, 0, 32, 2, 1, 32, out,
        sizeof out, &n, nullptr);
  };
  EXPECT_EQ(write(salt.size()), GSEC_ERR_LIMIT);
  ASSERT_EQ(write(salt.size() - 1u), GSEC_OK);
  EXPECT_EQ(gsec_argon2_phc_verify(out, n, "password", 8, nullptr, 0, nullptr,
      0, nullptr), GSEC_OK);
}

#if defined(__linux__) && !defined(__SANITIZE_ADDRESS__)
TEST(Argon2, AFailedAllocationIsOom) {
  /* In a child, because the limit cannot be raised again. */
  pid_t child = fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    unsigned char salt[8] = {1, 1, 1, 1, 1, 1, 1, 1};
    unsigned char tag[4] = {0xa5, 0xa5, 0xa5, 0xa5};
    unsigned long pages = 0;
    std::ifstream("/proc/self/statm") >> pages;
    struct rlimit cap;
    cap.rlim_cur = cap.rlim_max = pages * 4096u + (8u << 20);
    if (pages == 0 || pages > 262144u || setrlimit(RLIMIT_AS, &cap) != 0) {
      _exit(77);  /* Under Valgrind, whose own mappings are over the cap. */
    }
    GSEC_Result argon = gsec_argon2(GSEC_ARGON2_ID, "p", 1, salt, sizeof salt,
        nullptr, 0, nullptr, 0, 128u * 1024u, 1, 1, tag, sizeof tag, nullptr);
    GSEC_Result scrypt = gsec_scrypt("p", 1, salt, sizeof salt, 1u << 17, 8, 1,
        tag, sizeof tag, nullptr);
    _exit(argon == GSEC_ERR_OOM && scrypt == GSEC_ERR_OOM && tag[0] == 0xa5
        ? 0 : 1);
  }
  int status = 0;
  ASSERT_EQ(waitpid(child, &status, 0), child);
  ASSERT_TRUE(WIFEXITED(status));
  if (WEXITSTATUS(status) == 77) {
    GTEST_SKIP() << "no room to lower the address-space limit";
  }
  EXPECT_EQ(WEXITSTATUS(status), 0);
}
#endif

TEST(Argon2, Version10MatchesTheReference) {
  unsigned char password[32];
  unsigned char salt[16];
  unsigned char secret[8];
  unsigned char ad[12];
  unsigned char tag[32];
  static const unsigned char d[32] = {
    0x96, 0xa9, 0xd4, 0xe5, 0xa1, 0x73, 0x40, 0x92,
    0xc8, 0x5e, 0x29, 0xf4, 0x10, 0xa4, 0x59, 0x14,
    0xa5, 0xdd, 0x1f, 0x5c, 0xbf, 0x08, 0xb2, 0x67,
    0x0d, 0xa6, 0x8a, 0x02, 0x85, 0xab, 0xf3, 0x2b
  };
  static const unsigned char i[32] = {
    0x87, 0xae, 0xed, 0xd6, 0x51, 0x7a, 0xb8, 0x30,
    0xcd, 0x97, 0x65, 0xcd, 0x82, 0x31, 0xab, 0xb2,
    0xe6, 0x47, 0xa5, 0xde, 0xe0, 0x8f, 0x7c, 0x05,
    0xe0, 0x2f, 0xcb, 0x76, 0x33, 0x35, 0xd0, 0xfd
  };
  static const unsigned char id[32] = {
    0xb6, 0x46, 0x15, 0xf0, 0x77, 0x89, 0xb6, 0x6b,
    0x64, 0x5b, 0x67, 0xee, 0x9e, 0xd3, 0xb3, 0x77,
    0xae, 0x35, 0x0b, 0x6b, 0xfc, 0xbb, 0x0f, 0xc9,
    0x51, 0x41, 0xea, 0x8f, 0x32, 0x26, 0x13, 0xc0
  };

  rfc_inputs(password, salt, secret, ad);
  ASSERT_EQ(gsec_argon2_version(GSEC_ARGON2_VERSION_10, GSEC_ARGON2_D,
      password, sizeof password, salt, sizeof salt, secret, sizeof secret, ad,
      sizeof ad, 32, 3, 4, tag, sizeof tag, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_equal(tag, d, sizeof tag), GSEC_OK);
  ASSERT_EQ(gsec_argon2_version(GSEC_ARGON2_VERSION_10, GSEC_ARGON2_I,
      password, sizeof password, salt, sizeof salt, secret, sizeof secret, ad,
      sizeof ad, 32, 3, 4, tag, sizeof tag, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_equal(tag, i, sizeof tag), GSEC_OK);
  ASSERT_EQ(gsec_argon2_version(GSEC_ARGON2_VERSION_10, GSEC_ARGON2_ID,
      password, sizeof password, salt, sizeof salt, secret, sizeof secret, ad,
      sizeof ad, 32, 3, 4, tag, sizeof tag, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_equal(tag, id, sizeof tag), GSEC_OK);
}

TEST(Argon2, PhcString) {
  static const char encoded[] =
      "$argon2id$v=16$m=32,t=2,p=1$c29tZXNhbHQ$YZeVCSbW/OLMPoPUfNenpu8QTQ/gBcc1Gul/Fwe7oWs";
  static const char modern[] =
      "$argon2id$v=19$m=32,t=2,p=1$c29tZXNhbHQ$MREcwFO6CnmcCIQUj9fsncNjHz6M9HbMqVIdTMxRNug";
  static const char omitted[] =
      "$argon2id$m=32,t=2,p=1$c29tZXNhbHQ$YZeVCSbW/OLMPoPUfNenpu8QTQ/gBcc1Gul/Fwe7oWs";
  char out[160];
  size_t n = 0;

  ASSERT_EQ(gsec_argon2_phc(GSEC_ARGON2_VERSION_10, GSEC_ARGON2_ID, "password",
      8, "somesalt", 8, nullptr, 0, nullptr, 0, 32, 2, 1, 32, out, sizeof out,
      &n, nullptr), GSEC_OK);
  ASSERT_EQ(n, std::strlen(encoded));
  EXPECT_EQ(std::memcmp(out, encoded, n), 0);
  EXPECT_EQ(gsec_argon2_phc_verify(encoded, std::strlen(encoded), "password", 8,
      nullptr, 0, nullptr, 0, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_argon2_phc_verify(modern, std::strlen(modern), "password", 8,
      nullptr, 0, nullptr, 0, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_argon2_phc_verify(omitted, std::strlen(omitted), "password", 8,
      nullptr, 0, nullptr, 0, nullptr), GSEC_OK);
  EXPECT_EQ(gsec_argon2_phc_verify(encoded, std::strlen(encoded), "passworx", 8,
      nullptr, 0, nullptr, 0, nullptr), GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_argon2_phc_verify("nope", 4, "password", 8, nullptr, 0,
      nullptr, 0, nullptr), GSEC_ERR_CORRUPT);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
