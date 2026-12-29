/**
 * @file
 *
 * SHA-256 against the committed file, and the contract around it.
 *
 * The digests in the file are RFC 6234 section 8.1 plus the five lengths
 * that change where the padding block falls. `make check-oracle` is the
 * comparison with OpenSSL. This file is the comparison that still runs
 * when the container is absent.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "vec_reader.h"

#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct Case {
  std::string name;
  std::vector<unsigned char> msg;
  std::vector<unsigned char> digest;
};

int hex_value(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  return -1;
}

bool parse_hex(const std::string & text, std::vector<unsigned char> * out) {
  out->clear();
  if (text == "-") {
    return true;
  }
  if (text.size() % 2 != 0) {
    return false;
  }
  for (size_t i = 0; i < text.size(); i += 2) {
    int hi = hex_value(text[i]);
    int lo = hex_value(text[i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out->push_back(static_cast<unsigned char>((hi << 4) | lo));
  }
  return true;
}

bool parse_file(const std::string & text, std::vector<Case> * cases,
    std::string * error) {
  cases->clear();
  std::istringstream in(text);
  std::string line;
  bool saw_primitive = false;
  Case current;
  bool in_case = false;
  bool saw_msg = false;
  bool saw_digest = false;

  auto finish = [&]() -> bool {
    if (!in_case) {
      return true;
    }
    if (current.name.empty() || !saw_msg || !saw_digest) {
      *error = "truncated case " + current.name;
      return false;
    }
    if (current.digest.size() != GSEC_SHA256_DIGEST_LEN) {
      *error = "digest length in " + current.name;
      return false;
    }
    cases->push_back(current);
    return true;
  };

  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty() || line[0] == '#') {
      continue;
    }
    std::istringstream row(line);
    std::string key;
    std::string value;
    row >> key;
    std::getline(row, value);
    if (!value.empty() && value[0] == ' ') {
      value.erase(0, 1);
    }
    if (key == "primitive") {
      if (saw_primitive || value != "sha256") {
        *error = "primitive";
        return false;
      }
      saw_primitive = true;
      continue;
    }
    if (!saw_primitive) {
      *error = "primitive missing";
      return false;
    }
    if (key == "case") {
      if (!finish()) {
        return false;
      }
      current = Case();
      current.name = value;
      in_case = true;
      saw_msg = false;
      saw_digest = false;
      continue;
    }
    if (!in_case || value.empty()) {
      *error = "orphan field";
      return false;
    }
    if (key == "msg") {
      if (saw_msg || !parse_hex(value, &current.msg)) {
        *error = "msg in " + current.name;
        return false;
      }
      saw_msg = true;
      continue;
    }
    if (key == "digest") {
      if (saw_digest || !parse_hex(value, &current.digest)) {
        *error = "digest in " + current.name;
        return false;
      }
      saw_digest = true;
      continue;
    }
    *error = "unknown field";
    return false;
  }
  if (!saw_primitive) {
    *error = "primitive missing";
    return false;
  }
  return finish();
}

std::string load_committed() {
  std::ifstream in(std::string(GSEC_TEST_DATA) + "/vectors/sha256.vec");
  std::ostringstream buf;
  buf << in.rdbuf();
  return buf.str();
}

void expect_hash(const unsigned char * msg, size_t n,
    const unsigned char * digest) {
  unsigned char got[GSEC_SHA256_DIGEST_LEN];
  unsigned char streamed[GSEC_SHA256_DIGEST_LEN];
  GSEC_Sha256 ctx;
  size_t i;

  ASSERT_EQ(gsec_sha256(n == 0 ? nullptr : msg, n, got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest, GSEC_SHA256_DIGEST_LEN), GSEC_OK);

  ASSERT_EQ(gsec_sha256_init(&ctx), GSEC_OK);
  for (i = 0; i < n; i++) {
    ASSERT_EQ(gsec_sha256_update(&ctx, msg + i, 1), GSEC_OK);
  }
  ASSERT_EQ(gsec_sha256_final(&ctx, streamed), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, streamed, GSEC_SHA256_DIGEST_LEN), GSEC_OK);
  EXPECT_EQ(gsec_wipe(got, sizeof got), GSEC_OK);
  EXPECT_EQ(gsec_wipe(streamed, sizeof streamed), GSEC_OK);
}

void expect_hash224(const unsigned char * msg, size_t n,
    const gsectest::Bytes & digest) {
  unsigned char got[GSEC_SHA224_DIGEST_LEN];
  GSEC_Sha224 ctx;

  ASSERT_EQ(digest.size(), size_t(GSEC_SHA224_DIGEST_LEN));
  ASSERT_EQ(gsec_sha224(n == 0 ? nullptr : msg, n, got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest.data(), sizeof got), GSEC_OK);

  ASSERT_EQ(gsec_sha224_init(&ctx), GSEC_OK);
  for (size_t i = 0; i < n; i++) {
    ASSERT_EQ(gsec_sha224_update(&ctx, msg + i, 1), GSEC_OK);
  }
  ASSERT_EQ(gsec_sha224_final(&ctx, got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest.data(), sizeof got), GSEC_OK);
}

}  /* namespace */

TEST(Sha256, CommittedFileMatchesEveryCase) {
  std::string error;
  std::vector<Case> cases;
  ASSERT_TRUE(parse_file(load_committed(), &cases, &error)) << error;
  ASSERT_GE(cases.size(), 3u);
  for (const Case & item : cases) {
    SCOPED_TRACE(item.name);
    expect_hash(item.msg.empty() ? nullptr : item.msg.data(), item.msg.size(),
        item.digest.data());
  }
}

TEST(Sha256, ABadFileIsNotASkippedCase) {
  std::string error;
  std::vector<Case> cases;
  EXPECT_FALSE(parse_file("case bare\nmsg -\ndigest ab\n", &cases, &error));
  EXPECT_FALSE(parse_file(
      "primitive sha256\ncase short\nmsg 61\ndigest aa\n", &cases, &error));
  EXPECT_FALSE(parse_file(
      "primitive sha256\ncase upper\nmsg AA\ndigest "
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n",
      &cases, &error));
  EXPECT_TRUE(cases.empty());
}

TEST(Sha256, MillionAsMatchRfc6234) {
  static const unsigned char digest[GSEC_SHA256_DIGEST_LEN] = {
    0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92, 0x81, 0xa1, 0xc7, 0xe2,
    0x84, 0xd7, 0x3e, 0x67, 0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e,
    0x04, 0x6d, 0x39, 0xcc, 0xc7, 0x11, 0x2c, 0xd0
  };
  std::vector<unsigned char> msg(1000000, static_cast<unsigned char>('a'));
  unsigned char got[GSEC_SHA256_DIGEST_LEN];
  GSEC_Sha256 ctx;
  size_t off;

  ASSERT_EQ(gsec_sha256(msg.data(), msg.size(), got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest, sizeof got), GSEC_OK);

  ASSERT_EQ(gsec_sha256_init(&ctx), GSEC_OK);
  for (off = 0; off < msg.size(); off += 1000) {
    ASSERT_EQ(gsec_sha256_update(&ctx, msg.data() + off, 1000), GSEC_OK);
  }
  ASSERT_EQ(gsec_sha256_final(&ctx, got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest, sizeof got), GSEC_OK);
  EXPECT_EQ(gsec_wipe(got, sizeof got), GSEC_OK);
}

TEST(Sha256, ArgumentsAndAFinishedContext) {
  GSEC_Sha256 ctx;
  unsigned char dig[GSEC_SHA256_DIGEST_LEN];
  unsigned char zeros[sizeof ctx];
  const unsigned char byte = 0x61;

  EXPECT_EQ(gsec_sha256_init(nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha256(nullptr, 1, dig), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha256(&byte, 1, nullptr), GSEC_ERR_INVALID);

  ASSERT_EQ(gsec_sha256_init(&ctx), GSEC_OK);
  EXPECT_EQ(gsec_sha256_update(nullptr, &byte, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha256_update(&ctx, nullptr, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha256_update(&ctx, nullptr, 0), GSEC_OK);
  EXPECT_EQ(gsec_sha256_final(&ctx, nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(ctx.magic, 0x53484132u);
  ASSERT_EQ(gsec_sha256_final(&ctx, dig), GSEC_OK);
  std::memset(zeros, 0, sizeof zeros);
  EXPECT_EQ(gsec_equal(reinterpret_cast<unsigned char *>(&ctx), zeros,
      sizeof ctx), GSEC_OK);
  EXPECT_EQ(gsec_sha256_update(&ctx, &byte, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha256_final(&ctx, dig), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_wipe(dig, sizeof dig), GSEC_OK);
}

TEST(Sha224, CommittedFileMatchesEveryCase) {
  std::vector<gsectest::VecCase> cases;
  std::string error;
  ASSERT_TRUE(gsectest::read_vec("sha224.vec", "sha224", {"msg", "digest"}, {},
      &cases, &error)) << error;
  ASSERT_EQ(cases.size(), 8u);
  for (const gsectest::VecCase & c : cases) {
    SCOPED_TRACE(c.name);
    gsectest::Bytes msg = gsectest::vec_bytes(c, "msg");
    expect_hash224(msg.data(), msg.size(), gsectest::vec_bytes(c, "digest"));
  }
}

/* Every length from 0 to 64 bytes, long messages, and the chain
 * M = MD[i-3] || MD[i-2] || MD[i-1], a thousand hashes per checkpoint. */
TEST(Sha224, MatchesTheCavpVectors) {
  std::vector<gsectest::VecCase> cases;
  std::string error;
  size_t shorts = 0;
  size_t longs = 0;
  size_t checkpoints = 0;
  ASSERT_TRUE(gsectest::read_vec("sha224_cavp.vec", "sha224",
      {"kind", "msg", "md"}, {"md"}, &cases, &error)) << error;
  for (const gsectest::VecCase & c : cases) {
    SCOPED_TRACE(c.name);
    gsectest::Bytes msg = gsectest::vec_bytes(c, "msg");
    const std::string & kind = c.one("kind");
    if (kind == "short" || kind == "long") {
      if (kind == "short") {
        EXPECT_EQ(msg.size(), shorts);
        shorts++;
      } else {
        longs++;
      }
      expect_hash224(msg.data(), msg.size(), gsectest::vec_bytes(c, "md"));
      continue;
    }
    ASSERT_EQ(kind, "monte");
    gsectest::Bytes seed = msg;
    for (const std::string & hex : c.fields.at("md")) {
      gsectest::Bytes last[3] = {seed, seed, seed};
      gsectest::Bytes want;
      for (int i = 0; i < 1000; i++) {
        gsectest::Bytes joined;
        gsectest::Bytes next(GSEC_SHA224_DIGEST_LEN);
        for (const gsectest::Bytes & part : last) {
          joined.insert(joined.end(), part.begin(), part.end());
        }
        ASSERT_EQ(gsec_sha224(joined.data(), joined.size(), next.data()),
            GSEC_OK);
        last[0] = last[1];
        last[1] = last[2];
        last[2] = next;
      }
      seed = last[2];
      ASSERT_TRUE(gsectest::vec_hex(hex, &want));
      ASSERT_EQ(seed, want) << "checkpoint " << checkpoints;
      checkpoints++;
    }
  }
  EXPECT_EQ(shorts, 65u);
  EXPECT_EQ(longs, 33u);
  EXPECT_EQ(checkpoints, 100u);
}

TEST(Sha224, MillionAs) {
  static const unsigned char digest[GSEC_SHA224_DIGEST_LEN] = {
    0x20, 0x79, 0x46, 0x55, 0x98, 0x0c, 0x91, 0xd8, 0xbb, 0xb4, 0xc1, 0xea, 0x97, 0x61, 0x8a, 0x4b, 0xf0, 0x3f, 0x42, 0x58, 0x19, 0x48, 0xb2, 0xee, 0x4e, 0xe7, 0xad, 0x67
  };
  std::vector<unsigned char> msg(1000000, static_cast<unsigned char>('a'));
  unsigned char got[GSEC_SHA224_DIGEST_LEN];

  ASSERT_EQ(gsec_sha224(msg.data(), msg.size(), got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest, sizeof got), GSEC_OK);
}

/* FIPS 180-4 section 5.3.2's words are the low halves of the words SHA-384
 * starts from. Planting SHA-256's words gives its digest, cut short. */
TEST(Sha224, InitialValueAndTruncation) {
  GSEC_Sha224 ctx;
  GSEC_Sha256 other;
  GSEC_Sha384 wide;
  unsigned char planted[GSEC_SHA224_DIGEST_LEN];
  unsigned char right[GSEC_SHA224_DIGEST_LEN];
  unsigned char full[GSEC_SHA256_DIGEST_LEN];

  ASSERT_EQ(gsec_sha224_init(&ctx), GSEC_OK);
  ASSERT_EQ(gsec_sha384_init(&wide), GSEC_OK);
  for (size_t i = 0; i < 8; i++) {
    EXPECT_EQ(ctx.sha256.state[i],
        static_cast<uint32_t>(wide.state[i])) << "word " << i;
  }
  ASSERT_EQ(gsec_sha224("abc", 3, right), GSEC_OK);
  ASSERT_EQ(gsec_sha256("abc", 3, full), GSEC_OK);
  EXPECT_EQ(gsec_equal(right, full, sizeof right), GSEC_ERR_MISMATCH);

  ASSERT_EQ(gsec_sha256_init(&other), GSEC_OK);
  std::memcpy(ctx.sha256.state, other.state, sizeof ctx.sha256.state);
  ASSERT_EQ(gsec_sha224_update(&ctx, "abc", 3), GSEC_OK);
  ASSERT_EQ(gsec_sha224_final(&ctx, planted), GSEC_OK);
  EXPECT_EQ(gsec_equal(planted, full, sizeof planted), GSEC_OK);
}

TEST(Sha224, ArgumentsContextsAndLength) {
  GSEC_Sha224 ctx;
  GSEC_Sha256 other;
  unsigned char dig[GSEC_SHA256_DIGEST_LEN];
  unsigned char zeros[sizeof ctx] = {0};
  unsigned char area[GSEC_SHA224_DIGEST_LEN + 2];
  const unsigned char byte = 0x61;

  EXPECT_EQ(gsec_sha224_init(nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha224(nullptr, 1, dig), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha224(&byte, 1, nullptr), GSEC_ERR_INVALID);

  /* Neither hash takes the other's context. */
  ASSERT_EQ(gsec_sha224_init(&ctx), GSEC_OK);
  EXPECT_EQ(gsec_sha256_update(&ctx.sha256, &byte, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha256_final(&ctx.sha256, dig), GSEC_ERR_INVALID);
  ASSERT_EQ(gsec_sha256_init(&ctx.sha256), GSEC_OK);
  EXPECT_EQ(gsec_sha224_update(&ctx, &byte, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha224_final(&ctx, dig), GSEC_ERR_INVALID);
  ASSERT_EQ(gsec_sha256_init(&other), GSEC_OK);

  ASSERT_EQ(gsec_sha224_init(&ctx), GSEC_OK);
  EXPECT_EQ(gsec_sha224_update(nullptr, &byte, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha224_update(&ctx, nullptr, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha224_update(&ctx, nullptr, 0), GSEC_OK);
  EXPECT_EQ(gsec_sha224_final(&ctx, nullptr), GSEC_ERR_INVALID);
  std::memset(area, 0xa5, sizeof area);
  ASSERT_EQ(gsec_sha224_final(&ctx, area + 1), GSEC_OK);
  EXPECT_EQ(area[0], 0xa5);
  EXPECT_EQ(area[GSEC_SHA224_DIGEST_LEN + 1], 0xa5);
  EXPECT_EQ(std::memcmp(&ctx, zeros, sizeof ctx), 0);
  EXPECT_EQ(gsec_sha224_final(&ctx, dig), GSEC_ERR_INVALID);

  ASSERT_EQ(gsec_sha224_init(&ctx), GSEC_OK);
  ctx.sha256.nbits = UINT64_MAX - 7;
  EXPECT_EQ(gsec_sha224_update(&ctx, &byte, 1), GSEC_ERR_LIMIT);
  EXPECT_EQ(std::memcmp(&ctx, zeros, sizeof ctx), 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
