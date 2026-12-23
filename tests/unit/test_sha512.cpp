/**
 * @file
 *
 * SHA-512, SHA-384, and SHA-512/256 against the committed files, and the
 * contract around them.
 *
 * SHA-384 and SHA-512/256 are the same compression with different initial
 * values. The digests in the files are the published examples (RFC 6234, and
 * NIST's for SHA-512/256) plus the lengths that change where the padding block
 * falls. SHA-512/256 also has NIST's CAVP vectors. `make check-oracle` is the
 * comparison with OpenSSL.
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

bool parse_file(const std::string & text, const char * primitive,
    size_t digest_len, std::vector<Case> * cases, std::string * error) {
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
    if (current.digest.size() != digest_len) {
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
      if (saw_primitive || value != primitive) {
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

std::string load_file(const char * name) {
  std::ifstream in(std::string(GSEC_TEST_DATA) + "/vectors/" + name);
  std::ostringstream buf;
  buf << in.rdbuf();
  return buf.str();
}

template <typename Ctx>
struct Alg;

template <>
struct Alg<GSEC_Sha512> {
  static constexpr size_t digest_len = GSEC_SHA512_DIGEST_LEN;
  static constexpr uint32_t magic = 0x53484135u;
  static constexpr const char * primitive = "sha512";
  static constexpr const char * file = "sha512.vec";
  static GSEC_Result oneshot(const void * data, size_t n, unsigned char * out) {
    return gsec_sha512(data, n, out);
  }
  static GSEC_Result init(GSEC_Sha512 * ctx) { return gsec_sha512_init(ctx); }
  static GSEC_Result update(GSEC_Sha512 * ctx, const void * data, size_t n) {
    return gsec_sha512_update(ctx, data, n);
  }
  static GSEC_Result final(GSEC_Sha512 * ctx, unsigned char * out) {
    return gsec_sha512_final(ctx, out);
  }
};

template <>
struct Alg<GSEC_Sha384> {
  static constexpr size_t digest_len = GSEC_SHA384_DIGEST_LEN;
  static constexpr uint32_t magic = 0x53483338u;
  static constexpr const char * primitive = "sha384";
  static constexpr const char * file = "sha384.vec";
  static GSEC_Result oneshot(const void * data, size_t n, unsigned char * out) {
    return gsec_sha384(data, n, out);
  }
  static GSEC_Result init(GSEC_Sha384 * ctx) { return gsec_sha384_init(ctx); }
  static GSEC_Result update(GSEC_Sha384 * ctx, const void * data, size_t n) {
    return gsec_sha384_update(ctx, data, n);
  }
  static GSEC_Result final(GSEC_Sha384 * ctx, unsigned char * out) {
    return gsec_sha384_final(ctx, out);
  }
};

template <>
struct Alg<GSEC_Sha512_256> {
  static constexpr size_t digest_len = GSEC_SHA512_256_DIGEST_LEN;
  static constexpr uint32_t magic = 0x53483532u;
  static constexpr const char * primitive = "sha512_256";
  static constexpr const char * file = "sha512_256.vec";
  static GSEC_Result oneshot(const void * data, size_t n, unsigned char * out) {
    return gsec_sha512_256(data, n, out);
  }
  static GSEC_Result init(GSEC_Sha512_256 * ctx) {
    return gsec_sha512_256_init(ctx);
  }
  static GSEC_Result update(GSEC_Sha512_256 * ctx, const void * data,
      size_t n) {
    return gsec_sha512_256_update(ctx, data, n);
  }
  static GSEC_Result final(GSEC_Sha512_256 * ctx, unsigned char * out) {
    return gsec_sha512_256_final(ctx, out);
  }
};

/* FIPS 180-4 section 5.3.6.2. */
constexpr uint64_t kSha512_256Initial[8] = {
  0x22312194FC2BF72Cu, 0x9F555FA3C84C64C2u,
  0x2393B86B6F53B151u, 0x963877195940EABDu,
  0x96283EE2A88EFFE3u, 0xBE5E1E2553863992u,
  0x2B0199FC2C85B8AAu, 0x0EB72DDC81C52CA2u
};

/* Bytes whose value depends on their place, so a byte taken from the wrong
 * offset changes the digest. */
std::vector<unsigned char> counting(size_t n) {
  std::vector<unsigned char> msg(n);
  for (size_t i = 0; i < n; i++) {
    msg[i] = static_cast<unsigned char>(i * 31 + 7);
  }
  return msg;
}

template <typename Ctx>
void expect_hash(const unsigned char * msg, size_t n,
    const unsigned char * digest) {
  unsigned char got[Alg<Ctx>::digest_len];
  unsigned char streamed[Alg<Ctx>::digest_len];
  Ctx ctx;
  size_t i;

  ASSERT_EQ(Alg<Ctx>::oneshot(n == 0 ? nullptr : msg, n, got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest, Alg<Ctx>::digest_len), GSEC_OK);

  ASSERT_EQ(Alg<Ctx>::init(&ctx), GSEC_OK);
  for (i = 0; i < n; i++) {
    ASSERT_EQ(Alg<Ctx>::update(&ctx, msg + i, 1), GSEC_OK);
  }
  ASSERT_EQ(Alg<Ctx>::final(&ctx, streamed), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, streamed, Alg<Ctx>::digest_len), GSEC_OK);
  EXPECT_EQ(gsec_wipe(got, sizeof got), GSEC_OK);
  EXPECT_EQ(gsec_wipe(streamed, sizeof streamed), GSEC_OK);
}

template <typename Ctx>
void committed_file() {
  std::string error;
  std::vector<Case> cases;
  ASSERT_TRUE(parse_file(load_file(Alg<Ctx>::file), Alg<Ctx>::primitive,
      Alg<Ctx>::digest_len, &cases, &error)) << error;
  ASSERT_GE(cases.size(), 3u);
  for (const Case & item : cases) {
    SCOPED_TRACE(item.name);
    expect_hash<Ctx>(item.msg.empty() ? nullptr : item.msg.data(),
        item.msg.size(), item.digest.data());
  }
}

template <typename Ctx>
void arguments() {
  Ctx ctx;
  unsigned char dig[Alg<Ctx>::digest_len];
  unsigned char zeros[sizeof ctx];
  const unsigned char byte = 0x61;

  EXPECT_EQ(Alg<Ctx>::init(nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(Alg<Ctx>::oneshot(nullptr, 1, dig), GSEC_ERR_INVALID);
  EXPECT_EQ(Alg<Ctx>::oneshot(&byte, 1, nullptr), GSEC_ERR_INVALID);

  ASSERT_EQ(Alg<Ctx>::init(&ctx), GSEC_OK);
  EXPECT_EQ(Alg<Ctx>::update(nullptr, &byte, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(Alg<Ctx>::update(&ctx, nullptr, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(Alg<Ctx>::update(&ctx, nullptr, 0), GSEC_OK);
  EXPECT_EQ(Alg<Ctx>::final(&ctx, nullptr), GSEC_ERR_INVALID);
  EXPECT_EQ(ctx.magic, Alg<Ctx>::magic);
  ASSERT_EQ(Alg<Ctx>::final(&ctx, dig), GSEC_OK);
  std::memset(zeros, 0, sizeof zeros);
  EXPECT_EQ(gsec_equal(reinterpret_cast<unsigned char *>(&ctx), zeros,
      sizeof ctx), GSEC_OK);
  EXPECT_EQ(Alg<Ctx>::update(&ctx, &byte, 1), GSEC_ERR_INVALID);
  EXPECT_EQ(Alg<Ctx>::final(&ctx, dig), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_wipe(dig, sizeof dig), GSEC_OK);
}

template <typename Ctx>
void million(const unsigned char * digest) {
  std::vector<unsigned char> msg(1000000, static_cast<unsigned char>('a'));
  unsigned char got[Alg<Ctx>::digest_len];
  Ctx ctx;
  size_t off;

  ASSERT_EQ(Alg<Ctx>::oneshot(msg.data(), msg.size(), got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest, Alg<Ctx>::digest_len), GSEC_OK);

  ASSERT_EQ(Alg<Ctx>::init(&ctx), GSEC_OK);
  for (off = 0; off < msg.size(); off += 1000) {
    ASSERT_EQ(Alg<Ctx>::update(&ctx, msg.data() + off, 1000), GSEC_OK);
  }
  ASSERT_EQ(Alg<Ctx>::final(&ctx, got), GSEC_OK);
  EXPECT_EQ(gsec_equal(got, digest, Alg<Ctx>::digest_len), GSEC_OK);
  EXPECT_EQ(gsec_wipe(got, sizeof got), GSEC_OK);
}

}  /* namespace */

TEST(Sha512, CommittedFileMatchesEveryCase) {
  committed_file<GSEC_Sha512>();
}

TEST(Sha384, CommittedFileMatchesEveryCase) {
  committed_file<GSEC_Sha384>();
}

TEST(Sha512, ABadFileIsNotASkippedCase) {
  std::string error;
  std::vector<Case> cases;
  EXPECT_FALSE(parse_file("case bare\nmsg -\ndigest ab\n", "sha512",
      GSEC_SHA512_DIGEST_LEN, &cases, &error));
  EXPECT_FALSE(parse_file("primitive sha512\ncase short\nmsg 61\ndigest aa\n",
      "sha512", GSEC_SHA512_DIGEST_LEN, &cases, &error));
  EXPECT_TRUE(cases.empty());
}

TEST(Sha512, MillionAsMatchRfc6234) {
  static const unsigned char digest[GSEC_SHA512_DIGEST_LEN] = {
    0xe7, 0x18, 0x48, 0x3d, 0x0c, 0xe7, 0x69, 0x64,
    0x4e, 0x2e, 0x42, 0xc7, 0xbc, 0x15, 0xb4, 0x63,
    0x8e, 0x1f, 0x98, 0xb1, 0x3b, 0x20, 0x44, 0x28,
    0x56, 0x32, 0xa8, 0x03, 0xaf, 0xa9, 0x73, 0xeb,
    0xde, 0x0f, 0xf2, 0x44, 0x87, 0x7e, 0xa6, 0x0a,
    0x4c, 0xb0, 0x43, 0x2c, 0xe5, 0x77, 0xc3, 0x1b,
    0xeb, 0x00, 0x9c, 0x5c, 0x2c, 0x49, 0xaa, 0x2e,
    0x4e, 0xad, 0xb2, 0x17, 0xad, 0x8c, 0xc0, 0x9b
  };
  million<GSEC_Sha512>(digest);
}

TEST(Sha384, MillionAsMatchRfc6234) {
  static const unsigned char digest[GSEC_SHA384_DIGEST_LEN] = {
    0x9d, 0x0e, 0x18, 0x09, 0x71, 0x64, 0x74, 0xcb,
    0x08, 0x6e, 0x83, 0x4e, 0x31, 0x0a, 0x4a, 0x1c,
    0xed, 0x14, 0x9e, 0x9c, 0x00, 0xf2, 0x48, 0x52,
    0x79, 0x72, 0xce, 0xc5, 0x70, 0x4c, 0x2a, 0x5b,
    0x07, 0xb8, 0xb3, 0xdc, 0x38, 0xec, 0xc4, 0xeb,
    0xae, 0x97, 0xdd, 0xd8, 0x7f, 0x3d, 0x89, 0x85
  };
  million<GSEC_Sha384>(digest);
}

TEST(Sha512, ArgumentsAndAFinishedContext) {
  arguments<GSEC_Sha512>();
}

TEST(Sha384, ArgumentsAndAFinishedContext) {
  arguments<GSEC_Sha384>();
}

TEST(Sha384, IsNotATruncationOfSha512) {
  static const unsigned char msg[3] = {0x61, 0x62, 0x63};
  unsigned char wide[GSEC_SHA512_DIGEST_LEN];
  unsigned char narrow[GSEC_SHA384_DIGEST_LEN];

  ASSERT_EQ(gsec_sha512(msg, sizeof msg, wide), GSEC_OK);
  ASSERT_EQ(gsec_sha384(msg, sizeof msg, narrow), GSEC_OK);
  EXPECT_EQ(gsec_equal(wide, narrow, GSEC_SHA384_DIGEST_LEN), GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_wipe(wide, sizeof wide), GSEC_OK);
  EXPECT_EQ(gsec_wipe(narrow, sizeof narrow), GSEC_OK);
}

TEST(Sha512_256, CommittedFileMatchesEveryCase) {
  committed_file<GSEC_Sha512_256>();
}

/* Every length from 0 to 128 bytes, messages of 227 bytes to 12 KB, and the
 * chain M = MD[i-3] || MD[i-2] || MD[i-1], a thousand hashes per checkpoint. */
TEST(Sha512_256, MatchesTheCavpVectors) {
  std::vector<gsectest::VecCase> cases;
  std::string error;
  size_t shorts = 0;
  size_t longs = 0;
  size_t checkpoints = 0;
  ASSERT_TRUE(gsectest::read_vec("sha512_256_cavp.vec", "sha512_256",
      {"kind", "msg", "md"}, {"md"}, &cases, &error)) << error;
  for (const gsectest::VecCase & c : cases) {
    SCOPED_TRACE(c.name);
    gsectest::Bytes msg = gsectest::vec_bytes(c, "msg");
    const std::string & kind = c.one("kind");
    if (kind == "short" || kind == "long") {
      gsectest::Bytes want = gsectest::vec_bytes(c, "md");
      ASSERT_EQ(want.size(), size_t(GSEC_SHA512_256_DIGEST_LEN));
      if (kind == "short") {
        EXPECT_EQ(msg.size(), shorts);
        shorts++;
      } else {
        longs++;
      }
      expect_hash<GSEC_Sha512_256>(msg.data(), msg.size(), want.data());
      continue;
    }
    ASSERT_EQ(kind, "monte");
    gsectest::Bytes seed = msg;
    for (const std::string & hex : c.fields.at("md")) {
      gsectest::Bytes last[3] = {seed, seed, seed};
      gsectest::Bytes want;
      for (int i = 0; i < 1000; i++) {
        gsectest::Bytes joined;
        gsectest::Bytes next(GSEC_SHA512_256_DIGEST_LEN);
        for (const gsectest::Bytes & part : last) {
          joined.insert(joined.end(), part.begin(), part.end());
        }
        ASSERT_EQ(gsec_sha512_256(joined.data(), joined.size(), next.data()),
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
  EXPECT_EQ(shorts, 129u);
  EXPECT_EQ(longs, 33u);
  EXPECT_EQ(checkpoints, 100u);
}

/* Section 5.3.6's generation function: SHA-512 with a5a5a5a5a5a5a5a5 XORed
 * into each word of its initial value, over the name of the hash. */
TEST(Sha512_256, InitialValueIsWhatFipsGenerates) {
  static const char name[] = "SHA-512/256";
  GSEC_Sha512 generator;
  GSEC_Sha512_256 ctx;
  unsigned char generated[GSEC_SHA512_DIGEST_LEN];

  ASSERT_EQ(gsec_sha512_init(&generator), GSEC_OK);
  for (uint64_t & word : generator.state) {
    word ^= 0xa5a5a5a5a5a5a5a5u;
  }
  ASSERT_EQ(gsec_sha512_update(&generator, name, sizeof name - 1), GSEC_OK);
  ASSERT_EQ(gsec_sha512_final(&generator, generated), GSEC_OK);

  ASSERT_EQ(gsec_sha512_256_init(&ctx), GSEC_OK);
  for (size_t i = 0; i < 8; i++) {
    uint64_t word = 0;
    for (size_t k = 0; k < 8; k++) {
      word = (word << 8) | generated[i * 8 + k];
    }
    EXPECT_EQ(ctx.state[i], kSha512_256Initial[i]) << "word " << i;
    EXPECT_EQ(ctx.state[i], word) << "word " << i;
  }
}

/* The planted defects: SHA-512's initial value in this hash gives the first 32
 * bytes of SHA-512 and not the published digest, and a digest of any other
 * length is refused by the reader. */
TEST(Sha512_256, AWrongInitialValueOrLengthIsSeen) {
  static const unsigned char msg[3] = {0x61, 0x62, 0x63};
  unsigned char wide[GSEC_SHA512_DIGEST_LEN];
  unsigned char right[GSEC_SHA512_256_DIGEST_LEN];
  unsigned char planted[GSEC_SHA512_256_DIGEST_LEN];
  GSEC_Sha512 other;
  GSEC_Sha512_256 ctx;
  std::string error;
  std::vector<Case> cases;

  ASSERT_EQ(gsec_sha512(msg, sizeof msg, wide), GSEC_OK);
  ASSERT_EQ(gsec_sha512_256(msg, sizeof msg, right), GSEC_OK);
  EXPECT_EQ(gsec_equal(wide, right, sizeof right), GSEC_ERR_MISMATCH);

  ASSERT_EQ(gsec_sha512_init(&other), GSEC_OK);
  ASSERT_EQ(gsec_sha512_256_init(&ctx), GSEC_OK);
  std::memcpy(ctx.state, other.state, sizeof ctx.state);
  ASSERT_EQ(gsec_sha512_256_update(&ctx, msg, sizeof msg), GSEC_OK);
  ASSERT_EQ(gsec_sha512_256_final(&ctx, planted), GSEC_OK);
  EXPECT_EQ(gsec_equal(planted, wide, sizeof planted), GSEC_OK);
  EXPECT_EQ(gsec_equal(planted, right, sizeof planted), GSEC_ERR_MISMATCH);

  for (size_t bytes : {28, 31, 33, 48, 64}) {
    EXPECT_FALSE(parse_file("primitive sha512_256\ncase planted\nmsg -\ndigest "
        + std::string(bytes * 2, '0') + "\n", "sha512_256",
        GSEC_SHA512_256_DIGEST_LEN, &cases, &error)) << bytes;
  }
}

/* Final writes the 32 bytes and leaves the byte on each side alone. */
TEST(Sha512_256, WritesThirtyTwoBytes) {
  static_assert(GSEC_SHA512_256_DIGEST_LEN == 32u);
  static_assert(GSEC_SHA512_256_BLOCK_LEN == 128u);
  for (unsigned char paint : {0x00, 0xa5}) {
    unsigned char area[GSEC_SHA512_DIGEST_LEN + 2];
    std::memset(area, paint, sizeof area);
    ASSERT_EQ(gsec_sha512_256("abc", 3, area + 1), GSEC_OK);
    EXPECT_EQ(area[0], paint);
    for (size_t i = 33; i < sizeof area; i++) {
      EXPECT_EQ(area[i], paint) << "byte " << i - 1;
    }
    EXPECT_EQ(area[32], 0x23) << "the last byte of the digest";
  }
}

TEST(Sha512_256, EverySplitIsTheWhole) {
  for (size_t n : {110, 111, 112, 113, 126, 127, 128, 129, 130, 239, 240, 241,
          255, 256, 257}) {
    const std::vector<unsigned char> msg = counting(n);
    unsigned char whole[GSEC_SHA512_256_DIGEST_LEN];
    ASSERT_EQ(gsec_sha512_256(msg.data(), n, whole), GSEC_OK);
    for (size_t cut = 0; cut <= n; cut++) {
      unsigned char got[GSEC_SHA512_256_DIGEST_LEN];
      GSEC_Sha512_256 ctx;
      ASSERT_EQ(gsec_sha512_256_init(&ctx), GSEC_OK);
      ASSERT_EQ(gsec_sha512_256_update(&ctx, msg.data(), cut), GSEC_OK);
      ASSERT_EQ(gsec_sha512_256_update(&ctx, msg.data() + cut, n - cut),
          GSEC_OK);
      ASSERT_EQ(gsec_sha512_256_final(&ctx, got), GSEC_OK);
      ASSERT_EQ(gsec_equal(got, whole, sizeof got), GSEC_OK)
          << n << " bytes cut at " << cut;
    }
  }
}

/* No message reaches 2^128 bits, so the counter is set to where one block is
 * left. 127 bytes fit in it and the 128th does not. */
TEST(Sha512_256, LengthLimitWipesTheContext) {
  const std::vector<unsigned char> msg = counting(GSEC_SHA512_256_BLOCK_LEN);
  unsigned char dig[GSEC_SHA512_256_DIGEST_LEN];
  unsigned char zeros[sizeof(GSEC_Sha512_256)] = {0};
  GSEC_Sha512_256 ctx;

  ASSERT_EQ(gsec_sha512_256_init(&ctx), GSEC_OK);
  ctx.nbits_hi = UINT64_MAX;
  ctx.nbits_lo = UINT64_MAX - 1023;
  ASSERT_EQ(gsec_sha512_256_update(&ctx, msg.data(), 127), GSEC_OK);
  EXPECT_EQ(ctx.nbits_hi, UINT64_MAX);
  EXPECT_EQ(ctx.nbits_lo, UINT64_MAX - 7);
  EXPECT_EQ(gsec_sha512_256_update(&ctx, msg.data(), 1), GSEC_ERR_LIMIT);
  EXPECT_EQ(gsec_equal(reinterpret_cast<unsigned char *>(&ctx), zeros,
      sizeof ctx), GSEC_OK);
  EXPECT_EQ(gsec_sha512_256_update(&ctx, msg.data(), 1), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_sha512_256_final(&ctx, dig), GSEC_ERR_INVALID);

  /* A full low half is a carry and not the limit. */
  ASSERT_EQ(gsec_sha512_256_init(&ctx), GSEC_OK);
  ctx.nbits_lo = UINT64_MAX - 1023;
  ASSERT_EQ(gsec_sha512_256_update(&ctx, msg.data(), msg.size()), GSEC_OK);
  EXPECT_EQ(ctx.nbits_hi, 1u);
  EXPECT_EQ(ctx.nbits_lo, 0u);
  EXPECT_EQ(gsec_sha512_256_final(&ctx, dig), GSEC_OK);
}

TEST(Sha512_256, ArgumentsAndAFinishedContext) {
  arguments<GSEC_Sha512_256>();
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
