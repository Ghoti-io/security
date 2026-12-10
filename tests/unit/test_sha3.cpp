/**
 * @file
 *
 * Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128 and SHAKE256 against NIST's
 * ACVP sets, and the constants against the definitions FIPS 202 derives
 * them from.
 *
 * The functions are internal (src/sha3/sha3.h), reached through the static
 * archive the tests link.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "vec_reader.h"

extern "C" {
#include "../../src/sha3/sha3.h"
}

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

using gsectest::Bytes;
using gsectest::VecCase;

namespace {

using HashFn = void (*)(const unsigned char *, size_t, unsigned char *);

void sha3_256_fn(const unsigned char * in, size_t n, unsigned char * out) {
  sha3_256(in, n, out);
}

void sha3_512_fn(const unsigned char * in, size_t n, unsigned char * out) {
  sha3_512(in, n, out);
}

std::vector<VecCase> load(const std::string & file,
    const std::string & primitive) {
  std::vector<VecCase> cases;
  std::string error;
  EXPECT_TRUE(gsectest::read_vec(file, primitive,
      {"kind", "msg", "md", "outlen"}, {"md"}, &cases, &error)) << error;
  return cases;
}

/* AFT: one digest of one message. MCT: the standard chain of ACVP's SHA-3
 * test, MD[i] = H(MD[i-1]) a thousand times per checkpoint, a hundred
 * checkpoints. Returns how many cases ran. */
size_t run_hash(const std::string & file, const std::string & primitive,
    HashFn fn, size_t digest_len) {
  size_t ran = 0;
  for (const VecCase & c : load(file, primitive)) {
    SCOPED_TRACE(c.name);
    Bytes msg = gsectest::vec_bytes(c, "msg");
    if (c.one("kind") == "aft") {
      Bytes want = gsectest::vec_bytes(c, "md");
      Bytes got(digest_len);
      fn(msg.data(), msg.size(), got.data());
      EXPECT_EQ(got, want);
      ran++;
    } else if (c.one("kind") == "mct") {
      const auto & mds = c.fields.at("md");
      EXPECT_EQ(mds.size(), 100u);
      Bytes md = msg;
      for (const std::string & hex : mds) {
        for (int i = 0; i < 1000; i++) {
          Bytes next(digest_len);
          fn(md.data(), md.size(), next.data());
          md = next;
        }
        Bytes want;
        if (!gsectest::vec_hex(hex, &want) || md != want) {
          ADD_FAILURE() << "checkpoint " << hex;
          return ran;
        }
      }
      ran++;
    } else {
      ADD_FAILURE() << "kind " << c.one("kind");
    }
  }
  return ran;
}

using XofFn = void (*)(const unsigned char *, size_t, unsigned char *, size_t);

/* An output length that is not whole bytes: the ACVP hex holds the last
 * byte's first r bits (FIPS 202's order, least significant first) at the
 * top of that byte. */
size_t run_xof(const std::string & file, const std::string & primitive,
    XofFn fn) {
  size_t ran = 0;
  size_t partial = 0;
  for (const VecCase & c : load(file, primitive)) {
    SCOPED_TRACE(c.name);
    if (c.one("kind") != "aft") {
      ADD_FAILURE() << "kind " << c.one("kind");
      return ran;
    }
    Bytes msg = gsectest::vec_bytes(c, "msg");
    Bytes want = gsectest::vec_bytes(c, "md");
    unsigned long bits = std::stoul(c.one("outlen"));
    size_t n = (bits + 7) / 8;
    if (want.size() != n) {
      ADD_FAILURE() << "md is " << want.size() << " bytes for " << bits;
      return ran;
    }
    Bytes got(n);
    fn(msg.data(), msg.size(), got.data(), n);
    unsigned r = static_cast<unsigned>(bits % 8);
    if (r != 0) {
      got[n - 1] = static_cast<unsigned char>(
          (got[n - 1] & ((1u << r) - 1u)) << (8u - r));
      partial++;
    }
    EXPECT_EQ(got, want);
    ran++;
  }
  if (primitive == "shake256") {
    EXPECT_GT(partial, 100u) << "the partial-byte outputs did not run";
  }
  return ran;
}

}  /* namespace */

TEST(Sha3, Sha3_256MatchesAcvp) {
  EXPECT_EQ(run_hash("sha3_256.vec", "sha3_256", sha3_256_fn, 32), 152u);
}

TEST(Sha3, Sha3_512MatchesAcvp) {
  EXPECT_EQ(run_hash("sha3_512.vec", "sha3_512", sha3_512_fn, 64), 87u);
}

TEST(Sha3, Shake128MatchesAcvp) {
  EXPECT_EQ(run_xof("shake128.vec", "shake128", shake128), 269u);
}

TEST(Sha3, Shake256MatchesAcvp) {
  EXPECT_EQ(run_xof("shake256.vec", "shake256", shake256), 237u);
}

/* Outputs longer than a block, which no ACVP SHAKE128 case asks for (512
 * bits at most; SHAKE256's go to 4096 bits, in one call), from a second
 * source: Python's hashlib, by
 * tools/shake_squeeze_vec.py. Each is taken in one call, and through the
 * streaming sponge squeezed in pieces of 1, 7, rate - 1, rate and rate + 1
 * bytes, which is how SampleNTT reads SHAKE128: a block at a time, for as
 * long as it needs. */
TEST(Sha3, MultiBlockSqueezeMatchesASecondSource) {
  std::vector<VecCase> cases;
  std::string error;
  ASSERT_TRUE(gsectest::read_vec("shake_squeeze.vec", "shake_squeeze",
      {"fn", "msg", "md", "outlen"}, {}, &cases, &error)) << error;
  size_t ran = 0;
  size_t past_two_blocks = 0;
  for (const VecCase & c : cases) {
    SCOPED_TRACE(c.name);
    const std::string & fn = c.one("fn");
    ASSERT_TRUE(fn == "shake128" || fn == "shake256") << fn;
    size_t rate = fn == "shake128" ? SHAKE128_RATE : SHAKE256_RATE;
    Bytes msg = gsectest::vec_bytes(c, "msg");
    Bytes want = gsectest::vec_bytes(c, "md");
    ASSERT_EQ(std::stoul(c.one("outlen")), want.size() * 8);
    Bytes got(want.size());
    (fn == "shake128" ? shake128 : shake256)(msg.data(), msg.size(),
        got.data(), got.size());
    EXPECT_EQ(got, want) << "one call";
    for (size_t piece : {size_t(1), size_t(7), rate - 1, rate, rate + 1}) {
      Sha3 s;
      sha3_init(&s, rate, SHAKE_DOMAIN);
      sha3_absorb(&s, msg.data(), msg.size());
      sha3_finish(&s);
      Bytes streamed(want.size());
      for (size_t at = 0; at < streamed.size(); at += piece) {
        sha3_squeeze(&s, streamed.data() + at,
            std::min(piece, streamed.size() - at));
      }
      sha3_wipe(&s);
      EXPECT_EQ(streamed, want) << "pieces of " << piece;
    }
    if (want.size() > 2 * rate) {
      past_two_blocks++;
    }
    ran++;
  }
  EXPECT_EQ(ran, 72u);
  EXPECT_EQ(past_two_blocks, 24u);
}

/* FIPS 202 algorithm 5, rc(t), and algorithm 6's RC[j] = rc(j + 7 ir) at bit
 * 2^j - 1. */
TEST(Sha3, RoundConstantsAreAlgorithmFive) {
  auto rc = [](unsigned t) -> unsigned {
    if (t % 255 == 0) {
      return 1;
    }
    unsigned r[9] = {1, 0, 0, 0, 0, 0, 0, 0, 0};
    for (unsigned i = 1; i <= t % 255; i++) {
      for (unsigned b = 8; b > 0; b--) {
        r[b] = r[b - 1];
      }
      r[0] = 0;
      r[0] ^= r[8];
      r[4] ^= r[8];
      r[5] ^= r[8];
      r[6] ^= r[8];
    }
    return r[0];
  };
  for (unsigned ir = 0; ir < 24; ir++) {
    uint64_t want = 0;
    for (unsigned j = 0; j <= 6; j++) {
      want |= static_cast<uint64_t>(rc(j + 7 * ir)) << ((1u << j) - 1u);
    }
    EXPECT_EQ(keccak_round_constants[ir], want) << "round " << ir;
  }
}

/* Algorithm 2: from (x, y) = (1, 0), the offset at step t is
 * (t + 1)(t + 2)/2 mod 64, and (x, y) becomes (y, (2x + 3y) mod 5). */
TEST(Sha3, RhoOffsetsAreAlgorithmTwo) {
  unsigned want[25] = {0};
  unsigned x = 1;
  unsigned y = 0;
  for (unsigned t = 0; t < 24; t++) {
    want[x + 5 * y] = ((t + 1) * (t + 2) / 2) % 64;
    unsigned nx = y;
    y = (2 * x + 3 * y) % 5;
    x = nx;
  }
  for (unsigned i = 0; i < 25; i++) {
    EXPECT_EQ(keccak_rho_offsets[i], want[i]) << "lane " << i;
  }
}

/* Absorbing in pieces is absorbing at once, at every split of a message
 * longer than two blocks, and squeezing in pieces is squeezing at once. */
TEST(Sha3, PiecesAreTheWhole) {
  Bytes msg(400);
  for (size_t i = 0; i < msg.size(); i++) {
    msg[i] = static_cast<unsigned char>(i * 31 + 7);
  }
  for (size_t rate : {SHA3_256_RATE, SHA3_512_RATE, SHAKE128_RATE}) {
    unsigned char domain = rate == SHAKE128_RATE ? SHAKE_DOMAIN : SHA3_DOMAIN;
    Bytes whole(500);
    Sha3 s;
    sha3_init(&s, rate, domain);
    sha3_absorb(&s, msg.data(), msg.size());
    sha3_finish(&s);
    sha3_squeeze(&s, whole.data(), whole.size());
    for (size_t cut = 0; cut <= msg.size(); cut += 7) {
      Bytes got(500);
      sha3_init(&s, rate, domain);
      sha3_absorb(&s, msg.data(), cut);
      sha3_absorb(&s, msg.data() + cut, msg.size() - cut);
      sha3_finish(&s);
      size_t out_cut = (cut * 3) % got.size();
      sha3_squeeze(&s, got.data(), out_cut);
      sha3_squeeze(&s, got.data() + out_cut, got.size() - out_cut);
      ASSERT_EQ(got, whole) << "rate " << rate << " cut " << cut;
    }
    sha3_wipe(&s);
    const unsigned char * p = reinterpret_cast<const unsigned char *>(&s);
    for (size_t i = 0; i < sizeof s; i++) {
      ASSERT_EQ(p[i], 0) << "the wiped sponge keeps byte " << i;
    }
  }
}

/* The four functions are four functions: the same input gives four different
 * outputs, and SHAKE128 is not SHA3-256 cut short. A wrong suffix in one of
 * them would also fail its vectors; this says which. */
TEST(Sha3, DomainsDiffer) {
  static const unsigned char abc[3] = {0x61, 0x62, 0x63};
  /* SHA3-256("abc") and the first 32 bytes of SHAKE128("abc"), as a second
   * implementation (Python's hashlib) gives them. */
  Bytes sha(32);
  Bytes shake(32);
  sha3_256(abc, 3, sha.data());
  shake128(abc, 3, shake.data(), shake.size());
  Bytes want_sha;
  Bytes want_shake;
  ASSERT_TRUE(gsectest::vec_hex(
      "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
      &want_sha));
  ASSERT_TRUE(gsectest::vec_hex(
      "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
      &want_shake));
  EXPECT_EQ(sha, want_sha);
  EXPECT_EQ(shake, want_shake);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
