/**
 * @file
 *
 * The two SLH-DSA fuzz harnesses, run by `make test` on their committed seeds
 * and on mutations of them made here: every truncation length, from empty to
 * one byte short (every 97th for the signatures, which are long), and one bit
 * flipped every 41 bytes (every 997th). A
 * harness traps on a broken property, which ends this program, so a failure is
 * not quiet.
 *
 * The harnesses are compiled here as they are, with their entry point
 * renamed; a fuzzing build of them is `make fuzz-slhdsa_verify` and
 * `make fuzz-slhdsa_sk`.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#define LLVMFuzzerTestOneInput fuzz_slhdsa_verify_one
#include "../fuzz/fuzz_slhdsa_verify.cpp"
#undef LLVMFuzzerTestOneInput

#define LLVMFuzzerTestOneInput fuzz_slhdsa_sk_one
#include "../fuzz/fuzz_slhdsa_sk.cpp"
#undef LLVMFuzzerTestOneInput

namespace {

using Harness = int (*)(const uint8_t *, size_t);

std::vector<std::vector<uint8_t>> seeds(const std::string & name) {
  std::filesystem::path dir = std::filesystem::path(gsectest::data_dir()) /
      ".." / "fuzz" / "corpus" / name;
  std::vector<std::filesystem::path> files;
  for (const auto & entry : std::filesystem::directory_iterator(dir)) {
    if (entry.path().extension() == ".seed") {
      files.push_back(entry.path());
    }
  }
  std::sort(files.begin(), files.end());
  std::vector<std::vector<uint8_t>> out;
  for (const auto & f : files) {
    std::ifstream in(f, std::ios::binary);
    out.emplace_back(std::istreambuf_iterator<char>(in),
        std::istreambuf_iterator<char>());
  }
  return out;
}

size_t replay(const std::string & name, Harness one, size_t cut,
    size_t flip) {
  size_t runs = 0;
  for (const auto & seed : seeds(name)) {
    EXPECT_EQ(one(seed.data(), seed.size()), 0);
    runs++;
    for (size_t len = 0; len < seed.size(); len += cut) {
      one(seed.data(), len);
      runs++;
    }
    for (size_t at = 0; at < seed.size(); at += flip) {
      std::vector<uint8_t> m = seed;
      m[at] ^= static_cast<uint8_t>(1u << (at % 8));
      one(m.data(), m.size());
      runs++;
    }
  }
  return runs;
}

}  /* namespace */

/* How many runs a replay should make. */
static size_t runs_of(const std::string & name, size_t cut, size_t flip) {
  size_t n = 0;
  for (const auto & seed : seeds(name)) {
    n += 1 + (seed.size() + cut - 1) / cut + (seed.size() + flip - 1) / flip;
  }
  return n;
}

TEST(FuzzSlhdsa, VerifySeedsReplay) {
  ASSERT_GE(seeds("slhdsa_verify").size(), 3u);
  /* Each seed is a signature that verifies, which is what reaches the harness's
   * arm that adds a byte to the message. */
  for (const auto & seed : seeds("slhdsa_verify")) {
    EXPECT_EQ(fuzz_slhdsa_verify_one(seed.data(), seed.size()), 0);
    EXPECT_EQ(fuzz_slhdsa_verify_result, GSEC_OK);
  }
  EXPECT_EQ(replay("slhdsa_verify", fuzz_slhdsa_verify_one, 97, 997),
      runs_of("slhdsa_verify", 97, 997));
}

TEST(FuzzSlhdsa, PrivateKeySeedsReplay) {
  ASSERT_GE(seeds("slhdsa_sk").size(), 3u);
  EXPECT_EQ(replay("slhdsa_sk", fuzz_slhdsa_sk_one, 1, 17),
      runs_of("slhdsa_sk", 1, 17));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
