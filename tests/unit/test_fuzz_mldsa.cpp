/**
 * @file
 *
 * The two ML-DSA fuzz harnesses, run by `make test` on their committed seeds,
 * one per parameter set, and on mutations of them made here: every truncation
 * length, from empty to one byte short, and one bit flipped every 41 bytes. A
 * harness traps on a broken property, which ends this program, so a failure is
 * not quiet.
 *
 * The harnesses are compiled here as they are, with their entry point
 * renamed; a fuzzing build of them is `make fuzz-mldsa_verify` and
 * `make fuzz-mldsa_sk`.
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

#define LLVMFuzzerTestOneInput fuzz_mldsa_verify_one
#include "../fuzz/fuzz_mldsa_verify.cpp"
#undef LLVMFuzzerTestOneInput

#define LLVMFuzzerTestOneInput fuzz_mldsa_sk_one
#include "../fuzz/fuzz_mldsa_sk.cpp"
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

size_t replay(const std::string & name, Harness one) {
  size_t runs = 0;
  for (const auto & seed : seeds(name)) {
    EXPECT_EQ(one(seed.data(), seed.size()), 0);
    runs++;
    for (size_t len = 0; len < seed.size(); len++) {
      one(seed.data(), len);
      runs++;
    }
    for (size_t at = 0; at < seed.size(); at += 41) {
      std::vector<uint8_t> m = seed;
      m[at] ^= static_cast<uint8_t>(1u << (at % 8));
      one(m.data(), m.size());
      runs++;
    }
  }
  return runs;
}

}  /* namespace */

/* A seed is run whole, at every shorter length, and with a bit flipped every
 * 41 bytes. */
static size_t runs_of(const std::string & name) {
  size_t n = 0;
  for (const auto & seed : seeds(name)) {
    n += 1 + seed.size() + (seed.size() + 40) / 41;
  }
  return n;
}

TEST(FuzzMldsa, VerifySeedsReplay) {
  ASSERT_GE(seeds("mldsa_verify").size(), 3u);
  EXPECT_EQ(replay("mldsa_verify", fuzz_mldsa_verify_one),
      runs_of("mldsa_verify"));
}

TEST(FuzzMldsa, PrivateKeySeedsReplay) {
  ASSERT_GE(seeds("mldsa_sk").size(), 3u);
  EXPECT_EQ(replay("mldsa_sk", fuzz_mldsa_sk_one), runs_of("mldsa_sk"));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
