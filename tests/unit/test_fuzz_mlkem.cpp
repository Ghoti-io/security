/**
 * @file
 *
 * The six ML-KEM fuzz harnesses, run by `make test` on their committed
 * seeds and on mutations of them made here: every truncation length, from
 * empty to one byte short, and one bit flipped every 41 bytes. A harness
 * traps on a broken property, which ends this program, so a failure is not
 * quiet.
 *
 * The harnesses are compiled here as they are, with their entry point
 * renamed; a fuzzing build of one is `make fuzz-mlkem512_decaps`,
 * `fuzz-mlkem512_ek`, and so on for 768 and 1024.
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

#define LLVMFuzzerTestOneInput fuzz_mlkem512_decaps_one
#include "../fuzz/fuzz_mlkem512_decaps.cpp"
#undef LLVMFuzzerTestOneInput

#define LLVMFuzzerTestOneInput fuzz_mlkem512_ek_one
#include "../fuzz/fuzz_mlkem512_ek.cpp"
#undef LLVMFuzzerTestOneInput

#define LLVMFuzzerTestOneInput fuzz_mlkem768_decaps_one
#include "../fuzz/fuzz_mlkem768_decaps.cpp"
#undef LLVMFuzzerTestOneInput

#define LLVMFuzzerTestOneInput fuzz_mlkem768_ek_one
#include "../fuzz/fuzz_mlkem768_ek.cpp"
#undef LLVMFuzzerTestOneInput

#define LLVMFuzzerTestOneInput fuzz_mlkem1024_decaps_one
#include "../fuzz/fuzz_mlkem1024_decaps.cpp"
#undef LLVMFuzzerTestOneInput

#define LLVMFuzzerTestOneInput fuzz_mlkem1024_ek_one
#include "../fuzz/fuzz_mlkem1024_ek.cpp"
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

TEST(FuzzMlkem512, DecapsSeedsReplay) {
  ASSERT_GE(seeds("mlkem512_decaps").size(), 2u);
  /* Two seeds of 96 + 768 bytes: each whole, at 864 truncations, and with
   * 22 flips. */
  EXPECT_EQ(replay("mlkem512_decaps", fuzz_mlkem512_decaps_one),
      2u * (1u + 864u + 22u));
}

TEST(FuzzMlkem512, EncapsulationKeySeedsReplay) {
  ASSERT_GE(seeds("mlkem512_ek").size(), 2u);
  /* Two seeds of 32 + 800 bytes: each whole, at 832 truncations, and with
   * 21 flips. */
  EXPECT_EQ(replay("mlkem512_ek", fuzz_mlkem512_ek_one),
      2u * (1u + 832u + 21u));
}

TEST(FuzzMlkem768, DecapsSeedsReplay) {
  ASSERT_GE(seeds("mlkem768_decaps").size(), 2u);
  /* Two seeds of 96 + 1088 bytes: each whole, at 1184 truncations, and
   * with 29 flips. */
  EXPECT_EQ(replay("mlkem768_decaps", fuzz_mlkem768_decaps_one),
      2u * (1u + 1184u + 29u));
}

TEST(FuzzMlkem768, EncapsulationKeySeedsReplay) {
  ASSERT_GE(seeds("mlkem768_ek").size(), 2u);
  /* Two seeds of 32 + 1184 bytes: each whole, at 1216 truncations, and
   * with 30 flips. */
  EXPECT_EQ(replay("mlkem768_ek", fuzz_mlkem768_ek_one),
      2u * (1u + 1216u + 30u));
}

TEST(FuzzMlkem1024, DecapsSeedsReplay) {
  ASSERT_GE(seeds("mlkem1024_decaps").size(), 2u);
  /* Two seeds of 96 + 1568 bytes: each whole, at 1664 truncations, and
   * with 41 flips. */
  EXPECT_EQ(replay("mlkem1024_decaps", fuzz_mlkem1024_decaps_one),
      2u * (1u + 1664u + 41u));
}

TEST(FuzzMlkem1024, EncapsulationKeySeedsReplay) {
  ASSERT_GE(seeds("mlkem1024_ek").size(), 2u);
  /* Two seeds of 32 + 1568 bytes: each whole, at 1600 truncations, and
   * with 40 flips. */
  EXPECT_EQ(replay("mlkem1024_ek", fuzz_mlkem1024_ek_one),
      2u * (1u + 1600u + 40u));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
