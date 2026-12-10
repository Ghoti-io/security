/**
 * @file
 *
 * Runs a test once for every AES implementation, on any host.
 *
 * Init picks the AES and GHASH implementation the processor offers, so a test
 * that only calls the public functions tests that one and no other. A test
 * written with TEST_P on GsecAesImpl runs once per implementation instead:
 * SetUp forces that one for every context the test initializes, and an
 * implementation this build or this host cannot run is reported as skipped,
 * with the reason, never as passed. The sweep spells AES_IMPL_COUNT, so an
 * implementation added later is in it without anyone remembering to add it.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GSEC_TEST_AES_IMPL_PARAM_H
#define GHOTI_IO_GSEC_TEST_AES_IMPL_PARAM_H

#include <gtest/gtest.h>

#include <string>

extern "C" {
#include "../src/aes/aes_impl.h"
}

namespace gsectest {

class GsecAesImpl : public ::testing::TestWithParam<unsigned> {
 protected:
  void SetUp() override {
    const char * why = nullptr;
    if (!aes_impl_usable(GetParam(), &why)) {
      GTEST_SKIP() << aes_impl_name(GetParam()) << " is not run here: "
          << (why != nullptr ? why : "no reason given");
    }
    ASSERT_EQ(aes_impl_force(GetParam()), 1);
    ASSERT_EQ(aes_impl_current(), GetParam());
  }

  void TearDown() override {
    aes_impl_force(AES_IMPL_AUTO);
  }
};

inline std::string aes_impl_test_name(
    const ::testing::TestParamInfo<unsigned> & info) {
  std::string name = aes_impl_name(info.param);
  for (char & c : name) {
    if (c == '-') {
      c = '_';
    }
  }
  return name;
}

/** Run fn with @p impl forced, then put back @p after. */
template <typename Fn>
void with_aes_impl(unsigned impl, unsigned after, Fn fn) {
  ASSERT_EQ(aes_impl_force(impl), 1) << aes_impl_name(impl);
  fn();
  aes_impl_force(after);
}

} /* namespace gsectest */

#define GSEC_EVERY_AES_IMPL(Suite) \
  INSTANTIATE_TEST_SUITE_P(EveryImpl, Suite, \
      ::testing::Range(0u, static_cast<unsigned>(AES_IMPL_COUNT)), \
      gsectest::aes_impl_test_name)

#endif /* GHOTI_IO_GSEC_TEST_AES_IMPL_PARAM_H */
