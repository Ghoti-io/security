/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Security.
 *
 * Ghoti.io Security is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Security is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * No symmetric call leaves anything on the stack that depends on its secret.
 *
 * Looking for a key finds a key. It does not find a padded key, a chaining
 * value, a message schedule, a round key, or a cipher's state made of the key,
 * and a list of them would be the list of the ones somebody thought of. So
 * each call runs on a painted stack three times, with one secret, with
 * another, and with the first again. A byte that is the same in the two runs
 * with the same secret and differs in the run with the other one holds
 * something made from the secret. There may be none. It is asked twice over,
 * so that a byte that changed by chance, a processor's number for one, is not
 * taken for it.
 *
 * The scan is first shown a call that does leave such a byte, and the library
 * built to clear nothing (check-stack-clear) has to fail it.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#if defined(__linux__) && !defined(GSEC_TEST_ASAN)

#include "stack_scan.h"
#include "symmetric_calls.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

using gsectest::Expect;
using gsectest::SymmetricCall;
using gsectest::SymmetricState;

constexpr size_t kStack = 256 * 1024;

struct Run {
  const SymmetricCall * call;
  GSEC_Result got;
};

void trampoline(void * arg) {
  Run * run = static_cast<Run *>(arg);
  run->got = run->call->call();
}

/** The stack below the calling frame after one run with secret `which`,
 *  highest address first. */
std::vector<unsigned char> left_by(gsectest::ScanStack & stack,
    const SymmetricCall & call, int which) {
  Run run{&call, GSEC_ERR_INTERNAL};
  call.setup(which);
  stack.run(trampoline, &run);
  if (call.expect == Expect::ok) {
    EXPECT_EQ(run.got, GSEC_OK) << call.name;
  }
  else {
    EXPECT_NE(run.got, GSEC_OK) << call.name;
  }
  const unsigned char * data = stack.data();
  std::vector<unsigned char> below(stack.top());
  for (size_t i = 0; i < below.size(); i++) {
    below[i] = data[stack.top() - 1 - i];
  }
  return below;
}

struct Dirt {
  size_t bytes = 0;
  size_t deepest = 0;
};

Dirt dirt(gsectest::ScanStack & stack, const SymmetricCall & call) {
  std::vector<bool> both;
  for (int round = 0; round < 2; round++) {
    const auto first = left_by(stack, call, 0);
    const auto other = left_by(stack, call, 1);
    const auto again = left_by(stack, call, 0);
    if (round == 0) {
      both.assign(first.size(), true);
    }
    for (size_t i = 0; i < both.size(); i++) {
      both[i] = both[i] && i < first.size() && i < other.size() &&
          i < again.size() && first[i] == again[i] && first[i] != other[i];
    }
  }
  Dirt d;
  for (size_t i = 0; i < both.size(); i++) {
    if (both[i]) {
      d.bytes++;
      d.deepest = i + 1;
    }
  }
  return d;
}

TEST(SymmetricStack, NothingOfASecretIsLeftOnTheStack) {
  static SymmetricState state;
  gsectest::ScanStack stack(kStack);

  /* The control: a call that leaves its secret. */
  std::vector<uint8_t> held;
  const SymmetricCall leaves = {"control",
      [&](int which) {
        held.assign(state.secret[which], state.secret[which] + 64);
      },
      [&]() {
        gsectest::leave_on_stack(&held);
        return GSEC_OK;
      }};
  ASSERT_GE(dirt(stack, leaves).bytes, 48u) << "the scan cannot see";

  std::vector<SymmetricCall> calls = gsectest::symmetric_calls(state);
  ASSERT_GT(calls.size(), 150u);
  size_t dirty = 0;
  for (const SymmetricCall & call : calls) {
    SCOPED_TRACE(call.name);
    /* Once before it is measured: the first call of a process chooses an AES
     * implementation and may bind symbols. */
    (void)left_by(stack, call, 0);
    const Dirt d = dirt(stack, call);
    if (testing::Test::HasFatalFailure()) {
      return;
    }
    if (d.bytes != 0) {
      dirty++;
      std::printf("left %-40s %6zu bytes, down to %6zu\n", call.name.c_str(),
          d.bytes, d.deepest);
      ADD_FAILURE() << call.name << " left " << d.bytes
          << " bytes that depend on its secret on the stack";
    }
  }
  aes_impl_force(AES_IMPL_AUTO);
  std::printf("%zu of %zu calls left something\n", dirty, calls.size());
}

}  // namespace

#else

TEST(SymmetricStack, NothingOfASecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a pthread stack the test owns, and ASan moves locals "
      "off it";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
