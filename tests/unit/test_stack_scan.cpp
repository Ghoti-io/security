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
 * The stack scan sees what a call leaves at every depth, the shallowest
 * included. A scan with a region it cannot see reports that region clean.
 */

#include <gtest/gtest.h>

#if !defined(_WIN32) && !defined(GSEC_TEST_ASAN)

#include "stack_scan.h"

#include <cstdint>
#include <vector>

TEST(StackScan, SeesWhatACallLeavesAtEveryDepth) {
  const std::vector<uint8_t> needle = {0x3c, 0x91, 0x07, 0xe2, 0x5d, 0xb8,
      0x44, 0x0a, 0xf6, 0x29, 0x8e, 0x13, 0x70, 0xcd, 0x6b, 0x52};
  gsectest::ScanStack stack(256 * 1024);

  /* The shallowest frame a call can have: the needle's writer itself. */
  stack.run(gsectest::leave_on_stack,
      const_cast<std::vector<uint8_t> *>(&needle));
  EXPECT_TRUE(stack.holds(needle)) << "lost in the first frame";
  for (size_t depth = 0; depth <= 8192; depth += 16) {
    gsectest::LeaveAt at{depth, &needle};
    stack.run(gsectest::leave_on_stack_at, &at);
    if (testing::Test::HasFatalFailure()) {
      return;
    }
    EXPECT_TRUE(stack.holds(needle)) << "lost " << depth << " bytes further down";
  }
}

#else

TEST(StackScan, SeesWhatACallLeavesAtEveryDepth) {
  GTEST_SKIP() << "needs a pthread stack the test owns, and ASan moves locals "
      "off it";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
