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
 * For the tests of what a call leaves on the stack it was made on: while one
 * of these is alive, private-key calls run there too, as they do where the
 * library has no private stacks, and are protected by their fixed clears
 * alone. tests/unit/test_private_stack.cpp is what holds the private stacks.
 */

#ifndef GHOTI_IO_GSEC_TEST_PRIVATE_STACK_OFF_H
#define GHOTI_IO_GSEC_TEST_PRIVATE_STACK_OFF_H

extern "C" {
#include "../src/core/private_stack.h"
}

namespace gsectest {

struct PrivateStackOff {
  PrivateStackOff() {
    private_stack_set_off(1);
  }
  ~PrivateStackOff() {
    private_stack_set_off(0);
  }
};

}  // namespace gsectest

#endif /* GHOTI_IO_GSEC_TEST_PRIVATE_STACK_OFF_H */
