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
 * The one way a secret bit becomes a mask here.
 *
 * `x ^ (mask & (x ^ y))` selects without a branch as it is written. A compiler
 * that can see the mask is all ones or all zeros may write it back as a choice:
 * clang 19 turned two of these into a load from one of two addresses, picked
 * by the secret, and GCC 16 compiled the same lines as they stand. The empty
 * asm is a value the compiler knows nothing about, so it has no choice to see.
 * `make check-ct` and `make check-ct-clang` are the tests.
 */

#ifndef GHOTI_IO_GSEC_CORE_MASK_H
#define GHOTI_IO_GSEC_CORE_MASK_H

#include <ghoti.io/security/macros.h>

#include <stdint.h>

static inline uint32_t gsec_hide32(uint32_t x) {
#if defined(__GNUC__)
  __asm__("" : "+r"(x));
  return x;
#else
  volatile uint32_t v = x;

  return v;
#endif
}

static inline uint64_t gsec_hide64(uint64_t x) {
#if defined(__GNUC__)
  __asm__("" : "+r"(x));
  return x;
#else
  volatile uint64_t v = x;

  return v;
#endif
}

/** All ones when bit is 1, and zero when it is 0. */
static inline uint32_t gsec_mask32(uint32_t bit) {
  return gsec_hide32(0u - bit);
}

/** All ones when bit is 1, and zero when it is 0. */
static inline uint64_t gsec_mask64(uint64_t bit) {
  return gsec_hide64(UINT64_C(0) - bit);
}

#endif /* GHOTI_IO_GSEC_CORE_MASK_H */
