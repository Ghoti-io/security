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
 * Whether two buffers overlap. The addresses are compared as integers,
 * because `<` between pointers to different objects is undefined. The lengths
 * and the addresses are public.
 */

#ifndef GHOTI_IO_GSEC_CORE_OVERLAP_H
#define GHOTI_IO_GSEC_CORE_OVERLAP_H

#include <ghoti.io/security/macros.h>

#include <stddef.h>
#include <stdint.h>

/** 1 when [a, a+an) and [b, b+bn) share a byte. */
static inline int gsec_ranges_overlap(const void * a, size_t an,
    const void * b, size_t bn) {
  uintptr_t x = (uintptr_t)a;
  uintptr_t y = (uintptr_t)b;

  if (an == 0 || bn == 0) {
    return 0;
  }
  if (x <= y) {
    return y - x < an;
  }
  return x - y < bn;
}

/** 1 when two buffers of n bytes overlap without being the same buffer. */
static inline int gsec_partial_overlap(const void * a, const void * b,
    size_t n) {
  return (uintptr_t)a != (uintptr_t)b && gsec_ranges_overlap(a, n, b, n);
}

#endif /* GHOTI_IO_GSEC_CORE_OVERLAP_H */
