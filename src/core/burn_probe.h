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
 * The body of every function that clears the stack below itself.
 *
 * A build with GSEC_BURN_PROBE wipes nothing and records instead how far down
 * the clear would have reached. tests/unit/test_burn_depth.cpp is linked with
 * it and compares that with how deep the call went; check-burn-depth builds it
 * with each compiler at each optimization level.
 */

#ifndef GHOTI_IO_GSEC_BURN_PROBE_H
#define GHOTI_IO_GSEC_BURN_PROBE_H

#include <ghoti.io/security/macros.h>
#include <ghoti.io/security/secret.h>

#ifdef GSEC_BURN_PROBE

#include <stdint.h>

/** Defined by the test. @p reach is the lowest address a clear would write. */
void gsec_burn_record(uintptr_t reach);

#define GSEC_BURN_STACK(bytes) \
  gsec_burn_record((uintptr_t)__builtin_frame_address(0) - (bytes))

#else

#define GSEC_BURN_STACK(bytes) \
  do { \
    unsigned char below[(bytes)]; \
    gsec_wipe(below, sizeof below); \
  } while (0)

#endif

#endif /* GHOTI_IO_GSEC_BURN_PROBE_H */
