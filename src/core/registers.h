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
 * Clearing the registers after a call that handled a secret.
 */

#ifndef GHOTI_IO_GSEC_CORE_REGISTERS_H
#define GHOTI_IO_GSEC_CORE_REGISTERS_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include "internal_names.h"

#if defined(__GNUC__) || defined(__clang__)
#define GSEC_OUT_OF_LINE __attribute__((noinline))
#else
#define GSEC_OUT_OF_LINE
#endif

/* The clear and the function that ends a public call with it take no stack
 * protector, whose epilogue would load the guard into registers just zeroed.
 * Neither has a buffer to overrun. */
#if defined(__has_attribute)
#if __has_attribute(no_stack_protector)
#define GSEC_NO_PROTECTOR __attribute__((no_stack_protector))
#endif
#endif
#if !defined(GSEC_NO_PROTECTOR)
#define GSEC_NO_PROTECTOR
#endif

/** Zero every register that a function may destroy: what a callee must
 *  preserve holds its caller's value again by the time it returns, and every
 *  other register may still hold what the call computed. In a file of its own,
 *  so that no caller can see into it: a compiler must then assume that every
 *  register a call may destroy is destroyed. documentation/design.md says what
 *  this does not reach. */
GSEC_NO_PROTECTOR void registers_clear(void);

#if defined(__sparc__) && defined(__arch64__)
/** Zero the register windows below the caller's: part of every stack clear on
 *  SPARC V9, where a function that has returned leaves its locals and ins in
 *  its window until they are written to its frame, which may be a shallow one
 *  that no later clear reaches. */
void registers_clear_windows(void);
#endif

/** registers_clear(), then @p result. A public function that only forwards to
 *  its body ends `return registers_clear_then(body(...));`. With optimization
 *  the compiler makes that a jump, after its own epilogue, which at -Os pops
 *  stale stack words into scratch registers. The body is GSEC_OUT_OF_LINE, so
 *  that its frame is gone before the clear and does not stop the jump. On
 *  32-bit Arm and SPARC V9 it is written in assembly, and does part or all of
 *  the clearing itself. */
GSEC_NO_PROTECTOR GSEC_Result registers_clear_then(GSEC_Result result);

#endif /* GHOTI_IO_GSEC_CORE_REGISTERS_H */
