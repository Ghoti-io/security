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
 * with each compiler at each optimization level. A build with
 * GSEC_NO_STACK_CLEAR wipes and records nothing.
 *
 * A clear reaches only below the function that makes it. So a public function
 * that handles a secret holds nothing secret itself: it calls a body marked
 * GSEC_OUT_OF_LINE, which does the work in a frame of its own, and then
 * clears. A compiler spills secrets into the frame it is building, where
 * nothing can wipe them by name: GCC at -Og left an ECDH shared secret in the
 * public function's frame on arm64.
 */

#ifndef GHOTI_IO_GSEC_BURN_PROBE_H
#define GHOTI_IO_GSEC_BURN_PROBE_H

#include <ghoti.io/security/macros.h>
#include <ghoti.io/security/secret.h>

#include "registers.h"

#if defined(GSEC_NO_STACK_CLEAR)

/* Nothing is cleared. Only check-stack-clear builds this, to see the scan of
 * what the symmetric calls leave fail. */
#define GSEC_BURN_STACK(bytes) ((void)0)

#elif defined(GSEC_BURN_PROBE)

#include <stdint.h>

/** Defined by the test. @p reach is the lowest address a clear would write. */
void gsec_burn_record(uintptr_t reach);

#define GSEC_BURN_STACK(bytes) \
  gsec_burn_record((uintptr_t)__builtin_frame_address(0) - (bytes))

#elif defined(_WIN32) && (defined(__i386__) || defined(__x86_64__))

/* Windows grows a stack a page at a time, so a function calls a routine to
 * touch the pages before it takes a frame longer than one, and that routine
 * saves ECX and EAX on the stack while it does: above the bytes that are then
 * wiped, or inside them after the wipe's own frame has gone. EAX holds the
 * size. ECX holds whatever the body that just returned left in it, which was
 * seen to be a byte of AES-CTR output on 32-bit MinGW. So it is zeroed first,
 * and the bytes are taken with alloca, which makes the call after that: an
 * array, or an alloca of a size the compiler knows (Clang), would have it made
 * on entry, before anything here runs. */
#define GSEC_BURN_STACK(bytes) \
  do { \
    volatile size_t size = (bytes); \
    unsigned char * below; \
    __asm__ __volatile__("xorl %%ecx, %%ecx" ::: "ecx", "cc"); \
    below = (unsigned char *)__builtin_alloca(size); \
    gsec_wipe(below, (bytes)); \
  } while (0)

#else

#define GSEC_BURN_STACK(bytes) \
  do { \
    unsigned char below[(bytes)]; \
    gsec_wipe(below, sizeof below); \
  } while (0)

#endif

#endif /* GHOTI_IO_GSEC_BURN_PROBE_H */
