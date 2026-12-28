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

/* The families of stack clear, each with its own size. check-burn-depth-cross
 * builds with GSEC_PLANT_SHALLOW set to one of them, which cuts that family's
 * clear alone to 64 bytes, to see the test that holds it fail. */
#define GSEC_CLEAR_HASH 1
#define GSEC_CLEAR_MAC 2
#define GSEC_CLEAR_AES 3
#define GSEC_CLEAR_CHACHA 4
#define GSEC_CLEAR_CIPHER 5
#define GSEC_CLEAR_KDF 6
#define GSEC_CLEAR_BCRYPT 7
#define GSEC_CLEAR_BUFFERED 8
#define GSEC_CLEAR_RSA_ENCRYPT 9
#define GSEC_CLEAR_CURVES 10
#define GSEC_CLEAR_CURVE25519 11
#define GSEC_CLEAR_RSA 12
#define GSEC_CLEAR_MLKEM 13
#define GSEC_CLEAR_MLDSA 14
#define GSEC_CLEAR_SLHDSA 15
#ifndef GSEC_PLANT_SHALLOW
#define GSEC_PLANT_SHALLOW 0
#endif
#define GSEC_CLEAR_SIZE(family, bytes) \
  ((family) == GSEC_PLANT_SHALLOW ? 64u : (bytes))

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
 * on entry, before anything here runs. Between the two the compiler may still
 * use ECX itself (GCC at -O0 has put the size in it). Nothing in the language
 * stops it putting something else there; the residue scans, for the builds
 * they are run on, are what would show it. */
#define GSEC_BURN_STACK(bytes) \
  do { \
    volatile size_t size = (bytes); \
    unsigned char * below; \
    __asm__ __volatile__("xorl %%ecx, %%ecx" ::: "ecx", "cc"); \
    below = (unsigned char *)__builtin_alloca(size); \
    gsec_wipe(below, (bytes)); \
  } while (0)

#elif defined(__GNUC__) && defined(__sparc__) && defined(__arch64__)

/* The bytes, and then the register windows: those below this function's, and
 * this function's own locals and ins, which it took over from whatever last
 * had its window and may never write. */
#define GSEC_BURN_STACK(bytes) \
  do { \
    { \
      unsigned char below[(bytes)]; \
      gsec_wipe(below, sizeof below); \
    } \
    __asm__ __volatile__( \
        "clr %%l0\n\tclr %%l1\n\tclr %%l2\n\tclr %%l3\n\t" \
        "clr %%l4\n\tclr %%l5\n\tclr %%l6\n\tclr %%l7\n\t" \
        "clr %%i1\n\tclr %%i2\n\tclr %%i3\n\tclr %%i4\n\tclr %%i5" \
        ::: "l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "i1", "i2", "i3", \
        "i4", "i5"); \
    registers_clear_windows(); \
    /* Not a tail call: it would leave this function's window first and put \
     * the windows' frames, each with a frame pointer, in the bytes just \
     * wiped. */ \
    __asm__ __volatile__("" ::: "memory"); \
  } while (0)

#else

#define GSEC_BURN_STACK(bytes) \
  do { \
    unsigned char below[(bytes)]; \
    gsec_wipe(below, sizeof below); \
  } while (0)

#endif

#endif /* GHOTI_IO_GSEC_BURN_PROBE_H */
