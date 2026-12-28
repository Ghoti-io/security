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
 * registers_clear for AArch64.
 */

#include "registers.h"

#if !defined(GSEC_NO_REGISTER_CLEAR) &&                                        \
    (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__)

/* x18 is a register like any other on Linux, and belongs to the platform on
 * Apple, Windows and Android, and under a shadow call stack. Clang can be asked
 * about the last and GCC cannot, and -ffixed-x18 defines nothing: the Makefile
 * gives such a build -DGSEC_KEEP_X18, and a build made another way needs it. */
#if defined(__linux__) && !defined(__ANDROID__) && !defined(GSEC_KEEP_X18)
#if defined(__has_feature)
#if !__has_feature(shadow_call_stack)
#define GSEC_CLEAR_X18 1
#endif
#else
#define GSEC_CLEAR_X18 1
#endif
#endif

#define XZR(n) "mov x" #n ", xzr\n\t"
#define MOVI(n) "movi v" #n ".2d, #0\n\t"
/* v8 to v15 have their low 64 bits preserved. The upper 64 are the caller's
 * to destroy, and so ours to clear. A write of a v register clears whatever
 * an SVE register holds above 128 bits. */
#define HIGH(n) "mov v" #n ".d[1], xzr\n\t"

GSEC_OUT_OF_LINE void registers_clear(void) {
#if defined(__ARM_NEON)
  __asm__ __volatile__(MOVI(0) MOVI(1) MOVI(2) MOVI(3) MOVI(4) MOVI(5) MOVI(6)
          MOVI(7) HIGH(8) HIGH(9) HIGH(10) HIGH(11) HIGH(12) HIGH(13) HIGH(14)
              HIGH(15) MOVI(16) MOVI(17) MOVI(18) MOVI(19) MOVI(20) MOVI(21)
                  MOVI(22) MOVI(23) MOVI(24) MOVI(25) MOVI(26) MOVI(27) MOVI(28)
                      MOVI(29) MOVI(30) MOVI(31)::
          /* Not v8 to v15: only the halves a callee may destroy are written. */
                          : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
      "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25",
      "v26", "v27", "v28", "v29", "v30", "v31");
#endif
  /* Every register the statement writes is named, x18 among them: GCC reads
   * the list to decide what a caller may keep in a register across this call
   * (-fipa-ra, on at -O2). Where x18 is reserved it is neither written nor
   * named, and Clang refuses a build that reserves it without saying so with
   * GSEC_KEEP_X18. check-registers-asm holds the list to what is written. */
  __asm__ __volatile__(XZR(0) XZR(1) XZR(2) XZR(3) XZR(4) XZR(5) XZR(6) XZR(7)
          XZR(8) XZR(9) XZR(10) XZR(11) XZR(12) XZR(13) XZR(14) XZR(15) XZR(16)
              XZR(17)
#if defined(GSEC_CLEAR_X18)
                  XZR(18)
#endif
                      ::
                          : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
      "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"
#if defined(GSEC_CLEAR_X18)
      ,
      "x18"
#endif
  );
}

#else

typedef int gsec_registers_a64_not_this_target;

#endif
