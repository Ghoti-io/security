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
 * registers_clear_then, and registers_clear for the targets that are neither
 * x86 (registers_x86.c) nor AArch64 (registers_a64.c).
 *
 * GCC refuses zero_call_used_regs on PowerPC, and on SPARC emits what does not
 * assemble, so those are written out too.
 *
 * GSEC_NO_REGISTER_CLEAR builds registers_clear empty, for the gate that has
 * to see its own test fail without it.
 */

#include "registers.h"

GSEC_Result registers_clear_then(GSEC_Result result) {
  registers_clear();
  return result;
}

#if defined(GSEC_NO_REGISTER_CLEAR)

void registers_clear(void) {
}

#elif (defined(__GNUC__) || defined(__clang__)) &&                             \
    (defined(__x86_64__) || defined(__i386__))

/* registers_x86.c */

#elif (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__)

/* registers_a64.c */

#elif defined(__GNUC__) && defined(__powerpc__)

#if defined(__linux__)
#include <sys/auxv.h>
/* The bits of AT_HWCAP that say the registers exist. */
#define HWCAP_ALTIVEC 0x10000000ul
#define HWCAP_VSX 0x00000080ul
#endif

#define EACH_VOLATILE_VMX(M)                                                   \
  M(0)                                                                         \
  M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14)   \
      M(15) M(16) M(17) M(18) M(19)

/* GCC has no zero_call_used_regs here, so this is all written out: r0 and r3
 * to r12, the count register, f0 to f13, and v0 to v19 with the rest of the
 * VSX registers that lie over f0 to f13. */
void registers_clear(void) {
#if defined(__linux__)
  unsigned long has = getauxval(AT_HWCAP);

  if (has & HWCAP_ALTIVEC) {
#define VXOR(n) "vxor " #n "," #n "," #n "\n\t"
    __asm__ __volatile__(
        ".machine push\n\t.machine altivec\n\t" EACH_VOLATILE_VMX(
            VXOR) ".machine pop");
  }
#endif
#if !defined(_SOFT_FLOAT) && !defined(__NO_FPRS__)
  {
    static const double zero = 0.0;

    __asm__ __volatile__(
        "lfd 0,%0\n\t"
        "fmr 1,0\n\tfmr 2,0\n\tfmr 3,0\n\tfmr 4,0\n\tfmr 5,0\n\t"
        "fmr 6,0\n\tfmr 7,0\n\tfmr 8,0\n\tfmr 9,0\n\tfmr 10,0\n\t"
        "fmr 11,0\n\tfmr 12,0\n\tfmr 13,0" ::"m"(zero)
        : "fr0", "fr1", "fr2", "fr3", "fr4", "fr5", "fr6", "fr7", "fr8", "fr9",
        "fr10", "fr11", "fr12", "fr13");
  }
#if defined(__linux__)
  if (has & HWCAP_VSX) {
#define XXLXOR(n) "xxlxor " #n "," #n "," #n "\n\t"
    __asm__ __volatile__(".machine push\n\t.machine power7\n\t" XXLXOR(0)
            XXLXOR(1) XXLXOR(2) XXLXOR(3) XXLXOR(4) XXLXOR(5) XXLXOR(6)
                XXLXOR(7) XXLXOR(8) XXLXOR(9) XXLXOR(10) XXLXOR(11) XXLXOR(12)
                    XXLXOR(13) ".machine pop");
  }
#endif
#endif
  __asm__ __volatile__("li 0,0\n\tmtctr 0\n\t"
                       "li 3,0\n\tli 4,0\n\tli 5,0\n\tli 6,0\n\tli 7,0\n\t"
                       "li 8,0\n\tli 9,0\n\tli 10,0\n\tli 11,0\n\tli 12,0" ::
                           : "r0", "r3", "r4", "r5", "r6", "r7", "r8", "r9",
      "r10", "r11", "r12", "ctr");
}

#elif defined(__GNUC__) && defined(__s390x__)

#if defined(__linux__)
#include <sys/auxv.h>
#define HWCAP_VX 0x800ul
#endif

/* The attribute reaches r0 to r5 and f0 to f7. The vector registers, which the
 * library is not compiled to use and the C library may, are written out: v0 to
 * v7, which lie over f0 to f7, v16 to v31, and the half of v8 to v15 that is
 * not preserved. */
#if !defined(__clang__)
__attribute__((zero_call_used_regs("all")))
#endif
void registers_clear(void) {
#if defined(__linux__)
  if (getauxval(AT_HWCAP) & HWCAP_VX) {
#define VZERO(n) "vzero %%v" #n "\n\t"
#define VHALF(n) "vleig %%v" #n ",0,1\n\t"
    __asm__ __volatile__(".machine push\n\t.machine z13\n\t" VZERO(0) VZERO(1)
            VZERO(2) VZERO(3) VZERO(4) VZERO(5) VZERO(6) VZERO(7) VHALF(8)
                VHALF(9) VHALF(10) VHALF(11) VHALF(12) VHALF(13) VHALF(14)
                    VHALF(15) VZERO(16) VZERO(17) VZERO(18) VZERO(19) VZERO(20)
                        VZERO(21) VZERO(22) VZERO(23) VZERO(24) VZERO(25)
                            VZERO(26) VZERO(27) VZERO(28) VZERO(29) VZERO(30)
                                VZERO(31) ".machine pop" ::);
  }
#endif
}

#elif defined(__GNUC__) && defined(__sparc__) && defined(__arch64__)

/* Written whole, as a leaf: a function with a register window of its own would
 * clear its own o registers and not the caller's. The zero the floating-point
 * registers are loaded from is in this function's frame, past the window save
 * area and under the stack bias. g2, g3, g6 and g7 belong to the application
 * and the system; every floating-point register may be destroyed. */
/* clang-format off */
#define SYMBOL_STRING_(name) #name
#define SYMBOL_STRING(name) SYMBOL_STRING_(name)
#define FMOVD(n) "fmovd %f0, %f" #n "\n\t"
__asm__(".text\n\t.align 4\n\t"
    ".globl " SYMBOL_STRING(registers_clear) "\n\t"
    ".hidden " SYMBOL_STRING(registers_clear) "\n\t"
    ".type " SYMBOL_STRING(registers_clear) ", #function\n"
    SYMBOL_STRING(registers_clear) ":\n\t"
    "add %sp, -192, %sp\n\t"
    "stx %g0, [%sp + 2175]\n\t"
    "ldd [%sp + 2175], %f0\n\t"
    FMOVD(2) FMOVD(4) FMOVD(6) FMOVD(8) FMOVD(10) FMOVD(12) FMOVD(14)
    FMOVD(16) FMOVD(18) FMOVD(20) FMOVD(22) FMOVD(24) FMOVD(26) FMOVD(28)
    FMOVD(30) FMOVD(32) FMOVD(34) FMOVD(36) FMOVD(38) FMOVD(40) FMOVD(42)
    FMOVD(44) FMOVD(46) FMOVD(48) FMOVD(50) FMOVD(52) FMOVD(54) FMOVD(56)
    FMOVD(58) FMOVD(60) FMOVD(62)
    "clr %g1\n\tclr %g4\n\tclr %g5\n\t"
    "clr %o0\n\tclr %o1\n\tclr %o2\n\tclr %o3\n\tclr %o4\n\tclr %o5\n\t"
    "retl\n\t"
    " add %sp, 192, %sp\n\t"
    ".size " SYMBOL_STRING(registers_clear) ", . - "
    SYMBOL_STRING(registers_clear) "\n\t.previous");
/* clang-format on */

#else

/* Elsewhere the compiler is asked, where its answer is known to work. A target
 * not named here clears nothing: documentation/design.md. */
#if defined(__GNUC__) && !defined(__clang__) &&                                \
    (defined(__arm__) || defined(__riscv))
#if defined(__has_attribute)
#if __has_attribute(zero_call_used_regs)
__attribute__((zero_call_used_regs("all")))
#endif
#endif
#endif
void registers_clear(void) {
}

#endif
