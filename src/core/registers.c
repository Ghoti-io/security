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
 * Every clear is written out. __attribute__((zero_call_used_regs)) is refused
 * on PowerPC, emits what does not assemble on SPARC, is not in Clang on
 * several targets, and on an otherwise empty function left GCC free to drop
 * the call to it, so that nothing at all was cleared. An asm statement cannot
 * be dropped. `make check-registers-asm` reads what the compiler made of each
 * target, and `make check-registers-cross` runs the clear under qemu and reads
 * the registers.
 *
 * GSEC_NO_REGISTER_CLEAR builds registers_clear empty, for the gates that have
 * to see themselves fail without it.
 */

#include "registers.h"

#define SYMBOL_STRING_(name) #name
#define SYMBOL_STRING(name) SYMBOL_STRING_(name)

/* clang-format off */
/* Zeroes the locals and outs of the 31 windows below the one in use. A
 * depth probe leaves it out: it measures how far below its entry point a
 * call's own work goes, and the frames this takes hold only what it zeroed. */
#if defined(GSEC_BURN_PROBE)
#define SPARC_ZERO_WINDOWS ""
#else
#define SPARC_ZERO_WINDOWS \
    "mov 31, %g1\n" \
    "1:\n\t" \
    "save %sp, -176, %sp\n\t" \
    "clr %l0\n\tclr %l1\n\tclr %l2\n\tclr %l3\n\t" \
    "clr %l4\n\tclr %l5\n\tclr %l6\n\tclr %l7\n\t" \
    "clr %o0\n\tclr %o1\n\tclr %o2\n\tclr %o3\n\t" \
    "clr %o4\n\tclr %o5\n\tclr %o7\n\t" \
    "subcc %g1, 1, %g1\n\t" \
    "bne,pt %icc, 1b\n\t" \
    " nop\n\t" \
    "mov 31, %g1\n" \
    "2:\n\t" \
    "subcc %g1, 1, %g1\n\t" \
    "bne,pt %icc, 2b\n\t" \
    " restore\n\t"
#endif

/* clang-format on */

/* registers_clear_windows is not part of the register clear but of every stack
 * clear (GSEC_BURN_STACK), so it is here whether or not the register clear
 * is: a dead window is stack that has not been written yet. */
#if defined(__GNUC__) && defined(__sparc__) && defined(__arch64__)
/* clang-format off */
__asm__(".text\n\t.align 4\n\t"
    ".register %g2, #scratch\n\t.register %g3, #scratch\n\t"
    ".globl " SYMBOL_STRING(registers_clear_windows) "\n\t"
    ".hidden " SYMBOL_STRING(registers_clear_windows) "\n\t"
    ".type " SYMBOL_STRING(registers_clear_windows) ", #function\n"
    SYMBOL_STRING(registers_clear_windows) ":\n\t"
    "clr %o0\n\tclr %o1\n\tclr %o2\n\t"
    "clr %o3\n\tclr %o4\n\tclr %o5\n\t"
    SPARC_ZERO_WINDOWS
    "clr %g1\n\t"
    "retl\n\t"
    " nop\n\t"
    ".size " SYMBOL_STRING(registers_clear_windows) ", . - "
    SYMBOL_STRING(registers_clear_windows) "\n\t.previous");
/* clang-format on */

#endif /* registers_clear_windows */

#if !defined(GSEC_NO_REGISTER_CLEAR) && defined(__GNUC__) &&                   \
    defined(__sparc__) && defined(__arch64__)

/* registers_clear_then is written whole, as a leaf: a function with a register
 * window of its own would clear its own o registers and not the caller's. The
 * result stays in o0, where it arrived. The zero the floating-point registers
 * are loaded from is in this function's frame, past the window save area and
 * under the stack bias. g1 to g5 are zeroed: g2 and g3 are the application's
 * under the ABI, and both compilers use them as scratch unless told not to
 * (-mno-app-regs), so the library already overwrites them. g6 and g7 belong to
 * the system. Every floating-point register may be destroyed.
 *
 * Then the register windows. A function that has returned leaves its locals
 * and ins in its window, and the next function given that window saves them to
 * its own frame when the processor runs out of windows, wherever that frame
 * is: above any clear of the stack, if it is a shallow one. So the clear takes
 * a window for itself thirty-one times, the most SPARC V9 allows beyond the
 * one in use, and zeroes the locals and outs of each; the ins of each are the
 * outs of the one before. The first one's i0 is the result and is kept. The
 * windows this pushes out are live ones, saved to their own frames. Each takes
 * the smallest frame there is, 176 bytes, so a public call needs 5,456 bytes of
 * stack for this alone; what is written there is what was just zeroed. */
/* clang-format off */
#define FMOVD(n) "fmovd %f0, %f" #n "\n\t"
__asm__(".text\n\t.align 4\n\t"
    ".register %g2, #scratch\n\t.register %g3, #scratch\n\t"
    ".globl " SYMBOL_STRING(registers_clear_then) "\n\t"
    ".hidden " SYMBOL_STRING(registers_clear_then) "\n\t"
    ".type " SYMBOL_STRING(registers_clear_then) ", #function\n"
    SYMBOL_STRING(registers_clear_then) ":\n\t"
    "add %sp, -192, %sp\n\t"
    "stx %g0, [%sp + 2175]\n\t"
    "ldd [%sp + 2175], %f0\n\t"
    FMOVD(2) FMOVD(4) FMOVD(6) FMOVD(8) FMOVD(10) FMOVD(12) FMOVD(14)
    FMOVD(16) FMOVD(18) FMOVD(20) FMOVD(22) FMOVD(24) FMOVD(26) FMOVD(28)
    FMOVD(30) FMOVD(32) FMOVD(34) FMOVD(36) FMOVD(38) FMOVD(40) FMOVD(42)
    FMOVD(44) FMOVD(46) FMOVD(48) FMOVD(50) FMOVD(52) FMOVD(54) FMOVD(56)
    FMOVD(58) FMOVD(60) FMOVD(62)
    "clr %g1\n\tclr %g2\n\tclr %g3\n\tclr %g4\n\tclr %g5\n\t"
    "clr %o1\n\tclr %o2\n\tclr %o3\n\tclr %o4\n\tclr %o5\n\t"
    SPARC_ZERO_WINDOWS
    "clr %g1\n\t"
    "retl\n\t"
    " add %sp, 192, %sp\n\t"
    ".size " SYMBOL_STRING(registers_clear_then) ", . - "
    SYMBOL_STRING(registers_clear_then) "\n\t.previous");
/* clang-format on */

#elif !defined(GSEC_NO_REGISTER_CLEAR) && defined(__GNUC__) &&                 \
    defined(__arm__) && defined(__ELF__)

/* In assembly because a compiler's epilogue for 32-bit Arm may pop stack words
 * into r2 and r3, after whatever cleared them: the general registers are
 * zeroed here, after registers_clear has returned, and only r4 and the return
 * address are reloaded. The function is written whole, outside any C function:
 * a compiler puts its instrumentation into a naked function too (--coverage at
 * -O0, -finstrument-functions, -fsanitize-coverage), which then has no frame
 * to work in and destroys the caller's r4. It is assembled in the state the
 * rest of the file is compiled for, and every instruction exists in all of
 * Arm, Thumb-1 and Thumb-2: before Armv6, Thumb-1 moves one low register to
 * another only with movs. */
#if defined(__thumb__)
#define ARM_STATE ".thumb\n\t.thumb_func\n"
#else
#define ARM_STATE ".arm\n"
#endif
/* clang-format off */
__asm__(".pushsection .text\n\t.syntax unified\n\t.p2align 2\n\t"
    ".globl " SYMBOL_STRING(registers_clear_then) "\n\t"
    ".hidden " SYMBOL_STRING(registers_clear_then) "\n\t"
    ".type " SYMBOL_STRING(registers_clear_then) ", %function\n\t"
    ARM_STATE
    SYMBOL_STRING(registers_clear_then) ":\n\t"
    "push {r4, lr}\n\t"
    "movs r4, r0\n\t"
    "bl " SYMBOL_STRING(registers_clear) "\n\t"
    "movs r1, #0\n\t"
    "movs r2, #0\n\t"
    "movs r3, #0\n\t"
    "mov ip, r1\n\t"
    "movs r0, r4\n\t"
    "pop {r4, pc}\n\t"
    ".size " SYMBOL_STRING(registers_clear_then) ", . - "
    SYMBOL_STRING(registers_clear_then) "\n\t.popsection");
/* clang-format on */

#else

/* GCC for 32-bit x86 at -Os ends this function by popping the slot that held
 * the result into edx, after the registers were cleared. */
#if defined(__i386__) && defined(__OPTIMIZE_SIZE__) && !defined(__clang__)
__attribute__((optimize("O2")))
#endif
GSEC_Result registers_clear_then(GSEC_Result result) {
  registers_clear();
  return result;
}

#endif /* registers_clear_then */

#if !(defined(__sparc__) && defined(__arch64__)) ||                            \
    defined(GSEC_NO_REGISTER_CLEAR)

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
/* The bits of AT_HWCAP that say the registers exist, under names that are not
 * the C library's: <sys/auxv.h> defines its own on some targets, and two
 * spellings of one value are a redefinition. */
#define GSEC_HWCAP_ALTIVEC 0x10000000ul
#define GSEC_HWCAP_VSX 0x00000080ul
#endif

#define EACH_VOLATILE_VMX(M)                                                   \
  M(0)                                                                         \
  M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14)   \
      M(15) M(16) M(17) M(18) M(19)

/* r0 and r3 to r12, the count register, f0 to f13, v0 to v19 and the VSX
 * registers over f0 to f13, and the half of vs14 to vs31 that lies beside
 * f14 to f31 and is not preserved. */
GSEC_OUT_OF_LINE void registers_clear(void) {
#if defined(__linux__)
  unsigned long has = getauxval(AT_HWCAP);

  if (has & GSEC_HWCAP_ALTIVEC) {
#define VXOR(n) "vxor " #n "," #n "," #n "\n\t"
    __asm__ __volatile__(
        ".machine push\n\t.machine altivec\n\t" EACH_VOLATILE_VMX(
            VXOR) ".machine pop");
  }
#endif
#if !defined(_SOFT_FLOAT) && !defined(__NO_FPRS__)
  {
    static const double zero = 0.0;

    /* Loaded through a register that holds the address: for power10 a memory
     * operand may be one relative to the instruction, which lfd cannot take. */
    __asm__ __volatile__(
        "lfd 0,0(%0)\n\t"
        "fmr 1,0\n\tfmr 2,0\n\tfmr 3,0\n\tfmr 4,0\n\tfmr 5,0\n\t"
        "fmr 6,0\n\tfmr 7,0\n\tfmr 8,0\n\tfmr 9,0\n\tfmr 10,0\n\t"
        "fmr 11,0\n\tfmr 12,0\n\tfmr 13,0" ::"b"(&zero), "m"(zero)
        : "fr0", "fr1", "fr2", "fr3", "fr4", "fr5", "fr6", "fr7", "fr8", "fr9",
        "fr10", "fr11", "fr12", "fr13");
  }
#if defined(__linux__)
  if (has & GSEC_HWCAP_VSX) {
#define XXLXOR(n) "xxlxor " #n "," #n "," #n "\n\t"
/* Doubleword 0 stays, doubleword 1 comes from vs0, which is zero by now. */
#define XXHALF(n) "xxpermdi " #n "," #n ",0,0\n\t"
    __asm__ __volatile__(".machine push\n\t.machine power7\n\t" XXLXOR(0)
            XXLXOR(1) XXLXOR(2) XXLXOR(3) XXLXOR(4) XXLXOR(5) XXLXOR(6)
                XXLXOR(7) XXLXOR(8) XXLXOR(9) XXLXOR(10) XXLXOR(11) XXLXOR(12)
                    XXLXOR(13) XXHALF(14) XXHALF(15) XXHALF(16) XXHALF(17)
                        XXHALF(18) XXHALF(19) XXHALF(20) XXHALF(21) XXHALF(22)
                            XXHALF(23) XXHALF(24) XXHALF(25) XXHALF(26)
                                XXHALF(27) XXHALF(28) XXHALF(29) XXHALF(30)
                                    XXHALF(31) ".machine pop");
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
#define GSEC_HWCAP_VX 0x800ul
#endif

/* r0 to r5 and f0 to f7, and, where the processor has the vector facility,
 * v0 to v7, which lie over f0 to f7, v16 to v31, and the half of v8 to v15
 * that is not preserved. */
GSEC_OUT_OF_LINE void registers_clear(void) {
#if defined(__linux__)
  if (getauxval(AT_HWCAP) & GSEC_HWCAP_VX) {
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
#if !defined(__SOFTFP__) && !defined(__SOFT_FLOAT__)
  __asm__ __volatile__("lzdr %%f0\n\tlzdr %%f1\n\tlzdr %%f2\n\tlzdr %%f3\n\t"
                       "lzdr %%f4\n\tlzdr %%f5\n\tlzdr %%f6\n\tlzdr %%f7" ::
                           : "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7");
#endif
  __asm__ __volatile__("lghi %%r0,0\n\tlghi %%r1,0\n\tlghi %%r2,0\n\t"
                       "lghi %%r3,0\n\tlghi %%r4,0\n\tlghi %%r5,0" ::
                           : "r0", "r1", "r2", "r3", "r4", "r5");
}

#elif defined(__GNUC__) && defined(__arm__)

#if defined(__linux__)
#include <sys/auxv.h>
/* The bits of AT_HWCAP that say the registers exist. */
#define GSEC_HWCAP_ARM_VFP (1ul << 6)
#define GSEC_HWCAP_ARM_NEON (1ul << 12)
#define GSEC_HWCAP_ARM_VFPD32 (1ul << 19)
#endif

/* d0 to d7, and d16 to d31 where there are thirty-two; registers_clear_then
 * zeroes the general registers after this returns. The processor is asked, not
 * the build: a library built for no floating-point unit can run beside a C
 * library that uses one. Thumb-1 has no encoding for a move into a VFP
 * register, so a Thumb-1 build compiles this one function for Arm state, which
 * every processor that runs Linux in Thumb-1 also has. */
#if defined(__linux__) && defined(__thumb__) && !defined(__thumb2__)
__attribute__((target("arm")))
#endif
GSEC_OUT_OF_LINE void registers_clear(void) {
#if defined(__linux__)
  unsigned long has = getauxval(AT_HWCAP);

  if (has & GSEC_HWCAP_ARM_VFP) {
#define VZ(n) "vmov d" #n ", %0, %0\n\t"
    __asm__ __volatile__(".fpu vfpv3\n\t" VZ(0) VZ(1) VZ(2) VZ(3) VZ(4) VZ(5)
            VZ(6) VZ(7)
        :
        : "r"(0));
    if (has & (GSEC_HWCAP_ARM_NEON | GSEC_HWCAP_ARM_VFPD32)) {
      __asm__ __volatile__(".fpu vfpv3\n\t" VZ(16) VZ(17) VZ(18) VZ(19) VZ(20)
              VZ(21) VZ(22) VZ(23) VZ(24) VZ(25) VZ(26) VZ(27) VZ(28) VZ(29)
                  VZ(30) VZ(31)
          :
          : "r"(0));
    }
  }
#endif
}

#elif defined(__GNUC__) && defined(__riscv)

#if defined(__linux__)
#include <sys/auxv.h>
#define GSEC_HWCAP_RISCV_V (1ul << ('V' - 'A'))
#endif

/* t0 to t6 and a0 to a7, ft0 to ft11 and fa0 to fa7, and, where the processor
 * has the vector extension, v0 to v31. The embedded profile has no t3 to t6
 * and no a6 or a7. */
GSEC_OUT_OF_LINE void registers_clear(void) {
#if defined(__linux__)
  if (getauxval(AT_HWCAP) & GSEC_HWCAP_RISCV_V) {
    /* Eight registers to a group, at the full width of each. Tail and mask
     * undisturbed, which changes nothing when every element is written and
     * keeps the type word one that the draft 0.7.1 extension also accepts:
     * some vendor kernels report that as V, and it refuses the agnostic
     * bits. */
    __asm__ __volatile__(".option push\n\t.option arch, +v\n\t"
                         "vsetvli t0, x0, e8, m8, tu, mu\n\t"
                         "vmv.v.i v0, 0\n\tvmv.v.i v8, 0\n\t"
                         "vmv.v.i v16, 0\n\tvmv.v.i v24, 0\n\t"
                         ".option pop" ::
                             : "t0");
  }
#endif
#if defined(__riscv_flen)
#if __riscv_flen >= 64 && __riscv_xlen >= 64
#define FZ(r) "fmv.d.x " #r ", x0\n\t"
#elif __riscv_flen >= 64
#define FZ(r) "fcvt.d.w " #r ", x0\n\t"
#else
#define FZ(r) "fmv.w.x " #r ", x0\n\t"
#endif
  __asm__ __volatile__(FZ(ft0) FZ(ft1) FZ(ft2) FZ(ft3) FZ(ft4) FZ(ft5) FZ(ft6)
          FZ(ft7) FZ(ft8) FZ(ft9) FZ(ft10) FZ(ft11) FZ(fa0) FZ(fa1) FZ(fa2)
              FZ(fa3) FZ(fa4) FZ(fa5) FZ(fa6) FZ(fa7)::
                  : "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7",
      "ft8", "ft9", "ft10", "ft11", "fa0", "fa1", "fa2", "fa3", "fa4", "fa5",
      "fa6", "fa7");
#endif
  __asm__ __volatile__("li t0, 0\n\tli t1, 0\n\tli t2, 0\n\t"
                       "li a0, 0\n\tli a1, 0\n\tli a2, 0\n\tli a3, 0\n\t"
                       "li a4, 0\n\tli a5, 0" ::
                           : "t0", "t1", "t2", "a0", "a1", "a2", "a3", "a4",
      "a5");
#if !defined(__riscv_32e) && !defined(__riscv_e)
  __asm__ __volatile__("li t3, 0\n\tli t4, 0\n\tli t5, 0\n\tli t6, 0\n\t"
                       "li a6, 0\n\tli a7, 0" ::
                           : "t3", "t4", "t5", "t6", "a6", "a7");
#endif
}

#else

/* A target not named here clears nothing: documentation/design.md. */
void registers_clear(void) {
}

#endif

#endif /* registers_clear */
