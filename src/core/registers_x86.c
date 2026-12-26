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
 * registers_clear for x86-64 and 32-bit x86.
 *
 * Written out, because __attribute__((zero_call_used_regs)) does not reach
 * zmm16 to zmm31, where the C library's copy routines work, or the upper
 * halves of the registers a Windows function preserves only in part.
 */

#include "registers.h"

#if !defined(GSEC_NO_REGISTER_CLEAR) &&                                        \
    (defined(__GNUC__) || defined(__clang__)) &&                               \
    (defined(__x86_64__) || defined(__i386__))

#include <cpuid.h>
#include <stdint.h>

/* What the processor has and the operating system saves. CPUID is read here,
 * rather than asked of the compiler's runtime, so that an instruction is run
 * only when both say its registers exist. */
#define REGS_READ 1u
#define REGS_SSE 2u
#define REGS_AVX 4u
#define REGS_AVX512 8u
#define REGS_AVX512BW 16u
#define REGS_AVX512VL 32u

static unsigned read_features(void) {
  unsigned a, b, c, d;
  uint32_t xcr0_low = 0, xcr0_high = 0;
  unsigned found = REGS_READ;

  if (!__get_cpuid(1, &a, &b, &c, &d)) {
    return found;
  }
  if (d & (1u << 25)) {
    found |= REGS_SSE;
  }
  /* OSXSAVE and AVX, and XCR0 saying that xmm and ymm state is saved. */
  if (!(c & (1u << 27)) || !(c & (1u << 28))) {
    return found;
  }
  __asm__ __volatile__("xgetbv" : "=a"(xcr0_low), "=d"(xcr0_high) : "c"(0));
  if ((xcr0_low & 0x6u) != 0x6u) {
    return found;
  }
  found |= REGS_AVX;
  /* AVX-512F, and the opmask and both ZMM states saved. */
  if ((xcr0_low & 0xe0u) == 0xe0u && __get_cpuid_count(7, 0, &a, &b, &c, &d) &&
      (b & (1u << 16))) {
    found |= REGS_AVX512;
    if (b & (1u << 30)) {
      found |= REGS_AVX512BW;
    }
    if (b & (1u << 31)) {
      found |= REGS_AVX512VL;
    }
  }
  return found;
}

static unsigned features(void) {
  static unsigned known;
  unsigned found = __atomic_load_n(&known, __ATOMIC_RELAXED);

  if (found == 0) {
    found = read_features();
    __atomic_store_n(&known, found, __ATOMIC_RELAXED);
  }
  return found;
}

#define EACH_8(M) M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7)
#define PXOR(n) "pxor %%xmm" #n ", %%xmm" #n "\n\t"
#define KXOR(n) "kxorw %%k" #n ", %%k" #n ", %%k" #n "\n\t"

/* What the compiler is told the statements below write. It may name only the
 * registers it could allocate itself: where it is not building for them it
 * keeps nothing in them, and it refuses their names. */
#if !defined(__SSE__)
#define XMM_LOW
#elif defined(__x86_64__) && !defined(_WIN32)
#define XMM_LOW                                                                \
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",     \
      "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
#elif defined(__x86_64__)
#define XMM_LOW "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5"
#else
#define XMM_LOW                                                                \
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"
#endif

GSEC_OUT_OF_LINE void registers_clear(void) {
  unsigned has = features();

  /* The bits above the low 128 of registers 0 to 15. Those of the low 128
   * follow, with instructions that exist without AVX. */
  if (has & REGS_AVX) {
    __asm__ __volatile__("vzeroupper");
  }
  if (has & REGS_SSE) {
    __asm__ __volatile__(PXOR(0) PXOR(1) PXOR(2) PXOR(3) PXOR(4) PXOR(5)
#if !(defined(__x86_64__) && defined(_WIN32))
        /* Windows has xmm6 to xmm15 preserved, so they hold the caller's. */
        PXOR(6) PXOR(7)
#if defined(__x86_64__)
            PXOR(8) PXOR(9) PXOR(10) PXOR(11) PXOR(12) PXOR(13) PXOR(14)
                PXOR(15)
#endif
#endif
                    ::
                        : XMM_LOW);
  }
  if (has & REGS_AVX512) {
    /* kxorw, like every write of a mask register, clears all 64 bits. */
    __asm__ __volatile__(EACH_8(KXOR)::
#if defined(__AVX512F__)
                             : "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"
#endif
    );
#if defined(__x86_64__)
    /* zmm16 to zmm31 exist only in 64-bit mode. An EVEX write of the low 128
     * bits clears the rest and needs AVX512VL; without it, name all 512. */
    if (has & REGS_AVX512VL) {
#define VPX(n) "vpxord %%xmm" #n ", %%xmm" #n ", %%xmm" #n "\n\t"
      __asm__ __volatile__(VPX(16) VPX(17) VPX(18) VPX(19) VPX(20) VPX(21)
              VPX(22) VPX(23) VPX(24) VPX(25) VPX(26) VPX(27) VPX(28) VPX(29)
                  VPX(30) VPX(31)::
#if defined(__AVX512F__)
                      : "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21",
          "xmm22", "xmm23", "xmm24", "xmm25", "xmm26", "xmm27", "xmm28",
          "xmm29", "xmm30", "xmm31"
#endif
      );
    }
    else {
#define VPZ(n) "vpxord %%zmm" #n ", %%zmm" #n ", %%zmm" #n "\n\t"
      __asm__ __volatile__(VPZ(16) VPZ(17) VPZ(18) VPZ(19) VPZ(20) VPZ(21)
              VPZ(22) VPZ(23) VPZ(24) VPZ(25) VPZ(26) VPZ(27) VPZ(28) VPZ(29)
                  VPZ(30) VPZ(31)::
#if defined(__AVX512F__)
                      : "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21",
          "xmm22", "xmm23", "xmm24", "xmm25", "xmm26", "xmm27", "xmm28",
          "xmm29", "xmm30", "xmm31"
#endif
      );
    }
#endif
  }
  /* The general registers last: the code above used some of them. */
#if defined(__x86_64__)
  __asm__ __volatile__("xorl %%eax, %%eax\n\t"
                       "xorl %%ecx, %%ecx\n\t"
                       "xorl %%edx, %%edx\n\t"
#if !defined(_WIN32)
                       "xorl %%esi, %%esi\n\t"
                       "xorl %%edi, %%edi\n\t"
#endif
                       "xorl %%r8d, %%r8d\n\t"
                       "xorl %%r9d, %%r9d\n\t"
                       "xorl %%r10d, %%r10d\n\t"
                       "xorl %%r11d, %%r11d" ::
                           : "rax", "rcx", "rdx",
#if !defined(_WIN32)
      "rsi", "rdi",
#endif
      "r8", "r9", "r10", "r11", "cc");
#else
  __asm__ __volatile__("xorl %%eax, %%eax\n\t"
                       "xorl %%ecx, %%ecx\n\t"
                       "xorl %%edx, %%edx" ::
                           : "eax", "ecx", "edx", "cc");
#endif
}

#else

typedef int gsec_registers_x86_not_this_target;

#endif
