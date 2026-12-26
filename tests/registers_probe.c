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
 * Reads the registers after registers_clear_then on the targets that
 * tests/unit/test_registers.cpp does not run on: `make check-registers-cross`
 * builds it with a cross compiler and runs it under qemu-user. Each register
 * the clear promises is filled with ones, the clear is called, and each is
 * read. It returns 0 when all are zero and the result came through.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <stdint.h>
#include <stdio.h>

#include "../src/core/registers.h"

#define SYMBOL_STRING_(name) #name
#define SYMBOL_STRING(name) SYMBOL_STRING_(name)
#define CLEAR SYMBOL_STRING(registers_clear_then)

/* A value that is a GSEC_Result and that no clear would leave by chance. */
#define THROUGH 5

/* What was read back, a register or half of a vector register each. */
static uint64_t seen[2 * 64 + 16];
static unsigned count;
static unsigned long result;

/* Whether a register may hold the result code, which is public: without
 * optimization some compilers return it through a second register. */
#if defined(__arm__) || defined(__i386__)
#define RESULT_TWICE 0
#else
#define RESULT_TWICE 1
#endif

#if defined(__i386__)

/* The general registers: the vector registers are read by the register test on
 * the host, which has the same ones. */
static void probe(void) {
  register uint32_t * out __asm__("esi") = (uint32_t *)seen;
  unsigned long eax;

  __asm__ __volatile__("movl $-1, %%ecx\n\tmovl $-1, %%edx\n\t"
                       "subl $12, %%esp\n\tpushl $5\n\t"
                       "call " CLEAR "\n\t"
                       "addl $16, %%esp\n\t"
                       "movl %%ecx, 0(%%esi)\n\tmovl %%edx, 4(%%esi)"
      : "=a"(eax)
      : "r"(out)
      : "ecx", "edx", "cc", "memory");
  result = eax;
  count = 1;
}

#elif defined(__arm__)

static void probe(void) {
  register uint32_t * out __asm__("r4") = (uint32_t *)seen;
  register unsigned long r0 __asm__("r0");

  __asm__ __volatile__(
      ".fpu neon\n\t"
      "vmov.i8 q0, #255\n\tvmov.i8 q1, #255\n\tvmov.i8 q2, #255\n\t"
      "vmov.i8 q3, #255\n\tvmov.i8 q8, #255\n\tvmov.i8 q9, #255\n\t"
      "vmov.i8 q10, #255\n\tvmov.i8 q11, #255\n\tvmov.i8 q12, #255\n\t"
      "vmov.i8 q13, #255\n\tvmov.i8 q14, #255\n\tvmov.i8 q15, #255\n\t"
      "mvn r1, #0\n\tmvn r2, #0\n\tmvn r3, #0\n\tmvn ip, #0\n\t"
      "mov r0, #5\n\t"
      "bl " CLEAR "\n\t"
      "str r1, [r4, #0]\n\tstr r2, [r4, #4]\n\tstr r3, [r4, #8]\n\t"
      "str ip, [r4, #12]\n\t"
      "add r1, r4, #16\n\t"
      "vstmia r1!, {d0-d7}\n\tvstmia r1!, {d16-d31}"
      : "=&r"(r0)
      : "r"(out)
      : "r1", "r2", "r3", "ip", "lr", "d0", "d1", "d2", "d3", "d4", "d5",
      "d6", "d7", "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23",
      "d24", "d25", "d26", "d27", "d28", "d29", "d30", "d31", "cc", "memory");
  result = r0;
  count = 2 + 8 + 16;
}

#elif defined(__riscv) && __riscv_xlen == 64

#include <sys/auxv.h>

static void probe(void) {
  register uint64_t * out __asm__("s2") = seen;
  register unsigned long a0 __asm__("a0");
  int vector = (getauxval(AT_HWCAP) & (1ul << ('V' - 'A'))) != 0;

  if (vector) {
    __asm__ __volatile__(".option push\n\t.option arch, +v\n\t"
                         "vsetvli t0, x0, e8, m8, ta, ma\n\t"
                         "vmv.v.i v0, -1\n\tvmv.v.i v8, -1\n\t"
                         "vmv.v.i v16, -1\n\tvmv.v.i v24, -1\n\t"
                         ".option pop" ::
                             : "t0");
  }
#define FILL(r) "li " #r ", -1\n\t"
#define FILLF(r) "fmv.d.x " #r ", t0\n\t"
#define SAVE(r, n) "sd " #r ", " #n "*8(s2)\n\t"
#define SAVEF(r, n) "fsd " #r ", " #n "*8(s2)\n\t"
  __asm__ __volatile__(FILL(t0) FILL(t1) FILL(t2) FILL(t3) FILL(t4) FILL(t5)
      FILL(t6) FILL(a1) FILL(a2) FILL(a3) FILL(a4) FILL(a5) FILL(a6) FILL(a7)
      FILLF(ft0) FILLF(ft1) FILLF(ft2) FILLF(ft3) FILLF(ft4) FILLF(ft5)
      FILLF(ft6) FILLF(ft7) FILLF(ft8) FILLF(ft9) FILLF(ft10) FILLF(ft11)
      FILLF(fa0) FILLF(fa1) FILLF(fa2) FILLF(fa3) FILLF(fa4) FILLF(fa5)
      FILLF(fa6) FILLF(fa7)
      "li a0, 5\n\tcall " CLEAR "\n\t"
      SAVE(t0, 0) SAVE(t1, 1) SAVE(t2, 2) SAVE(t3, 3) SAVE(t4, 4)
      SAVE(t5, 5) SAVE(t6, 6) SAVE(a1, 7) SAVE(a2, 8) SAVE(a3, 9)
      SAVE(a4, 10) SAVE(a5, 11) SAVE(a6, 12) SAVE(a7, 13)
      SAVEF(ft0, 14) SAVEF(ft1, 15) SAVEF(ft2, 16) SAVEF(ft3, 17)
      SAVEF(ft4, 18) SAVEF(ft5, 19) SAVEF(ft6, 20) SAVEF(ft7, 21)
      SAVEF(ft8, 22) SAVEF(ft9, 23) SAVEF(ft10, 24) SAVEF(ft11, 25)
      SAVEF(fa0, 26) SAVEF(fa1, 27) SAVEF(fa2, 28) SAVEF(fa3, 29)
      SAVEF(fa4, 30) SAVEF(fa5, 31) SAVEF(fa6, 32) SAVEF(fa7, 33)
      : "=&r"(a0)
      : "r"(out)
      : "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a1", "a2", "a3",
      "a4", "a5", "a6", "a7", "ft0", "ft1", "ft2", "ft3", "ft4", "ft5",
      "ft6", "ft7", "ft8", "ft9", "ft10", "ft11", "fa0", "fa1", "fa2", "fa3",
      "fa4", "fa5", "fa6", "fa7", "memory");
  result = a0;
  count = 34;
  if (vector) {
    /* The first 16 bytes of each group of eight registers. */
    static unsigned char groups[4][8 * 256];
    unsigned i;

    __asm__ __volatile__(".option push\n\t.option arch, +v\n\t"
                         "vs8r.v v0, (%0)\n\tvs8r.v v8, (%1)\n\t"
                         "vs8r.v v16, (%2)\n\tvs8r.v v24, (%3)\n\t"
                         ".option pop" ::"r"(groups[0]),
        "r"(groups[1]), "r"(groups[2]), "r"(groups[3])
                         : "memory");
    for (i = 0; i < 4 * sizeof groups[0]; i++) {
      seen[34] |= ((unsigned char *)groups)[i];
    }
    count = 35;
  }
}

#elif defined(__s390x__)

#include <sys/auxv.h>

static void probe(void) {
  register uint64_t * out __asm__("r8") = seen;
  register unsigned long r2 __asm__("r2");
  int vector = (getauxval(AT_HWCAP) & 0x800ul) != 0;
  static uint64_t all[32][2];

  if (vector) {
    __asm__ __volatile__(".machine push\n\t.machine z13\n\t"
                         "vrepib %%v16,255\n\tvlr %%v0,%%v16\n\t"
                         "vlr %%v1,%%v16\n\tvlr %%v2,%%v16\n\t"
                         "vlr %%v3,%%v16\n\tvlr %%v4,%%v16\n\t"
                         "vlr %%v5,%%v16\n\tvlr %%v6,%%v16\n\t"
                         "vlr %%v7,%%v16\n\tvleig %%v8,-1,1\n\t"
                         "vleig %%v9,-1,1\n\tvleig %%v15,-1,1\n\t"
                         "vlr %%v17,%%v16\n\tvlr %%v24,%%v16\n\t"
                         "vlr %%v31,%%v16\n\t"
                         ".machine pop" ::);
  }
  __asm__ __volatile__(
      "lghi %%r0,-1\n\tlghi %%r1,-1\n\tlghi %%r3,-1\n\tlghi %%r4,-1\n\t"
      "lghi %%r5,-1\n\t"
      "ldgr %%f0,%%r1\n\tldgr %%f1,%%r1\n\tldgr %%f2,%%r1\n\t"
      "ldgr %%f3,%%r1\n\tldgr %%f4,%%r1\n\tldgr %%f5,%%r1\n\t"
      "ldgr %%f6,%%r1\n\tldgr %%f7,%%r1\n\t"
      "lghi %%r2,5\n\t"
      "aghi %%r15,-160\n\t"
      "brasl %%r14," CLEAR "\n\t"
      "aghi %%r15,160\n\t"
      "stg %%r0,0(%%r8)\n\tstg %%r1,8(%%r8)\n\tstg %%r3,16(%%r8)\n\t"
      "stg %%r4,24(%%r8)\n\tstg %%r5,32(%%r8)\n\t"
      "std %%f0,40(%%r8)\n\tstd %%f1,48(%%r8)\n\tstd %%f2,56(%%r8)\n\t"
      "std %%f3,64(%%r8)\n\tstd %%f4,72(%%r8)\n\tstd %%f5,80(%%r8)\n\t"
      "std %%f6,88(%%r8)\n\tstd %%f7,96(%%r8)"
      : "=&r"(r2)
      : "r"(out)
      : "r0", "r1", "r3", "r4", "r5", "r14", "f0", "f1", "f2", "f3", "f4",
      "f5", "f6", "f7", "cc", "memory");
  result = r2;
  count = 13;
  if (vector) {
    unsigned i;

    __asm__ __volatile__(".machine push\n\t.machine z13\n\t"
                         "vstm %%v0,%%v15,0(%0)\n\tvstm %%v16,%%v31,256(%0)\n\t"
                         ".machine pop" ::"a"(all)
                         : "memory");
    for (i = 0; i < 32; i++) {
      /* v0 to v7 and v16 to v31 whole; of v8 to v15 the second half. */
      seen[13] |= (i < 8 || i >= 16) ? all[i][0] | all[i][1] : all[i][1];
    }
    count = 14;
  }
}

#elif defined(__sparc__) && defined(__arch64__)

static void probe(void) {
  static const uint64_t ones = ~UINT64_C(0);
  register uint64_t * out __asm__("l0") = seen;
  register unsigned long o0 __asm__("o0");

#define FILL(r) "mov -1, %%" #r "\n\t"
#define FILLF(n) "ldd [%2], %%f" #n "\n\t"
#define SAVE(r, n) "stx %%" #r ", [%%l0 + " #n "*8]\n\t"
#define SAVEF(f, n) "std %%f" #f ", [%%l0 + " #n "*8]\n\t"
  __asm__ __volatile__(FILL(g1) FILL(g2) FILL(g3) FILL(g4) FILL(g5) FILL(o1)
      FILL(o2) FILL(o3) FILL(o4) FILL(o5) FILLF(0) FILLF(2) FILLF(16)
      FILLF(30) FILLF(32) FILLF(46) FILLF(62)
      "mov 5, %%o0\n\tcall " CLEAR "\n\t nop\n\t"
      SAVE(g1, 0) SAVE(g2, 1) SAVE(g3, 2) SAVE(g4, 3) SAVE(g5, 4)
      SAVE(o1, 5) SAVE(o2, 6) SAVE(o3, 7) SAVE(o4, 8) SAVE(o5, 9)
      SAVEF(0, 10) SAVEF(2, 11) SAVEF(16, 12) SAVEF(30, 13) SAVEF(32, 14)
      SAVEF(46, 15) SAVEF(62, 16)
      : "=&r"(o0)
      : "r"(out), "r"(&ones)
      : "g1", "g2", "g3", "g4", "g5", "o1", "o2", "o3", "o4", "o5", "o7",
      "f0", "f2", "f16", "f30", "f32", "f46", "f62", "cc", "memory");
  result = o0;
  count = 17;
}

#elif defined(__powerpc__)

#include <sys/auxv.h>

static void probe(void) {
  static const uint64_t ones = ~UINT64_C(0);
  register uint64_t * out __asm__("r14") = seen;
  register unsigned long r3 __asm__("r3");
  int altivec = (getauxval(AT_HWCAP) & 0x10000000ul) != 0;
  /* r0, r4 to r12, the count register, the return address, and the stack
   * pointer at the call. */
  static uint32_t words[13];
  /* stvx drops the low four bits of an address. */
  static uint32_t vectors[6][4] __attribute__((aligned(16)));
  unsigned i;

#define FILL(n) "li " #n ",-1\n\t"
#define FILLF(n) "lfd " #n ",0(%2)\n\t"
#define FILLV(n) "vspltisw " #n ",-1\n\t"
#define SAVE(n, at) "stw " #n "," #at "*4(%3)\n\t"
#define SAVEF(n) "stfd " #n "," #n "*8(14)\n\t"
  if (altivec) {
    __asm__ __volatile__(".machine push\n\t.machine altivec\n\t" FILLV(0)
        FILLV(1) FILLV(2) FILLV(7) FILLV(12) FILLV(19) ".machine pop" ::);
  }
/* A frame of its own: the compiler does not know the asm calls anything, and
 * may otherwise keep this function's data where the callee writes. */
#if defined(__powerpc64__)
#define FRAME "stdu 1,-512(1)\n\t"
#else
#define FRAME "stwu 1,-512(1)\n\t"
#endif
  __asm__ __volatile__(
      FRAME
      FILLF(0) FILLF(1) FILLF(2) FILLF(3) FILLF(4) FILLF(5) FILLF(6)
      FILLF(7) FILLF(8) FILLF(9) FILLF(10) FILLF(11) FILLF(12) FILLF(13)
      FILL(0) "mtctr 0\n\t"
      FILL(4) FILL(5) FILL(6) FILL(7) FILL(8) FILL(9) FILL(10) FILL(11)
      FILL(12)
      "stw 1,12*4(%3)\n\t"
      "li 3,5\n\t"
      "bl " CLEAR "\n\tnop\n\t"
      SAVE(0, 0) SAVE(4, 1) SAVE(5, 2) SAVE(6, 3) SAVE(7, 4) SAVE(8, 5)
      SAVE(9, 6) SAVE(10, 7) SAVE(11, 8) SAVE(12, 9)
      "mfctr 0\n\t" SAVE(0, 10)
      "mflr 0\n\t" SAVE(0, 11)
      SAVEF(0) SAVEF(1) SAVEF(2) SAVEF(3) SAVEF(4) SAVEF(5) SAVEF(6)
      SAVEF(7) SAVEF(8) SAVEF(9) SAVEF(10) SAVEF(11) SAVEF(12) SAVEF(13)
      "addi 1,1,512"
      : "=&r"(r3)
      : "r"(out), "b"(&ones), "b"(words)
      : "r0", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "lr",
      "ctr", "fr0", "fr1", "fr2", "fr3", "fr4", "fr5", "fr6", "fr7", "fr8",
      "fr9", "fr10", "fr11", "fr12", "fr13", "cr0", "memory");
  result = r3;
  count = 14;
  if (altivec) {
    __asm__ __volatile__(".machine push\n\t.machine altivec\n\t"
        "stvx 0,0,%0\n\tstvx 1,0,%1\n\tstvx 2,0,%2\n\tstvx 7,0,%3\n\t"
        "stvx 12,0,%4\n\tstvx 19,0,%5\n\t.machine pop" ::"r"(vectors[0]),
        "r"(vectors[1]), "r"(vectors[2]), "r"(vectors[3]), "r"(vectors[4]),
        "r"(vectors[5])
        : "memory");
  }
  /* Without optimization the function's own epilogue reloads its return
   * address through r0, and on 32-bit leaves the caller's stack pointer in
   * r11. Neither is a secret. */
  if (words[0] == words[11]) {
    words[0] = 0;
  }
  if (words[8] == words[12]) {
    words[8] = 0;
  }
  for (i = 0; i < 11; i++) {
    seen[count++] = words[i];
  }
  for (i = 0; i < 6 * 4; i++) {
    seen[count] |= ((uint32_t *)vectors)[i];
  }
  count++;
}

#else
#error "no probe for this target"
#endif

int main(void) {
  unsigned i, left = 0;

  probe();
  for (i = 0; i < count; i++) {
    if (seen[i] != 0 && !(RESULT_TWICE && seen[i] == THROUGH)) {
      printf("register %u holds %016llx\n", i, (unsigned long long)seen[i]);
      left++;
    }
  }
  if (result != THROUGH) {
    printf("the result came back as %lu\n", result);
    return 1;
  }
  printf("%u of %u read back are not zero\n", left, count);
  return left != 0;
}
