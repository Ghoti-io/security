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
 * read; each register the clear must preserve is given a value of its own and
 * compared. It returns 0 when all is as promised, 1 when a register is not
 * zero and 2 when a preserved register or the result is damaged. With the
 * argument kept-only it asks only for the second.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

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
                         "vsetvli t0, x0, e8, m8, tu, mu\n\t"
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

/* The preserved registers: kept.in is loaded into them, the clear is called,
 * and they are stored to kept.out, which starts as the complement. A register
 * is 4 or 8 bytes at the start of its slot. */
#define SLOTS 40
static struct {
  uint64_t in[SLOTS];
  uint64_t out[SLOTS]; /* at 320 */
} kept;

#if defined(__i386__)

/* ebx, esi, edi and ebp. */
#define GENERAL 4
#define FLOATING 0

__attribute__((noinline)) static unsigned long call_kept(void) {
  register unsigned long eax __asm__("eax") = (unsigned long)&kept;

  __asm__ __volatile__(
      "pushl %%eax\n\t"
      "movl 0(%%eax), %%ebx\n\tmovl 8(%%eax), %%esi\n\t"
      "movl 16(%%eax), %%edi\n\tmovl 24(%%eax), %%ebp\n\t"
      "subl $8, %%esp\n\tpushl $5\n\t"
      "call " CLEAR "\n\t"
      "addl $12, %%esp\n\t"
      "popl %%ecx\n\t"
      "movl %%ebx, 320(%%ecx)\n\tmovl %%esi, 328(%%ecx)\n\t"
      "movl %%edi, 336(%%ecx)\n\tmovl %%ebp, 344(%%ecx)"
      : "+r"(eax)
      :
      : "ebx", "esi", "edi", "ebp", "ecx", "edx", "cc", "memory");
  return eax;
}

#elif defined(__arm__)

/* r4 to r11 and d8 to d15. */
#define GENERAL 8
#define FLOATING 8

__attribute__((noinline)) static unsigned long call_kept(void) {
  register unsigned long r0 __asm__("r0") = (unsigned long)&kept;

  __asm__ __volatile__(
      ".fpu neon\n\t"
      "push {r0, r1}\n\t"
      "add r1, r0, #64\n\tvldmia r1, {d8-d15}\n\t"
      "ldr r4, [r0, #0]\n\tldr r5, [r0, #8]\n\tldr r6, [r0, #16]\n\t"
      "ldr r7, [r0, #24]\n\tldr r8, [r0, #32]\n\tldr r9, [r0, #40]\n\t"
      "ldr r10, [r0, #48]\n\tldr r11, [r0, #56]\n\t"
      "mov r0, #5\n\t"
      "bl " CLEAR "\n\t"
      "pop {r1, r2}\n\t"
      "str r4, [r1, #320]\n\tstr r5, [r1, #328]\n\tstr r6, [r1, #336]\n\t"
      "str r7, [r1, #344]\n\tstr r8, [r1, #352]\n\tstr r9, [r1, #360]\n\t"
      "str r10, [r1, #368]\n\tstr r11, [r1, #376]\n\t"
      "add r1, r1, #384\n\tvstmia r1, {d8-d15}"
      : "+r"(r0)
      :
      : "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11",
      "ip", "lr", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15", "cc",
      "memory");
  return r0;
}

#elif defined(__riscv) && __riscv_xlen == 64

/* s0 to s11 and fs0 to fs11. */
#define GENERAL 12
#define FLOATING 12

__attribute__((noinline)) static unsigned long call_kept(void) {
  register unsigned long a0 __asm__("a0") = (unsigned long)&kept;

#define LOAD(r, n) "ld " #r ", " #n "*8(a0)\n\t"
#define LOADF(r, n) "fld " #r ", " #n "*8(a0)\n\t"
#define STORE(r, n) "sd " #r ", 320+" #n "*8(t0)\n\t"
#define STOREF(r, n) "fsd " #r ", 320+" #n "*8(t0)\n\t"
  __asm__ __volatile__(
      "addi sp, sp, -16\n\tsd a0, 0(sp)\n\t"
      LOADF(fs0, 12) LOADF(fs1, 13) LOADF(fs2, 14) LOADF(fs3, 15)
      LOADF(fs4, 16) LOADF(fs5, 17) LOADF(fs6, 18) LOADF(fs7, 19)
      LOADF(fs8, 20) LOADF(fs9, 21) LOADF(fs10, 22) LOADF(fs11, 23)
      LOAD(s0, 0) LOAD(s1, 1) LOAD(s2, 2) LOAD(s3, 3) LOAD(s4, 4) LOAD(s5, 5)
      LOAD(s6, 6) LOAD(s7, 7) LOAD(s8, 8) LOAD(s9, 9) LOAD(s10, 10)
      LOAD(s11, 11)
      "li a0, 5\n\tcall " CLEAR "\n\t"
      "ld t0, 0(sp)\n\taddi sp, sp, 16\n\t"
      STORE(s0, 0) STORE(s1, 1) STORE(s2, 2) STORE(s3, 3) STORE(s4, 4)
      STORE(s5, 5) STORE(s6, 6) STORE(s7, 7) STORE(s8, 8) STORE(s9, 9)
      STORE(s10, 10) STORE(s11, 11)
      STOREF(fs0, 12) STOREF(fs1, 13) STOREF(fs2, 14) STOREF(fs3, 15)
      STOREF(fs4, 16) STOREF(fs5, 17) STOREF(fs6, 18) STOREF(fs7, 19)
      STOREF(fs8, 20) STOREF(fs9, 21) STOREF(fs10, 22) STOREF(fs11, 23)
      : "+r"(a0)
      :
      : "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a1", "a2", "a3", "a4",
      "a5", "a6", "a7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
      "s9", "s10", "s11", "fs0", "fs1", "fs2", "fs3", "fs4", "fs5", "fs6",
      "fs7", "fs8", "fs9", "fs10", "fs11", "memory");
  return a0;
}

#elif defined(__s390x__)

/* r6 to r13 and f8 to f15, over whose second halves the clear writes. */
#define GENERAL 8
#define FLOATING 8

__attribute__((noinline)) static unsigned long call_kept(void) {
  register unsigned long r2 __asm__("r2") = (unsigned long)&kept;

#define LOADF(n, at) "ld %%f" #n ", " #at "*8(%%r2)\n\t"
#define STOREF(n, at) "std %%f" #n ", 320+" #at "*8(%%r1)\n\t"
  __asm__ __volatile__(
      "aghi %%r15, -176\n\tstg %%r2, 160(%%r15)\n\t"
      LOADF(8, 8) LOADF(9, 9) LOADF(10, 10) LOADF(11, 11) LOADF(12, 12)
      LOADF(13, 13) LOADF(14, 14) LOADF(15, 15)
      "lmg %%r6, %%r13, 0(%%r2)\n\t"
      "lghi %%r2, 5\n\t"
      "brasl %%r14, " CLEAR "\n\t"
      "lg %%r1, 160(%%r15)\n\taghi %%r15, 176\n\t"
      "stmg %%r6, %%r13, 320(%%r1)\n\t"
      STOREF(8, 8) STOREF(9, 9) STOREF(10, 10) STOREF(11, 11) STOREF(12, 12)
      STOREF(13, 13) STOREF(14, 14) STOREF(15, 15)
      : "+r"(r2)
      :
      : "r0", "r1", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11",
      "r12", "r13", "r14", "f8", "f9", "f10", "f11", "f12", "f13", "f14",
      "f15", "cc", "memory");
  return r2;
}

#elif defined(__sparc__) && defined(__arch64__)

/* l0 to l7 and i0 to i5, which a clear that took a register window of its own
 * and got it wrong would damage. No floating-point register is preserved. */
#define GENERAL 14
#define FLOATING 0

__attribute__((noinline)) static unsigned long call_kept(void) {
  register unsigned long o0 __asm__("o0") = (unsigned long)&kept;

#define LOAD(r, n) "ldx [%%o0 + " #n "*8], %%" #r "\n\t"
#define STORE(r, n) "stx %%" #r ", [%%g1 + 320 + " #n "*8]\n\t"
  __asm__ __volatile__(
      "add %%sp, -192, %%sp\n\tstx %%o0, [%%sp + 2223]\n\t"
      LOAD(l0, 0) LOAD(l1, 1) LOAD(l2, 2) LOAD(l3, 3) LOAD(l4, 4) LOAD(l5, 5)
      LOAD(l6, 6) LOAD(l7, 7) LOAD(i0, 8) LOAD(i1, 9) LOAD(i2, 10)
      LOAD(i3, 11) LOAD(i4, 12) LOAD(i5, 13)
      "mov 5, %%o0\n\tcall " CLEAR "\n\t nop\n\t"
      "ldx [%%sp + 2223], %%g1\n\tadd %%sp, 192, %%sp\n\t"
      STORE(l0, 0) STORE(l1, 1) STORE(l2, 2) STORE(l3, 3) STORE(l4, 4)
      STORE(l5, 5) STORE(l6, 6) STORE(l7, 7) STORE(i0, 8) STORE(i1, 9)
      STORE(i2, 10) STORE(i3, 11) STORE(i4, 12) STORE(i5, 13)
      : "+r"(o0)
      :
      : "g1", "g2", "g3", "g4", "g5", "o1", "o2", "o3", "o4", "o5", "o7", "l0",
      "l1", "l2", "l3", "l4", "l5", "l6", "l7", "i0", "i1", "i2", "i3", "i4",
      "i5", "cc", "memory");
  return o0;
}

#elif defined(__powerpc__)

/* r14 to r31 and f14 to f31, beside whose second halves the clear writes. */
#define GENERAL 18
#define FLOATING 18

__attribute__((noinline)) static unsigned long call_kept(void) {
  register unsigned long r3 __asm__("r3") = (unsigned long)&kept;

#if defined(__powerpc64__)
#define OPEN "stdu 1, -512(1)\n\tstd 3, 400(1)\n\t"
#define BASE "ld 11, 400(1)\n\t"
#define LOAD(r, n) "ld " #r ", " #n "*8(3)\n\t"
#define STORE(r, n) "std " #r ", 320+" #n "*8(11)\n\t"
#else
#define OPEN "stwu 1, -512(1)\n\tstw 3, 400(1)\n\t"
#define BASE "lwz 11, 400(1)\n\t"
#define LOAD(r, n) "lwz " #r ", " #n "*8(3)\n\t"
#define STORE(r, n) "stw " #r ", 320+" #n "*8(11)\n\t"
#endif
#define LOADF(r, n) "lfd " #r ", " #n "*8(3)\n\t"
#define STOREF(r, n) "stfd " #r ", 320+" #n "*8(11)\n\t"
#define EACH(M, F) M(14, 0) M(15, 1) M(16, 2) M(17, 3) M(18, 4) M(19, 5)       \
  M(20, 6) M(21, 7) M(22, 8) M(23, 9) M(24, 10) M(25, 11) M(26, 12)           \
  M(27, 13) M(28, 14) M(29, 15) M(30, 16) M(31, 17)                           \
  F(14, 18) F(15, 19) F(16, 20) F(17, 21) F(18, 22) F(19, 23) F(20, 24)       \
  F(21, 25) F(22, 26) F(23, 27) F(24, 28) F(25, 29) F(26, 30) F(27, 31)       \
  F(28, 32) F(29, 33) F(30, 34) F(31, 35)
  __asm__ __volatile__(
      OPEN EACH(LOAD, LOADF)
      "li 3, 5\n\t"
      "bl " CLEAR "\n\tnop\n\t"
      BASE EACH(STORE, STOREF)
      "addi 1, 1, 512"
      : "+r"(r3)
      :
      : "r0", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r14",
      "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
      "r25", "r26", "r27", "r28", "r29", "r30", "r31", "fr14", "fr15", "fr16",
      "fr17", "fr18", "fr19", "fr20", "fr21", "fr22", "fr23", "fr24", "fr25",
      "fr26", "fr27", "fr28", "fr29", "fr30", "fr31", "lr", "ctr", "cr0",
      "memory");
  return r3;
}

#endif

static unsigned damaged(void) {
  unsigned i, wrong = 0;
  unsigned long through;

  for (i = 0; i < SLOTS; i++) {
    kept.in[i] = UINT64_C(0x0101010101010101) * (i + 0x11);
    kept.out[i] = ~kept.in[i];
  }
  through = call_kept();
  for (i = 0; i < GENERAL + FLOATING; i++) {
    size_t width = i < GENERAL ? sizeof(void *) : 8;

    if (memcmp(&kept.in[i], &kept.out[i], width) != 0) {
      printf("preserved register %u was changed\n", i);
      wrong++;
    }
  }
  if (through != THROUGH) {
    printf("the result came back as %lu\n", through);
    wrong++;
  }
  return wrong;
}

int main(int argc, char ** argv) {
  unsigned i, left = 0;

  if (damaged() != 0) {
    return 2;
  }
  if (argc > 1 && strcmp(argv[1], "kept-only") == 0) {
    return 0;
  }
  probe();
  for (i = 0; i < count; i++) {
    if (seen[i] != 0 && !(RESULT_TWICE && seen[i] == THROUGH)) {
      printf("register %u holds %016llx\n", i, (unsigned long long)seen[i]);
      left++;
    }
  }
  if (result != THROUGH) {
    printf("the result came back as %lu\n", result);
    return 2;
  }
  printf("%u of %u read back are not zero\n", left, count);
  return left != 0;
}
