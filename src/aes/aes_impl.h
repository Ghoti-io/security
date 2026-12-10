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
 * Which AES and GHASH implementation a key uses, and how that is chosen.
 *
 * There are three: the portable code (bit-sliced AES, integer-multiplier
 * GHASH), AES-NI with PCLMULQDQ on x86-64, and the ARMv8 Cryptographic
 * Extension (AESE, AESD, AESMC, AESIMC, PMULL, PMULL2) on arm64. Init picks
 * the best one the processor and the operating system can run, records it in
 * the context, and every later call on that context uses it, so a schedule is
 * only ever read by the code that wrote it. The portable code is kept on every
 * target and is the oracle the other two are tested against.
 *
 * The force selector exists for the tests and the benchmark, which have to
 * run every implementation on any host: the dispatch alone would test only
 * the one the host picks. It is not exported from the shared library.
 *
 * Intel SDM volume 2 (AESENC, AESDEC, PCLMULQDQ, PSHUFB, CPUID, XGETBV and
 * the type 4 exception table) and Arm's A64 instruction descriptions (FEAT_AES
 * and FEAT_PMULL) are the references for the instruction paths.
 */

#ifndef GHOTI_IO_GSEC_AES_AES_IMPL_H
#define GHOTI_IO_GSEC_AES_AES_IMPL_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <ghoti.io/security/aes.h>

#include <stddef.h>
#include <stdint.h>

/** The portable code. Every target has it. */
#define AES_IMPL_PORTABLE 0u
/** AES-NI and PCLMULQDQ, on x86-64. */
#define AES_IMPL_X86 1u
/** The ARMv8 Cryptographic Extension, on arm64. */
#define AES_IMPL_ARM 2u
/**
 * How many implementations there are. A sweep over them spells this, never
 * a number, so one added later is not silently left out of it.
 */
#define AES_IMPL_COUNT 3u
/** Passed to aes_impl_force: go back to what the processor supports. */
#define AES_IMPL_AUTO 0xffffffffu

/* Whether this build contains each instruction path. Only the target it
 * runs on can: the x86-64 path on x86-64, the arm64 path on little-endian
 * arm64 Linux, both with a compiler that knows the target attribute.
 * GSEC_AES_PORTABLE_ONLY leaves both out.
 *
 * The arm64 path moves blocks and GHASH words between memory and vector
 * registers by lanes whose order it takes from a little-endian load, and it
 * has been run only little-endian, so a big-endian arm64 build (aarch64_be,
 * which has no __AARCH64EL__) gets the portable code. */
#if !defined(GSEC_AES_PORTABLE_ONLY) && defined(__x86_64__) && \
    (defined(__GNUC__) || defined(__clang__))
#define AES_HAVE_X86 1
#endif
#if !defined(GSEC_AES_PORTABLE_ONLY) && defined(__aarch64__) && \
    defined(__AARCH64EL__) && \
    (defined(__GNUC__) || defined(__clang__)) && defined(__linux__)
#define AES_HAVE_ARM 1
#endif

/**
 * What the processor and the operating system say, as the decision reads it.
 * Kept apart from the reading so the decision can be tested with facts no
 * test host has.
 */
typedef struct AesCpuFacts {
  /** AES_IMPL_X86 or AES_IMPL_ARM for the target that was read, or
   * AES_IMPL_PORTABLE when there was nothing to read. */
  unsigned arch;
  /* x86-64: CPUID leaf 1, ECX. */
  int x86_aes;        ///< Bit 25, AESNI.
  int x86_pclmul;     ///< Bit 1, PCLMULQDQ.
  int x86_ssse3;      ///< Bit 9, SSSE3 (PSHUFB).
  int x86_osxsave;    ///< Bit 27, OSXSAVE: XGETBV may be executed.
  uint64_t x86_xcr0;  ///< XCR0, read only when OSXSAVE is set.
  int x86_vex;        ///< The x86 path was compiled to VEX encodings.
  /* arm64: what the kernel reports in the auxiliary vector. */
  int arm_aes;        ///< HWCAP_AES.
  int arm_pmull;      ///< HWCAP_PMULL.
} AesCpuFacts;

/**
 * The implementation those facts allow, the fastest first.
 *
 * x86-64: AESNI, PCLMULQDQ and SSSE3 in CPUID. The instructions are executed
 * in their legacy SSE encoding, which needs CR4.OSFXSR from the operating
 * system, and every x86-64 operating system sets it, because its ABI passes
 * floating-point values in XMM registers. A build whose compiler flags turn
 * them into VEX encodings also needs OSXSAVE and XCR0 bits 1 and 2, the
 * SDM's condition for a VEX instruction, and is refused without them.
 *
 * arm64: the kernel's HWCAP_AES and HWCAP_PMULL. Those are the operating
 * system's word that the instructions may be executed, which reading the ID
 * register would not be.
 */
unsigned aes_impl_decide(const AesCpuFacts * facts);

/** The facts for the processor this runs on. */
void aes_impl_read_facts(AesCpuFacts * facts);

/** A short name: "portable", "x86-aesni", "arm64-ce", or "unknown". */
const char * aes_impl_name(unsigned impl);

/** 1 when this build contains @p impl. */
int aes_impl_built(unsigned impl);

/**
 * 1 when @p impl can run here: built, and allowed by the facts. Otherwise 0,
 * and @p why (when not NULL) is a sentence saying which of the two failed.
 */
int aes_impl_usable(unsigned impl, const char ** why);

/** What init chooses now: the forced implementation, or the best usable. */
unsigned aes_impl_current(void);

/**
 * For tests and the benchmark: make init choose @p impl, or AES_IMPL_AUTO to
 * go back to the best usable one. Returns 1, or 0 and changes nothing when
 * @p impl is not usable here. Contexts initialized before the call keep the
 * implementation they were initialized with.
 */
int aes_impl_force(unsigned impl);

/**
 * For tests: decide again, from @p facts, or from the processor when @p facts
 * is NULL, and clear any forced choice. The answer is what
 * aes_impl_usable() and every call on an existing context consult from then
 * on, so a test can show that a context initialized for an implementation the
 * facts no longer allow is refused rather than run. Only while no other
 * thread is in the AES code.
 */
void aes_impl_redetect(const AesCpuFacts * facts);

/**
 * Overwrite the stack below the caller's frame, where the calls it just made
 * kept their locals.
 *
 * Each public function that runs the cipher or GHASH calls this before it
 * returns. The functions it called wipe the arrays they name, but not what
 * the compiler put on the stack without a name: an argument passed in
 * memory, an intrinsic's operand, a register saved across a call. In an
 * unoptimized build every helper keeps its arguments in its frame, and those
 * arguments are round keys and powers of H; in an optimized one a register
 * may be spilled. None of those can be named to be wiped, and all of them are
 * below the caller's frame when the call returns, which is the region this
 * overwrites.
 *
 * AES_SCRUB_BYTES is more than twice the deepest call chain under a public
 * function, measured with -fstack-usage at -O0, the deepest level.
 */
void aes_scrub_stack(void);

/* Each instruction path. A context passed in was initialized for that path.
 * Blocks are whole sixteen-byte blocks; out may equal in. */
#ifdef AES_HAVE_X86
void aes_x86_encrypt(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks);
void aes_x86_decrypt(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks);
void aes_x86_ctr32(const GSEC_Aes * ctx, unsigned char counter[16],
    const unsigned char * in, unsigned char * out, size_t blocks);
void aes_x86_ghash_key(uint64_t key[8], const uint64_t h[2]);
void aes_x86_ghash(uint64_t y[2], const uint64_t key[8],
    const unsigned char * data, size_t blocks);
int aes_x86_vex(void);
#endif
#ifdef AES_HAVE_ARM
void aes_arm_encrypt(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks);
void aes_arm_decrypt(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks);
void aes_arm_ctr32(const GSEC_Aes * ctx, unsigned char counter[16],
    const unsigned char * in, unsigned char * out, size_t blocks);
void aes_arm_ghash_key(uint64_t key[8], const uint64_t h[2]);
void aes_arm_ghash(uint64_t y[2], const uint64_t key[8],
    const unsigned char * data, size_t blocks);
#endif

#endif /* GHOTI_IO_GSEC_AES_AES_IMPL_H */
