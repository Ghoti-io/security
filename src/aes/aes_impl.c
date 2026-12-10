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
 * Choosing an AES implementation at run time. The processor is asked once,
 * and the answer is kept. See aes_impl.h for what each answer requires.
 */

#include "aes_impl.h"

#include <ghoti.io/security/secret.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/once.h>

#ifdef AES_HAVE_X86
#include <cpuid.h>
#endif
#ifdef AES_HAVE_ARM
#include <sys/auxv.h>
#ifndef HWCAP_AES
#define HWCAP_AES (1ul << 3)
#endif
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1ul << 4)
#endif
#endif

#ifdef AES_HAVE_X86
/* XGETBV with ECX = 0. Executed only when CPUID says OSXSAVE, because the
 * instruction is undefined until the operating system has enabled it. */
static uint64_t read_xcr0(void) {
  uint32_t lo;
  uint32_t hi;

  __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0u));
  return ((uint64_t)hi << 32) | lo;
}
#endif

void aes_impl_read_facts(AesCpuFacts * facts) {
  AesCpuFacts none = { AES_IMPL_PORTABLE, 0, 0, 0, 0, 0, 0, 0, 0 };

  *facts = none;
#ifdef AES_HAVE_X86
  {
    unsigned a = 0;
    unsigned b = 0;
    unsigned c = 0;
    unsigned d = 0;

    facts->arch = AES_IMPL_X86;
    if (__get_cpuid(1u, &a, &b, &c, &d)) {
      facts->x86_aes = (c >> 25) & 1u;
      facts->x86_pclmul = (c >> 1) & 1u;
      facts->x86_ssse3 = (c >> 9) & 1u;
      facts->x86_osxsave = (c >> 27) & 1u;
    }
    if (facts->x86_osxsave) {
      facts->x86_xcr0 = read_xcr0();
    }
    facts->x86_vex = aes_x86_vex();
  }
#endif
#ifdef AES_HAVE_ARM
  {
    unsigned long caps = getauxval(AT_HWCAP);

    facts->arch = AES_IMPL_ARM;
    facts->arm_aes = (caps & HWCAP_AES) != 0;
    facts->arm_pmull = (caps & HWCAP_PMULL) != 0;
  }
#endif
}

unsigned aes_impl_decide(const AesCpuFacts * facts) {
  if (facts->arch == AES_IMPL_X86) {
    int cpu = facts->x86_aes && facts->x86_pclmul && facts->x86_ssse3;
    /* SDM volume 2, table 2-21: a VEX-encoded instruction is #UD unless
     * CR4.OSXSAVE is set and XCR0[2:1] is 11b. A legacy SSE one needs only
     * CR4.OSFXSR, which an x86-64 process cannot run without. */
    int os = !facts->x86_vex ||
        (facts->x86_osxsave && (facts->x86_xcr0 & 6u) == 6u);

    return cpu && os ? AES_IMPL_X86 : AES_IMPL_PORTABLE;
  }
  if (facts->arch == AES_IMPL_ARM) {
    return facts->arm_aes && facts->arm_pmull ? AES_IMPL_ARM :
        AES_IMPL_PORTABLE;
  }
  return AES_IMPL_PORTABLE;
}

const char * aes_impl_name(unsigned impl) {
  switch (impl) {
  case AES_IMPL_PORTABLE:
    return "portable";
  case AES_IMPL_X86:
    return "x86-aesni";
  case AES_IMPL_ARM:
    return "arm64-ce";
  default:
    return "unknown";
  }
}

#define AES_SCRUB_BYTES 4096u

/* Not inlined, so the array is below the caller's frame and not in it. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
void aes_scrub_stack(void) {
  unsigned char below[AES_SCRUB_BYTES];

  gsec_wipe(below, sizeof below);
}

int aes_impl_built(unsigned impl) {
  switch (impl) {
  case AES_IMPL_PORTABLE:
    return 1;
#ifdef AES_HAVE_X86
  case AES_IMPL_X86:
    return 1;
#endif
#ifdef AES_HAVE_ARM
  case AES_IMPL_ARM:
    return 1;
#endif
  default:
    return 0;
  }
}

static GCU_Once detected_once = GCU_ONCE_INIT;
static unsigned detected = AES_IMPL_PORTABLE;
static GCU_Atomic_Int forced;

static void detect(void) {
  AesCpuFacts facts;

  aes_impl_read_facts(&facts);
  detected = aes_impl_decide(&facts);
  gcu_atomic_int_init(&forced, (int32_t)AES_IMPL_COUNT);
}

/* A failed once leaves the portable answer, which every target can run. */
static void ensure_detected(void) {
  (void)gcu_once(&detected_once, detect);
}

int aes_impl_usable(unsigned impl, const char ** why) {
  const char * reason = NULL;

  ensure_detected();
  if (!aes_impl_built(impl)) {
    reason = impl < AES_IMPL_COUNT ?
        "not built for this target" : "not an implementation";
  } else if (impl != AES_IMPL_PORTABLE && impl != detected) {
    reason = "this processor or operating system does not offer the "
        "instructions";
  }
  if (why != NULL) {
    *why = reason;
  }
  return reason == NULL;
}

unsigned aes_impl_current(void) {
  int32_t f;

  ensure_detected();
  f = gcu_atomic_int_load(&forced);
  return f >= 0 && (uint32_t)f < AES_IMPL_COUNT ? (unsigned)f : detected;
}

void aes_impl_redetect(const AesCpuFacts * facts) {
  AesCpuFacts here;

  ensure_detected();
  if (facts == NULL) {
    aes_impl_read_facts(&here);
    facts = &here;
  }
  detected = aes_impl_decide(facts);
  gcu_atomic_int_store(&forced, (int32_t)AES_IMPL_COUNT);
}

int aes_impl_force(unsigned impl) {
  ensure_detected();
  if (impl == AES_IMPL_AUTO) {
    gcu_atomic_int_store(&forced, (int32_t)AES_IMPL_COUNT);
    return 1;
  }
  if (!aes_impl_usable(impl, NULL)) {
    return 0;
  }
  gcu_atomic_int_store(&forced, (int32_t)impl);
  return 1;
}
