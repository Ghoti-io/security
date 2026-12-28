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
 * Its own file, so that no caller can see into it and drop the call.
 */

#include "burn.h"

#include "../core/burn_probe.h"

/* Each is deeper than anything a secret operation on its curve reaches below
 * the public function, by a kilobyte or more: check-burn-depth measures it on
 * the host, and check-burn-depth-cross on every other target. 32-bit Arm,
 * s390x and PowerPC have deeper frames and figures of their own. */
#if defined(__thumb__) && !defined(__thumb2__)
#define P256_BURN_BYTES 14336u
#define P384_BURN_BYTES 17408u
#define P521_BURN_BYTES 35840u
#elif defined(__arm__)
#define P256_BURN_BYTES 14336u
#define P384_BURN_BYTES 14336u
#define P521_BURN_BYTES 14336u
#elif defined(__s390x__)
#define P256_BURN_BYTES 13312u
#define P384_BURN_BYTES 21504u
#define P521_BURN_BYTES 23552u
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define P256_BURN_BYTES 10752u
#define P384_BURN_BYTES 10752u
#define P521_BURN_BYTES 18432u
#elif defined(__powerpc64__)
#define P256_BURN_BYTES 10752u
#define P384_BURN_BYTES 10752u
#define P521_BURN_BYTES 12288u
#elif defined(__powerpc__)
/* What GCC without optimization needs; with it the calls stay far shallower. */
#define P256_BURN_BYTES 15360u
#define P384_BURN_BYTES 15360u
#define P521_BURN_BYTES 15360u
#else
#define P256_BURN_BYTES 10752u
#define P384_BURN_BYTES 10752u
#define P521_BURN_BYTES 10752u
#endif

/* X25519 and Ed25519, whose field elements are sixteen 64-bit limbs. The
 * deepest, an Ed25519 signature, used about 6.3 KB, and 8.1 KB on SPARC V9. */
#if defined(__sparc__) && defined(__arch64__)
#define CURVE25519_BURN_BYTES 8448u
#else
#define CURVE25519_BURN_BYTES 8192u
#endif

/* For check-burn-depth-cross, to see its checks fail. */
#ifdef GSEC_CURVE_CLEAR_BYTES
#undef P256_BURN_BYTES
#undef P384_BURN_BYTES
#undef P521_BURN_BYTES
#define P256_BURN_BYTES GSEC_CURVE_CLEAR_BYTES
#define P384_BURN_BYTES GSEC_CURVE_CLEAR_BYTES
#define P521_BURN_BYTES GSEC_CURVE_CLEAR_BYTES
#endif

void p256_burn(void) {
  GSEC_BURN_STACK(P256_BURN_BYTES);
}

void p384_burn(void) {
  GSEC_BURN_STACK(P384_BURN_BYTES);
}

void p521_burn(void) {
  GSEC_BURN_STACK(P521_BURN_BYTES);
}

void curve25519_burn(void) {
  GSEC_BURN_STACK(CURVE25519_BURN_BYTES);
}
