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
 * the public function, by at least a kilobyte, with GCC and Clang at -O0, -O1,
 * -O2, -O3, -Og and -Os: check-burn-depth fails otherwise. The deepest by far
 * is GCC at -O0 on arm64, where signing used about 8.5 KB (P-256), 8.9 KB
 * (P-384) and 9.4 KB (P-521); an optimized build uses two thirds of that or
 * less. */
#define P256_BURN_BYTES 10752u
#define P384_BURN_BYTES 10752u
#define P521_BURN_BYTES 10752u
/* X25519 and Ed25519, whose field elements are sixteen 64-bit limbs. The
 * deepest, an Ed25519 signature, used about 6.3 KB. */
#define CURVE25519_BURN_BYTES 8192u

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
