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
 * The clear below an RSA private call. Its own file, so that no caller can see
 * into it and drop the call.
 */

#include "rsa_key.h"

#include "../core/burn_probe.h"

/* Deeper than anything a private call or the key constructor reaches below its
 * entry point: tests/unit/test_rsa_stack.cpp fails when a call reaches past it,
 * and prints how deep the call went. */
#ifndef RSA_BURN_BYTES
#if defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define RSA_BURN_BYTES 25600u
#elif defined(__powerpc64__) || (defined(__sparc__) && defined(__arch64__))
#define RSA_BURN_BYTES 25344u
#elif defined(__s390x__)
#define RSA_BURN_BYTES 24832u
#else
#define RSA_BURN_BYTES 24576u
#endif
#endif

void rsa_burn(void) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_RSA, RSA_BURN_BYTES));
}
