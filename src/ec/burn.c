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

#include <ghoti.io/security/secret.h>

/* Deeper than the field and point operations go: check the stack scan of
 * test_ec_stack.cpp when a frame below a multiplication grows. */
#define BURN_BYTES 4096u

void ec_burn(void) {
  unsigned char below[BURN_BYTES];

  gsec_wipe(below, sizeof below);
}
