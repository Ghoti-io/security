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
 * The frames below a secret computation.
 */

#ifndef GHOTI_IO_GSEC_EC_BURN_H
#define GHOTI_IO_GSEC_EC_BURN_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

/** Wipe the stack below the caller, where the field and scalar operations it
 *  called kept their intermediate limbs. They are too small and too many to
 *  wipe one at a time. A curve has its own depth. A public function that
 *  handles a secret calls this last, itself: a clear further down would miss
 *  what the frames above it left. */
void p256_burn(void);
void p384_burn(void);
void p521_burn(void);
void brainpool_burn(void);
void curve448_burn(void);
void curve25519_burn(void);

#endif /* GHOTI_IO_GSEC_EC_BURN_H */
