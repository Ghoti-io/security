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
 * The SHA-256 compression of FIPS 180-4, for the code here that hashes
 * many short inputs from one saved chaining value. Internal: the exported
 * calls are the ones in <ghoti.io/security/sha256.h>.
 */

#ifndef GHOTI_IO_GSEC_SHA256_ROUNDS_H
#define GHOTI_IO_GSEC_SHA256_ROUNDS_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stdint.h>

/**
 * Compress one block into @p state. @p w and @p s are the caller's scratch.
 * They hold the block afterwards, and the caller wipes them.
 */
void sha256_rounds(uint32_t state[8], const unsigned char block[64],
    uint32_t w[64], uint32_t s[8]);

#endif /* GHOTI_IO_GSEC_SHA256_ROUNDS_H */
