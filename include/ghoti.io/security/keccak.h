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
 * @file keccak.h
 *
 * The state of a Keccak sponge, which the SHA-3 and SHAKE contexts hold. It
 * is declared so that those contexts can live in caller-owned memory. There
 * is no function here: use <ghoti.io/security/sha3.h> and
 * <ghoti.io/security/shake.h>.
 */

#ifndef GHOTI_IO_GSEC_KECCAK_H
#define GHOTI_IO_GSEC_KECCAK_H

#include <ghoti.io/security/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief A Keccak-f[1600] sponge. Do not read or write the fields.
 */
typedef struct GSEC_Keccak {
  uint64_t a[25];       ///< The state. Secret when the input is.
  size_t rate;          ///< Bytes of a block.
  size_t pos;           ///< Bytes of the current block already used.
  unsigned char domain; ///< The suffix bits of the function (FIPS 202 6).
} GSEC_Keccak;

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_KECCAK_H */
