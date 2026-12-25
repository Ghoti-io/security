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
 * The P-256 half of ECDSA verification, in variable time. Public inputs
 * only: check-secret fails when anything else in src/ names it.
 */

#ifndef GHOTI_IO_GSEC_P256_VARTIME_H
#define GHOTI_IO_GSEC_P256_VARTIME_H

#include <ghoti.io/security/macros.h>

#include "p256_point.h"

/** 1 when u1 G + u2 q is not the identity and its x coordinate, reduced
 *  modulo the group order, is r. q is a decoded point, and r is in the range
 *  1 to the order minus 1. */
int p256_verify_vartime(const unsigned char u1[32],
    const unsigned char u2[32], const p256_point * q,
    const unsigned char r[32]);

#endif /* GHOTI_IO_GSEC_P256_VARTIME_H */
