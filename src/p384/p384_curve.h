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
 * The names src/ec/point.h takes for P-384.
 */

#ifndef GHOTI_IO_GSEC_P384_CURVE_H
#define GHOTI_IO_GSEC_P384_CURVE_H

#include <ghoti.io/security/macros.h>

#include "p384_point.h"

#define EC(name) p384_ ## name
#define EF(name) fe_p384_ ## name
#define EC_UPPER(name) P384_ ## name
#define EC_FE fe_p384
#define EC_POINT p384_point
#define EC_AFFINE p384_affine
#define EC_BYTES 48u
#define EC_BITS 384u
#define EC_B FE_P384_B
#define EC_WINDOW 5u
#define EC_TABLE 16u

#endif /* GHOTI_IO_GSEC_P384_CURVE_H */
