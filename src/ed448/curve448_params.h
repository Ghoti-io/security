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

/* Written by tools/gen-curve448.py. Do not edit. */

#ifndef GHOTI_IO_GSEC_ED448_CURVE448_PARAMS_H
#define GHOTI_IO_GSEC_ED448_CURVE448_PARAMS_H

#include <ghoti.io/security/macros.h>

#include "../ec/mont.h"

#define CURVE448_N 7u

/* p = 2^448 - 2^224 - 1. */
static const gsec_mont CURVE448_P = {
    {0xffffffffffffffffu, 0xffffffffffffffffu, 0xffffffffffffffffu,
    0xfffffffeffffffffu, 0xffffffffffffffffu, 0xffffffffffffffffu,
    0xffffffffffffffffu},
    0x0000000000000001u,
    {0x0000000000000002u, 0x0000000000000000u, 0x0000000000000000u,
    0x0000000300000000u, 0x0000000000000000u, 0x0000000000000000u,
    0x0000000000000000u},
    {0x0000000000000001u, 0x0000000000000000u, 0x0000000000000000u,
    0x0000000100000000u, 0x0000000000000000u, 0x0000000000000000u,
    0x0000000000000000u}};

/* The order of the base point. */
static const gsec_mont CURVE448_L = {
    {0x2378c292ab5844f3u, 0x216cc2728dc58f55u, 0xc44edb49aed63690u,
    0xffffffff7cca23e9u, 0xffffffffffffffffu, 0xffffffffffffffffu,
    0x3fffffffffffffffu},
    0x03bd440fae918bc5u,
    {0xe3539257049b9b60u, 0x7af32c4bc1b195d9u, 0x0d66de2388ea1859u,
    0xae17cf725ee4d838u, 0x1a9cc14ba3c47c44u, 0x2052bcb7e4d070afu,
    0x3402a939f823b729u},
    {0x721cf5b5529eec34u, 0x7a4cf635c8e9c2abu, 0xeec492d944a725bfu,
    0x000000020cd77058u, 0x0000000000000000u, 0x0000000000000000u,
    0x0000000000000000u}};

/* d = -39081, in Montgomery form. */
#define CURVE448_D_LIMBS \
    {0xffffffffffff6756u, 0xffffffffffffffffu, 0xffffffffffffffffu, \
    0xffff6755ffffffffu, 0xffffffffffffffffu, 0xffffffffffffffffu, \
    0xffffffffffffffffu}

/* the base point's x, in Montgomery form. */
#define CURVE448_BX_LIMBS \
    {0x6d35bf93b17aa383u, 0x65fab7bc2914f8feu, 0x7e9b28e44cd37ab7u, \
    0x9be886a7f2ed152au, 0xc7295e6eb444d6fbu, 0x6ef0905d88b9ee96u, \
    0x420685f0ea8836d1u}

/* and its y, in Montgomery form. */
#define CURVE448_BY_LIMBS \
    {0x04ac119c79a99632u, 0x5486da8e9ac23c21u, 0xa98abb416ef259fcu, \
    0x012232506ee00948u, 0xe6acaf94714fa9ddu, 0xf7687a33ab50a1f0u, \
    0xd81f4fba18417765u}

#endif /* GHOTI_IO_GSEC_ED448_CURVE448_PARAMS_H */
