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
 * For tools/check-registers-asm.py only, which compiles the register clears
 * for targets whose C library is not installed.
 */

#ifndef GSEC_ASM_STUB_AUXV_H
#define GSEC_ASM_STUB_AUXV_H

#define AT_HWCAP 16
unsigned long getauxval(unsigned long type);

#endif /* GSEC_ASM_STUB_AUXV_H */
