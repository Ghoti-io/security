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
 * The functions an instrumented build calls, for `make check-registers-cross`.
 * In a file of their own, which is built without instrumentation.
 *
 * Copyright 2026 by Corey Pennycuff
 */

void __cyg_profile_func_enter(void * function, void * site);
void __cyg_profile_func_exit(void * function, void * site);
void __sanitizer_cov_trace_pc(void);

void __cyg_profile_func_enter(void * function, void * site) {
  (void)function;
  (void)site;
}

void __cyg_profile_func_exit(void * function, void * site) {
  (void)function;
  (void)site;
}

void __sanitizer_cov_trace_pc(void) {
}
