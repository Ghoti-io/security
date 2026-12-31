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
 * Private-key operations on a stack of the library's own.
 *
 * A clear below a public function (src/ec/burn.h, src/rsa/rsa_key.h) reaches
 * a fixed depth, and only the stack the call ran on. A signal delivered during
 * the call writes every register, secrets among them, below the frame it
 * interrupted, which may be past that depth, or on an alternate signal stack
 * that nothing clears. So where the platform allows it, a private-key
 * operation runs on a stack that belongs to the library, one for each thread,
 * and everything it and any signal handler wrote there is zeroed before the
 * call returns.
 *
 * The public function stays
 *
 *     return registers_clear_then(name_body_private(...));
 *
 * where GSEC_ON_PRIVATE_STACK(name_body, ...) wrote name_body_private. Where
 * there is no private stack the operation runs on the caller's stack, as it
 * would without this file, and name_body's own clear is what protects it.
 */

#ifndef GHOTI_IO_GSEC_CORE_PRIVATE_STACK_H
#define GHOTI_IO_GSEC_CORE_PRIVATE_STACK_H

#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>

#include "internal_names.h"
#include "registers.h"

/* The library's stack needs a context switch, which cutil's fibers have, and
 * POSIX signal masks and alternate signal stacks. Windows is not ported, and
 * cutil has no fibers on macOS. GSEC_NO_PRIVATE_STACK builds the library
 * without it. */
#if GCU_FIBER_SUPPORTED && defined(__ELF__) && !defined(_WIN32) &&             \
    (defined(__GNUC__) || defined(__clang__)) &&                               \
    !defined(GSEC_NO_PRIVATE_STACK)
#define GSEC_PRIVATE_STACK 1
#else
#define GSEC_PRIVATE_STACK 0
#endif

/** An operation, with its arguments behind a pointer. */
typedef GSEC_Result (*private_stack_fn)(void * args);

/**
 * Whether a call runs where it is made: the thread is already on its private
 * stack, or the private stacks are switched off (private_stack_set_off). A
 * call then goes straight to its body, so that what is left on the caller's
 * stack is what a build without private stacks leaves.
 */
int private_stack_in_place(void);

/** Run fn(args) on the calling thread's private stack, and wipe that stack.
 *  It runs on the current stack instead when there is no private stack, when
 *  one cannot be allocated, when the thread is already in such a call (one
 *  operation inside another, or a signal handler calling in), and when the
 *  caller is on its alternate signal stack. fn runs exactly once. */
GSEC_Result private_stack_run(private_stack_fn fn, void * args);

/** Allocate the calling thread's private stack now. */
GSEC_Result private_stack_prepare(void);

/* For the tests, which link the archive: the stack scans have to run a call
 * on a stack of their own, and the tests of this file have to see it work. */

/** While set, every thread runs operations on the caller's stack. */
void private_stack_set_off(int value);
/** What the library's destructor does: free the calling thread's stacks and
 *  make no more. */
void private_stack_close(void);
/** How many operations the calling thread has run on its private stack. */
unsigned long private_stack_runs(void);
/** The lowest byte of the calling thread's private stack and how much above it
 *  is wiped, and the same of the substitute alternate signal stack, or NULL.
 *  Between calls every byte of either range is zero. The stack is NULL until a
 *  call has run on it. Returns 0 when the thread has no private stack. */
int private_stack_ranges(const unsigned char ** stack, size_t * stack_size,
    const unsigned char ** alt, size_t * alt_size);

/* One (type, name) pair at a time through a list of up to sixteen. */
#define GSEC_PS_2(m, s, t, n) m(t, n)
#define GSEC_PS_4(m, s, t, n, ...) m(t, n) s() GSEC_PS_2(m, s, __VA_ARGS__)
#define GSEC_PS_6(m, s, t, n, ...) m(t, n) s() GSEC_PS_4(m, s, __VA_ARGS__)
#define GSEC_PS_8(m, s, t, n, ...) m(t, n) s() GSEC_PS_6(m, s, __VA_ARGS__)
#define GSEC_PS_10(m, s, t, n, ...) m(t, n) s() GSEC_PS_8(m, s, __VA_ARGS__)
#define GSEC_PS_12(m, s, t, n, ...) m(t, n) s() GSEC_PS_10(m, s, __VA_ARGS__)
#define GSEC_PS_14(m, s, t, n, ...) m(t, n) s() GSEC_PS_12(m, s, __VA_ARGS__)
#define GSEC_PS_16(m, s, t, n, ...) m(t, n) s() GSEC_PS_14(m, s, __VA_ARGS__)
#define GSEC_PS_18(m, s, t, n, ...) m(t, n) s() GSEC_PS_16(m, s, __VA_ARGS__)
#define GSEC_PS_20(m, s, t, n, ...) m(t, n) s() GSEC_PS_18(m, s, __VA_ARGS__)
#define GSEC_PS_22(m, s, t, n, ...) m(t, n) s() GSEC_PS_20(m, s, __VA_ARGS__)
#define GSEC_PS_24(m, s, t, n, ...) m(t, n) s() GSEC_PS_22(m, s, __VA_ARGS__)
#define GSEC_PS_26(m, s, t, n, ...) m(t, n) s() GSEC_PS_24(m, s, __VA_ARGS__)
#define GSEC_PS_28(m, s, t, n, ...) m(t, n) s() GSEC_PS_26(m, s, __VA_ARGS__)
#define GSEC_PS_30(m, s, t, n, ...) m(t, n) s() GSEC_PS_28(m, s, __VA_ARGS__)
#define GSEC_PS_32(m, s, t, n, ...) m(t, n) s() GSEC_PS_30(m, s, __VA_ARGS__)
#define GSEC_PS_PICK(_1, _2, _3, _4, _5, _6, _7, _8, _9, _10, _11, _12, _13,   \
    _14, _15, _16, _17, _18, _19, _20, _21, _22, _23, _24, _25, _26, _27, _28, \
    _29, _30, _31, _32, which, ...)                                            \
  which
#define GSEC_PS_EACH(m, s, ...)                                                \
  GSEC_PS_PICK(__VA_ARGS__, GSEC_PS_32, odd, GSEC_PS_30, odd, GSEC_PS_28, odd, \
      GSEC_PS_26, odd, GSEC_PS_24, odd, GSEC_PS_22, odd, GSEC_PS_20, odd,      \
      GSEC_PS_18, odd, GSEC_PS_16, odd, GSEC_PS_14, odd, GSEC_PS_12, odd,      \
      GSEC_PS_10, odd, GSEC_PS_8, odd, GSEC_PS_6, odd, GSEC_PS_4, odd,         \
      GSEC_PS_2, odd, unused)(m, s, __VA_ARGS__)

#define GSEC_PS_COMMA() ,
#define GSEC_PS_NOTHING()
#define GSEC_PS_PARAM(t, n) t n
#define GSEC_PS_FIELD(t, n) t n;
#define GSEC_PS_NAME(t, n) n
#define GSEC_PS_TAKE(t, n) a->n

/**
 * GSEC_ON_PRIVATE_STACK(body, type1, name1, type2, name2, ...) defines
 * body_private, which has body's parameters and runs it through
 * private_stack_run. The arguments go by way of a structure on the caller's
 * stack, which holds what was passed: pointers and lengths, and no secret.
 */
#if GSEC_PRIVATE_STACK
#define GSEC_ON_PRIVATE_STACK(body, ...)                                       \
  typedef struct {                                                             \
    GSEC_PS_EACH(GSEC_PS_FIELD, GSEC_PS_NOTHING, __VA_ARGS__)                  \
  } body##_args;                                                               \
  static GSEC_Result body##_thunk(void * p) {                                  \
    const body##_args * a = (const body##_args *)p;                            \
    return body(GSEC_PS_EACH(GSEC_PS_TAKE, GSEC_PS_COMMA, __VA_ARGS__));       \
  }                                                                            \
  __attribute__((noinline)) static GSEC_Result body##_move(                    \
      GSEC_PS_EACH(GSEC_PS_PARAM, GSEC_PS_COMMA, __VA_ARGS__)) {               \
    body##_args args = {                                                       \
        GSEC_PS_EACH(GSEC_PS_NAME, GSEC_PS_COMMA, __VA_ARGS__)};               \
    return private_stack_run(body##_thunk, &args);                             \
  }                                                                            \
  __attribute__((noinline)) static GSEC_Result body##_private(                 \
      GSEC_PS_EACH(GSEC_PS_PARAM, GSEC_PS_COMMA, __VA_ARGS__)) {               \
    if (private_stack_in_place()) {                                            \
      return body(GSEC_PS_EACH(GSEC_PS_NAME, GSEC_PS_COMMA, __VA_ARGS__));     \
    }                                                                          \
    return body##_move(                                                        \
        GSEC_PS_EACH(GSEC_PS_NAME, GSEC_PS_COMMA, __VA_ARGS__));               \
  }
#else
#define GSEC_ON_PRIVATE_STACK(body, ...)                                       \
  static inline GSEC_Result body##_private(                                    \
      GSEC_PS_EACH(GSEC_PS_PARAM, GSEC_PS_COMMA, __VA_ARGS__)) {               \
    return body(GSEC_PS_EACH(GSEC_PS_NAME, GSEC_PS_COMMA, __VA_ARGS__));       \
  }
#endif

#endif /* GHOTI_IO_GSEC_CORE_PRIVATE_STACK_H */
