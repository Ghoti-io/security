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
 * @file secret.h
 *
 * Constant-time comparison, wiping, and the marks the constant-time gate reads.
 *
 * ::gsec_equal is the comparison every MAC, tag, and verifier in this library
 * uses. `memcmp` on those bytes is a defect: it returns at the first
 * differing byte, and that timing is the secret. `tools/check-secret.py`
 * rejects `memcmp` anywhere under `src/`.
 *
 * ::gsec_poison and ::gsec_unpoison are how a test tells memcheck which bytes
 * are secret. In a normal build they do nothing. Built with `GSEC_CT_TEST`
 * (`make check-ct`) they issue Valgrind client requests. Marking the secret
 * is the documentation of what is secret.
 */

#ifndef GHOTI_IO_GSEC_SECRET_H
#define GHOTI_IO_GSEC_SECRET_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Compare two regions without branching on their contents.
 *
 * The length is public: the loop always runs `n` times, and a difference in
 * the first byte takes the same path as a difference in the last. The result
 * is a status, not a boolean. ::GSEC_OK and ::GSEC_ERR_MISMATCH are the two
 * answers a well-formed call can give, and a missing `!` cannot invert them.
 *
 * A NULL pointer with `n > 0` is ::GSEC_ERR_INVALID and returns before any
 * byte is read. The pointer is the caller's, not a secret. `n == 0` is equal,
 * including when either pointer is NULL: there is nothing to compare.
 *
 * @param a First region. NULL only when @p n is 0.
 * @param b Second region. NULL only when @p n is 0.
 * @param n Number of bytes. Public.
 * @return ::GSEC_OK if every byte matches, ::GSEC_ERR_MISMATCH if any byte
 *   differs, or ::GSEC_ERR_INVALID if a pointer is NULL and @p n is not 0.
 */
GSEC_API GSEC_Result gsec_equal(const void * a, const void * b, size_t n);

/**
 * @brief Overwrite a region with zeros in a way the compiler cannot delete.
 *
 * The call goes through a volatile function pointer, so the compiler cannot
 * see that the callee is `memset` and cannot delete the write as a dead
 * store. That is the whole function: a secret that survives in a register or
 * on the stack after the caller is finished with it is still a secret.
 *
 * NULL with `n > 0` is ::GSEC_ERR_INVALID and writes nothing. NULL with
 * `n == 0`, and a non-NULL pointer with `n == 0`, succeed and write nothing.
 *
 * @param p Region to overwrite. NULL only when @p n is 0.
 * @param n Number of bytes.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID if @p p is NULL and @p n is not 0.
 */
GSEC_API GSEC_Result gsec_wipe(void * p, size_t n);

/**
 * @brief Mark a region secret for the constant-time gate.
 *
 * In a `GSEC_CT_TEST` build this is `VALGRIND_MAKE_MEM_UNDEFINED`: memcheck
 * then reports a conditional jump or a memory index that depends on these
 * bytes. In every other build it does nothing, so a caller can leave the
 * marks in test code without an `#ifdef`. NULL is ignored.
 *
 * @param p Region to mark. NULL is ignored.
 * @param n Number of bytes. Zero is ignored.
 */
GSEC_API void gsec_poison(void * p, size_t n);

/**
 * @brief Mark a region public for the constant-time gate.
 *
 * The counterpart of ::gsec_poison, for a result the caller is about to
 * branch on. ::gsec_equal and ::gsec_wipe already do this for the status and
 * the wiped bytes when the library itself is built with `GSEC_CT_TEST`.
 * NULL is ignored.
 *
 * @param p Region to mark. NULL is ignored.
 * @param n Number of bytes. Zero is ignored.
 */
GSEC_API void gsec_unpoison(void * p, size_t n);

/**
 * @brief Zero every register that a function may destroy.
 *
 * For code that handles a secret itself: a key being encoded, or a plaintext
 * being copied. A function returns with what it last moved still in registers,
 * vector registers among them, and from there a value reaches memory when a
 * signal is delivered or a later call saves them. Call this after the last
 * instruction that touches the secret. Every function of this library that
 * handles a secret already ends this way. Registers that a callee must
 * preserve keep the caller's values, and stack memory is not touched:
 * ::gsec_wipe is for that. What is reached on each processor is in the
 * library's design document.
 *
 * @return ::GSEC_OK.
 */
GSEC_API GSEC_Result gsec_registers_clear(void);

/**
 * @brief Allocate the calling thread's private stack now.
 *
 * Where the platform allows it, every function of this library that uses a
 * private or secret key (ECDSA, Ed25519, ECDH and X25519 with their key
 * generation and public keys, the RSA private-key operations, key generation
 * and private key objects, ML-KEM key generation and decapsulation, ML-DSA and
 * SLH-DSA key generation, signing and public keys) runs on a stack that the
 * library owns, one for each thread, and zeroes what it wrote there before it
 * returns. That includes what a signal handler run during the call left, a
 * copy of every register among it. Verification and encryption to a public key
 * stay on the caller's stack.
 *
 * A thread's stack is made by its first such call and freed when the thread
 * ends. This makes it ahead of time, so that the first call is not slower than
 * the rest and so that a program can learn whether it has one: a call that
 * cannot allocate it does not fail, but runs on the caller's stack and clears
 * a fixed depth of it, as every call does where there is no private stack
 * (Windows, macOS, and processors for which cutil has no fibers). The library's
 * design document says what each of the two covers.
 *
 * Allocating takes memory from the C library and from the system, so it is not
 * safe in a signal handler. A program that signs in one calls this first, on
 * each thread that may run the handler.
 *
 * A signal handler run during the operation runs on the private stack, or on
 * the library's stand-in for the thread's alternate signal stack, and so does a
 * `malloc` of the program's if the library calls it there. Neither may leave by
 * `longjmp`, by throwing or by `pthread_exit`, and a `malloc` that yields a
 * cutil fiber is resumed at once.
 *
 * @return ::GSEC_OK, ::GSEC_ERR_OOM when the stack cannot be allocated, or
 *   ::GSEC_ERR_UNSUPPORTED where there are no private stacks or they have been
 *   disabled.
 */
GSEC_API GSEC_Result gsec_private_stack_prepare(void);

/**
 * Run every later private-key call of the process on the caller's stack, with
 * the fixed clears it has where there are no private stacks.
 *
 * For a program that cannot have a library switch stacks under it: one with a
 * collector or a profiler that expects every thread's stack pointer to lie in
 * the stack the thread was made with, one under a system call filter that does
 * not allow `sigaltstack`, `rt_sigprocmask` or `mmap` in a signing thread, or
 * one with its own reasons. It gives up what the private stacks are for: what a
 * signal handler run during a call saves is then cleared only as far down as
 * the fixed clear reaches, and not at all on an alternate signal stack.
 *
 * It lasts as long as the process, and applies to every thread and to every
 * user of the library in it: there is no way to turn the stacks back on. Call
 * it before the first private-key call. A call already running finishes on its
 * private stack, and a stack already made is freed when its thread ends. It
 * makes no system call and is safe in a signal handler.
 *
 * @return ::GSEC_OK, also where there are no private stacks to disable.
 */
GSEC_API GSEC_Result gsec_private_stack_disable(void);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_SECRET_H */
