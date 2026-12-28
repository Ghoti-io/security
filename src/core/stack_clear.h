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
 * Clearing the stack below a public function that handles a secret and is not
 * one of the public-key ones, which have theirs in src/ec/burn.h and
 * src/rsa/rsa_key.h.
 *
 * The body of such a function wipes what it names. What it cannot name is a
 * compiler's: a register saved across a call, a value spilled where there
 * was no register for it, at -O0 the arguments every helper keeps in its
 * frame. Those are chaining values, message words, round keys and padded
 * keys, and they are below the public function's frame once the body has
 * returned. So the public function is
 *
 *     return registers_clear_then(stack_clear_X_then(body(...)));
 *
 * with the body out of line, and each of these overwrites its family's depth
 * below that frame and returns what it was given. It is once for each public
 * call: code in the library calls the bodies (src/core/unwrapped.h).
 *
 * A depth is measured, not reasoned: check-burn-depth holds every call to one
 * clear that reaches 1,024 bytes past everything the call used.
 */

#ifndef GHOTI_IO_GSEC_CORE_STACK_CLEAR_H
#define GHOTI_IO_GSEC_CORE_STACK_CLEAR_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>

#include "internal_names.h"

/** SHA-1, the SHA-2 family and MD5. */
GSEC_Result stack_clear_hash_then(GSEC_Result result);
/** HMAC, HKDF and PBKDF2, which run a hash below their own state. */
GSEC_Result stack_clear_mac_then(GSEC_Result result);
/** AES in every mode. */
GSEC_Result stack_clear_aes_then(GSEC_Result result);
/** ChaCha20-Poly1305. */
GSEC_Result stack_clear_chacha_then(GSEC_Result result);
/** DES, Triple DES, RC2 and RC4. */
GSEC_Result stack_clear_cipher_then(GSEC_Result result);
/** scrypt and Argon2, the latter's blocks of 1 KiB on the stack. */
GSEC_Result stack_clear_kdf_then(GSEC_Result result);
/** bcrypt, whose S-boxes are 4 KiB of its frame. */
GSEC_Result stack_clear_bcrypt_then(GSEC_Result result);
/** RSA encryption: the key is public and the message is not. */
GSEC_Result stack_clear_rsa_encrypt_then(GSEC_Result result);
/** A hash or HMAC update that only copies into the context's block. */
GSEC_Result stack_clear_buffered_then(GSEC_Result result);

/** Whether @p n more bytes leave a block of @p block, @p block_len of it
 *  used, short of full: the update then only copies, and compresses nothing.
 *  Every value here is a length, and public. */
static inline int stack_clear_buffers(
    size_t block_len, size_t block, size_t n) {
  return block_len < block && n < block - block_len;
}

/* The clear of a hash or HMAC update. On 32-bit Arm, where the clear is most
 * of what a short update costs, one that only copies into the block clears
 * less. Elsewhere every update clears its family's depth.
 * GSEC_SHALLOW_UPDATE takes the Arm arm on any target, which is how
 * check-burn-depth holds the choice on a host that is not Arm. */
#if defined(__arm__) || defined(GSEC_SHALLOW_UPDATE)
#define stack_clear_hash_update_then(buffers, call) \
  ((buffers) ? stack_clear_buffered_then(call) : stack_clear_hash_then(call))
#define stack_clear_mac_update_then(buffers, call) \
  ((buffers) ? stack_clear_buffered_then(call) : stack_clear_mac_then(call))
#else
/* The helper is named where the compiler still counts a use and never calls
 * it: named only in sizeof, Clang warns that it is not needed. */
#define stack_clear_hash_update_then(buffers, call) \
  ((void)(0 && (buffers)), stack_clear_hash_then(call))
#define stack_clear_mac_update_then(buffers, call) \
  ((void)(0 && (buffers)), stack_clear_mac_then(call))
#endif

#endif /* GHOTI_IO_GSEC_CORE_STACK_CLEAR_H */
