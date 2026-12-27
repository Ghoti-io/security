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
 * In a file of its own, so that no caller can see into it: each clear is then
 * a call, made from the public function's frame, whose own frame and array
 * lie where the body's frames were.
 */

#include "burn_probe.h"
#include "stack_clear.h"

#define HASH_CLEAR_BYTES 3072u
#define MAC_CLEAR_BYTES 5120u
#define AES_CLEAR_BYTES 5120u
#define CHACHA_CLEAR_BYTES 2560u
#define CIPHER_CLEAR_BYTES 2048u
#define KDF_CLEAR_BYTES 13312u
#define BCRYPT_CLEAR_BYTES 7168u
#define RSA_ENCRYPT_CLEAR_BYTES 12288u
/* Overridden only by check-burn-depth-arm, to see itself fail. */
#ifndef GSEC_BUFFERED_CLEAR_BYTES
#define GSEC_BUFFERED_CLEAR_BYTES 1536u
#endif

GSEC_OUT_OF_LINE GSEC_Result stack_clear_hash_then(GSEC_Result result) {
  GSEC_BURN_STACK(HASH_CLEAR_BYTES);
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_mac_then(GSEC_Result result) {
  GSEC_BURN_STACK(MAC_CLEAR_BYTES);
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_aes_then(GSEC_Result result) {
  GSEC_BURN_STACK(AES_CLEAR_BYTES);
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_chacha_then(GSEC_Result result) {
  GSEC_BURN_STACK(CHACHA_CLEAR_BYTES);
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_cipher_then(GSEC_Result result) {
  GSEC_BURN_STACK(CIPHER_CLEAR_BYTES);
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_kdf_then(GSEC_Result result) {
  GSEC_BURN_STACK(KDF_CLEAR_BYTES);
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_bcrypt_then(GSEC_Result result) {
  GSEC_BURN_STACK(BCRYPT_CLEAR_BYTES);
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_buffered_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_BUFFERED_CLEAR_BYTES);
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_rsa_encrypt_then(GSEC_Result result) {
  GSEC_BURN_STACK(RSA_ENCRYPT_CLEAR_BYTES);
  return result;
}
