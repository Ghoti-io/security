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
 * AES on four blocks at once, for the modes that have four to give. One
 * block costs the same as four.
 */

#ifndef GHOTI_IO_GSEC_AES_BATCH_H
#define GHOTI_IO_GSEC_AES_BATCH_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <ghoti.io/security/aes.h>

#include <stddef.h>

/** Blocks in a batch. */
#define AES_BATCH_BLOCKS 4u

/** Bytes in a batch. */
#define AES_BATCH_LEN (AES_BATCH_BLOCKS * GSEC_AES_BLOCK_LEN)

/** 1 when init has prepared the context and wipe has not cleared it. */
int aes_live(const GSEC_Aes * ctx);

/** Encrypt four blocks. The context is live. out may be in. */
void aes_encrypt_batch(const GSEC_Aes * ctx,
    const unsigned char in[AES_BATCH_LEN], unsigned char out[AES_BATCH_LEN]);

/** Decrypt four blocks. The context is live. out may be in. */
void aes_decrypt_batch(const GSEC_Aes * ctx,
    const unsigned char in[AES_BATCH_LEN], unsigned char out[AES_BATCH_LEN]);

/** Encrypt whole blocks with the context's implementation. out may be in. */
void aes_encrypt_blocks(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks);

/** Decrypt whole blocks with the context's implementation. out may be in. */
void aes_decrypt_blocks(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks);

/**
 * GCM's counter mode on whole blocks: out is in XOR the encryption of the
 * counter, and the counter's last four bytes count up as a big-endian
 * integer, wrapping (SP 800-38D's inc32). The counter is left at the next
 * block. out may be in.
 */
void aes_ctr32(const GSEC_Aes * ctx, unsigned char counter[GSEC_AES_BLOCK_LEN],
    const unsigned char * in, unsigned char * out, size_t blocks);

#endif /* GHOTI_IO_GSEC_AES_BATCH_H */
