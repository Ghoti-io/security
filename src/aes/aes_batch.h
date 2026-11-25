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

#endif /* GHOTI_IO_GSEC_AES_BATCH_H */
