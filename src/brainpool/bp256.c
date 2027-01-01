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
 * brainpoolP256r1. The code is bp_curve.h.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/ecdh_brainpoolp256r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp256r1.h>
#include <ghoti.io/security/sha256.h>

#include "bp256_params.h"

#define BP_N 4u
#define BP_LEN 32u
#define BP(name) bp256_ ## name
#define BP_COMB BP256_COMB
#define ECDSA(name) gsec_ecdsa_brainpoolp256r1_ ## name
#define BP_HASH GSEC_HMAC_SHA256
#define BP_HASH_BODY sha256_body
#define BP_DIGEST_LEN GSEC_SHA256_DIGEST_LEN

#include "bp_curve.h"

GSEC_Result gsec_ecdsa_brainpoolp256r1_public(const void * scalar, void * out) {
  return registers_clear_then(ecdsa_public_body_private(scalar, out));
}

GSEC_Result gsec_ecdsa_brainpoolp256r1_keygen(void * scalar, void * out) {
  return registers_clear_then(ecdsa_keygen_body_private(scalar, out));
}

GSEC_Result gsec_ecdsa_brainpoolp256r1_sign(
    const void * scalar, const void * msg, size_t msg_len, void * sig) {
  return registers_clear_then(
      ecdsa_sign_body_private(scalar, msg, msg_len, sig));
}

GSEC_Result gsec_ecdsa_brainpoolp256r1_sign_digest(const void * scalar,
    uint32_t hash, const void * digest, size_t digest_len, void * sig) {
  return registers_clear_then(ecdsa_sign_digest_body_private(
      scalar, hash, digest, digest_len, sig));
}

GSEC_Result gsec_ecdsa_brainpoolp256r1_verify(const void * pub, const void * msg,
    size_t msg_len, const void * sig) {
  return verify_body(pub, msg, msg_len, sig);
}

GSEC_Result gsec_ecdsa_brainpoolp256r1_verify_digest(const void * pub,
    const void * digest, size_t digest_len, const void * sig) {
  return verify_digest_body(pub, digest, digest_len, sig);
}

GSEC_Result gsec_ecdh_brainpoolp256r1_public(const void * scalar, void * out) {
  return registers_clear_then(ecdh_public_body_private(scalar, out));
}

GSEC_Result gsec_ecdh_brainpoolp256r1_keygen(void * scalar, void * out) {
  return registers_clear_then(ecdh_keygen_body_private(scalar, out));
}

GSEC_Result gsec_ecdh_brainpoolp256r1(
    const void * scalar, const void * peer, void * out) {
  return registers_clear_then(ecdh_body_private(scalar, peer, out));
}
