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
 * P-521 ECDH. The point arithmetic is src/p521. Inputs are copied so the
 * output may alias either of them.
 *
 * The files of the three curves are one text with the names changed, and
 * check-mirror fails when they are not.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/ecdh_p521.h>
#include <ghoti.io/security/ecdsa_p521.h>
#include <ghoti.io/security/secret.h>

#include "../core/burn_probe.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../ec/burn.h"
#include "../p521/p521_point.h"
#include "../p521/sc_p521.h"

#include <string.h>

#if defined(GSEC_CT_TEST)
#include <valgrind/memcheck.h>
#endif

static int publish(uint32_t bit) {
#if defined(GSEC_CT_TEST)
  VALGRIND_MAKE_MEM_DEFINED(&bit, sizeof bit);
#endif
  return bit != 0;
}

/* In the range 1 to n - 1. The answer is public. */
static int scalar_ok(const unsigned char in[GSEC_P521_LEN]) {
  static const unsigned char zero[GSEC_P521_LEN];
  sc_p521 d;
  int ok;

  sc_p521_set_bytes(&d, in);
  ok = publish(sc_p521_lt_n(&d)) &&
      gsec_equal(in, zero, sizeof zero) != GSEC_OK;
  gsec_wipe(&d, sizeof d);
  return ok;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdh_p521_public_body(
    const void * scalar, void * out) {
  return gsec_ecdsa_p521_public(scalar, out);
}

GSEC_ON_PRIVATE_STACK(ecdh_p521_public_body, const void *, scalar, void *, out)

GSEC_Result gsec_ecdh_p521_public(const void * scalar, void * out) {
  return registers_clear_then(ecdh_p521_public_body_private(scalar, out));
}

GSEC_OUT_OF_LINE static GSEC_Result ecdh_p521_keygen_body(
    void * scalar, void * out) {
  return gsec_ecdsa_p521_keygen(scalar, out);
}

GSEC_ON_PRIVATE_STACK(ecdh_p521_keygen_body, void *, scalar, void *, out)

GSEC_Result gsec_ecdh_p521_keygen(void * scalar, void * out) {
  return registers_clear_then(ecdh_p521_keygen_body_private(scalar, out));
}

GSEC_OUT_OF_LINE
static GSEC_Result ecdh_body(const void * scalar, const void * peer, void * out) {
  unsigned char scalar_copy[GSEC_P521_LEN];
  unsigned char peer_copy[GSEC_P521_PUBLIC_LEN];
  p521_point point;
  fe_p521 x;
  fe_p521 y;
  unsigned char raw[GSEC_P521_LEN];
  GSEC_Result result = GSEC_ERR_INVALID;

  if (scalar == NULL || peer == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  memcpy(scalar_copy, scalar, GSEC_P521_LEN);
  memcpy(peer_copy, peer, GSEC_P521_PUBLIC_LEN);
  memset(&point, 0, sizeof point);
  memset(&x, 0, sizeof x);
  memset(&y, 0, sizeof y);
  if (scalar_ok(scalar_copy) && p521_point_decode(&point, peer_copy) &&
      p521_scalarmult(&x, &y, scalar_copy, &point)) {
    fe_p521_to_bytes(raw, &x);
    memcpy(out, raw, GSEC_P521_LEN);
    gsec_wipe(raw, sizeof raw);
    result = GSEC_OK;
  } else {
    gsec_wipe(out, GSEC_P521_LEN);
  }
  gsec_wipe(scalar_copy, sizeof scalar_copy);
  gsec_wipe(peer_copy, sizeof peer_copy);
  gsec_wipe(&point, sizeof point);
  gsec_wipe(&x, sizeof x);
  gsec_wipe(&y, sizeof y);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result ecdh_p521_body(
    const void * scalar, const void * peer, void * out) {
  GSEC_Result result = ecdh_body(scalar, peer, out);

  p521_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(
    ecdh_p521_body, const void *, scalar, const void *, peer, void *, out)

GSEC_Result gsec_ecdh_p521(const void * scalar, const void * peer, void * out) {
  return registers_clear_then(ecdh_p521_body_private(scalar, peer, out));
}
