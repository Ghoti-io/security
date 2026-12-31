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
 * What the Brainpool curves, X448 and Ed448 leave on the stack. Each call runs
 * alone on a stack this test owns, painted first, and the private key, what is
 * made of it and the projective points computed from it are looked for there,
 * eight bytes at a time. The points are computed again here by the library's
 * own headers, so the limbs are the ones the call held.
 *
 * Key generation draws from the getrandom this file defines, so the key it
 * makes is one that can be looked for.
 *
 * make check-stack-levels runs it with each compiler at each level.
 */

#include <ghoti.io/security/ecdh_brainpoolp256r1.h>
#include <ghoti.io/security/ecdh_brainpoolp384r1.h>
#include <ghoti.io/security/ecdh_brainpoolp512r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp256r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp384r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp512r1.h>
#include <ghoti.io/security/ed448.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/shake.h>
#include <ghoti.io/security/x448.h>

#include "test_helpers.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

#if defined(__SANITIZE_ADDRESS__)
#define GSEC_UNDER_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define GSEC_UNDER_ASAN 1
#endif
#endif

#if !defined(GSEC_UNDER_ASAN)

#include "stack_scan.h"
#include "private_stack_off.h"

#include "../../src/core/mask.h"
#include "../../src/ec/mont.h"
extern "C" {
#include "../../src/ecdsa/rfc6979.h"
}
#include "../../src/ed448/ge448.h"

#if defined(__linux__)
namespace {
/* Bytes to hand out instead of the kernel's. */
const unsigned char * g_supply = nullptr;
size_t g_supply_len = 0;
}  // namespace

extern "C" ssize_t getrandom(void * buf, size_t n, unsigned flags) {
  if (g_supply != nullptr && n == g_supply_len) {
    std::memcpy(buf, g_supply, n);
    g_supply = nullptr;
    return static_cast<ssize_t>(n);
  }
  return static_cast<ssize_t>(syscall(SYS_getrandom, buf, n, flags));
}
#endif

/* Each curve's point arithmetic, instantiated as bp_curve.h does it. */
#define GSEC_BP_FIELD                                                          \
  typedef struct { uint64_t v[BP_N]; } fe;                                     \
  typedef struct { fe x; fe y; fe z; } point;                                  \
  typedef struct { fe x; fe y; } affine;                                       \
  static void fe_add(fe * o, const fe * a, const fe * b) {                     \
    gsec_mont_add(o->v, a->v, b->v, &BP_P, BP_N);                              \
  }                                                                            \
  static void fe_sub(fe * o, const fe * a, const fe * b) {                     \
    gsec_mont_sub(o->v, a->v, b->v, &BP_P, BP_N);                              \
  }                                                                            \
  static void fe_mul(fe * o, const fe * a, const fe * b) {                     \
    gsec_mont_mul(o->v, a->v, b->v, &BP_P, BP_N);                              \
  }                                                                            \
  static void fe_sqr(fe * o, const fe * a) {                                   \
    gsec_mont_sqr(o->v, a->v, &BP_P, BP_N);                                    \
  }                                                                            \
  static void fe_cmov(fe * o, const fe * a, int bit) {                         \
    gsec_limbs_cmov(o->v, a->v, (uint64_t)bit, BP_N);                          \
  }                                                                            \
  static void fe_set_u32(fe * o, uint32_t x) {                                 \
    uint64_t v[BP_N] = {x};                                                    \
    gsec_mont_to(o->v, v, &BP_P, BP_N);                                        \
  }                                                                            \
  static void fe_inv(fe * o, const fe * z) {                                   \
    uint64_t e[BP_N];                                                          \
    std::memcpy(e, BP_P.m, sizeof e);                                          \
    e[0] -= 2;                                                                 \
    gsec_mont_pow(o->v, z->v, e, &BP_P, BP_N);                                 \
  }                                                                            \
  static int fe_from_bytes(fe * o, const unsigned char * s) {                  \
    uint64_t v[BP_N];                                                          \
    gsec_limbs_load(v, s, BP_N);                                               \
    gsec_mont_to(o->v, v, &BP_P, BP_N);                                        \
    return (int)gsec_limbs_below(v, BP_P.m, BP_N);                             \
  }                                                                            \
  static void fe_to_bytes(unsigned char * out, const fe * a) {                 \
    uint64_t v[BP_N];                                                          \
    gsec_mont_from(v, a->v, &BP_P, BP_N);                                      \
    gsec_limbs_store(out, v, BP_N);                                            \
  }                                                                            \
  static const fe curve_b = {BP_B_LIMBS};                                      \
  static const fe z2 = {BP_Z2_LIMBS};                                          \
  static const fe z3 = {BP_Z3_LIMBS};                                          \
  static const point generator = {{BP_GX_LIMBS}, {BP_GY_LIMBS},                \
      {BP_ONE_LIMBS}};

/* The instantiations use only part of point.h. */
#pragma GCC diagnostic ignored "-Wunused-function"

#define EC(name) name
#define EF(name) fe_ ## name
#define EC_UPPER(name) BP_ ## name
#define EC_FE fe
#define EC_POINT point
#define EC_AFFINE affine
#define EC_BYTES (8u * BP_N)
#define EC_BITS (64u * BP_N)
#define EC_B curve_b
#define EC_WINDOW 5u
#define EC_TABLE 16u
#define EC_GENERATOR generator
#define EC_LINKAGE static

namespace bp256 {
#include "../../src/brainpool/bp256_params.h"
#define BP_N 4u
GSEC_BP_FIELD
#include "../../src/ec/point.h"
#undef BP_N
}  // namespace bp256

#undef GHOTI_IO_GSEC_EC_POINT_H
#undef BP_B_LIMBS
#undef BP_Z2_LIMBS
#undef BP_Z3_LIMBS
#undef BP_ZI2_LIMBS
#undef BP_ZI3_LIMBS
#undef BP_GX_LIMBS
#undef BP_GY_LIMBS
#undef BP_ONE_LIMBS

namespace bp384 {
#include "../../src/brainpool/bp384_params.h"
#define BP_N 6u
GSEC_BP_FIELD
#include "../../src/ec/point.h"
#undef BP_N
}  // namespace bp384

#undef GHOTI_IO_GSEC_EC_POINT_H
#undef BP_B_LIMBS
#undef BP_Z2_LIMBS
#undef BP_Z3_LIMBS
#undef BP_ZI2_LIMBS
#undef BP_ZI3_LIMBS
#undef BP_GX_LIMBS
#undef BP_GY_LIMBS
#undef BP_ONE_LIMBS

namespace bp512 {
#include "../../src/brainpool/bp512_params.h"
#define BP_N 8u
GSEC_BP_FIELD
#include "../../src/ec/point.h"
#undef BP_N
}  // namespace bp512

namespace {

using Bytes = std::vector<uint8_t>;
using gsectest::Needles;
using gsectest::add_number;

constexpr size_t kStack = 256 * 1024;

struct Call {
  GSEC_Result (*run)(Call *);
  const unsigned char * key;
  const unsigned char * peer;
  unsigned char out[256];
  unsigned char drawn[64];
  GSEC_Result result;
};

void one_call(void * arg) {
  Call * c = static_cast<Call *>(arg);
  c->result = c->run(c);
}

void scan(gsectest::ScanStack & stack, const char * what, Call & call,
    const Needles & needles) {
  SCOPED_TRACE(what);
  stack.run(one_call, &call);
  ASSERT_FALSE(::testing::Test::HasFatalFailure());
  ASSERT_EQ(call.result, GSEC_OK);
  std::string found;
  for (const auto & needle : needles) {
    if (stack.holds(needle.second)) {
      found += " [" + needle.first + "]";
    }
  }
  EXPECT_EQ(found, "") << "secret left on the stack, of " << needles.size()
      << " pieces looked for";
}

/* A fixed scalar. The top bit is clear, so it is below each order here. */
Bytes scalar_from(const char * label, size_t n) {
  Bytes out(64);
  EXPECT_EQ(gsec_sha512(label, std::strlen(label), out.data()), GSEC_OK);
  out.resize(n);
  out[0] &= 0x7f;
  return out;
}

void add_limbs(Needles & out, const std::string & what, const uint64_t * v,
    unsigned n) {
  add_number(out, what, v, n * sizeof v[0]);
}

/* A field element as the library holds it, and as bytes. */
template <class Fe>
void add_element(Needles & out, const std::string & what, const Fe & a) {
  add_number(out, what, a.v, sizeof a.v);
}

struct Curve {
  const char * name;
  size_t len;
  uint32_t hash;
  GSEC_Result (*digest)(const void *, size_t, unsigned char *);
  GSEC_Result (*dsa_public)(const void *, void *);
  GSEC_Result (*dsa_keygen)(void *, void *);
  GSEC_Result (*sign)(const void *, const void *, size_t, void *);
  GSEC_Result (*sign_digest)(
      const void *, uint32_t, const void *, size_t, void *);
  GSEC_Result (*dh_public)(const void *, void *);
  GSEC_Result (*dh_keygen)(void *, void *);
  GSEC_Result (*dh)(const void *, const void *, void *);
};

#define GSEC_BP_CURVE(bits, hash_bits)                                         \
  {"brainpoolP" #bits "r1", bits / 8, GSEC_HMAC_SHA ## hash_bits,              \
      gsec_sha ## hash_bits, gsec_ecdsa_brainpoolp ## bits ## r1_public,       \
      gsec_ecdsa_brainpoolp ## bits ## r1_keygen,                              \
      gsec_ecdsa_brainpoolp ## bits ## r1_sign,                                \
      gsec_ecdsa_brainpoolp ## bits ## r1_sign_digest,                         \
      gsec_ecdh_brainpoolp ## bits ## r1_public,                               \
      gsec_ecdh_brainpoolp ## bits ## r1_keygen,                               \
      gsec_ecdh_brainpoolp ## bits ## r1}

const Curve * g_curve;
Bytes g_digest;

GSEC_Result run_dsa_public(Call * c) {
  return g_curve->dsa_public(c->key, c->out);
}
GSEC_Result run_dh_public(Call * c) {
  return g_curve->dh_public(c->key, c->out);
}
GSEC_Result run_dsa_keygen(Call * c) {
  return g_curve->dsa_keygen(c->drawn, c->out);
}
GSEC_Result run_dh_keygen(Call * c) {
  return g_curve->dh_keygen(c->drawn, c->out);
}
GSEC_Result run_sign(Call * c) {
  return g_curve->sign(c->key, "sample", 6, c->out);
}
GSEC_Result run_sign_digest(Call * c) {
  return g_curve->sign_digest(c->key, g_curve->hash, g_digest.data(),
      g_digest.size(), c->out);
}
GSEC_Result run_dh(Call * c) {
  return g_curve->dh(c->key, c->peer, c->out);
}

/* The projective point, and what making it affine computes. */
#define GSEC_BP_POINT_NEEDLES(ns, out, what, p)                                \
  do {                                                                         \
    add_element(out, std::string(what) + " X", (p).x);                         \
    add_element(out, std::string(what) + " Y", (p).y);                         \
    add_element(out, std::string(what) + " Z", (p).z);                         \
    ns::fe inverse_z;                                                          \
    ns::fe_inv(&inverse_z, &(p).z);                                            \
    add_element(out, std::string(what) + " 1/Z", inverse_z);                   \
  } while (0)

#define GSEC_BP_CHECK(ns, N, curve_row)                                        \
  void check_ ## ns(gsectest::ScanStack & stack) {                             \
    static const Curve curve = curve_row;                                      \
    g_curve = &curve;                                                          \
    SCOPED_TRACE(curve.name);                                                  \
    const size_t len = curve.len;                                              \
    const Bytes d = scalar_from("private scalar", len);                        \
    const Bytes other = scalar_from("peer scalar", len);                       \
                                                                               \
    Needles key;                                                               \
    add_number(key, "private scalar", d.data(), len);                          \
    ns::point own;                                                             \
    ns::scalarmult_base_proj(&own, d.data());                                  \
    Needles making = key;                                                      \
    GSEC_BP_POINT_NEEDLES(ns, making, "public point", own);                    \
                                                                               \
    stack.run(gsectest::leave_on_stack, &key.front().second);                  \
    ASSERT_TRUE(stack.holds(key.front().second))                               \
        << "the scan cannot see what a call leaves";                           \
                                                                               \
    Call call = {run_dsa_public, d.data(), nullptr, {0}, {0},                  \
        GSEC_ERR_INTERNAL};                                                    \
    scan(stack, "ecdsa public", call, making);                                 \
    call.run = run_dh_public;                                                  \
    scan(stack, "ecdh public", call, making);                                  \
    const Bytes public_key(call.out, call.out + 2 * len);                      \
    GSEC_Result (*const keygens[2])(Call *) = {run_dsa_keygen, run_dh_keygen}; \
    for (auto keygen : keygens) {                                              \
      if (!supply(d)) {                                                        \
        break;                                                                 \
      }                                                                        \
      call.run = keygen;                                                       \
      scan(stack, "keygen", call, making);                                     \
      ASSERT_EQ(Bytes(call.out, call.out + 2 * len), public_key);              \
    }                                                                          \
                                                                               \
    /* The nonce, derived as signing derives it. */                            \
    g_digest.assign(len, 0);                                                   \
    ASSERT_EQ(curve.digest("sample", 6, g_digest.data()), GSEC_OK);            \
    uint64_t e[N];                                                             \
    gsec_limbs_load(e, g_digest.data(), N);                                    \
    gsec_mont_reduce_once(e, e, 0, ns::BP_Q.m, N);                             \
    Bytes reduced(len);                                                        \
    gsec_limbs_store(reduced.data(), e, N);                                    \
    Rfc6979 nonce;                                                             \
    ASSERT_EQ(rfc6979_init(&nonce, curve.hash, 8u * (unsigned)len, d.data(),   \
        reduced.data()), GSEC_OK);                                             \
    Bytes k(len);                                                              \
    uint64_t kk[N];                                                            \
    for (;;) {                                                                 \
      ASSERT_EQ(rfc6979_next(&nonce, k.data()), GSEC_OK);                      \
      gsec_limbs_load(kk, k.data(), N);                                        \
      if (gsec_limbs_below(kk, ns::BP_Q.m, N)) {                               \
        break;                                                                 \
      }                                                                        \
      ASSERT_EQ(rfc6979_reject(&nonce), GSEC_OK);                              \
    }                                                                          \
    Needles signing = key;                                                     \
    add_number(signing, "nonce", k.data(), len);                               \
    add_number(signing, "nonce generator key", nonce.k, nonce.hash_len);       \
    uint64_t power[N];                                                         \
    uint64_t km[N];                                                            \
    gsec_mont_to(km, kk, &ns::BP_Q, N);                                        \
    std::memcpy(power, km, sizeof power);                                      \
    for (int j = 1; j < 16; j++) {                                             \
      add_limbs(signing, "nonce to the " + std::to_string(j), power, N);       \
      gsec_mont_mul(power, power, km, &ns::BP_Q, N);                           \
    }                                                                          \
    uint64_t q2[N];                                                            \
    std::memcpy(q2, ns::BP_Q.m, sizeof q2);                                    \
    q2[0] -= 2;                                                                \
    uint64_t inverse[N];                                                       \
    gsec_mont_pow(inverse, km, q2, &ns::BP_Q, N);                              \
    add_limbs(signing, "nonce inverse in Montgomery form", inverse, N);        \
    gsec_mont_from(inverse, inverse, &ns::BP_Q, N);                            \
    add_limbs(signing, "nonce inverse", inverse, N);                           \
    ns::point nonce_point;                                                     \
    ns::scalarmult_base_proj(&nonce_point, k.data());                          \
    GSEC_BP_POINT_NEEDLES(ns, signing, "nonce point", nonce_point);            \
                                                                               \
    Call sign = {run_sign, d.data(), nullptr, {0}, {0}, GSEC_ERR_INTERNAL};    \
    stack.run(one_call, &sign);                                                \
    ASSERT_EQ(sign.result, GSEC_OK);                                           \
    Bytes nonce_public(2 * len);                                               \
    ASSERT_EQ(curve.dsa_public(k.data(), nonce_public.data()), GSEC_OK);       \
    uint64_t r[N];                                                             \
    gsec_limbs_load(r, nonce_public.data(), N);                                \
    gsec_mont_reduce_once(r, r, 0, ns::BP_Q.m, N);                             \
    Bytes rb(len);                                                             \
    gsec_limbs_store(rb.data(), r, N);                                         \
    ASSERT_EQ(Bytes(sign.out, sign.out + len), rb)                             \
        << "the nonce looked for is not the one that signed";                  \
    uint64_t dd[N];                                                            \
    uint64_t rd[N];                                                            \
    uint64_t sum[N];                                                           \
    gsec_limbs_load(dd, d.data(), N);                                          \
    gsec_mont_mul(rd, r, dd, &ns::BP_Q, N);                                    \
    add_limbs(signing, "r d / R", rd, N);                                      \
    gsec_mont_to(rd, rd, &ns::BP_Q, N);                                        \
    add_limbs(signing, "r d", rd, N);                                          \
    gsec_mont_add(sum, e, rd, &ns::BP_Q, N);                                   \
    add_limbs(signing, "e + r d", sum, N);                                     \
    scan(stack, "sign", sign, signing);                                        \
    sign.run = run_sign_digest;                                                \
    scan(stack, "sign_digest", sign, signing);                                 \
                                                                               \
    Bytes peer(2 * len);                                                       \
    ASSERT_EQ(curve.dh_public(other.data(), peer.data()), GSEC_OK);            \
    ns::point base;                                                            \
    ASSERT_TRUE(ns::fe_from_bytes(&base.x, peer.data()));                      \
    ASSERT_TRUE(ns::fe_from_bytes(&base.y, peer.data() + len));                \
    ns::fe_mul(&base.x, &base.x, &ns::z2);                                     \
    ns::fe_mul(&base.y, &base.y, &ns::z3);                                     \
    ns::fe_set_u32(&base.z, 1);                                                \
    ns::point shared;                                                          \
    ns::scalarmult_proj(&shared, d.data(), &base);                             \
    Needles agreeing = key;                                                    \
    GSEC_BP_POINT_NEEDLES(ns, agreeing, "shared point", shared);               \
    ns::fe x;                                                                  \
    ns::fe y;                                                                  \
    ASSERT_TRUE(ns::point_affine(&x, &y, &shared));                            \
    add_element(agreeing, "shared x on the twist", x);                         \
    add_element(agreeing, "shared y on the twist", y);                         \
    Call agree = {run_dh, d.data(), peer.data(), {0}, {0}, GSEC_ERR_INTERNAL}; \
    stack.run(one_call, &agree);                                               \
    ASSERT_EQ(agree.result, GSEC_OK);                                          \
    add_number(agreeing, "shared secret", agree.out, len);                     \
    scan(stack, "ecdh", agree, agreeing);                                      \
  }

/* Hand the next draw of this length the bytes given. False where the
 * generator cannot be replaced, and key generation is then not scanned. */
bool supply(const Bytes & bytes) {
#if defined(__linux__)
  g_supply = bytes.data();
  g_supply_len = bytes.size();
  return true;
#else
  (void)bytes;
  return false;
#endif
}

#define GSEC_ROW256 GSEC_BP_CURVE(256, 256)
#define GSEC_ROW384 GSEC_BP_CURVE(384, 384)
#define GSEC_ROW512 GSEC_BP_CURVE(512, 512)
GSEC_BP_CHECK(bp256, 4, GSEC_ROW256)
GSEC_BP_CHECK(bp384, 6, GSEC_ROW384)
GSEC_BP_CHECK(bp512, 8, GSEC_ROW512)

GSEC_Result run_x448_public(Call * c) {
  return gsec_x448_public(c->key, c->out);
}
GSEC_Result run_x448_keygen(Call * c) {
  return gsec_x448_keygen(c->drawn, c->out);
}
GSEC_Result run_x448(Call * c) {
  return gsec_x448(c->key, c->peer, c->out);
}

/* The ladder of RFC 7748 section 5, as x448.c runs it: the four coordinates
 * it ends with, and the inverse it makes of the second denominator. */
void add_ladder(Needles & out, const Bytes & clamped,
    const unsigned char point[56]) {
  uint64_t small[CURVE448_N] = {39081u};
  fe448 a24, x1, x2, z2, x3, z3, a, aa, b, bb, e, c, d, da, cb;
  uint64_t swap = 0;
  gsec_mont_to(a24.v, small, &CURVE448_P, CURVE448_N);
  fe448_from_bytes(&x1, point);
  fe448_one(&x2);
  std::memset(&z2, 0, sizeof z2);
  x3 = x1;
  fe448_one(&z3);
  auto cswap = [](uint64_t bit, fe448 & p, fe448 & q) {
    if (bit != 0) {
      std::swap(p, q);
    }
  };
  for (int t = 447; t >= 0; t--) {
    uint64_t bit = (clamped[static_cast<size_t>(t / 8)] >> (t % 8)) & 1u;
    swap ^= bit;
    cswap(swap, x2, x3);
    cswap(swap, z2, z3);
    swap = bit;
    fe448_add(&a, &x2, &z2);
    fe448_sqr(&aa, &a);
    fe448_sub(&b, &x2, &z2);
    fe448_sqr(&bb, &b);
    fe448_sub(&e, &aa, &bb);
    fe448_add(&c, &x3, &z3);
    fe448_sub(&d, &x3, &z3);
    fe448_mul(&da, &d, &a);
    fe448_mul(&cb, &c, &b);
    fe448_add(&x3, &da, &cb);
    fe448_sqr(&x3, &x3);
    fe448_sub(&z3, &da, &cb);
    fe448_sqr(&z3, &z3);
    fe448_mul(&z3, &z3, &x1);
    fe448_mul(&x2, &aa, &bb);
    fe448_mul(&z2, &a24, &e);
    fe448_add(&z2, &z2, &aa);
    fe448_mul(&z2, &z2, &e);
  }
  cswap(swap, x2, x3);
  cswap(swap, z2, z3);
  add_element(out, "ladder x2", x2);
  add_element(out, "ladder z2", z2);
  add_element(out, "ladder x3", x3);
  add_element(out, "ladder z3", z3);
  fe448 inverse;
  fe448_inv(&inverse, &z2);
  add_element(out, "ladder 1/z2", inverse);
}

void check_x448(gsectest::ScanStack & stack) {
  SCOPED_TRACE("X448");
  const Bytes d = scalar_from("x448 scalar", 56);
  const Bytes other = scalar_from("x448 peer", 56);
  Bytes clamped = d;
  clamped[0] &= 252;
  clamped[55] |= 128;
  static const unsigned char base[56] = {5};

  Needles key;
  add_number(key, "scalar", d.data(), d.size());
  add_number(key, "clamped scalar", clamped.data(), clamped.size());
  Needles making = key;
  add_ladder(making, clamped, base);
  Call call = {run_x448_public, d.data(), nullptr, {0}, {0},
      GSEC_ERR_INTERNAL};
  scan(stack, "x448 public", call, making);
  if (supply(d)) {
    call.run = run_x448_keygen;
    scan(stack, "x448 keygen", call, making);
    ASSERT_EQ(Bytes(call.drawn, call.drawn + 56), d);
  }

  Bytes peer(56);
  ASSERT_EQ(gsec_x448_public(other.data(), peer.data()), GSEC_OK);
  Needles agreeing = key;
  add_ladder(agreeing, clamped, peer.data());
  Call agree = {run_x448, d.data(), peer.data(), {0}, {0}, GSEC_ERR_INTERNAL};
  stack.run(one_call, &agree);
  ASSERT_EQ(agree.result, GSEC_OK);
  add_number(agreeing, "shared secret", agree.out, 56);
  scan(stack, "x448", agree, agreeing);
}

GSEC_Result run_ed448_public(Call * c) {
  return gsec_ed448_public(c->key, c->out);
}
GSEC_Result run_ed448_keygen(Call * c) {
  return gsec_ed448_keygen(c->drawn, c->out);
}
GSEC_Result run_ed448_sign(Call * c) {
  return gsec_ed448_sign(c->key, "sample", 6, c->out);
}
GSEC_Result run_ed448_ctx_sign(Call * c) {
  return gsec_ed448_ctx_sign(c->key, "sample", 6, "ctx", 3, c->out);
}
GSEC_Result run_ed448_ph_sign(Call * c) {
  return gsec_ed448_ph_sign(c->key, "sample", 6, nullptr, 0, c->out);
}

/* The projective point scalar B, and the inverse that encodes it. */
void add_ed_point(Needles & out, const std::string & what,
    const unsigned char scalar[56]) {
  ge448 base;
  ge448 p;
  ge_base(&base);
  ge_scalarmult(&p, scalar, &base);
  add_element(out, what + " X", p.x);
  add_element(out, what + " Y", p.y);
  add_element(out, what + " Z", p.z);
  fe448 inverse;
  fe448_inv(&inverse, &p.z);
  add_element(out, what + " 1/Z", inverse);
}

/* A little-endian number mod L, as ed448.c's sc_reduce takes it. */
void reduce_l(uint64_t o[CURVE448_N], const unsigned char * in, size_t n) {
  uint64_t chunk[CURVE448_N];
  uint64_t acc[CURVE448_N] = {0};
  for (size_t at = (n - 1) / 56 + 1; at-- > 0;) {
    size_t len = std::min<size_t>(n - 56 * at, 56);
    gsec_mont_mul(acc, acc, CURVE448_L.rr, &CURVE448_L, CURVE448_N);
    curve448_load(chunk, in + 56 * at, len);
    gsec_mont_to(chunk, chunk, &CURVE448_L, CURVE448_N);
    gsec_mont_from(chunk, chunk, &CURVE448_L, CURVE448_N);
    gsec_mont_add(acc, acc, chunk, &CURVE448_L, CURVE448_N);
  }
  std::memcpy(o, acc, sizeof acc);
}

void check_ed448(gsectest::ScanStack & stack) {
  SCOPED_TRACE("Ed448");
  const Bytes seed = scalar_from("ed448 seed", 57);
  unsigned char h[114];
  ASSERT_EQ(gsec_shake256(seed.data(), seed.size(), h, sizeof h), GSEC_OK);
  Bytes s(h, h + 56);
  s[0] &= 252;
  s[55] |= 128;

  Needles key;
  add_number(key, "seed", seed.data(), seed.size());
  add_number(key, "hash of the seed", h, sizeof h);
  add_number(key, "secret scalar", s.data(), s.size());
  Needles making = key;
  add_ed_point(making, "public point", s.data());
  Call call = {run_ed448_public, seed.data(), nullptr, {0}, {0},
      GSEC_ERR_INTERNAL};
  scan(stack, "ed448 public", call, making);
  if (supply(seed)) {
    call.run = run_ed448_keygen;
    scan(stack, "ed448 keygen", call, making);
    ASSERT_EQ(Bytes(call.drawn, call.drawn + 57), seed);
  }

  struct Form {
    const char * name;
    GSEC_Result (*run)(Call *);
    unsigned flag;
    std::string context;
  };
  const Form forms[] = {{"ed448 sign", run_ed448_sign, 0, ""},
      {"ed448ctx sign", run_ed448_ctx_sign, 0, "ctx"},
      {"ed448ph sign", run_ed448_ph_sign, 1, ""}};
  for (const Form & form : forms) {
    Bytes message = {'s', 'a', 'm', 'p', 'l', 'e'};
    if (form.flag != 0) {
      Bytes hashed(64);
      ASSERT_EQ(gsec_shake256(message.data(), message.size(), hashed.data(),
          hashed.size()), GSEC_OK);
      message = hashed;
    }
    /* dom4(flag, context), the prefix, the message. */
    Bytes input = {'S', 'i', 'g', 'E', 'd', '4', '4', '8'};
    input.push_back(static_cast<uint8_t>(form.flag));
    input.push_back(static_cast<uint8_t>(form.context.size()));
    input.insert(input.end(), form.context.begin(), form.context.end());
    input.insert(input.end(), h + 57, h + 114);
    input.insert(input.end(), message.begin(), message.end());
    unsigned char wide[114];
    ASSERT_EQ(gsec_shake256(input.data(), input.size(), wide, sizeof wide),
        GSEC_OK);
    uint64_t r[CURVE448_N];
    reduce_l(r, wide, sizeof wide);
    unsigned char rb[56];
    curve448_store(rb, r);

    Needles signing = key;
    add_number(signing, "nonce hash", wide, sizeof wide);
    add_number(signing, "nonce", rb, sizeof rb);
    add_ed_point(signing, "public point", s.data());
    add_ed_point(signing, "nonce point", rb);

    Call sign = {form.run, seed.data(), nullptr, {0}, {0}, GSEC_ERR_INTERNAL};
    stack.run(one_call, &sign);
    ASSERT_EQ(sign.result, GSEC_OK);
    ge448 base;
    ge448 p;
    ge_base(&base);
    ge_scalarmult(&p, rb, &base);
    /* R's low bytes are y: the nonce looked for is the one that signed. */
    fe448 inverse, y;
    fe448_inv(&inverse, &p.z);
    fe448_mul(&y, &p.y, &inverse);
    unsigned char yb[56];
    fe448_to_bytes(yb, &y);
    ASSERT_EQ(Bytes(sign.out, sign.out + 56), Bytes(yb, yb + 56));
    scan(stack, form.name, sign, signing);
  }
}

}  // namespace

/* One test, which is what check-stack-levels counts. */
TEST(BrainpoolCurve448Stack, NoSecretIsLeftOnTheStack) {
  gsectest::ScanStack stack(kStack);
  const gsectest::PrivateStackOff off;
  check_bp256(stack);
  check_bp384(stack);
  check_bp512(stack);
  check_x448(stack);
  check_ed448(stack);
}

#else

TEST(BrainpoolCurve448Stack, NoSecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a stack the test can read, and ASan moves "
      "locals off the stack";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
