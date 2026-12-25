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
 * What ECDSA signing and ECDH on P-256 and P-384 leave on the stack. Each
 * call runs alone on a stack this test owns, painted first, and the private
 * scalar, the signing nonce, its inverse and the projective point computed
 * from either are looked for there, sixteen bytes at a time, big-endian and
 * as limbs. The points are computed again here by the same functions, so the
 * limbs are the ones the call held.
 *
 * The keys and nonces are those of RFC 6979 A.2.5 and A.2.6 for "sample".
 * That the signature's r is the x coordinate of nonce times G shows that the
 * nonce looked for is the one that was used.
 *
 * make check-stack-levels runs it with the library at -O0 and -O1.
 */

#include <ghoti.io/security/ecdh_p256.h>
#include <ghoti.io/security/ecdh_p384.h>
#include <ghoti.io/security/ecdsa_p256.h>
#include <ghoti.io/security/ecdsa_p384.h>

extern "C" {
#include "../../src/p256/p256_point.h"
#include "../../src/p256/sc_p256.h"
#include "../../src/p384/p384_point.h"
#include "../../src/p384/sc_p384.h"
}

#include "test_helpers.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#if defined(__SANITIZE_ADDRESS__)
#define GSEC_UNDER_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define GSEC_UNDER_ASAN 1
#endif
#endif

#if !defined(_WIN32) && !defined(GSEC_UNDER_ASAN)

#include "stack_scan.h"

namespace {

using Bytes = std::vector<uint8_t>;
using Needles = std::vector<std::pair<std::string, Bytes>>;

constexpr size_t kStack = 256 * 1024;

Bytes hex(const std::string & text) {
  Bytes out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(
        std::stoul(text.substr(i, 2), nullptr, 16)));
  }
  return out;
}

/* A number as the library holds it in bytes and in limbs. */
void add_number(Needles & out, const std::string & what, const void * data,
    size_t n) {
  const unsigned char * p = static_cast<const unsigned char *>(data);
  Bytes forward(p, p + n);
  Bytes backward(forward.rbegin(), forward.rend());
  for (size_t at = 0; at + 16 <= n; at += 16) {
    out.emplace_back(what + "@" + std::to_string(at),
        Bytes(forward.begin() + at, forward.begin() + at + 16));
    out.emplace_back(what + " reversed@" + std::to_string(at),
        Bytes(backward.begin() + at, backward.begin() + at + 16));
  }
}

struct Call {
  int which;
  const Bytes * scalar;
  const Bytes * peer;
  unsigned char out[96];
  GSEC_Result result;
};

void one_call(void * arg) {
  Call * c = static_cast<Call *>(arg);
  static const char message[] = "sample";
  switch (c->which) {
  case 0:
    c->result = gsec_ecdsa_p256_sign(c->scalar->data(), message, 6, c->out);
    break;
  case 1:
    c->result = gsec_ecdsa_p384_sign(c->scalar->data(), message, 6, c->out);
    break;
  case 2:
    c->result = gsec_ecdh_p256(c->scalar->data(), c->peer->data(), c->out);
    break;
  default:
    c->result = gsec_ecdh_p384(c->scalar->data(), c->peer->data(), c->out);
    break;
  }
}

void scan(gsectest::ScanStack & stack, Call & call, const Needles & needles) {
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

}  // namespace

namespace {

void check_p256(gsectest::ScanStack & stack) {
  SCOPED_TRACE("P-256");
  const Bytes d = hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
  const Bytes k = hex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
  Needles needles;
  add_number(needles, "private scalar", d.data(), d.size());

  p256_point point;
  p256_scalarmult_base_proj(&point, k.data());
  fe_p256 x;
  fe_p256 y;
  ASSERT_TRUE(p256_point_affine(&x, &y, &point));
  unsigned char r[32];
  fe_p256_to_bytes(r, &x);

  Needles signing = needles;
  add_number(signing, "nonce", k.data(), k.size());
  sc_p256 kk;
  sc_p256 inverse;
  sc_p256_set_bytes(&kk, k.data());
  sc_p256_inv(&inverse, &kk);
  unsigned char ib[32];
  sc_p256_to_bytes(ib, &inverse);
  add_number(signing, "nonce inverse", ib, sizeof ib);
  add_number(signing, "nonce point X", &point.x, sizeof point.x);
  add_number(signing, "nonce point Y", &point.y, sizeof point.y);
  add_number(signing, "nonce point Z", &point.z, sizeof point.z);

  Call sign{0, &d, nullptr, {}, GSEC_ERR_INVALID};
  stack.run(gsectest::leave_on_stack, &signing.front().second);
  ASSERT_TRUE(stack.holds(signing.front().second))
      << "the scan cannot see what a call leaves";
  scan(stack, sign, signing);
  ASSERT_EQ(std::memcmp(sign.out, r, 32), 0)
      << "the nonce looked for is not the one that signed";

  /* The peer is G, so the shared point is the public key. */
  Bytes peer(64);
  p256_point_affine(&x, &y, &point);
  unsigned char one[32] = {0};
  one[31] = 1;
  p256_point g;
  p256_scalarmult_base_proj(&g, one);
  fe_p256 gx;
  fe_p256 gy;
  ASSERT_TRUE(p256_point_affine(&gx, &gy, &g));
  fe_p256_to_bytes(peer.data(), &gx);
  fe_p256_to_bytes(peer.data() + 32, &gy);

  p256_point base;
  p256_point shared;
  ASSERT_TRUE(p256_point_decode(&base, peer.data()));
  p256_scalarmult_proj(&shared, d.data(), &base);
  ASSERT_TRUE(p256_point_affine(&x, &y, &shared));
  add_number(needles, "shared x", &x, sizeof x);
  unsigned char secret[32];
  fe_p256_to_bytes(secret, &x);
  add_number(needles, "shared secret", secret, sizeof secret);
  add_number(needles, "shared point X", &shared.x, sizeof shared.x);
  add_number(needles, "shared point Y", &shared.y, sizeof shared.y);
  add_number(needles, "shared point Z", &shared.z, sizeof shared.z);
  Call agree{2, &d, &peer, {}, GSEC_ERR_INVALID};
  scan(stack, agree, needles);
}

}  // namespace

namespace {

void check_p384(gsectest::ScanStack & stack) {
  SCOPED_TRACE("P-384");
  const Bytes d = hex("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5");
  const Bytes k = hex("94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9");
  Needles needles;
  add_number(needles, "private scalar", d.data(), d.size());

  p384_point point;
  p384_scalarmult_base_proj(&point, k.data());
  fe_p384 x;
  fe_p384 y;
  ASSERT_TRUE(p384_point_affine(&x, &y, &point));
  unsigned char r[48];
  fe_p384_to_bytes(r, &x);

  Needles signing = needles;
  add_number(signing, "nonce", k.data(), k.size());
  sc_p384 kk;
  sc_p384 inverse;
  sc_p384_set_bytes(&kk, k.data());
  sc_p384_inv(&inverse, &kk);
  unsigned char ib[48];
  sc_p384_to_bytes(ib, &inverse);
  add_number(signing, "nonce inverse", ib, sizeof ib);
  add_number(signing, "nonce point X", &point.x, sizeof point.x);
  add_number(signing, "nonce point Y", &point.y, sizeof point.y);
  add_number(signing, "nonce point Z", &point.z, sizeof point.z);

  Call sign{1, &d, nullptr, {}, GSEC_ERR_INVALID};
  stack.run(gsectest::leave_on_stack, &signing.front().second);
  ASSERT_TRUE(stack.holds(signing.front().second))
      << "the scan cannot see what a call leaves";
  scan(stack, sign, signing);
  ASSERT_EQ(std::memcmp(sign.out, r, 48), 0)
      << "the nonce looked for is not the one that signed";

  /* The peer is G, so the shared point is the public key. */
  Bytes peer(96);
  p384_point_affine(&x, &y, &point);
  unsigned char one[48] = {0};
  one[47] = 1;
  p384_point g;
  p384_scalarmult_base_proj(&g, one);
  fe_p384 gx;
  fe_p384 gy;
  ASSERT_TRUE(p384_point_affine(&gx, &gy, &g));
  fe_p384_to_bytes(peer.data(), &gx);
  fe_p384_to_bytes(peer.data() + 48, &gy);

  p384_point base;
  p384_point shared;
  ASSERT_TRUE(p384_point_decode(&base, peer.data()));
  p384_scalarmult_proj(&shared, d.data(), &base);
  ASSERT_TRUE(p384_point_affine(&x, &y, &shared));
  add_number(needles, "shared x", &x, sizeof x);
  unsigned char secret[48];
  fe_p384_to_bytes(secret, &x);
  add_number(needles, "shared secret", secret, sizeof secret);
  add_number(needles, "shared point X", &shared.x, sizeof shared.x);
  add_number(needles, "shared point Y", &shared.y, sizeof shared.y);
  add_number(needles, "shared point Z", &shared.z, sizeof shared.z);
  Call agree{3, &d, &peer, {}, GSEC_ERR_INVALID};
  scan(stack, agree, needles);
}

}  // namespace

/* One test, which is what check-stack-levels counts. */
TEST(EcStack, NoSecretIsLeftOnTheStack) {
  gsectest::ScanStack stack(kStack);
  check_p256(stack);
  check_p384(stack);
}

#else

TEST(EcStack, NoSecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a pthread stack the test owns, and ASan moves "
      "locals off the stack";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
