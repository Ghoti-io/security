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
 * What X25519 and Ed25519 leave on the stack. Each call runs alone on a stack
 * this test owns, painted first, and the private key and what is made of it
 * are looked for there, eight bytes at a time.
 *
 * The X25519 keys are RFC 7748 section 6.1's, and the Ed25519 seed is RFC 8032
 * section 7.1 TEST 1. The signing nonce for "sample" under that seed was
 * computed apart from this library; that the signature's S is the one that
 * goes with it shows that the nonce looked for is the one that was used.
 *
 * make check-stack-levels runs it with each compiler at each level.
 */

#include <ghoti.io/security/ed25519.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/x25519.h>

#include "test_helpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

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

namespace {

using Bytes = std::vector<uint8_t>;
using gsectest::Needles;
using gsectest::add_number;

constexpr size_t kStack = 256 * 1024;

Bytes hex(const std::string & text) {
  Bytes out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(
        std::stoul(text.substr(i, 2), nullptr, 16)));
  }
  return out;
}

struct Call {
  int which;
  const Bytes * key;
  const Bytes * peer;
  unsigned char out[64];
  GSEC_Result result;
};

void one_call(void * arg) {
  Call * c = static_cast<Call *>(arg);
  switch (c->which) {
  case 0:
    c->result = gsec_x25519(c->key->data(), c->peer->data(), c->out);
    break;
  case 1:
    c->result = gsec_x25519_public(c->key->data(), c->out);
    break;
  case 2:
    c->result = gsec_ed25519_public(c->key->data(), c->out);
    break;
  case 3:
    c->result = gsec_ed25519_sign(c->key->data(), "sample", 6, c->out);
    break;
  case 4:
    c->result = gsec_ed25519_ctx_sign(c->key->data(), "sample", 6, "ctx", 3,
        c->out);
    break;
  default:
    c->result = gsec_ed25519_ph_sign(c->key->data(), "sample", 6, nullptr, 0,
        c->out);
    break;
  }
}

void scan(gsectest::ScanStack & stack, Call & call, const Needles & needles) {
  SCOPED_TRACE("call " + std::to_string(call.which));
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

Bytes clamped(Bytes k) {
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return k;
}

}  // namespace

TEST(Curve25519Stack, NoSecretIsLeftOnTheStack) {
  gsectest::ScanStack stack(kStack);
  const gsectest::PrivateStackOff off;

  /* The control: a scan that cannot find what was left proves nothing. */
  const Bytes d = hex(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  Needles control;
  add_number(control, "control", d.data(), d.size());
  Bytes left = d;
  stack.run(gsectest::leave_on_stack, &left);
  ASSERT_FALSE(::testing::Test::HasFatalFailure());
  ASSERT_TRUE(stack.holds(control.front().second));

  const Bytes peer = hex(
      "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  const Bytes shared = hex(
      "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
  Needles x;
  add_number(x, "x25519 scalar", d.data(), d.size());
  const Bytes dc = clamped(d);
  add_number(x, "x25519 clamped scalar", dc.data(), dc.size());
  Call public_call = {1, &d, nullptr, {0}, GSEC_ERR_INTERNAL};
  scan(stack, public_call, x);
  add_number(x, "shared secret", shared.data(), shared.size());
  Call agree = {0, &d, &peer, {0}, GSEC_ERR_INTERNAL};
  scan(stack, agree, x);
  ASSERT_EQ(Bytes(agree.out, agree.out + 32), shared);

  const Bytes seed = hex(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  unsigned char hash[64];
  ASSERT_EQ(gsec_sha512(seed.data(), seed.size(), hash), GSEC_OK);
  const Bytes a = clamped(Bytes(hash, hash + 32));
  Needles e;
  add_number(e, "seed", seed.data(), seed.size());
  add_number(e, "hash of the seed", hash, sizeof hash);
  add_number(e, "signing scalar", a.data(), a.size());
  Call pub = {2, &seed, nullptr, {0}, GSEC_ERR_INTERNAL};
  scan(stack, pub, e);

  /* The nonce before its reduction, and after. */
  Bytes input(32 + 6);
  std::memcpy(input.data(), hash + 32, 32);
  std::memcpy(input.data() + 32, "sample", 6);
  unsigned char wide[64];
  ASSERT_EQ(gsec_sha512(input.data(), input.size(), wide), GSEC_OK);
  const Bytes r = hex(
      "f00cf213496f27f4b3bd7a5ef873a64ab08de85b0af0d1b8ecf9f951c2a5e200");
  Needles signing = e;
  add_number(signing, "nonce hash", wide, sizeof wide);
  add_number(signing, "nonce", r.data(), r.size());
  Call sign = {3, &seed, nullptr, {0}, GSEC_ERR_INTERNAL};
  scan(stack, sign, signing);
  ASSERT_EQ(Bytes(sign.out + 32, sign.out + 64), hex(
      "a14e75377d413349e782d71580eb1fe377a3a3cb2cd2cd1d85496376ee3cc300"));

  /* The other two forms hash other input under the same seed. */
  Call ctx = {4, &seed, nullptr, {0}, GSEC_ERR_INTERNAL};
  scan(stack, ctx, e);
  Call ph = {5, &seed, nullptr, {0}, GSEC_ERR_INTERNAL};
  scan(stack, ph, e);
}

#else

TEST(Curve25519Stack, NoSecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a stack the test can read";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
