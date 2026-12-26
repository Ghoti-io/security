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
 * The variable-time u1 G + u2 Q of verification against the constant-time
 * multiplication. With Q = d G the sum is (u1 + u2 d) G, which the scalar
 * arithmetic and the base multiplication give without the code under test.
 *
 * Every small d, u1 and u2 is tried, so the sum passes through the identity,
 * meets a table entry that equals it, and meets one that is its negative.
 * Random and extreme scalars follow.
 */

extern "C" {
#include "../../src/p256/p256_vartime.h"
#include "../../src/p256/sc_p256.h"
#include "../../src/p384/p384_vartime.h"
#include "../../src/p521/p521_vartime.h"
#include "../../src/p384/sc_p384.h"
#include "../../src/p521/sc_p521.h"
}

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <random>

namespace {

using S256 = std::array<unsigned char, 32>;

S256 small_p256(unsigned v) {
  S256 out{};
  out[31] = static_cast<unsigned char>(v);
  out[30] = static_cast<unsigned char>(v >> 8);
  return out;
}

/* Whether the sum is the identity; what verify_vartime says is checked. */
bool agree_p256(const S256 & u1, const S256 & u2, const S256 & d) {
  sc_p256 a;
  sc_p256 b;
  sc_p256 k;
  sc_p256 sum;
  sc_p256_reduce_bytes(&a, u1.data());
  sc_p256_reduce_bytes(&b, u2.data());
  sc_p256_reduce_bytes(&k, d.data());
  sc_p256_mul(&sum, &b, &k);
  sc_p256_add(&sum, &sum, &a);

  p256_point q;
  fe_p256 x;
  fe_p256 y;
  p256_scalarmult_base_proj(&q, d.data());
  if (!p256_point_affine(&x, &y, &q)) {
    ADD_FAILURE() << "d is 0";
    return false;
  }
  q = p256_point{x, y, {}};
  fe_p256_set_u32(&q.z, 1);

  S256 scalar;
  sc_p256_to_bytes(scalar.data(), &sum);
  p256_point point;
  p256_scalarmult_base_proj(&point, scalar.data());
  S256 r{};
  bool finite = p256_point_affine(&x, &y, &point) != 0;
  if (!finite) {
    /* No r is right, 1 among them. */
    r = small_p256(1);
    EXPECT_EQ(p256_verify_vartime(u1.data(), u2.data(), &q, r.data()), 0);
    return true;
  }
  S256 xb;
  fe_p256_to_bytes(xb.data(), &x);
  sc_p256 reduced;
  sc_p256_reduce_bytes(&reduced, xb.data());
  sc_p256_to_bytes(r.data(), &reduced);
  EXPECT_EQ(p256_verify_vartime(u1.data(), u2.data(), &q, r.data()), 1);
  r[31] ^= 1;
  EXPECT_EQ(p256_verify_vartime(u1.data(), u2.data(), &q, r.data()), 0);
  return false;
}

TEST(EcVerify, P256SmallScalars) {
  unsigned identities = 0;
  for (unsigned d = 1; d <= 17; d++) {
    for (unsigned u1 = 0; u1 <= 40; u1++) {
      for (unsigned u2 = 0; u2 <= 20; u2++) {
        identities += agree_p256(small_p256(u1), small_p256(u2),
            small_p256(d));
        ASSERT_FALSE(HasFailure()) << d << " " << u1 << " " << u2;
      }
    }
    /* u1 = -u2 d, so the sum is the identity. */
    for (unsigned u2 = 1; u2 <= 40; u2++) {
      sc_p256 zero;
      sc_p256 product;
      S256 nothing = small_p256(0);
      S256 pb = small_p256(u2 * d);
      sc_p256_reduce_bytes(&zero, nothing.data());
      sc_p256_reduce_bytes(&product, pb.data());
      sc_p256_sub(&product, &zero, &product);
      S256 u1;
      sc_p256_to_bytes(u1.data(), &product);
      ASSERT_TRUE(agree_p256(u1, small_p256(u2), small_p256(d)));
      ASSERT_FALSE(HasFailure()) << d << " " << u2;
    }
  }
  EXPECT_GT(identities, 0u) << "u1 = u2 = 0 at least";
}

TEST(EcVerify, P256RandomAndExtremeScalars) {
  std::mt19937_64 rng(256);
  auto draw = [&]() {
    S256 out;
    unsigned kind = static_cast<unsigned>(rng() % 4);
    for (auto & byte : out) {
      byte = kind == 0 ? 0xff : static_cast<unsigned char>(rng());
      if (kind == 1) {
        byte = rng() % 2 ? 0xff : 0;
      }
    }
    if (kind == 0) {
      out[31] = static_cast<unsigned char>(rng());
    }
    return out;
  };
  for (int i = 0; i < 1500; i++) {
    S256 d = draw();
    S256 u1 = draw();
    S256 u2 = draw();
    d[31] |= 1;
    d[0] &= 0x7f;
    agree_p256(u1, u2, d);
    ASSERT_FALSE(HasFailure()) << i;
  }
}

using S384 = std::array<unsigned char, 48>;

S384 small_p384(unsigned v) {
  S384 out{};
  out[47] = static_cast<unsigned char>(v);
  out[46] = static_cast<unsigned char>(v >> 8);
  return out;
}

/* Whether the sum is the identity; what verify_vartime says is checked. */
bool agree_p384(const S384 & u1, const S384 & u2, const S384 & d) {
  sc_p384 a;
  sc_p384 b;
  sc_p384 k;
  sc_p384 sum;
  sc_p384_reduce_bytes(&a, u1.data());
  sc_p384_reduce_bytes(&b, u2.data());
  sc_p384_reduce_bytes(&k, d.data());
  sc_p384_mul(&sum, &b, &k);
  sc_p384_add(&sum, &sum, &a);

  p384_point q;
  fe_p384 x;
  fe_p384 y;
  p384_scalarmult_base_proj(&q, d.data());
  if (!p384_point_affine(&x, &y, &q)) {
    ADD_FAILURE() << "d is 0";
    return false;
  }
  q = p384_point{x, y, {}};
  fe_p384_set_u32(&q.z, 1);

  S384 scalar;
  sc_p384_to_bytes(scalar.data(), &sum);
  p384_point point;
  p384_scalarmult_base_proj(&point, scalar.data());
  S384 r{};
  bool finite = p384_point_affine(&x, &y, &point) != 0;
  if (!finite) {
    /* No r is right, 1 among them. */
    r = small_p384(1);
    EXPECT_EQ(p384_verify_vartime(u1.data(), u2.data(), &q, r.data()), 0);
    return true;
  }
  S384 xb;
  fe_p384_to_bytes(xb.data(), &x);
  sc_p384 reduced;
  sc_p384_reduce_bytes(&reduced, xb.data());
  sc_p384_to_bytes(r.data(), &reduced);
  EXPECT_EQ(p384_verify_vartime(u1.data(), u2.data(), &q, r.data()), 1);
  r[47] ^= 1;
  EXPECT_EQ(p384_verify_vartime(u1.data(), u2.data(), &q, r.data()), 0);
  return false;
}

TEST(EcVerify, P384SmallScalars) {
  unsigned identities = 0;
  for (unsigned d = 1; d <= 17; d++) {
    for (unsigned u1 = 0; u1 <= 40; u1++) {
      for (unsigned u2 = 0; u2 <= 20; u2++) {
        identities += agree_p384(small_p384(u1), small_p384(u2),
            small_p384(d));
        ASSERT_FALSE(HasFailure()) << d << " " << u1 << " " << u2;
      }
    }
    /* u1 = -u2 d, so the sum is the identity. */
    for (unsigned u2 = 1; u2 <= 40; u2++) {
      sc_p384 zero;
      sc_p384 product;
      S384 nothing = small_p384(0);
      S384 pb = small_p384(u2 * d);
      sc_p384_reduce_bytes(&zero, nothing.data());
      sc_p384_reduce_bytes(&product, pb.data());
      sc_p384_sub(&product, &zero, &product);
      S384 u1;
      sc_p384_to_bytes(u1.data(), &product);
      ASSERT_TRUE(agree_p384(u1, small_p384(u2), small_p384(d)));
      ASSERT_FALSE(HasFailure()) << d << " " << u2;
    }
  }
  EXPECT_GT(identities, 0u) << "u1 = u2 = 0 at least";
}

TEST(EcVerify, P384RandomAndExtremeScalars) {
  std::mt19937_64 rng(384);
  auto draw = [&]() {
    S384 out;
    unsigned kind = static_cast<unsigned>(rng() % 4);
    for (auto & byte : out) {
      byte = kind == 0 ? 0xff : static_cast<unsigned char>(rng());
      if (kind == 1) {
        byte = rng() % 2 ? 0xff : 0;
      }
    }
    if (kind == 0) {
      out[47] = static_cast<unsigned char>(rng());
    }
    return out;
  };
  for (int i = 0; i < 1500; i++) {
    S384 d = draw();
    S384 u1 = draw();
    S384 u2 = draw();
    d[47] |= 1;
    d[0] &= 0x7f;
    agree_p384(u1, u2, d);
    ASSERT_FALSE(HasFailure()) << i;
  }
}

using S521 = std::array<unsigned char, 66>;

S521 small_p521(unsigned v) {
  S521 out{};
  out[65] = static_cast<unsigned char>(v);
  out[64] = static_cast<unsigned char>(v >> 8);
  return out;
}

/* Whether the sum is the identity; what verify_vartime says is checked. */
bool agree_p521(const S521 & u1, const S521 & u2, const S521 & d) {
  sc_p521 a;
  sc_p521 b;
  sc_p521 k;
  sc_p521 sum;
  sc_p521_reduce_bytes(&a, u1.data());
  sc_p521_reduce_bytes(&b, u2.data());
  sc_p521_reduce_bytes(&k, d.data());
  sc_p521_mul(&sum, &b, &k);
  sc_p521_add(&sum, &sum, &a);

  p521_point q;
  fe_p521 x;
  fe_p521 y;
  p521_scalarmult_base_proj(&q, d.data());
  if (!p521_point_affine(&x, &y, &q)) {
    ADD_FAILURE() << "d is 0";
    return false;
  }
  q = p521_point{x, y, {}};
  fe_p521_set_u32(&q.z, 1);

  S521 scalar;
  sc_p521_to_bytes(scalar.data(), &sum);
  p521_point point;
  p521_scalarmult_base_proj(&point, scalar.data());
  S521 r{};
  bool finite = p521_point_affine(&x, &y, &point) != 0;
  if (!finite) {
    /* No r is right, 1 among them. */
    r = small_p521(1);
    EXPECT_EQ(p521_verify_vartime(u1.data(), u2.data(), &q, r.data()), 0);
    return true;
  }
  S521 xb;
  fe_p521_to_bytes(xb.data(), &x);
  sc_p521 reduced;
  sc_p521_reduce_bytes(&reduced, xb.data());
  sc_p521_to_bytes(r.data(), &reduced);
  EXPECT_EQ(p521_verify_vartime(u1.data(), u2.data(), &q, r.data()), 1);
  r[65] ^= 1;
  EXPECT_EQ(p521_verify_vartime(u1.data(), u2.data(), &q, r.data()), 0);
  return false;
}

TEST(EcVerify, P521SmallScalars) {
  unsigned identities = 0;
  for (unsigned d = 1; d <= 17; d++) {
    for (unsigned u1 = 0; u1 <= 40; u1++) {
      for (unsigned u2 = 0; u2 <= 20; u2++) {
        identities += agree_p521(small_p521(u1), small_p521(u2),
            small_p521(d));
        ASSERT_FALSE(HasFailure()) << d << " " << u1 << " " << u2;
      }
    }
    /* u1 = -u2 d, so the sum is the identity. */
    for (unsigned u2 = 1; u2 <= 40; u2++) {
      sc_p521 zero;
      sc_p521 product;
      S521 nothing = small_p521(0);
      S521 pb = small_p521(u2 * d);
      sc_p521_reduce_bytes(&zero, nothing.data());
      sc_p521_reduce_bytes(&product, pb.data());
      sc_p521_sub(&product, &zero, &product);
      S521 u1;
      sc_p521_to_bytes(u1.data(), &product);
      ASSERT_TRUE(agree_p521(u1, small_p521(u2), small_p521(d)));
      ASSERT_FALSE(HasFailure()) << d << " " << u2;
    }
  }
  EXPECT_GT(identities, 0u) << "u1 = u2 = 0 at least";
}

TEST(EcVerify, P521RandomAndExtremeScalars) {
  std::mt19937_64 rng(521);
  auto draw = [&]() {
    S521 out;
    unsigned kind = static_cast<unsigned>(rng() % 4);
    for (auto & byte : out) {
      byte = kind == 0 ? 0xff : static_cast<unsigned char>(rng());
      if (kind == 1) {
        byte = rng() % 2 ? 0xff : 0;
      }
    }
    if (kind == 0) {
      out[65] = static_cast<unsigned char>(rng());
    }
    return out;
  };
  for (int i = 0; i < 1500; i++) {
    S521 d = draw();
    S521 u1 = draw();
    S521 u2 = draw();
    d[65] |= 1;
    d[0] = 0;
    agree_p521(u1, u2, d);
    ASSERT_FALSE(HasFailure()) << i;
  }
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
