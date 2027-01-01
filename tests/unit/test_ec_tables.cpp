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
 * The tables of multiples of G, those of P-256, P-384, P-521, the Brainpool
 * curves and edwards448, computed again by the multiplication of an arbitrary
 * point, which does not read them. tools/gen-ec-tables.py --check holds the
 * files to their generator; this holds the generator's arithmetic to the
 * library's.
 */

extern "C" {
#include "../../src/p256/p256_point.h"
#include "../../src/p384/p384_point.h"
#include "../../src/p521/p521_point.h"
}

#include "bp_points.h"
extern "C" {
#include "../src/ed448/ge448_base.h"
}
#include "../src/ed448/ge448.h"

#include <gtest/gtest.h>

#include <cstring>
#include <vector>

namespace {

/* Every entry of one curve's table, and the comb against the multiplication
 * of an arbitrary point on scalars at the edges of its recoding. */
#define BP_TABLE_TESTS(bits, windows)                                          \
  TEST(EcTables, BrainpoolP##bits##r1EveryEntry) {                             \
    using namespace bp##bits;                                                  \
    point base{BP##bits##_COMB[0][0].x, BP##bits##_COMB[0][0].y, {}};          \
    fe_set_u32(&base.z, 1);                                                    \
    for (unsigned i = 0; i < windows; i++) {                                   \
      for (unsigned j = 0; j <= 16; j++) {                                     \
        /* j = 16 is 32 times the base, the next window's base. */             \
        unsigned char scalar[bits / 8] = {0};                                  \
        scalar[bits / 8 - 1] = static_cast<unsigned char>(j < 16 ? j + 1 : 32);\
        point p;                                                               \
        scalarmult_proj(&p, scalar, &base);                                    \
        fe x;                                                                  \
        fe y;                                                                  \
        ASSERT_TRUE(point_affine(&x, &y, &p));                                 \
        if (j == 16) {                                                         \
          base = point{x, y, {}};                                              \
          fe_set_u32(&base.z, 1);                                              \
          continue;                                                            \
        }                                                                      \
        ASSERT_EQ(std::memcmp(&x, &BP##bits##_COMB[i][j].x, sizeof x), 0)      \
            << i << " " << j;                                                  \
        ASSERT_EQ(std::memcmp(&y, &BP##bits##_COMB[i][j].y, sizeof y), 0)      \
            << i << " " << j;                                                  \
      }                                                                        \
    }                                                                          \
  }                                                                            \
  TEST(EcTables, BrainpoolP##bits##r1EdgeScalars) {                            \
    using namespace bp##bits;                                                  \
    point g{BP##bits##_COMB[0][0].x, BP##bits##_COMB[0][0].y, {}};             \
    fe_set_u32(&g.z, 1);                                                       \
    for (const auto & scalar : EdgeScalars(bits / 8)) {                        \
      point comb;                                                              \
      point any;                                                               \
      scalarmult_base_proj(&comb, scalar.data());                              \
      scalarmult_proj(&any, scalar.data(), &g);                                \
      fe cx, cy, ax, ay;                                                       \
      const int c = point_affine(&cx, &cy, &comb);                             \
      ASSERT_EQ(c, point_affine(&ax, &ay, &any));                              \
      ASSERT_EQ(std::memcmp(&cx, &ax, sizeof cx), 0);                          \
      ASSERT_EQ(std::memcmp(&cy, &ay, sizeof cy), 0);                          \
    }                                                                          \
  }

/* Zero, all ones, each single bit, a byte repeated over every alignment of the
 * five-bit windows, and runs that carry from window to window. */
std::vector<std::vector<unsigned char>> EdgeScalars(size_t n) {
  std::vector<std::vector<unsigned char>> out;
  for (unsigned byte : {0x00, 0xff, 0x01, 0x80, 0x55, 0xaa, 0x10, 0x21, 0x84,
           0x7f, 0xfe, 0x0f, 0xf0}) {
    out.emplace_back(n, static_cast<unsigned char>(byte));
  }
  for (size_t bit = 0; bit < 8 * n; bit++) {
    std::vector<unsigned char> one(n, 0);
    one[n - 1 - bit / 8] = static_cast<unsigned char>(1u << (bit % 8));
    out.push_back(one);
  }
  for (unsigned low = 1; low <= 33; low++) {
    std::vector<unsigned char> small(n, 0);
    small[n - 1] = static_cast<unsigned char>(low);
    out.push_back(small);
  }
  return out;
}

/* Whether two projective points of edwards448 are the same one. */
void ExpectSamePoint(const ge448 & a, const ge448 & b) {
  unsigned char left[56];
  unsigned char right[56];
  fe448 l;
  fe448 r;
  for (int axis = 0; axis < 2; axis++) {
    fe448_mul(&l, axis == 0 ? &a.x : &a.y, &b.z);
    fe448_mul(&r, axis == 0 ? &b.x : &b.y, &a.z);
    fe448_to_bytes(left, &l);
    fe448_to_bytes(right, &r);
    ASSERT_EQ(std::memcmp(left, right, sizeof left), 0) << "axis " << axis;
  }
}

ge448 Projective(const ge448_affine & a) {
  ge448 p;
  p.x = a.x;
  p.y = a.y;
  fe448_one(&p.z);
  return p;
}

TEST(EcTables, Ed448EveryEntry) {
  ge448 base = Projective(ED448_COMB[0][0]);
  for (unsigned i = 0; i < 90; i++) {
    for (unsigned j = 0; j <= 16; j++) {
      unsigned char scalar[56] = {0};
      scalar[0] = static_cast<unsigned char>(j < 16 ? j + 1 : 32);
      ge448 p;
      ge_scalarmult(&p, scalar, &base);
      if (j == 16) {
        base = p;
        break;
      }
      ExpectSamePoint(p, Projective(ED448_COMB[i][j]));
      ASSERT_FALSE(HasFatalFailure()) << i << " " << j;
    }
  }
}

TEST(EcTables, Ed448EdgeScalars) {
  const ge448 b = Projective(ED448_COMB[0][0]);
  for (const auto & scalar : EdgeScalars(56)) {
    ge448 comb;
    ge448 any;
    curve448_scalarmult_base(&comb, scalar.data());
    ge_scalarmult(&any, scalar.data(), &b);
    ExpectSamePoint(comb, any);
    ASSERT_FALSE(HasFatalFailure());
  }
}

BP_TABLE_TESTS(256, 52)
BP_TABLE_TESTS(384, 77)
BP_TABLE_TESTS(512, 103)

TEST(EcTables, P256EveryEntry) {
  /* G is the first entry. Its place on the curve and its multiples by the
   * vectors of testEcPoints are what say it is G. */
  p256_point base{P256_COMB[0][0].x, P256_COMB[0][0].y, {}};
  fe_p256_set_u32(&base.z, 1);
  for (unsigned i = 0; i < 52; i++) {
    for (unsigned j = 0; j < 16; j++) {
      unsigned char scalar[32] = {0};
      scalar[31] = static_cast<unsigned char>(j + 1);
      p256_point p;
      p256_scalarmult_proj(&p, scalar, &base);
      fe_p256 x;
      fe_p256 y;
      ASSERT_TRUE(p256_point_affine(&x, &y, &p));
      ASSERT_EQ(std::memcmp(&x, &P256_COMB[i][j].x, sizeof x), 0)
          << i << " " << j;
      ASSERT_EQ(std::memcmp(&y, &P256_COMB[i][j].y, sizeof y), 0)
          << i << " " << j;
    }
    unsigned char thirty_two[32] = {0};
    thirty_two[31] = 32;
    p256_point next;
    p256_scalarmult_proj(&next, thirty_two, &base);
    fe_p256 x;
    fe_p256 y;
    ASSERT_TRUE(p256_point_affine(&x, &y, &next));
    base = p256_point{x, y, {}};
    fe_p256_set_u32(&base.z, 1);
  }
}

TEST(EcTables, P384EveryEntry) {
  /* G is the first entry. Its place on the curve and its multiples by the
   * vectors of testEcPoints are what say it is G. */
  p384_point base{P384_COMB[0][0].x, P384_COMB[0][0].y, {}};
  fe_p384_set_u32(&base.z, 1);
  for (unsigned i = 0; i < 77; i++) {
    for (unsigned j = 0; j < 16; j++) {
      unsigned char scalar[48] = {0};
      scalar[47] = static_cast<unsigned char>(j + 1);
      p384_point p;
      p384_scalarmult_proj(&p, scalar, &base);
      fe_p384 x;
      fe_p384 y;
      ASSERT_TRUE(p384_point_affine(&x, &y, &p));
      ASSERT_EQ(std::memcmp(&x, &P384_COMB[i][j].x, sizeof x), 0)
          << i << " " << j;
      ASSERT_EQ(std::memcmp(&y, &P384_COMB[i][j].y, sizeof y), 0)
          << i << " " << j;
    }
    unsigned char thirty_two[48] = {0};
    thirty_two[47] = 32;
    p384_point next;
    p384_scalarmult_proj(&next, thirty_two, &base);
    fe_p384 x;
    fe_p384 y;
    ASSERT_TRUE(p384_point_affine(&x, &y, &next));
    base = p384_point{x, y, {}};
    fe_p384_set_u32(&base.z, 1);
  }
}

TEST(EcTables, P521EveryEntry) {
  /* G is the first entry. Its place on the curve and its multiples by the
   * vectors of testEcPoints are what say it is G. */
  p521_point base{P521_COMB[0][0].x, P521_COMB[0][0].y, {}};
  fe_p521_set_u32(&base.z, 1);
  for (unsigned i = 0; i < 105; i++) {
    for (unsigned j = 0; j < 16; j++) {
      unsigned char scalar[66] = {0};
      scalar[65] = static_cast<unsigned char>(j + 1);
      p521_point p;
      p521_scalarmult_proj(&p, scalar, &base);
      fe_p521 x;
      fe_p521 y;
      ASSERT_TRUE(p521_point_affine(&x, &y, &p));
      ASSERT_EQ(std::memcmp(&x, &P521_COMB[i][j].x, sizeof x), 0)
          << i << " " << j;
      ASSERT_EQ(std::memcmp(&y, &P521_COMB[i][j].y, sizeof y), 0)
          << i << " " << j;
    }
    unsigned char thirty_two[66] = {0};
    thirty_two[65] = 32;
    p521_point next;
    p521_scalarmult_proj(&next, thirty_two, &base);
    fe_p521 x;
    fe_p521 y;
    ASSERT_TRUE(p521_point_affine(&x, &y, &next));
    base = p521_point{x, y, {}};
    fe_p521_set_u32(&base.z, 1);
  }
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
