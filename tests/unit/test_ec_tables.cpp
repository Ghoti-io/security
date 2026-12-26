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
 * The tables of multiples of G in p256_table.c, p384_table.c and
 * p521_table.c, computed
 * again by the multiplication of an arbitrary point, which does not read
 * them. tools/gen-ec-tables.py --check holds the files to their generator;
 * this holds the generator's arithmetic to the library's.
 */

extern "C" {
#include "../../src/p256/p256_point.h"
#include "../../src/p384/p384_point.h"
#include "../../src/p521/p521_point.h"
}

#include <gtest/gtest.h>

#include <cstring>

namespace {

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
