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
 *
 * Each curve's generator is written here from its standard, not taken from the
 * table: a table made from another point would agree with itself.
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
#include <string>
#include <vector>

namespace {

/* FIPS 186-4 appendix D.1.2.3: G, x then y. */
const char * const P256_G =
      "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
      "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

/* FIPS 186-4 appendix D.1.2.4: G, x then y. */
const char * const P384_G =
      "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
      "5502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29"
      "f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";

/* FIPS 186-4 appendix D.1.2.5: G, x then y. */
const char * const P521_G =
      "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d"
      "3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5"
      "bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17"
      "273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be9476"
      "9fd16650";

/* RFC 5639 section 3.4: G of brainpoolP256r1, x then y. */
const char * const BP256_G =
      "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262"
      "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997";

/* RFC 5639 section 3.6: G of brainpoolP384r1, x then y. */
const char * const BP384_G =
      "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8"
      "e826e03436d646aaef87b2e247d4af1e8abe1d7520f9c2a45cb1eb8e95cfd552"
      "62b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315";

/* RFC 5639 section 3.7: G of brainpoolP512r1, x then y. */
const char * const BP512_G =
      "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098e"
      "ff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822"
      "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111"
      "b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892";

/* RFC 8032 section 5.2: B, x then y, little-endian. */
const char * const ED448_B =
      "5ec00cc72ba826268e93008be1803b431165b62af71aae1264a4d3a324e36dea"
      "67170f477065149eda36bf22a6151d22ed0ded6bc670194f14fa30f25b790898"
      "adc8d74e2c13bdfdc4397ce61cffd33ad7c2a0051e9c78874098a36c7373ea4b"
      "62c7c9563720768824bcb66e71463f69";

std::vector<unsigned char> Bytes(const char * hex) {
  std::vector<unsigned char> out;
  for (const char * at = hex; at[0] != 0 && at[1] != 0; at += 2) {
    out.push_back(static_cast<unsigned char>(
        std::stoul(std::string(at, 2), nullptr, 16)));
  }
  return out;
}

/* Every entry of one curve's table, and the comb against the multiplication
 * of an arbitrary point on scalars at the edges of its recoding. */
#define BP_TABLE_TESTS(bits, windows)                                          \
  TEST(EcTables, BrainpoolP##bits##r1EveryEntry) {                             \
    using namespace bp##bits;                                                  \
    const auto xy = Bytes(BP##bits##_G);                                       \
    point base;                                                                \
    ASSERT_TRUE(fe_from_bytes(&base.x, xy.data()));                            \
    ASSERT_TRUE(fe_from_bytes(&base.y, xy.data() + bits / 8));                 \
    /* Moved to the twist, where the table is. */                              \
    fe_mul(&base.x, &base.x, &z2);                                             \
    fe_mul(&base.y, &base.y, &z3);                                             \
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
    const auto xy = Bytes(BP##bits##_G);                                       \
    point g;                                                                   \
    ASSERT_TRUE(fe_from_bytes(&g.x, xy.data()));                               \
    ASSERT_TRUE(fe_from_bytes(&g.y, xy.data() + bits / 8));                    \
    fe_mul(&g.x, &g.x, &z2);                                                   \
    fe_mul(&g.y, &g.y, &z3);                                                   \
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

ge448 Ed448Base() {
  const auto xy = Bytes(ED448_B);
  ge448 p;
  fe448_from_bytes(&p.x, xy.data());
  fe448_from_bytes(&p.y, xy.data() + 56);
  fe448_one(&p.z);
  return p;
}

TEST(EcTables, Ed448EveryEntry) {
  ge448 base = Ed448Base();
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
  const ge448 b = Ed448Base();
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
  const auto xy = Bytes(P256_G);
  p256_point base;
  ASSERT_TRUE(p256_point_decode(&base, xy.data()));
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
  const auto xy = Bytes(P384_G);
  p384_point base;
  ASSERT_TRUE(p384_point_decode(&base, xy.data()));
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
  const auto xy = Bytes(P521_G);
  p521_point base;
  ASSERT_TRUE(p521_point_decode(&base, xy.data()));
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
