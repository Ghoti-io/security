/**
 * @file
 *
 * RSA's integers, compiled twice into this program: with the limb this
 * compiler would choose and with a 32-bit limb, which is what a 32-bit target
 * ships and what nothing here would otherwise run. Both are compared with
 * arithmetic that reduces one bit at a time.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstdint>
#include <cstring>
#include <random>
#include <string.h>
#include <vector>

#include "../../src/core/mask.h"

namespace native {
#include "../../src/rsa/bn.c"
}

#undef GHOTI_IO_GSEC_RSA_BN_H
#undef BN_LIMB_BITS
#undef BN_LIMB_BYTES
#undef BN_LIMBS
#undef WINDOW_BITS
#undef WINDOW_SIZE
#define GSEC_BN_FORCE32

namespace narrow {
#include "../../src/rsa/bn.c"
}

namespace {

/* Big-endian, and always as long as the modulus. */
using Bytes = std::vector<unsigned char>;

bool less(const Bytes & a, const Bytes & b) {
  return std::memcmp(a.data(), b.data(), a.size()) < 0;
}

void sub_in(Bytes & a, const Bytes & b) {
  int borrow = 0;
  for (size_t i = a.size(); i-- > 0;) {
    int t = a[i] - b[i] - borrow;
    a[i] = static_cast<unsigned char>(t);
    borrow = t < 0 ? 1 : 0;
  }
}

Bytes add_mod(Bytes a, const Bytes & b, const Bytes & m) {
  int carry = 0;
  for (size_t i = a.size(); i-- > 0;) {
    int t = a[i] + b[i] + carry;
    a[i] = static_cast<unsigned char>(t);
    carry = t >> 8;
  }
  if (carry != 0 || !less(a, m)) {
    sub_in(a, m);
  }
  return a;
}

bool bit(const Bytes & a, size_t i) {
  return ((a[a.size() - 1 - i / 8] >> (i % 8)) & 1) != 0;
}

Bytes mul_mod(const Bytes & a, const Bytes & b, const Bytes & m) {
  Bytes r(a.size(), 0);
  for (size_t i = a.size() * 8; i-- > 0;) {
    r = add_mod(r, r, m);
    if (bit(b, i)) {
      r = add_mod(r, a, m);
    }
  }
  return r;
}

Bytes one(size_t n) {
  Bytes r(n, 0);
  r[n - 1] = 1;
  return r;
}

Bytes pow_mod(const Bytes & a, const Bytes & e, const Bytes & m) {
  Bytes r = one(a.size());
  for (size_t i = e.size() * 8; i-- > 0;) {
    r = mul_mod(r, r, m);
    if (bit(e, i)) {
      r = mul_mod(r, a, m);
    }
  }
  return r;
}

#define WRAPPERS(NS)                                                          \
  Bytes NS##_modmul(const Bytes & a, const Bytes & b, const Bytes & m) {      \
    NS::bn x, y, mod, out;                                                    \
    NS::bn_mont ctx;                                                          \
    Bytes r(m.size());                                                        \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&y, b.data(), b.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&mod, m.data(), m.size()), 1);                   \
    EXPECT_EQ(NS::bn_mont_init(&ctx, &mod), 1);                               \
    NS::bn_modmul(&out, &x, &y, &ctx);                                        \
    NS::bn_to_be(r.data(), r.size(), &out);                                   \
    return r;                                                                 \
  }                                                                           \
  Bytes NS##_modexp(const Bytes & a, const Bytes & e, const Bytes & m,        \
      bool ct) {                                                              \
    NS::bn x, d, mod, out;                                                    \
    NS::bn_mont ctx;                                                          \
    Bytes r(m.size());                                                        \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&d, e.data(), e.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&mod, m.data(), m.size()), 1);                   \
    EXPECT_EQ(NS::bn_mont_init(&ctx, &mod), 1);                               \
    if (ct) {                                                                 \
      NS::bn_modexp_ct(&out, &x, &d, &ctx);                                   \
    } else {                                                                  \
      NS::bn_modexp(&out, &x, e.data(), e.size(), &ctx);                      \
    }                                                                         \
    NS::bn_to_be(r.data(), r.size(), &out);                                   \
    return r;                                                                 \
  }                                                                           \
  Bytes NS##_inverse(const Bytes & a, const Bytes & m) {                      \
    NS::bn x, mod, out;                                                       \
    NS::bn_mont ctx;                                                          \
    Bytes r(m.size());                                                        \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&mod, m.data(), m.size()), 1);                   \
    EXPECT_EQ(NS::bn_mont_init(&ctx, &mod), 1);                               \
    NS::bn_modinv_ct(&out, &x, &ctx);                                         \
    NS::bn_to_be(r.data(), r.size(), &out);                                   \
    return r;                                                                 \
  }

WRAPPERS(native)
WRAPPERS(narrow)

struct Random {
  std::mt19937 gen{11};

  Bytes bytes(size_t n) {
    Bytes r(n);
    bool edges = gen() % 2u == 0;
    for (unsigned char & b : r) {
      uint32_t k = gen();
      b = static_cast<unsigned char>(edges && k % 4u != 0 ?
          (k % 8u < 4u ? 0xff : 0x00) : k >> 16);
    }
    return r;
  }

  /* Odd, above 1, with a top byte that is not zero. */
  Bytes modulus(size_t n) {
    Bytes m = bytes(n);
    if (m[0] == 0) {
      m[0] = static_cast<unsigned char>(1u << (gen() % 8u));
    }
    m[n - 1] = static_cast<unsigned char>(m[n - 1] | 3u);
    return m;
  }

  Bytes below(const Bytes & m) {
    for (;;) {
      Bytes r = bytes(m.size());
      r[0] = static_cast<unsigned char>(r[0] % (m[0] + 1u));
      if (less(r, m)) {
        return r;
      }
    }
  }
};

}  /* namespace */

TEST(Bn, TheTwoWidthsAreBothHere) {
  EXPECT_EQ(sizeof(narrow::bn_limb), 4u);
#if defined(__SIZEOF_INT128__)
  EXPECT_EQ(sizeof(native::bn_limb), 8u);
#endif
}

TEST(Bn, ProductsOfEveryLength) {
  Random random;
  for (size_t n = 1; n <= 70; n++) {
    for (int k = 0; k < 6; k++) {
      Bytes m = random.modulus(n);
      Bytes a = random.below(m);
      Bytes b = random.below(m);
      if (k == 0) {
        a = m;
        sub_in(a, one(n));
        b = a;
      }
      Bytes want = mul_mod(a, b, m);
      ASSERT_EQ(native_modmul(a, b, m), want) << n;
      ASSERT_EQ(narrow_modmul(a, b, m), want) << n;
    }
  }
}

TEST(Bn, PowersWithBothLadders) {
  Random random;
  for (size_t n = 1; n <= 34; n++) {
    Bytes m = random.modulus(n);
    Bytes a = random.below(m);
    for (int k = 0; k < 4; k++) {
      Bytes e = random.below(m);
      if (k == 0) {
        e.assign(n, 0);
      } else if (k == 1) {
        e = one(n);
      }
      Bytes want = pow_mod(a, e, m);
      ASSERT_EQ(native_modexp(a, e, m, true), want) << n;
      ASSERT_EQ(narrow_modexp(a, e, m, true), want) << n;
      ASSERT_EQ(native_modexp(a, e, m, false), want) << n;
      ASSERT_EQ(narrow_modexp(a, e, m, false), want) << n;
    }
  }
}

TEST(Bn, AllWindowsAreReached) {
  /* Exponents that put each 4-bit value in each of two positions. */
  Bytes m = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc5};
  Bytes a = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf1};
  for (unsigned w = 0; w < 16; w++) {
    Bytes e(8, 0);
    e[7] = static_cast<unsigned char>(w);
    e[0] = static_cast<unsigned char>(w << 4);
    Bytes want = pow_mod(a, e, m);
    ASSERT_EQ(native_modexp(a, e, m, true), want) << w;
    ASSERT_EQ(narrow_modexp(a, e, m, true), want) << w;
  }
}

TEST(Bn, InversesMultiplyToOne) {
  Random random;
  unsigned tried = 0;
  for (size_t n = 1; n <= 40; n++) {
    for (int k = 0; k < 4; k++) {
      Bytes m = random.modulus(n);
      Bytes a = random.below(m);
      Bytes inv = native_inverse(a, m);
      ASSERT_EQ(narrow_inverse(a, m), inv) << n;
      if (mul_mod(a, inv, m) == one(n)) {
        tried++;
      }
    }
  }
  /* A random pair shares a factor now and then, so not all of them. */
  EXPECT_GT(tried, 80u);

  /* Modulo a prime, every value has one. 2^64 - 59. */
  Bytes p = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc5};
  for (int k = 0; k < 200; k++) {
    Bytes a = random.below(p);
    if (a == Bytes(8, 0)) {
      continue;
    }
    ASSERT_EQ(mul_mod(a, native_inverse(a, p), p), one(8));
    ASSERT_EQ(mul_mod(a, narrow_inverse(a, p), p), one(8));
  }
}

TEST(Bn, TheWidestModulus) {
  Random random;
  Bytes m = random.modulus(512);
  Bytes a = random.below(m);
  Bytes b = random.below(m);
  Bytes want = mul_mod(a, b, m);
  EXPECT_EQ(native_modmul(a, b, m), want);
  EXPECT_EQ(narrow_modmul(a, b, m), want);
  EXPECT_EQ(native_inverse(a, m), narrow_inverse(a, m));
  Bytes wide(513, 1);
  native::bn x;
  narrow::bn y;
  EXPECT_EQ(native::bn_from_be(&x, wide.data(), wide.size()), 0);
  EXPECT_EQ(narrow::bn_from_be(&y, wide.data(), wide.size()), 0);
}

TEST(Bn, AnEvenOrEmptyModulusIsRefused) {
  native::bn m;
  native::bn_mont ctx;
  const unsigned char even[2] = {0x01, 0x00};
  ASSERT_EQ(native::bn_from_be(&m, even, sizeof even), 1);
  EXPECT_EQ(native::bn_mont_init(&ctx, &m), 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
