/**
 * @file
 *
 * The P-256 and P-384 fields and scalar fields, against arithmetic that
 * reduces one bit at a time. The published vectors reach a field element only
 * through a whole point multiplication, so an operand that drives a reduction
 * to its extreme appears in them by luck. These operands are chosen for it:
 * every limb is all zeros, all ones, or next to one of those.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstdint>
#include <random>
#include <vector>

extern "C" {
#include "../../src/p256/fe_p256.h"
#include "../../src/p256/sc_p256.h"
#include "../../src/p384/fe_p384.h"
#include "../../src/p384/sc_p384.h"
}

namespace {

/* Little-endian 32-bit limbs. */
using Num = std::vector<uint32_t>;

bool less(const Num & a, const Num & b) {
  for (size_t i = a.size(); i-- > 0;) {
    if (a[i] != b[i]) {
      return a[i] < b[i];
    }
  }
  return false;
}

uint32_t sub_in(Num & a, const Num & b) {
  uint64_t borrow = 0;
  for (size_t i = 0; i < a.size(); i++) {
    uint64_t t = static_cast<uint64_t>(a[i]) - b[i] - borrow;
    a[i] = static_cast<uint32_t>(t);
    borrow = (t >> 32) & 1u;
  }
  return static_cast<uint32_t>(borrow);
}

/* a + b mod m, for a and b below m. */
Num add_mod(Num a, const Num & b, const Num & m) {
  uint64_t carry = 0;
  for (size_t i = 0; i < a.size(); i++) {
    uint64_t t = static_cast<uint64_t>(a[i]) + b[i] + carry;
    a[i] = static_cast<uint32_t>(t);
    carry = t >> 32;
  }
  if (carry != 0 || !less(a, m)) {
    sub_in(a, m);
  }
  return a;
}

Num mul_mod(const Num & a, const Num & b, const Num & m) {
  Num r(a.size(), 0);
  for (size_t i = a.size() * 32; i-- > 0;) {
    r = add_mod(r, r, m);
    if (((b[i / 32] >> (i % 32)) & 1u) != 0) {
      r = add_mod(r, a, m);
    }
  }
  return r;
}

Num parse(const char * hex, size_t limbs) {
  Num r(limbs, 0);
  for (; *hex != 0; hex++) {
    uint32_t digit = static_cast<uint32_t>(*hex <= '9' ? *hex - '0' :
        *hex - 'a' + 10);
    for (size_t i = limbs; i-- > 1;) {
      r[i] = (r[i] << 4) | (r[i - 1] >> 28);
    }
    r[0] = (r[0] << 4) | digit;
  }
  return r;
}

const Num kP256 = parse(
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 8);
const Num kN256 = parse(
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 8);
const Num kP384 = parse("ffffffffffffffffffffffffffffffffffffffffffffffff"
    "fffffffffffffffeffffffff0000000000000000ffffffff", 12);
const Num kN384 = parse("ffffffffffffffffffffffffffffffffffffffffffffffff"
    "c7634d81f4372ddf581a0db248b0a77aecec196accc52973", 12);

/* Below m, and made of limbs at and near the ends of their range. */
struct Edges {
  std::mt19937 gen{6};

  Num operator()(const Num & m) {
    static const uint32_t kinds[] = {
      0u, 1u, 2u, 0x7fffffffu, 0x80000000u, 0xfffffffeu, 0xffffffffu
    };
    for (;;) {
      Num r(m.size());
      bool near = gen() % 4u == 0;
      for (size_t i = 0; i < r.size(); i++) {
        uint32_t k = gen() % 10u;
        r[i] = near && k < 7u ? m[i] - (k == 0 ? 1u : 0u) :
            k < 7u ? kinds[k] : static_cast<uint32_t>(gen());
      }
      if (less(r, m)) {
        return r;
      }
    }
  }
};

template <typename T, size_t N>
T load(const Num & a) {
  T t;
  for (size_t i = 0; i < N; i++) {
    t.v[i] = a[i];
  }
  return t;
}

template <typename T, size_t N>
Num unload(const T & t) {
  return Num(t.v, t.v + N);
}

template <typename T, size_t N, typename F>
void multiply(const Num & m, F mul) {
  Edges edges;
  Num top = m;
  top[0] -= 1u;
  std::vector<Num> fixed = {top, Num(N, 0)};
  for (size_t i = 0; i < 4000; i++) {
    Num a = i < 2 ? fixed[i] : edges(m);
    Num b = i % 16u == 0 ? top : edges(m);
    T x = load<T, N>(a);
    T y = load<T, N>(b);
    T z;
    mul(&z, &x, &y);
    ASSERT_EQ((unload<T, N>(z)), mul_mod(a, b, m)) << i;
    /* Squaring, with the output over both inputs. */
    mul(&x, &x, &x);
    ASSERT_EQ((unload<T, N>(x)), mul_mod(a, a, m)) << i;
  }
}

}  /* namespace */

TEST(Field, P256Multiply) {
  multiply<fe_p256, 8>(kP256, fe_p256_mul);
}

TEST(Field, P384Multiply) {
  multiply<fe_p384, 12>(kP384, fe_p384_mul);
}

TEST(Field, P256ScalarMultiply) {
  multiply<sc_p256, 8>(kN256, sc_p256_mul);
}

TEST(Field, P384ScalarMultiply) {
  multiply<sc_p384, 12>(kN384, sc_p384_mul);
}

TEST(Field, P256ReducesAnInputPastThePrime) {
  /* The proof in fe_p256.c covers every 512-bit product, so the multiply also
   * takes operands that are not below the prime, up to all ones. */
  Num ones(8, 0xffffffffu);
  Num reduced = ones;
  sub_in(reduced, kP256);
  std::mt19937 gen{7};
  for (int i = 0; i < 2000; i++) {
    Num b(8);
    for (uint32_t & limb : b) {
      limb = gen() % 3u == 0 ? 0xffffffffu : gen() % 2u == 0 ? 0u :
          static_cast<uint32_t>(gen());
    }
    Num canonical = b;
    if (!less(canonical, kP256)) {
      sub_in(canonical, kP256);
    }
    fe_p256 x = load<fe_p256, 8>(ones);
    fe_p256 y = load<fe_p256, 8>(b);
    fe_p256 z;
    fe_p256_mul(&z, &x, &y);
    ASSERT_EQ((unload<fe_p256, 8>(z)), mul_mod(reduced, canonical, kP256))
        << i;
  }
}

TEST(Field, TheReferenceCanSayNo) {
  Num a = kP256;
  a[0] -= 1u;
  Num one(8, 0);
  one[0] = 1;
  EXPECT_EQ(mul_mod(a, a, kP256), one);
  EXPECT_NE(mul_mod(a, one, kP256), one);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
