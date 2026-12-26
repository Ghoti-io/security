/**
 * @file
 *
 * The P-256, P-384 and P-521 fields and scalar fields, against arithmetic that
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
#include "../../src/ec/limb.h"
#include "../../src/p256/fe_p256.h"
#include "../../src/p256/sc_p256.h"
#include "../../src/p384/fe_p384.h"
#include "../../src/p384/sc_p384.h"
#include "../../src/p521/fe_p521.h"
#include "../../src/p521/sc_p521.h"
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
const Num kP521 = parse("1ff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 18);
const Num kN521 = parse("1ff"
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
    "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 18);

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

constexpr size_t kBytes = sizeof(uint32_t);

/* The bytes the library takes for a value of this many words: all of them,
 * except that P-521's 18 words are 66 bytes. */
size_t byte_length(size_t words) {
  return words == 18 ? 66 : words * kBytes;
}

std::vector<unsigned char> big_endian(const Num & a) {
  std::vector<unsigned char> out(byte_length(a.size()));
  for (size_t i = 0; i < out.size(); i++) {
    out[out.size() - 1 - i] =
        static_cast<unsigned char>(a[i / kBytes] >> (8 * (i % kBytes)));
  }
  return out;
}

Num from_big_endian(const std::vector<unsigned char> & b) {
  Num r((b.size() + kBytes - 1) / kBytes + (b.size() == 66 ? 1 : 0), 0);
  for (size_t i = 0; i < b.size(); i++) {
    r[i / kBytes] |= static_cast<uint32_t>(b[b.size() - 1 - i])
        << (8 * (i % kBytes));
  }
  return r;
}

/* The values a reduction is most likely to get wrong: the ends of the range,
 * and both sides of every power of two, which crosses every limb boundary
 * of any width. */
std::vector<Num> boundaries(const Num & m) {
  std::vector<Num> out;
  Num zero(m.size(), 0);
  Num one = zero;
  one[0] = 1;
  out.push_back(zero);
  out.push_back(one);
  Num v = m;
  for (int i = 0; i < 3; i++) {
    sub_in(v, one);
    out.push_back(v);
  }
  for (size_t bit = 1; bit < m.size() * 32; bit++) {
    Num p = zero;
    p[bit / 32] = 1u << (bit % 32);
    if (!less(p, m)) {
      continue;
    }
    out.push_back(p);
    Num below = p;
    sub_in(below, one);
    out.push_back(below);
    out.push_back(add_mod(zero, add_mod(p, one, m), m));
    Num top = m;
    sub_in(top, p);
    out.push_back(top);
  }
  return out;
}

/* A field or a scalar field, through bytes, so that nothing here depends on
 * how an element is held. */
struct Field {
  const Num & m;
  Num (*mul)(const Num &, const Num &);
  Num (*add)(const Num &, const Num &);
  Num (*sub)(const Num &, const Num &);
  Num (*inv)(const Num &);
};

#define GSEC_FIELD(NAME, TYPE, LOAD) \
  struct NAME { \
    static TYPE load(const Num & a) { \
      TYPE t; \
      LOAD(&t, big_endian(a).data()); \
      return t; \
    } \
    static Num store(const TYPE & t, size_t limbs) { \
      std::vector<unsigned char> b(byte_length(limbs)); \
      TYPE##_to_bytes(b.data(), &t); \
      return from_big_endian(b); \
    } \
    static Num mul(const Num & a, const Num & b) { \
      TYPE x = load(a), y = load(b), z; \
      TYPE##_mul(&z, &x, &y); \
      return store(z, a.size()); \
    } \
    static Num add(const Num & a, const Num & b) { \
      TYPE x = load(a), y = load(b); \
      TYPE##_add(&x, &x, &y); \
      return store(x, a.size()); \
    } \
    static Num sub(const Num & a, const Num & b) { \
      TYPE x = load(a), y = load(b); \
      TYPE##_sub(&y, &x, &y); \
      return store(y, a.size()); \
    } \
    static Num inv(const Num & a) { \
      TYPE x = load(a); \
      TYPE##_inv(&x, &x); \
      return store(x, a.size()); \
    } \
    /* Squaring, with the output over both inputs. */ \
    static Num square(const Num & a) { \
      TYPE x = load(a); \
      TYPE##_mul(&x, &x, &x); \
      return store(x, a.size()); \
    } \
  };

GSEC_FIELD(Fe256, fe_p256, fe_p256_from_bytes)
GSEC_FIELD(Fe384, fe_p384, fe_p384_from_bytes)
GSEC_FIELD(Fe521, fe_p521, fe_p521_from_bytes)
GSEC_FIELD(Sc256, sc_p256, sc_p256_set_bytes)
GSEC_FIELD(Sc384, sc_p384, sc_p384_set_bytes)
GSEC_FIELD(Sc521, sc_p521, sc_p521_set_bytes)

template <typename F>
void check_pair(const Num & m, const Num & a, const Num & b) {
  ASSERT_EQ(F::mul(a, b), mul_mod(a, b, m));
  ASSERT_EQ(F::square(a), mul_mod(a, a, m));
  ASSERT_EQ(F::add(a, b), add_mod(a, b, m));
  Num back = F::sub(a, b);
  ASSERT_TRUE(less(back, m));
  ASSERT_EQ(add_mod(back, b, m), a);
}

template <typename F>
void arithmetic(const Num & m) {
  std::vector<Num> edge = boundaries(m);
  ASSERT_GT(edge.size(), 1000u);
  /* Each boundary value with itself, with the largest, and with a random
   * partner. */
  Edges edges;
  Num top = m;
  top[0] -= 1u;
  for (size_t i = 0; i < edge.size(); i++) {
    ASSERT_NO_FATAL_FAILURE(check_pair<F>(m, edge[i], edge[i])) << i;
    ASSERT_NO_FATAL_FAILURE(check_pair<F>(m, edge[i], top)) << i;
    ASSERT_NO_FATAL_FAILURE(check_pair<F>(m, edges(m), edge[i])) << i;
  }
  for (size_t i = 0; i < 4000; i++) {
    Num a = edges(m);
    Num b = i % 16u == 0 ? top : edges(m);
    ASSERT_NO_FATAL_FAILURE(check_pair<F>(m, a, b)) << i;
  }
}

template <typename F>
void inversion(const Num & m) {
  Num zero(m.size(), 0);
  Num one = zero;
  one[0] = 1;
  ASSERT_EQ(F::inv(zero), zero);
  std::vector<Num> edge = boundaries(m);
  Edges edges;
  for (size_t i = 1; i < 300; i++) {
    Num a = i < 150 ? edge[i * (edge.size() / 150)] : edges(m);
    if (a == zero) {
      continue;
    }
    ASSERT_EQ(mul_mod(F::inv(a), a, m), one) << i;
  }
}

/* A coordinate at or above the prime is refused, and one below is not. */
template <typename T, typename Load>
void range(const Num & p, Load load) {
  Num one(p.size(), 0);
  one[0] = 1;
  Num below = p;
  sub_in(below, one);
  Num above = p;
  for (size_t i = 0; i < above.size() && ++above[i] == 0; i++) {
  }
  Num ones(p.size(), 0xffffffffu);
  T t;
  EXPECT_EQ(load(&t, big_endian(below).data()), 1);
  EXPECT_EQ(load(&t, big_endian(p).data()), 0);
  EXPECT_EQ(load(&t, big_endian(above).data()), 0);
  EXPECT_EQ(load(&t, big_endian(ones).data()), 0);
}

/* The scalar predicates, and the reduction of an input past the order. */
template <typename T, typename Set, typename Out, typename Lt, typename Gt,
    typename Red>
void scalars(const Num & n, Set set, Out out, Lt lt, Gt gt, Red reduce) {
  Num one(n.size(), 0);
  one[0] = 1;
  Num half = n;
  for (size_t i = 0; i < half.size(); i++) {
    half[i] = (half[i] >> 1) |
        (i + 1 < half.size() ? half[i + 1] << 31 : 0u);
  }
  std::vector<Num> values = {one, half, add_mod(half, one, n), n,
      Num(n.size(), 0xffffffffu), Num(n.size(), 0)};
  Num v = half;
  sub_in(v, one);
  values.push_back(v);
  v = n;
  sub_in(v, one);
  values.push_back(v);
  v = n;
  for (size_t i = 0; i < v.size() && ++v[i] == 0; i++) {
  }
  values.push_back(v);
  Edges edges;
  Num top(n.size(), 0xffffffffu);
  for (int i = 0; i < 500; i++) {
    values.push_back(edges(top));
  }
  for (const Num & value : values) {
    std::vector<unsigned char> bytes = big_endian(value);
    /* What the library was given, which for P-521 is the low 66 bytes. */
    const Num a = from_big_endian(bytes);
    T t;
    set(&t, bytes.data());
    EXPECT_EQ(lt(&t), less(a, n) ? 1u : 0u);
    if (less(a, n)) {
      EXPECT_EQ(gt(&t), less(half, a) ? 1u : 0u);
    }
    Num want = a;
    while (!less(want, n)) {
      sub_in(want, n);
    }
    reduce(&t, bytes.data());
    std::vector<unsigned char> got(bytes.size());
    out(got.data(), &t);
    EXPECT_EQ(from_big_endian(got), want);
  }
}

/* The multiply and the squaring on the limbs as they are held, which the byte
 * interface cannot choose: with R = 2^(32 limbs), z = x y R^-1 means
 * z R = x y. */
template <typename T, typename Mul, typename Sqr>
void on_the_limbs(const Num & m, Mul mul, Sqr sqr, size_t r_bits) {
  Num r(m.size(), 0);
  r[0] = 1;
  for (size_t i = 0; i < r_bits; i++) {
    r = add_mod(r, r, m);
  }
  auto set = [](const Num & a) {
    T t;
    for (size_t i = 0; i < a.size() / 2; i++) {
      t.v[i] = a[2 * i] | (static_cast<uint64_t>(a[2 * i + 1]) << 32);
    }
    return t;
  };
  auto get = [&](const T & t) {
    Num a(m.size());
    for (size_t i = 0; i < a.size(); i++) {
      a[i] = static_cast<uint32_t>(t.v[i / 2] >> (32 * (i % 2)));
    }
    return a;
  };
  Edges edges;
  Num top = m;
  top[0] -= 1u;
  for (size_t i = 0; i < 6000; i++) {
    Num a = i < 2 ? top : edges(m);
    Num b = i % 16u == 1 ? top : edges(m);
    T x = set(a);
    T y = set(b);
    T z;
    mul(&z, &x, &y);
    ASSERT_TRUE(less(get(z), m)) << i;
    ASSERT_EQ(mul_mod(get(z), r, m), mul_mod(a, b, m)) << i;
    sqr(&x, &x);
    ASSERT_TRUE(less(get(x), m)) << i;
    ASSERT_EQ(mul_mod(get(x), r, m), mul_mod(a, a, m)) << i;
  }
}

/* The limb a carry is most likely to get wrong. */
uint64_t limb(std::mt19937_64 & gen) {
  static const uint64_t kinds[] = {0u, 1u, 0xffffffffu, UINT64_C(0x100000000),
      UINT64_C(0x7fffffffffffffff), UINT64_C(0x8000000000000000),
      UINT64_C(0xfffffffffffffffe), UINT64_C(0xffffffffffffffff),
      UINT64_C(0xffffffff00000000), UINT64_C(0x00000000fffffffe)};
  uint64_t k = gen() % 16u;
  return k < 10u ? kinds[k] : static_cast<uint64_t>(gen());
}

}  /* namespace */

/* The 32-bit targets have no 128-bit type and take the other three functions,
 * which nothing on this host would call. */
TEST(Field, ThePortableLimbsAgreeWithTheWideOnes) {
  std::mt19937_64 gen{64};
  for (int i = 0; i < 200000; i++) {
    uint64_t a = limb(gen), b = limb(gen), t = limb(gen), c = limb(gen);
    uint64_t bit = gen() % 2u;
    uint64_t c1 = bit, c2 = bit, b1 = bit, b2 = bit, h1 = c, h2 = c;
    uint64_t sum = gsec_adc_portable(a, b, &c1);
    uint64_t diff = gsec_sbb_portable(a, b, &b1);
    uint64_t low = gsec_mac_portable(t, a, b, &h1);
#if GSEC_LIMB_INT128
    ASSERT_EQ(sum, gsec_adc_wide(a, b, &c2));
    ASSERT_EQ(diff, gsec_sbb_wide(a, b, &b2));
    ASSERT_EQ(low, gsec_mac_wide(t, a, b, &h2));
#else
    c2 = sum < a || (bit != 0 && sum == a) ? 1u : 0u;
    b2 = a < b || (a == b && bit != 0) ? 1u : 0u;
    h2 = h1;
    ASSERT_EQ(sum, a + b + bit);
    ASSERT_EQ(diff, a - b - bit);
    ASSERT_EQ(low, a * b + t + c);
#endif
    ASSERT_EQ(c1, c2) << a << " " << b;
    ASSERT_EQ(b1, b2) << a << " " << b;
    ASSERT_EQ(h1, h2) << a << " " << b << " " << t << " " << c;
  }
}

TEST(Field, P256Limbs) {
  on_the_limbs<fe_p256>(kP256, fe_p256_mul, fe_p256_sqr, 256);
}

TEST(Field, P384Limbs) {
  on_the_limbs<fe_p384>(kP384, fe_p384_mul, fe_p384_sqr, 384);
}

TEST(Field, P521Limbs) {
  /* No Montgomery form: R is 1. */
  on_the_limbs<fe_p521>(kP521, fe_p521_mul, fe_p521_sqr, 0);
}

TEST(Field, P256) { arithmetic<Fe256>(kP256); }
TEST(Field, P384) { arithmetic<Fe384>(kP384); }
TEST(Field, P521) { arithmetic<Fe521>(kP521); }
TEST(Field, P256Scalar) { arithmetic<Sc256>(kN256); }
TEST(Field, P384Scalar) { arithmetic<Sc384>(kN384); }
TEST(Field, P521Scalar) { arithmetic<Sc521>(kN521); }

TEST(Field, P256Inverse) { inversion<Fe256>(kP256); }
TEST(Field, P384Inverse) { inversion<Fe384>(kP384); }
TEST(Field, P521Inverse) { inversion<Fe521>(kP521); }
TEST(Field, P256ScalarInverse) { inversion<Sc256>(kN256); }
TEST(Field, P384ScalarInverse) { inversion<Sc384>(kN384); }
TEST(Field, P521ScalarInverse) { inversion<Sc521>(kN521); }

TEST(Field, CoordinatesPastThePrimeAreRefused) {
  range<fe_p256>(kP256, fe_p256_from_bytes);
  range<fe_p384>(kP384, fe_p384_from_bytes);
  range<fe_p521>(kP521, fe_p521_from_bytes);
}

TEST(Field, P256ScalarRange) {
  scalars<sc_p256>(kN256, sc_p256_set_bytes, sc_p256_to_bytes, sc_p256_lt_n,
      sc_p256_gt_half, sc_p256_reduce_bytes);
}

TEST(Field, P384ScalarRange) {
  scalars<sc_p384>(kN384, sc_p384_set_bytes, sc_p384_to_bytes, sc_p384_lt_n,
      sc_p384_gt_half, sc_p384_reduce_bytes);
}

TEST(Field, P521ScalarRange) {
  scalars<sc_p521>(kN521, sc_p521_set_bytes, sc_p521_to_bytes, sc_p521_lt_n,
      sc_p521_gt_half, sc_p521_reduce_bytes);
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
