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
constexpr int BN_LIMBS_HERE = BN_LIMBS;
}

#undef GHOTI_IO_GSEC_RSA_BN_H
#undef BN_LIMB_BITS
#undef BN_LIMB_BYTES
#undef BN_LIMBS
#undef WINDOW_BITS
#undef WINDOW_SIZE
#undef SCRATCH
#undef BN_LIMB_LOG
#undef ADDMUL_STEP
#undef STEP_BITS
#undef STEP_MASK
#undef INV_LIMBS
#define GSEC_BN_FORCE32

namespace narrow {
#include "../../src/rsa/bn.c"
constexpr int BN_LIMBS_HERE = BN_LIMBS;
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
    EXPECT_EQ(NS::bn_mont_init(&ctx, &mod, m.size()), 1);                     \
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
    EXPECT_EQ(NS::bn_mont_init(&ctx, &mod, m.size()), 1);                     \
    if (ct) {                                                                 \
      NS::bn_modexp_ct(&out, &x, &d, &ctx);                                   \
    } else {                                                                  \
      NS::bn_modexp(&out, &x, e.data(), e.size(), &ctx);                      \
    }                                                                         \
    NS::bn_to_be(r.data(), r.size(), &out);                                   \
    return r;                                                                 \
  }                                                                           \
  Bytes NS##_rem(const Bytes & a, const Bytes & m) {                          \
    NS::bn x, mod, out;                                                       \
    Bytes r(m.size());                                                        \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&mod, m.data(), m.size()), 1);                   \
    NS::bn_rem_ct(&out, x.v, x.n, &mod);                                      \
    NS::bn_to_be(r.data(), r.size(), &out);                                   \
    return r;                                                                 \
  }                                                                           \
  Bytes NS##_gcd(const Bytes & a, const Bytes & b) {                          \
    NS::bn x, y, out;                                                         \
    Bytes r(a.size());                                                        \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&y, b.data(), b.size()), 1);                     \
    NS::bn_gcd_ct(&out, &x, &y);                                              \
    NS::bn_to_be(r.data(), r.size(), &out);                                   \
    return r;                                                                 \
  }                                                                           \
  bool NS##_apart(const Bytes & a, const Bytes & b, unsigned bit) {           \
    NS::bn x, y;                                                              \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&y, b.data(), b.size()), 1);                     \
    return NS::bn_apart(&x, &y, bit) != 0;                                    \
  }                                                                           \
  /* The quotient of a by m, as long as a, and the remainder. */             \
  Bytes NS##_divide(const Bytes & a, const Bytes & m, Bytes * rest) {         \
    NS::bn x, mod, out;                                                       \
    NS::bn_limb quot[NS::BN_LIMBS_HERE];                                      \
    NS::bn q;                                                                 \
    Bytes r(a.size());                                                        \
    rest->assign(m.size(), 0);                                                \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&mod, m.data(), m.size()), 1);                   \
    NS::bn_divrem_ct(quot, &out, x.v, x.n, &mod);                             \
    std::memset(&q, 0, sizeof q);                                             \
    std::memcpy(q.v, quot, sizeof quot[0] * static_cast<size_t>(x.n));        \
    q.n = x.n;                                                                \
    NS::bn_to_be(r.data(), r.size(), &q);                                     \
    NS::bn_to_be(rest->data(), rest->size(), &out);                           \
    return r;                                                                 \
  }                                                                           \
  /* One round of Miller-Rabin of w with the base b. */                      \
  bool NS##_round(const Bytes & b, const Bytes & w) {                         \
    NS::bn x, mod, order;                                                     \
    NS::bn_mont ctx;                                                          \
    EXPECT_EQ(NS::bn_from_be(&x, b.data(), b.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&mod, w.data(), w.size()), 1);                   \
    EXPECT_EQ(NS::bn_mont_init(&ctx, &mod, w.size()), 1);                     \
    order = mod;                                                              \
    order.v[0] ^= 1u;                                                         \
    return NS::bn_mr_round(&x, &ctx, NS::bn_twos(&order)) != 0;               \
  }                                                                           \
  Bytes NS##_inverse(const Bytes & a, const Bytes & m) {                      \
    NS::bn x, mod, out;                                                       \
    NS::bn_mont ctx;                                                          \
    Bytes r(m.size());                                                        \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    EXPECT_EQ(NS::bn_from_be(&mod, m.data(), m.size()), 1);                   \
    EXPECT_EQ(NS::bn_mont_init(&ctx, &mod, m.size()), 1);                     \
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


/* The exact product, twice as long as its factors. */
Bytes full_mul(const Bytes & a, const Bytes & b) {
  std::vector<uint32_t> acc(a.size() + b.size(), 0);
  for (size_t i = 0; i < a.size(); i++) {
    for (size_t j = 0; j < b.size(); j++) {
      acc[i + j + 1] += static_cast<uint32_t>(a[i]) * b[j];
    }
    /* Carry as it goes: a column holds no more than 2^32. */
    for (size_t k = acc.size() - 1; k > 0; k--) {
      acc[k - 1] += acc[k] >> 8;
      acc[k] &= 0xff;
    }
  }
  return Bytes(acc.begin(), acc.end());
}

/* a mod m, for an a longer than m, one bit at a time. */
Bytes long_mod(const Bytes & a, const Bytes & m) {
  Bytes r(m.size(), 0);
  for (size_t i = a.size() * 8; i-- > 0;) {
    r = add_mod(r, r, m);
    if (bit(a, i)) {
      r = add_mod(r, one(m.size()), m);
    }
  }
  return r;
}

/* 2 to the bits, mod m. */
Bytes power_of_two(size_t bits, const Bytes & m) {
  Bytes r = one(m.size());
  for (size_t i = 0; i < bits; i++) {
    r = add_mod(r, r, m);
  }
  return r;
}

/* Values at the edges of the range below m, and some within it. */
std::vector<Bytes> edge_values(Random & random, const Bytes & m) {
  size_t n = m.size();
  Bytes top = m;
  sub_in(top, one(n));
  Bytes ones(n, 0xff);
  ones[0] = 0;
  std::vector<Bytes> values = {Bytes(n, 0), one(n), top, random.below(m),
      random.below(m)};
  if (less(ones, m)) {
    values.push_back(ones);
  }
  Bytes high(n, 0);
  high[0] = static_cast<unsigned char>(m[0] >> 1);
  if (less(high, m)) {
    values.push_back(high);
  }
  return values;
}

/* Binary gcd, which shares nothing with the code under test. */
bool coprime(Bytes a, Bytes b) {
  auto zero = [](const Bytes & x) { return x == Bytes(x.size(), 0); };
  auto halve = [](Bytes & x) {
    unsigned carry = 0;
    for (unsigned char & byte : x) {
      unsigned next = byte & 1u;
      byte = static_cast<unsigned char>((byte >> 1) | (carry << 7));
      carry = next;
    }
  };
  /* b is odd, so no factor of 2 is shared. */
  while (!zero(a)) {
    while ((a.back() & 1) == 0) {
      halve(a);
    }
    if (less(a, b)) {
      std::swap(a, b);
    }
    sub_in(a, b);
  }
  return b == one(b.size());
}

/*
 * Every operation on a modulus held in `extra` limbs more than it needs, which
 * is what the two primes of a key can be, against the references.
 */
#define ARITHMETIC(NS)                                                        \
  Bytes NS##_bytes(const NS::bn & a, size_t n) {                              \
    Bytes r(n);                                                               \
    NS::bn_to_be(r.data(), r.size(), &a);                                     \
    return r;                                                                 \
  }                                                                           \
  NS::bn NS##_load(const Bytes & a) {                                         \
    NS::bn x;                                                                 \
    EXPECT_EQ(NS::bn_from_be(&x, a.data(), a.size()), 1);                     \
    return x;                                                                 \
  }                                                                           \
  void NS##_check(Random & random, const Bytes & m, int extra) {              \
    size_t n = m.size();                                                      \
    NS::bn mod = NS##_load(m);                                                \
    mod.n += extra;                                                           \
    if (mod.n > NS::BN_LIMBS_HERE) {                                          \
      return;                                                                 \
    }                                                                         \
    NS::bn_mont ctx;                                                          \
    ASSERT_EQ(NS::bn_mont_init(&ctx, &mod, n), 1);                            \
    size_t width = static_cast<size_t>(mod.n) * sizeof(NS::bn_limb);          \
    Bytes r_mod = power_of_two(width * 8, m);                                 \
    std::vector<NS::bn_limb> scratch(2 * NS::BN_LIMBS_HERE + 2);              \
    std::vector<Bytes> values = edge_values(random, m);                       \
    for (const Bytes & a : values) {                                          \
      NS::bn x = NS##_load(a);                                                \
      NS::bn square, product;                                                 \
      NS::mont_sqr(square.v, x.v, &ctx, scratch.data());                      \
      NS::mont_mul(product.v, x.v, x.v, &ctx, scratch.data());                \
      square.n = product.n = mod.n;                                           \
      ASSERT_EQ(NS##_bytes(square, n), NS##_bytes(product, n));               \
      /* a * a / R, times R, is a * a. */                                     \
      ASSERT_EQ(mul_mod(NS##_bytes(square, n), r_mod, m), mul_mod(a, a, m));  \
      for (const Bytes & b : values) {                                        \
        NS::bn y = NS##_load(b);                                              \
        NS::bn out;                                                           \
        NS::bn_mont_mul(&out, &x, &y, &ctx);                                  \
        ASSERT_EQ(mul_mod(NS##_bytes(out, n), r_mod, m), mul_mod(a, b, m));   \
        NS::bn_modmul(&out, &x, &y, &ctx);                                    \
        ASSERT_EQ(NS##_bytes(out, n), mul_mod(a, b, m));                      \
        NS::bn_modsub(&out, &x, &y, &ctx);                                    \
        ASSERT_EQ(add_mod(NS##_bytes(out, n), b, m), a);                      \
        /* a * b + a, exactly. */                                             \
        NS::bn_limb wide[2 * NS::BN_LIMBS_HERE];                              \
        NS::bn_mul_add(wide, 2 * mod.n, &x, &y, &x);                          \
        Bytes exact = full_mul(a, b);                                         \
        int carry = 0;                                                        \
        for (size_t i = 0; i < exact.size(); i++) {                           \
          size_t at = exact.size() - 1 - i;                                   \
          int t = exact[at] + carry + (i < n ? a[n - 1 - i] : 0);             \
          exact[at] = static_cast<unsigned char>(t);                          \
          carry = t >> 8;                                                     \
        }                                                                     \
        for (size_t i = 0; i < exact.size(); i++) {                           \
          unsigned got = i / sizeof(NS::bn_limb) <                            \
                  static_cast<size_t>(2 * mod.n) ?                            \
              static_cast<unsigned>((wide[i / sizeof(NS::bn_limb)] >>         \
                  (i % sizeof(NS::bn_limb) * 8)) & 0xff) : 0u;                \
          ASSERT_EQ(got, exact[exact.size() - 1 - i]) << "byte " << i;        \
        }                                                                     \
      }                                                                       \
    }                                                                         \
    /* A double-width value below m * R. */                                   \
    for (int k = 0; k < 3; k++) {                                             \
      Bytes high = random.below(m);                                           \
      if (k == 0) {                                                           \
        high = m;                                                             \
        sub_in(high, one(n));                                                 \
      }                                                                       \
      Bytes low = k == 0 ? Bytes(width, 0xff) : random.bytes(width);          \
      /* high * 2^(8 * width) + low, with high below m. */                    \
      Bytes value = high;                                                     \
      value.insert(value.end(), low.begin(), low.end());                      \
      std::vector<NS::bn_limb> limbs(2 * NS::BN_LIMBS_HERE, 0);               \
      size_t used = std::min(value.size(), 2 * width);                        \
      for (size_t i = 0; i < used; i++) {                                     \
        limbs[i / sizeof(NS::bn_limb)] |= static_cast<NS::bn_limb>(           \
            value[value.size() - 1 - i]) << (i % sizeof(NS::bn_limb) * 8);    \
      }                                                                       \
      if (value.size() > 2 * width) {                                         \
        continue;                                                             \
      }                                                                       \
      NS::bn out;                                                             \
      NS::bn_reduce(&out, limbs.data(), 2 * mod.n, &ctx);                     \
      ASSERT_EQ(NS##_bytes(out, n), long_mod(value, m));                      \
    }                                                                         \
    for (const Bytes & a : values) {                                          \
      NS::bn x = NS##_load(a);                                                \
      NS::bn out;                                                             \
      NS::bn_modinv_ct(&out, &x, &ctx);                                       \
      Bytes inv = NS##_bytes(out, n);                                         \
      ASSERT_TRUE(less(inv, m));                                              \
      /* Where there is an inverse, this is it. */                            \
      if (coprime(a, m)) {                                                    \
        ASSERT_EQ(mul_mod(a, inv, m), one(n));                                \
      }                                                                       \
    }                                                                         \
  }

ARITHMETIC(native)
ARITHMETIC(narrow)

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
  /* Exponents that put each 5-bit value at the bottom and higher up. */
  Bytes m = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc5};
  Bytes a = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf1};
  for (unsigned w = 0; w < 32; w++) {
    Bytes e(8, 0);
    e[7] = static_cast<unsigned char>(w);
    e[0] = static_cast<unsigned char>(w << 3);
    /* And across the boundary between two 32-bit limbs. */
    e[3] = static_cast<unsigned char>(w >> 2);
    e[4] = static_cast<unsigned char>(w << 6);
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

/* The remainder a key is checked with, whose modulus is p - 1 and so even. */
TEST(Bn, RemaindersByEvenAndOddModuli) {
  std::mt19937 random(20261225);
  for (size_t mod_len : {1u, 4u, 7u, 8u, 9u, 16u, 65u, 256u}) {
    for (size_t a_len : {1u, 8u, 33u, 512u}) {
      for (int round = 0; round < 6; round++) {
        SCOPED_TRACE(testing::Message()
            << mod_len << " " << a_len << " " << round);
        Bytes m(mod_len);
        Bytes a(a_len);
        for (unsigned char & c : m) {
          c = static_cast<unsigned char>(round == 5 ? 0xff : random());
        }
        for (unsigned char & c : a) {
          c = static_cast<unsigned char>(round >= 4 ? 0xff : random());
        }
        m[0] |= 0x80;
        m.back() = static_cast<unsigned char>(
            round % 2 == 0 ? m.back() & ~1u : m.back() | 1u);
        if (mod_len == 1 && round == 4) {
          m = {2};
        }
        Bytes expect(mod_len, 0);
        for (size_t i = a.size() * 8; i-- > 0;) {
          expect = add_mod(expect, expect, m);
          if (bit(a, i)) {
            expect = add_mod(expect, one(mod_len), m);
          }
        }
        EXPECT_EQ(native_rem(a, m), expect);
        EXPECT_EQ(narrow_rem(a, m), expect);
      }
    }
  }
}

/* Euclid's algorithm over the slow remainder. */
Bytes slow_gcd(Bytes a, Bytes b) {
  const Bytes zero(a.size(), 0);
  while (b != zero) {
    Bytes r(a.size(), 0);
    for (size_t i = a.size() * 8; i-- > 0;) {
      r = add_mod(r, r, b);
      if (bit(a, i)) {
        r = add_mod(r, one(a.size()), b);
      }
    }
    a = b;
    b = r;
  }
  return a;
}

TEST(Bn, TheGreatestCommonDivisorAndItsQuotient) {
  Random random;
  for (size_t n : {4u, 8u, 9u, 16u, 33u, 128u}) {
    for (int k = 0; k < 24; k++) {
      SCOPED_TRACE(testing::Message() << n << " " << k);
      Bytes a = random.bytes(n);
      Bytes b = random.bytes(n);
      /* Shared factors of two, many of them, and one side zero. */
      const unsigned zeros = k % 6 == 0 ? 8u * static_cast<unsigned>(n) - 3u
                                        : static_cast<unsigned>(k % 6);
      for (Bytes * x : {&a, &b}) {
        for (unsigned z = 0; z < zeros; z++) {
          (*x)[n - 1 - z / 8] &= static_cast<unsigned char>(~(1u << (z % 8)));
        }
        x->at(0) |= 1u;
      }
      if (k % 8 == 7) {
        b.assign(n, 0);
      }
      if (a == Bytes(n, 0)) {
        continue;
      }
      const Bytes want = slow_gcd(a, b);
      ASSERT_EQ(native_gcd(a, b), want);
      ASSERT_EQ(narrow_gcd(a, b), want);
      ASSERT_EQ(native_gcd(b, a), want);

      Bytes rest;
      Bytes rest_narrow;
      const Bytes quot = native_divide(a, want, &rest);
      ASSERT_EQ(narrow_divide(a, want, &rest_narrow), quot);
      ASSERT_EQ(rest, Bytes(n, 0));
      ASSERT_EQ(rest_narrow, Bytes(n, 0));
      const Bytes product = full_mul(quot, want);
      ASSERT_EQ(Bytes(product.end() - n, product.end()), a);
    }
  }
}

TEST(Bn, TwoNumbersApart) {
  for (unsigned at : {0u, 1u, 31u, 32u, 63u, 64u, 65u, 120u}) {
    Bytes low(16, 0);
    low[0] = 0;
    low[15] = 5;
    Bytes high = low;
    /* high is low + 2^at. */
    unsigned carry = 1u << (at % 8);
    for (size_t i = 15 - at / 8 + 1; i-- > 0;) {
      carry += high[i];
      high[i] = static_cast<unsigned char>(carry);
      carry >>= 8;
    }
    Bytes above = high;
    above[15] |= 2;
    if (above == high) {
      above[15] += 1;
    }
    SCOPED_TRACE(at);
    EXPECT_FALSE(native_apart(low, high, at));
    EXPECT_FALSE(native_apart(high, low, at));
    EXPECT_FALSE(narrow_apart(low, high, at));
    EXPECT_TRUE(native_apart(low, above, at));
    EXPECT_TRUE(native_apart(above, low, at));
    EXPECT_TRUE(narrow_apart(above, low, at));
    EXPECT_FALSE(native_apart(low, low, at));
  }
}

/* FIPS 186-5 B.3.1 steps 4.3 to 4.6, over the slow arithmetic. */
bool slow_round(const Bytes & b, const Bytes & w) {
  Bytes order = w;
  order.back() ^= 1u;
  unsigned a = 0;
  while (!bit(order, a)) {
    a++;
  }
  Bytes m(order.size(), 0);
  for (size_t i = a; i < order.size() * 8; i++) {
    if (bit(order, i)) {
      m[m.size() - 1 - (i - a) / 8] |=
          static_cast<unsigned char>(1u << ((i - a) % 8));
    }
  }
  Bytes z = pow_mod(b, m, w);
  if (z == one(w.size()) || z == order) {
    return true;
  }
  for (unsigned j = 1; j < a; j++) {
    z = mul_mod(z, z, w);
    if (z == order) {
      return true;
    }
  }
  return false;
}

void rounds_agree(const Bytes & b, const Bytes & w) {
  const bool want = slow_round(b, w);
  EXPECT_EQ(native_round(b, w), want);
  EXPECT_EQ(narrow_round(b, w), want);
}

Bytes number(uint64_t value, size_t n) {
  Bytes r(n, 0);
  for (size_t i = 0; i < n && i < 8; i++) {
    r[n - 1 - i] = static_cast<unsigned char>(value >> (8 * i));
  }
  return r;
}

TEST(Bn, MillerRabinAgreesWithItsDefinition) {
  /* Every base of some small numbers: primes, a Carmichael number (561), the
   * strong pseudoprimes to base 2 (2047, 3277), and a power. */
  for (uint32_t w : {257u, 263u, 561u, 729u, 2047u, 3277u, 65537u}) {
    const size_t n = w < 256 ? 1 : w < 65536 ? 2 : 3;
    const uint32_t last = w < 700 ? w - 2u : 700u;
    for (uint32_t b = 2; b <= last; b++) {
      SCOPED_TRACE(testing::Message() << w << " base " << b);
      rounds_agree(number(b, n), number(w, n));
      ASSERT_FALSE(HasFailure());
    }
  }
  Random random;
  for (size_t n : {4u, 8u, 9u, 12u, 24u, 40u}) {
    for (int k = 0; k < 24; k++) {
      SCOPED_TRACE(testing::Message() << n << " bytes " << k);
      Bytes w = random.modulus(n);
      w[n - 1] |= 1u;
      /* w - 1 with a long run of zeros: up to past the 64 bits walked one at
       * a time. */
      if (k % 2 == 1 && n > 8) {
        const size_t run = 1 + static_cast<size_t>(k) * 4 % (8 * n - 2);
        for (size_t i = 1; i < run; i++) {
          w[n - 1 - i / 8] &= static_cast<unsigned char>(~(1u << (i % 8)));
        }
        w[0] |= 0x80;
      }
      Bytes b = random.below(w);
      if (b == Bytes(n, 0) || b == one(n)) {
        b = number(2, n);
      }
      rounds_agree(b, w);
      rounds_agree(number(2, n), w);
      ASSERT_FALSE(HasFailure());
    }
  }
}

/* 3 * 2^189 + 1 is prime, and w - 1 has 189 factors of two, past the run the
 * round walks in its usual way. */
TEST(Bn, MillerRabinOfAPrimeWithALongRunOfTwos) {
  Bytes w(24, 0);
  w[0] = 0x60;
  w[23] = 1;
  size_t late = 0;
  for (uint32_t b = 2; b < 60; b++) {
    SCOPED_TRACE(b);
    EXPECT_TRUE(native_round(number(b, 24), w));
    EXPECT_TRUE(narrow_round(number(b, 24), w));
    late += pow_mod(number(b, 24), number(3, 24), w) != one(24);
  }
  EXPECT_GT(late, 0u);
}

TEST(Bn, AnEvenOrEmptyModulusIsRefused) {
  native::bn m;
  native::bn_mont ctx;
  const unsigned char even[2] = {0x01, 0x00};
  ASSERT_EQ(native::bn_from_be(&m, even, sizeof even), 1);
  EXPECT_EQ(native::bn_mont_init(&ctx, &m, sizeof even), 0);
  const unsigned char unit[1] = {0x01};
  ASSERT_EQ(native::bn_from_be(&m, unit, sizeof unit), 1);
  EXPECT_EQ(native::bn_mont_init(&ctx, &m, sizeof unit), 0);
  EXPECT_EQ(native::bn_mont_init(&ctx, &m, 0), 0);
}

TEST(Bn, EveryOperationAtEveryShapeOfModulus) {
  Random random;
  for (size_t n : {1u, 3u, 4u, 5u, 7u, 8u, 9u, 16u, 17u, 31u, 32u, 33u, 40u,
      63u, 64u, 65u, 128u, 129u}) {
    for (int extra : {0, 1, 3}) {
      for (int k = 0; k < 2; k++) {
        Bytes m = random.modulus(n);
        if (k == 1) {
          m.assign(n, 0xff);
        }
        SCOPED_TRACE(testing::Message() << n << " bytes, " << extra
            << " more limbs, modulus " << k);
        native_check(random, m, extra);
        narrow_check(random, m, extra);
        ASSERT_FALSE(HasFatalFailure());
      }
    }
  }
}

TEST(Bn, TheWidestModuliInverses) {
  Random random;
  for (size_t n : {255u, 256u, 384u, 511u, 512u}) {
    Bytes m = random.modulus(n);
    Bytes top = m;
    sub_in(top, one(n));
    Bytes two = one(n);
    two[n - 1] = 2;
    for (const Bytes & a : {random.below(m), random.below(m), one(n), two,
        top}) {
      Bytes inv = native_inverse(a, m);
      if (coprime(a, m)) {
        EXPECT_EQ(mul_mod(a, inv, m), one(n)) << n;
      }
      EXPECT_EQ(narrow_inverse(a, m), inv) << n;
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
