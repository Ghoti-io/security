/**
 * @file
 *
 * ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203) against NIST's ACVP
 * sets, the arithmetic against the definitions, the section 7 checks one by one,
 * implicit rejection, the aliasing rules the headers state, and the wipes: of
 * every output when a call fails, and of the stack when one succeeds. Every
 * test that goes through a parameter set runs on all three.
 *
 * The deterministic functions of section 6 are internal (src/mlkem/mlkem.h),
 * reached through the static archive the tests link.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "vec_reader.h"

#include <ghoti.io/security/mlkem1024.h>
#include <ghoti.io/security/mlkem512.h>
#include <ghoti.io/security/mlkem768.h>

extern "C" {
#include "../../src/mlkem/mlkem.h"
#include "../../src/sha3/sha3.h"
}

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#if defined(__linux__)
#include <cerrno>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#if !defined(GSEC_TEST_ASAN)
#include "stack_scan.h"
#include "private_stack_off.h"
#endif

using gsectest::Bytes;
using gsectest::VecCase;

namespace {

constexpr size_t kSs = GSEC_MLKEM768_SS_LEN;
static_assert(GSEC_MLKEM768_SS_LEN == GSEC_MLKEM1024_SS_LEN, "one length");
static_assert(GSEC_MLKEM768_SS_LEN == GSEC_MLKEM512_SS_LEN, "one length");
constexpr uint32_t kQ = 3329;

/* One parameter set: its internal parameters, the lengths and the calls the
 * public header gives, and its ACVP files. */
struct Set {
  const char * name;
  const MlkemParams * p;
  size_t ek;
  size_t dk;
  size_t ct;
  GSEC_Result (*keygen)(void *, void *);
  GSEC_Result (*encaps)(const void *, size_t, void *, void *);
  GSEC_Result (*decaps)(const void *, size_t, const void *, size_t, void *);
  const char * primitive;
  const char * primitive_tr1;
  GSEC_Result (*from_seed)(const void *, size_t, void *, void *);
};

const Set kSets[] = {
  {"Mlkem512", &mlkem512_params, GSEC_MLKEM512_EK_LEN, GSEC_MLKEM512_DK_LEN,
      GSEC_MLKEM512_CT_LEN, gsec_mlkem512_keygen, gsec_mlkem512_encaps,
      gsec_mlkem512_decaps, "mlkem512", "mlkem512_tr1", gsec_mlkem512_keygen_from_seed},
  {"Mlkem768", &mlkem768_params, GSEC_MLKEM768_EK_LEN, GSEC_MLKEM768_DK_LEN,
      GSEC_MLKEM768_CT_LEN, gsec_mlkem768_keygen, gsec_mlkem768_encaps,
      gsec_mlkem768_decaps, "mlkem768", "mlkem768_tr1", gsec_mlkem768_keygen_from_seed},
  {"Mlkem1024", &mlkem1024_params, GSEC_MLKEM1024_EK_LEN,
      GSEC_MLKEM1024_DK_LEN, GSEC_MLKEM1024_CT_LEN, gsec_mlkem1024_keygen,
      gsec_mlkem1024_encaps, gsec_mlkem1024_decaps, "mlkem1024",
      "mlkem1024_tr1", gsec_mlkem1024_keygen_from_seed},
};

std::vector<VecCase> load(const std::string & file,
    const std::string & primitive) {
  std::vector<VecCase> cases;
  std::string error;
  EXPECT_TRUE(gsectest::read_vec(file, primitive,
      {"kind", "d", "z", "ek", "dk", "m", "c", "k", "expect"}, {}, &cases,
      &error)) << error;
  return cases;
}

bool all_zero(const void * p, size_t n) {
  const unsigned char * b = static_cast<const unsigned char *>(p);
  return std::all_of(b, b + n, [](unsigned char c) { return c == 0; });
}

Bytes j_hash(const Bytes & z, const Bytes & c) {
  Bytes in = z;
  in.insert(in.end(), c.begin(), c.end());
  Bytes out(32);
  shake256(in.data(), in.size(), out.data(), out.size());
  return out;
}

struct Counts {
  size_t keygen = 0;
  size_t encaps = 0;
  size_t decaps = 0;
  size_t seeded = 0;
  size_t rejected = 0;
  size_t ek_ok = 0;
  size_t ek_bad = 0;
  size_t dk_ok = 0;
  size_t dk_bad = 0;
};

/* Every case through the internal functions, and the decapsulation and check
 * cases through the public ones as well. */
Counts run(const Set & ps, const std::string & primitive) {
  const std::string file = primitive + ".vec";
  Counts n;
  for (const VecCase & c : load(file, primitive)) {
    SCOPED_TRACE(c.name);
    const std::string & kind = c.one("kind");
    if (kind == "keygen") {
      Bytes d = gsectest::vec_bytes(c, "d");
      Bytes z = gsectest::vec_bytes(c, "z");
      Bytes ek(ps.ek);
      Bytes dk(ps.dk);
      mlkem_keygen_internal(ps.p,
          d.data(), z.data(), ek.data(), dk.data());
      EXPECT_EQ(ek, gsectest::vec_bytes(c, "ek"));
      EXPECT_EQ(dk, gsectest::vec_bytes(c, "dk"));
      Bytes seed = d;
      seed.insert(seed.end(), z.begin(), z.end());
      Bytes pub_ek(ps.ek, 0xee);
      Bytes pub_dk(ps.dk, 0xee);
      EXPECT_EQ(ps.from_seed(seed.data(), seed.size(), pub_ek.data(),
          pub_dk.data()), GSEC_OK);
      EXPECT_EQ(pub_ek, ek);
      EXPECT_EQ(pub_dk, dk);
      n.keygen++;
    } else if (kind == "encaps") {
      Bytes ek = gsectest::vec_bytes(c, "ek");
      Bytes m = gsectest::vec_bytes(c, "m");
      Bytes key(kSs);
      Bytes ct(ps.ct);
      EXPECT_EQ(mlkem_check_ek(ps.p, ek.data()), 1);
      mlkem_encaps_internal(ps.p,
          ek.data(), m.data(), key.data(), ct.data());
      EXPECT_EQ(ct, gsectest::vec_bytes(c, "c"));
      EXPECT_EQ(key, gsectest::vec_bytes(c, "k"));
      n.encaps++;
    } else if (kind == "decaps") {
      Bytes dk = gsectest::vec_bytes(c, "dk");
      Bytes ct = gsectest::vec_bytes(c, "c");
      Bytes want = gsectest::vec_bytes(c, "k");
      if (c.has("d")) {
        /* The seed form: the expanded key the set also gives must be the one
         * the seed makes. The library takes expanded keys only. */
        Bytes d = gsectest::vec_bytes(c, "d");
        Bytes z = gsectest::vec_bytes(c, "z");
        Bytes ek(ps.ek);
        Bytes made(ps.dk);
        mlkem_keygen_internal(ps.p,
            d.data(), z.data(), ek.data(), made.data());
        EXPECT_EQ(ek, gsectest::vec_bytes(c, "ek"));
        EXPECT_EQ(made, dk);
        n.seeded++;
      }
      Bytes key(kSs);
      mlkem_decaps_internal(ps.p, dk.data(), ct.data(), key.data());
      EXPECT_EQ(key, want);
      Bytes pub(kSs, 0xee);
      EXPECT_EQ(ps.decaps(dk.data(), dk.size(), ct.data(),
          ct.size(), pub.data()), GSEC_OK);
      EXPECT_EQ(pub, want);
      Bytes z(dk.end() - 32, dk.end());
      if (want == j_hash(z, ct)) {
        n.rejected++;
      }
      n.decaps++;
    } else if (kind == "ek-check") {
      Bytes ek = gsectest::vec_bytes(c, "ek");
      bool ok = c.one("expect") == "ok";
      EXPECT_EQ(mlkem_check_ek(ps.p, ek.data()), ok ? 1 : 0);
      Bytes ct(ps.ct, 0xee);
      Bytes ss(kSs, 0xee);
      EXPECT_EQ(ps.encaps(ek.data(), ek.size(), ct.data(),
          ss.data()), ok ? GSEC_OK : GSEC_ERR_CORRUPT);
      if (!ok) {
        EXPECT_TRUE(all_zero(ct.data(), ct.size()));
        EXPECT_TRUE(all_zero(ss.data(), ss.size()));
      }
      (ok ? n.ek_ok : n.ek_bad)++;
    } else if (kind == "dk-check") {
      Bytes dk = gsectest::vec_bytes(c, "dk");
      bool ok = c.one("expect") == "ok";
      EXPECT_EQ(mlkem_check_dk(ps.p, dk.data()), ok ? 1 : 0);
      Bytes ct(ps.ct, 0x42);
      Bytes ss(kSs, 0xee);
      EXPECT_EQ(ps.decaps(dk.data(), dk.size(), ct.data(),
          ct.size(), ss.data()), ok ? GSEC_OK : GSEC_ERR_CORRUPT);
      if (!ok) {
        EXPECT_TRUE(all_zero(ss.data(), ss.size()));
      }
      (ok ? n.dk_ok : n.dk_bad)++;
    } else {
      ADD_FAILURE() << "kind " << kind;
    }
  }
  return n;
}

/* A key pair, a message and what encapsulating it gives, from fixed seeds. */
struct Fixture {
  Bytes d = Bytes(32);
  Bytes z = Bytes(32);
  Bytes m = Bytes(32);
  Bytes ek;
  Bytes dk;
  Bytes ct;
  Bytes key = Bytes(kSs);

  Fixture(const Set & ps, unsigned seed)
      : ek(ps.ek), dk(ps.dk), ct(ps.ct) {
    std::mt19937 gen(seed);
    for (Bytes * b : {&d, &z, &m}) {
      for (auto & x : *b) {
        x = static_cast<unsigned char>(gen());
      }
    }
    mlkem_keygen_internal(ps.p,
        d.data(), z.data(), ek.data(), dk.data());
    mlkem_encaps_internal(ps.p,
        ek.data(), m.data(), key.data(), ct.data());
  }
};

}  /* namespace */

class Mlkem : public ::testing::TestWithParam<Set> {};

TEST_P(Mlkem, KeygenFromSeedRefusesAndKeepsTheSeed) {
  const Set & ps = GetParam();
  const Bytes wiped_ek(ps.ek, 0);
  const Bytes wiped_dk(ps.dk, 0);
  const Bytes seed(65, 0x6b);
  Bytes ek(ps.ek, 0xee);
  Bytes dk(ps.dk, 0xee);

  for (size_t len : {size_t{0}, size_t{32}, size_t{63}, size_t{65}}) {
    SCOPED_TRACE(len);
    ek.assign(ps.ek, 0xee);
    dk.assign(ps.dk, 0xee);
    EXPECT_EQ(ps.from_seed(seed.data(), len, ek.data(), dk.data()),
        GSEC_ERR_INVALID);
    EXPECT_EQ(ek, wiped_ek);
    EXPECT_EQ(dk, wiped_dk);
  }
  ek.assign(ps.ek, 0xee);
  dk.assign(ps.dk, 0xee);
  EXPECT_EQ(ps.from_seed(nullptr, 64, ek.data(), dk.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(ek, wiped_ek);
  EXPECT_EQ(dk, wiped_dk);
  EXPECT_EQ(ps.from_seed(seed.data(), 64, nullptr, dk.data()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(ps.from_seed(seed.data(), 64, ek.data(), nullptr),
      GSEC_ERR_INVALID);

  /* The outputs over each other. */
  Bytes both(ps.ek + ps.dk, 0xee);
  EXPECT_EQ(ps.from_seed(seed.data(), 64, both.data(), both.data() + 1),
      GSEC_ERR_INVALID);

  /* An output over the seed: the seed is kept, the other output wiped. */
  Bytes held(ps.dk, 0x6b);
  const Bytes kept = held;
  ek.assign(ps.ek, 0xee);
  EXPECT_EQ(ps.from_seed(held.data(), 64, ek.data(), held.data()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(held, kept);
  EXPECT_EQ(ek, wiped_ek);
  dk.assign(ps.dk, 0xee);
  EXPECT_EQ(ps.from_seed(held.data(), 64, held.data(), dk.data()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(held, kept);
  EXPECT_EQ(dk, wiped_dk);
}

TEST_P(Mlkem, KeygenEncapsDecapsMatchAcvp) {
  const Set & ps = GetParam();
  Counts n = run(ps, ps.primitive);
  EXPECT_EQ(n.keygen, 25u);
  EXPECT_EQ(n.encaps, 25u);
  EXPECT_EQ(n.decaps, 10u);
  EXPECT_EQ(n.ek_ok, 5u);
  EXPECT_EQ(n.ek_bad, 5u);
  EXPECT_EQ(n.dk_ok, 5u);
  EXPECT_EQ(n.dk_bad, 5u);
  EXPECT_GT(n.rejected, 0u) << "no case took the implicit-rejection path";
}

/* The revised set: the seed form of the decapsulation key, and ciphertexts
 * built to fail re-encryption by one coefficient or by many. */
TEST_P(Mlkem, RevisedSetMatchesAcvp) {
  const Set & ps = GetParam();
  Counts n = run(ps, ps.primitive_tr1);
  EXPECT_EQ(n.encaps, 25u);
  EXPECT_EQ(n.decaps, 42u);
  EXPECT_EQ(n.seeded, 15u);
  EXPECT_EQ(n.ek_ok + n.ek_bad, 10u);
  EXPECT_EQ(n.dk_ok + n.dk_bad, 10u);
  EXPECT_GT(n.ek_bad, 0u);
  EXPECT_GT(n.dk_bad, 0u);
  EXPECT_GT(n.rejected, 10u) << "the rejection cases did not run";
}

/* zeta = 17, a primitive 256th root of unity mod q; the tables are
 * zeta^BitRev7(i) and zeta^(2 BitRev7(i) + 1). */
TEST(MlkemArithmetic, NttTablesAreAppendixA) {
  auto pow17 = [](unsigned e) {
    uint32_t r = 1;
    for (unsigned i = 0; i < e; i++) {
      r = r * 17 % kQ;
    }
    return r;
  };
  auto bitrev7 = [](unsigned i) {
    unsigned r = 0;
    for (unsigned b = 0; b < 7; b++) {
      r |= ((i >> b) & 1u) << (6 - b);
    }
    return r;
  };
  for (unsigned i = 0; i < 128; i++) {
    EXPECT_EQ(mlkem_zetas[i], pow17(bitrev7(i))) << i;
    EXPECT_EQ(mlkem_gammas[i], pow17(2 * bitrev7(i) + 1)) << i;
  }
}

/* Every input the library gives the reduction is below 2^26 (a sum of
 * products of two values below q), but the function claims all 32 bits;
 * test the low range in full and the rest by a stride. */
TEST(MlkemArithmetic, ReduceIsModQ) {
  for (uint32_t x = 0; x < (1u << 24); x++) {
    ASSERT_EQ(mlkem_reduce(x), x % kQ) << x;
  }
  for (uint64_t x = 1u << 24; x <= UINT32_MAX; x += 9973) {
    ASSERT_EQ(mlkem_reduce(static_cast<uint32_t>(x)),
        static_cast<uint32_t>(x) % kQ) << x;
  }
  ASSERT_EQ(mlkem_reduce(UINT32_MAX), UINT32_MAX % kQ);
}

/* Section 4.2.1, with exact rational rounding (a half rounds up) for every
 * d the standard uses and every input. */
TEST(MlkemArithmetic, CompressAndDecompressAreSection421) {
  for (unsigned d : {1u, 4u, 5u, 10u, 11u}) {
    for (uint32_t x = 0; x < kQ; x++) {
      /* round(2^d x / q) = floor((2^(d+1) x + q) / 2q). */
      uint32_t want = (((x << (d + 1)) + kQ) / (2 * kQ)) % (1u << d);
      ASSERT_EQ(mlkem_compress(x, d), want) << "d " << d << " x " << x;
    }
    for (uint32_t y = 0; y < (1u << d); y++) {
      uint32_t want = ((y * kQ * 2) + (1u << d)) / (1u << (d + 1));
      ASSERT_EQ(mlkem_decompress(y, d), want) << "d " << d << " y " << y;
    }
  }
}

/* NTT^-1(NTT(f)) = f, and the product in T_q is the negacyclic product in
 * R_q: checked against schoolbook multiplication. */
TEST(MlkemArithmetic, NttMultipliesInRq) {
  std::mt19937 gen(5);
  for (int round = 0; round < 20; round++) {
    uint16_t f[256];
    uint16_t g[256];
    for (int i = 0; i < 256; i++) {
      f[i] = static_cast<uint16_t>(gen() % kQ);
      g[i] = static_cast<uint16_t>(gen() % kQ);
    }
    uint16_t back[256];
    std::memcpy(back, f, sizeof f);
    mlkem_ntt(back);
    mlkem_invntt(back);
    ASSERT_EQ(0, std::memcmp(back, f, sizeof f));

    int64_t want[256] = {0};
    for (int i = 0; i < 256; i++) {
      for (int j = 0; j < 256; j++) {
        int64_t p = static_cast<int64_t>(f[i]) * g[j];
        if (i + j < 256) {
          want[i + j] += p;
        } else {
          want[i + j - 256] -= p;
        }
      }
    }
    uint16_t fh[256];
    uint16_t gh[256];
    std::memcpy(fh, f, sizeof f);
    std::memcpy(gh, g, sizeof g);
    mlkem_ntt(fh);
    mlkem_ntt(gh);
    uint16_t h[256];
    for (int i = 0; i < 128; i++) {
      uint64_t a0 = fh[2 * i];
      uint64_t a1 = fh[2 * i + 1];
      uint64_t b0 = gh[2 * i];
      uint64_t b1 = gh[2 * i + 1];
      h[2 * i] = static_cast<uint16_t>((a0 * b0 + a1 * b1 % kQ *
          mlkem_gammas[i]) % kQ);
      h[2 * i + 1] = static_cast<uint16_t>((a0 * b1 + a1 * b0) % kQ);
    }
    mlkem_invntt(h);
    for (int i = 0; i < 256; i++) {
      int64_t w = ((want[i] % kQ) + kQ) % kQ;
      ASSERT_EQ(h[i], w) << "coefficient " << i;
    }
  }
}

/* Keys from the kernel generator: what one side encapsulates the other
 * decapsulates, and keys and ciphertexts differ from call to call. */
TEST_P(Mlkem, RoundTripsWithFreshKeys) {
  const Set & ps = GetParam();
  Bytes prev_ek;
  Bytes prev_ct;
  for (int i = 0; i < 50; i++) {
    Bytes ek(ps.ek);
    Bytes dk(ps.dk);
    Bytes ct(ps.ct);
    Bytes ss1(kSs);
    Bytes ss2(kSs);
    ASSERT_EQ(ps.keygen(ek.data(), dk.data()), GSEC_OK);
    ASSERT_EQ(ps.encaps(ek.data(), ek.size(), ct.data(),
        ss1.data()), GSEC_OK);
    ASSERT_EQ(ps.decaps(dk.data(), dk.size(), ct.data(),
        ct.size(), ss2.data()), GSEC_OK);
    ASSERT_EQ(ss1, ss2);
    ASSERT_NE(ek, prev_ek);
    ASSERT_NE(ct, prev_ct);
    ASSERT_TRUE(std::equal(ek.begin(), ek.end(), dk.begin() + 384 * ps.p->k));
    prev_ek = ek;
    prev_ct = ct;
  }
}

/* One bit flipped anywhere in the ciphertext gives J(z || c), computed here
 * from SHAKE256 directly, and never the real key. */
TEST_P(Mlkem, FlippedCiphertextGivesTheRejectionKey) {
  const Set & ps = GetParam();
  Fixture f(ps, 1);
  Bytes z(f.dk.end() - 32, f.dk.end());
  for (size_t bit = 0; bit < ps.ct * 8; bit += 97) {
    Bytes ct = f.ct;
    ct[bit / 8] ^= static_cast<unsigned char>(1u << (bit % 8));
    Bytes ss(kSs);
    ASSERT_EQ(ps.decaps(f.dk.data(), ps.dk, ct.data(), ps.ct,
        ss.data()), GSEC_OK);
    ASSERT_EQ(ss, j_hash(z, ct)) << "bit " << bit;
    ASSERT_NE(ss, f.key);
  }
  Bytes ss(kSs);
  ASSERT_EQ(ps.decaps(f.dk.data(), ps.dk, f.ct.data(), ps.ct,
      ss.data()), GSEC_OK);
  EXPECT_EQ(ss, f.key);
  EXPECT_NE(ss, j_hash(z, f.ct));
}

/* Section 7.2: every one of the 256k coefficients of ek, one at a time, set
 * to q and to 4095, fails the modulus check; q - 1 passes. Every coefficient,
 * because a check that stopped short of the end (the last coefficient's
 * bytes) passed a sample taken every seventh one. */
TEST_P(Mlkem, ModulusCheckRefusesEachCoefficient) {
  const Set & ps = GetParam();
  Fixture f(ps, 2);
  auto set12 = [](Bytes & ek, size_t i, uint32_t v) {
    size_t at = i / 2 * 3;
    if (i % 2 == 0) {
      ek[at] = static_cast<unsigned char>(v);
      ek[at + 1] = static_cast<unsigned char>((ek[at + 1] & 0xf0) | (v >> 8));
    } else {
      ek[at + 1] = static_cast<unsigned char>((ek[at + 1] & 0x0f) |
          ((v & 15) << 4));
      ek[at + 2] = static_cast<unsigned char>(v >> 4);
    }
  };
  size_t refused = 0;
  for (size_t i = 0; i < 256 * ps.p->k; i++) {
    for (uint32_t v : {kQ, 4095u, kQ - 1}) {
      Bytes ek = f.ek;
      set12(ek, i, v);
      Bytes ct(ps.ct, 0xee);
      Bytes ss(kSs, 0xee);
      GSEC_Result want = v < kQ ? GSEC_OK : GSEC_ERR_CORRUPT;
      ASSERT_EQ(ps.encaps(ek.data(), ps.ek, ct.data(), ss.data()),
          want) << "coefficient " << i << " = " << v;
      ASSERT_EQ(mlkem_check_ek(ps.p, ek.data()), v < kQ ? 1 : 0)
          << "coefficient " << i << " = " << v;
      if (want != GSEC_OK) {
        ASSERT_TRUE(all_zero(ct.data(), ps.ct));
        ASSERT_TRUE(all_zero(ss.data(), kSs));
        refused++;
      }
    }
  }
  EXPECT_EQ(refused, 256u * ps.p->k * 2);
  /* rho is not checked: any 32 bytes are a seed. */
  Bytes ek = f.ek;
  std::fill(ek.end() - 32, ek.end(), 0xff);
  Bytes ct(ps.ct);
  Bytes ss(kSs);
  EXPECT_EQ(ps.encaps(ek.data(), ps.ek, ct.data(), ss.data()),
      GSEC_OK);
}

/* Section 7.3: the stored hash covers all of ek inside dk. A change to any
 * bit position of any byte of ek or of the 32-byte hash is refused, and so
 * is a hash that is right for another key (a stale hash); a change to dk_PKE
 * or to z is not something the check can see, and is accepted. Every byte,
 * because a comparison of 31 bytes of the hash passed a sample taken every
 * eleventh one. */
TEST_P(Mlkem, HashCheckCoversTheEncapsulationKey) {
  const Set & ps = GetParam();
  Fixture f(ps, 3);
  const size_t pke = 384 * ps.p->k;   /* where ek starts inside dk */
  const size_t hash_at = pke + ps.ek;
  const size_t hash_end = hash_at + 32;
  size_t refused = 0;
  for (size_t at = pke; at < hash_end; at++) {
    Bytes dk = f.dk;
    dk[at] ^= static_cast<unsigned char>(1u << (at % 8));
    Bytes ss(kSs, 0xee);
    ASSERT_EQ(ps.decaps(dk.data(), ps.dk, f.ct.data(), ps.ct,
        ss.data()), GSEC_ERR_CORRUPT) << "byte " << at;
    ASSERT_EQ(mlkem_check_dk(ps.p, dk.data()), 0) << "byte " << at;
    ASSERT_TRUE(all_zero(ss.data(), kSs));
    refused++;
  }
  EXPECT_EQ(refused, ps.ek + 32);
  /* The last hash byte, every bit. */
  for (unsigned bit = 0; bit < 8; bit++) {
    Bytes dk = f.dk;
    dk[hash_end - 1] ^= static_cast<unsigned char>(1u << bit);
    EXPECT_EQ(mlkem_check_dk(ps.p, dk.data()), 0) << "bit " << bit;
  }
  /* A stale hash: another key pair's ek and hash, with this ek put back. */
  {
    Fixture other(ps, 30);
    Bytes dk = f.dk;
    std::copy(other.dk.begin() + hash_at, other.dk.begin() + hash_end,
        dk.begin() + hash_at);
    Bytes ss(kSs, 0xee);
    EXPECT_EQ(ps.decaps(dk.data(), ps.dk, f.ct.data(), ps.ct,
        ss.data()), GSEC_ERR_CORRUPT);
    EXPECT_TRUE(all_zero(ss.data(), kSs));
    /* And the reverse: the other ek with this hash. */
    dk = f.dk;
    std::copy(other.ek.begin(), other.ek.end(), dk.begin() + pke);
    EXPECT_EQ(mlkem_check_dk(ps.p, dk.data()), 0);
  }
  for (size_t at : {size_t(0), pke - 1, hash_end, ps.dk - 1}) {
    Bytes dk = f.dk;
    dk[at] ^= 0x01;
    Bytes ss(kSs);
    EXPECT_EQ(ps.decaps(dk.data(), ps.dk, f.ct.data(), ps.ct,
        ss.data()), GSEC_OK) << "byte " << at;
  }
}

/* The length checks of 7.2 and 7.3, and null arguments: each is
 * GSEC_ERR_INVALID and wipes every output it was given. */
TEST_P(Mlkem, WrongLengthsAndNullsAreInvalid) {
  const Set & ps = GetParam();
  Fixture f(ps, 4);
  /* Each input is in a buffer as long as the longest length claimed for any of
   * them: a call takes a wrong-length input to span what it was told, and an
   * output the heap had put in that span would rightly be left unwiped. */
  const size_t longest = std::max(ps.dk, ps.ct) + 1;
  Bytes ek_in = f.ek;
  Bytes dk_in = f.dk;
  Bytes ct_in = f.ct;
  ek_in.resize(longest);
  dk_in.resize(longest);
  ct_in.resize(longest);
  Bytes ct(ps.ct, 0xee);
  Bytes ss(kSs, 0xee);
  auto reset = [&] {
    std::fill(ct.begin(), ct.end(), 0xee);
    std::fill(ss.begin(), ss.end(), 0xee);
  };
  for (size_t len : {size_t(0), ps.ek - 1, ps.ek + 1, ps.dk}) {
    reset();
    EXPECT_EQ(ps.encaps(ek_in.data(), len, ct.data(), ss.data()),
        GSEC_ERR_INVALID) << len;
    EXPECT_TRUE(all_zero(ct.data(), ps.ct));
    EXPECT_TRUE(all_zero(ss.data(), kSs));
  }
  for (size_t len : {size_t(0), ps.dk - 1, ps.dk + 1, ps.ek}) {
    reset();
    EXPECT_EQ(ps.decaps(dk_in.data(), len, ct_in.data(), ps.ct,
        ss.data()), GSEC_ERR_INVALID) << len;
    EXPECT_TRUE(all_zero(ss.data(), kSs));
  }
  for (size_t len : {size_t(0), ps.ct - 1, ps.ct + 1}) {
    reset();
    EXPECT_EQ(ps.decaps(dk_in.data(), ps.dk, ct_in.data(), len,
        ss.data()), GSEC_ERR_INVALID) << len;
    EXPECT_TRUE(all_zero(ss.data(), kSs));
  }
  reset();
  EXPECT_EQ(ps.encaps(nullptr, ps.ek, ct.data(), ss.data()),
      GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(ct.data(), ps.ct));
  EXPECT_TRUE(all_zero(ss.data(), kSs));
  reset();
  EXPECT_EQ(ps.encaps(ek_in.data(), ps.ek, nullptr, ss.data()),
      GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(ss.data(), kSs));
  reset();
  EXPECT_EQ(ps.encaps(ek_in.data(), ps.ek, ct.data(), nullptr),
      GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(ct.data(), ps.ct));
  reset();
  EXPECT_EQ(ps.decaps(nullptr, ps.dk, ct_in.data(), ps.ct, ss.data()),
      GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(ss.data(), kSs));
  reset();
  EXPECT_EQ(ps.decaps(dk_in.data(), ps.dk, nullptr, ps.ct, ss.data()),
      GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(ss.data(), kSs));
  EXPECT_EQ(ps.decaps(dk_in.data(), ps.dk, ct_in.data(), ps.ct,
      nullptr), GSEC_ERR_INVALID);

  Bytes ek(ps.ek, 0xee);
  Bytes dk(ps.dk, 0xee);
  EXPECT_EQ(ps.keygen(nullptr, dk.data()), GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(dk.data(), ps.dk));
  EXPECT_EQ(ps.keygen(ek.data(), nullptr), GSEC_ERR_INVALID);
  EXPECT_TRUE(all_zero(ek.data(), ps.ek));
}

/* The header's aliasing rule: no output may share a byte with an input or
 * with the other output. Each shape is refused with GSEC_ERR_INVALID, leaves
 * every input byte as it was, and wipes only the outputs that overlap no
 * input. Each shape is tried on each way the call can fail: an otherwise
 * good call, a wrong length, a key the section 7 check refuses, and a null.
 * Afterwards the key pair still works, so nothing secret was changed. */
TEST_P(Mlkem, OverlapsAreRefusedAndInputsKept) {
  const Set & ps = GetParam();
  Fixture f(ps, 6);
  /* Encapsulation: ct and ss placed over ek. ek sits at the start of a
   * buffer long enough to hold an output that starts inside it. */
  {
    Bytes bad_ek = f.ek;
    bad_ek[0] = 0xff;
    bad_ek[1] |= 0x0f;  /* the first coefficient is 4095 */
    for (const Bytes * key : {&f.ek, &bad_ek}) {
      for (size_t len : {ps.ek, ps.ek - 1, ps.ek + 1, size_t(0)}) {
        for (size_t at : {size_t(0), size_t(1), ps.ek / 2, ps.ek - kSs,
            ps.ek - 1}) {
          for (int which = 0; which < 2; which++) {
            SCOPED_TRACE("ek " + std::string(key == &f.ek ? "good" : "bad") +
                ", ek_len " + std::to_string(len) + ", " +
                (which == 0 ? "ct" : "ss") + " at ek+" + std::to_string(at));
            Bytes buf(ps.ek + ps.ct + kSs, 0xee);
            std::copy(key->begin(), key->end(), buf.begin());
            Bytes other(which == 0 ? kSs : ps.ct, 0xee);
            unsigned char * in_ek = buf.data() + at;
            unsigned char * ct = which == 0 ? in_ek : other.data();
            unsigned char * ss = which == 0 ? other.data() : in_ek;
            EXPECT_EQ(ps.encaps(buf.data(), len, ct, ss),
                GSEC_ERR_INVALID);
            EXPECT_TRUE(std::equal(key->begin(), key->end(), buf.begin()))
                << "the caller's ek was changed";
            EXPECT_TRUE(all_zero(other.data(), other.size()))
                << "the output that overlaps nothing was not wiped";
          }
        }
      }
    }
    /* A null beside an overlapping output: the overlap still governs. */
    Bytes buf = f.ek;
    EXPECT_EQ(ps.encaps(buf.data(), ps.ek, buf.data(), nullptr),
        GSEC_ERR_INVALID);
    EXPECT_EQ(buf, f.ek);
    EXPECT_EQ(ps.encaps(buf.data(), ps.ek, nullptr, buf.data() + 9),
        GSEC_ERR_INVALID);
    EXPECT_EQ(buf, f.ek);
  }
  /* Decapsulation: ss placed over dk (in dk_PKE, the embedded ek, its hash
   * and z) and over ct. */
  {
    const size_t pke = 384 * ps.p->k;
    Bytes stale = f.dk;
    stale[pke] ^= 1;  /* fails the hash check */
    const size_t dk_at[] = {0, 1, pke - 1, pke, pke + ps.ek,
        pke + ps.ek + 32, ps.dk - kSs, ps.dk - 1};
    for (const Bytes * key : {&f.dk, &stale}) {
      for (size_t dk_len : {ps.dk, ps.dk - 1, ps.dk + 1}) {
        for (size_t ct_len : {ps.ct, ps.ct - 1, size_t(0)}) {
          for (size_t at : dk_at) {
            SCOPED_TRACE("dk " + std::string(key == &f.dk ? "good" : "stale") +
                ", dk_len " + std::to_string(dk_len) + ", ct_len " +
                std::to_string(ct_len) + ", ss at dk+" + std::to_string(at));
            Bytes buf(ps.dk + kSs, 0xee);
            std::copy(key->begin(), key->end(), buf.begin());
            EXPECT_EQ(ps.decaps(buf.data(), dk_len, f.ct.data(),
                ct_len, buf.data() + at), GSEC_ERR_INVALID);
            EXPECT_TRUE(std::equal(key->begin(), key->end(), buf.begin()))
                << "the caller's dk was changed";
          }
          for (size_t at : {size_t(0), size_t(100), ps.ct - kSs, ps.ct - 1}) {
            SCOPED_TRACE("ss at ct+" + std::to_string(at) + ", ct_len " +
                std::to_string(ct_len));
            Bytes buf(ps.ct + kSs, 0xee);
            std::copy(f.ct.begin(), f.ct.end(), buf.begin());
            EXPECT_EQ(ps.decaps(key->data(), dk_len, buf.data(),
                ct_len, buf.data() + at), GSEC_ERR_INVALID);
            EXPECT_TRUE(std::equal(f.ct.begin(), f.ct.end(), buf.begin()))
                << "the caller's ct was changed";
          }
        }
      }
    }
    Bytes buf = f.dk;
    EXPECT_EQ(ps.decaps(buf.data(), ps.dk, nullptr, ps.ct,
        buf.data() + pke + ps.ek + 32), GSEC_ERR_INVALID);
    EXPECT_EQ(buf, f.dk);
  }
  /* A length longer than the set's: the input is taken to span all of it, so
   * an output past the set's length and inside the given one overlaps it, and
   * is left as it was. */
  {
    const size_t extra = 2 * kSs;
    Bytes ek(ps.ek + extra, 0x5a);
    std::copy(f.ek.begin(), f.ek.end(), ek.begin());
    Bytes dk(ps.dk + extra, 0x5a);
    std::copy(f.dk.begin(), f.dk.end(), dk.begin());
    Bytes ct(ps.ct + extra, 0x5a);
    std::copy(f.ct.begin(), f.ct.end(), ct.begin());
    for (size_t past : {size_t(0), extra - kSs, extra - 1}) {
      SCOPED_TRACE("output " + std::to_string(past) + " past the set's length");
      /* Room for a whole output to start at the last byte of the input. */
      Bytes buf(ek);
      buf.resize(ek.size() + ps.ct, 0x5a);
      const Bytes ek_before = buf;
      Bytes other(ps.ct, 0xee);
      EXPECT_EQ(ps.encaps(buf.data(), ek.size(), buf.data() + ps.ek + past,
          other.data()), GSEC_ERR_INVALID);
      EXPECT_EQ(buf, ek_before) << "ct inside the given ek_len was written";
      EXPECT_EQ(ps.encaps(buf.data(), ek.size(), other.data(),
          buf.data() + ps.ek + past), GSEC_ERR_INVALID);
      EXPECT_EQ(buf, ek_before) << "ss inside the given ek_len was written";
      buf = dk;
      buf.resize(dk.size() + kSs, 0x5a);
      const Bytes dk_before = buf;
      EXPECT_EQ(ps.decaps(buf.data(), dk.size(), f.ct.data(), ps.ct,
          buf.data() + ps.dk + past), GSEC_ERR_INVALID);
      EXPECT_EQ(buf, dk_before) << "ss inside the given dk_len was written";
      buf = ct;
      buf.resize(ct.size() + kSs, 0x5a);
      const Bytes ct_before = buf;
      EXPECT_EQ(ps.decaps(f.dk.data(), ps.dk, buf.data(), ct.size(),
          buf.data() + ps.ct + past), GSEC_ERR_INVALID);
      EXPECT_EQ(buf, ct_before) << "ss inside the given ct_len was written";
    }
  }
  /* The key pair was never changed: it still decapsulates, and a rejected
   * ciphertext still gives J(z || c) with the real z. */
  Bytes ss(kSs);
  ASSERT_EQ(ps.decaps(f.dk.data(), ps.dk, f.ct.data(), ps.ct,
      ss.data()), GSEC_OK);
  EXPECT_EQ(ss, f.key);
  Bytes flipped = f.ct;
  flipped[0] ^= 1;
  ASSERT_EQ(ps.decaps(f.dk.data(), ps.dk, flipped.data(), ps.ct,
      ss.data()), GSEC_OK);
  EXPECT_EQ(ss, j_hash(Bytes(f.dk.end() - 32, f.dk.end()), flipped));
  /* Outputs overlapping each other. */
  {
    Bytes buf(ps.ek + ps.dk, 0xee);
    EXPECT_EQ(ps.keygen(buf.data(), buf.data() + ps.ek - 1),
        GSEC_ERR_INVALID);
    EXPECT_TRUE(all_zero(buf.data(), ps.ek - 1 + ps.dk));
    EXPECT_EQ(buf.back(), 0xee) << "wrote past the outputs";
    Bytes ok(ps.ek + ps.dk);
    EXPECT_EQ(ps.keygen(ok.data(), ok.data() + ps.ek), GSEC_OK);
  }
  {
    Bytes buf(ps.ct + kSs, 0xee);
    EXPECT_EQ(ps.encaps(f.ek.data(), ps.ek, buf.data(),
        buf.data() + ps.ct - 1), GSEC_ERR_INVALID);
    EXPECT_TRUE(all_zero(buf.data(), ps.ct - 1 + kSs));
    EXPECT_EQ(buf.back(), 0xee) << "wrote past the outputs";
    EXPECT_EQ(ps.encaps(f.ek.data(), ps.ek, buf.data(),
        buf.data() + ps.ct), GSEC_OK);
  }
  /* Adjacent but not overlapping is accepted, on both sides of each input. */
  {
    Bytes buf(ps.ct + ps.ek + kSs);
    std::copy(f.ek.begin(), f.ek.end(), buf.begin() + ps.ct);
    EXPECT_EQ(ps.encaps(buf.data() + ps.ct, ps.ek, buf.data(),
        buf.data() + ps.ct + ps.ek), GSEC_OK);
    Bytes dbuf(kSs + ps.dk + kSs);
    std::copy(f.dk.begin(), f.dk.end(), dbuf.begin() + kSs);
    EXPECT_EQ(ps.decaps(dbuf.data() + kSs, ps.dk, f.ct.data(), ps.ct,
        dbuf.data()), GSEC_OK);
    EXPECT_EQ(ps.decaps(dbuf.data() + kSs, ps.dk, f.ct.data(), ps.ct,
        dbuf.data() + kSs + ps.dk), GSEC_OK);
    EXPECT_TRUE(std::equal(f.key.begin(), f.key.end(), dbuf.begin()));
  }
}

/* A real key or ciphertext of one set is only a wrong length to the other,
 * and nothing is written but zeros. */
TEST(MlkemSets, TheOtherSetsKeysAndCiphertextsAreRefused) {
  for (const Set & ps : kSets) {
    for (const Set & other : kSets) {
      if (&ps == &other) {
        continue;
      }
      SCOPED_TRACE(std::string(other.name) + " given to " + ps.name);
      Fixture theirs(other, 12);
      Fixture ours(ps, 13);
      /* Static, so that neither output can lie within a key's span: for a
       * wrong length that is the set's length, past the end of a shorter
       * key, and an output found there is left unwiped. */
      static unsigned char ct[MLKEM_MAX_CT_LEN];
      static unsigned char ss[kSs];
      std::memset(ct, 0xee, sizeof ct);
      std::memset(ss, 0xee, sizeof ss);
      EXPECT_EQ(ps.encaps(theirs.ek.data(), theirs.ek.size(), ct,
          ss), GSEC_ERR_INVALID);
      EXPECT_TRUE(all_zero(ct, ps.ct));
      EXPECT_TRUE(all_zero(ss, kSs));
      std::memset(ss, 0xee, sizeof ss);
      EXPECT_EQ(ps.decaps(theirs.dk.data(), theirs.dk.size(), ours.ct.data(),
          ours.ct.size(), ss), GSEC_ERR_INVALID);
      EXPECT_TRUE(all_zero(ss, kSs));
      std::memset(ss, 0xee, sizeof ss);
      EXPECT_EQ(ps.decaps(ours.dk.data(), ours.dk.size(), theirs.ct.data(),
          theirs.ct.size(), ss), GSEC_ERR_INVALID);
      EXPECT_TRUE(all_zero(ss, kSs));
    }
  }
}

#if defined(__linux__)
/* The kernel generator, made to fail. The tests link the static archive, so
 * this definition is the getrandom the library calls; it passes through to
 * the system call unless a test has asked it to fail. */
namespace {
bool g_fail_random = false;
/* Bytes to hand out instead of the kernel's, for a test that must know
 * what the call drew. */
const unsigned char * g_supply = nullptr;
size_t g_supply_left = 0;
/* Run once, inside the next draw: the moment between encapsulation's key
 * check and its use of the key. */
void (*g_during_draw)() = nullptr;
}  /* namespace */

extern "C" ssize_t getrandom(void * buf, size_t n, unsigned flags) {
  if (g_during_draw != nullptr) {
    void (*hook)() = g_during_draw;
    g_during_draw = nullptr;
    hook();
  }
  if (g_fail_random) {
    errno = EIO;
    return -1;
  }
  if (g_supply != nullptr) {
    size_t k = std::min(n, g_supply_left);
    std::memcpy(buf, g_supply, k);
    g_supply += k;
    g_supply_left -= k;
    if (g_supply_left == 0) {
      g_supply = nullptr;
    }
    return static_cast<ssize_t>(k);
  }
  return static_cast<ssize_t>(syscall(SYS_getrandom, buf, n, flags));
}

namespace {
unsigned char * g_caller_ek = nullptr;
size_t g_caller_ek_len = 0;
void corrupt_caller_ek() {
  /* The first coefficient becomes 4095, which the modulus check refuses,
   * and a byte of rho changes, which changes the matrix. */
  g_caller_ek[0] = 0xff;
  g_caller_ek[1] |= 0x0f;
  g_caller_ek[g_caller_ek_len - 1] ^= 0x80;
}
}  /* namespace */

/* Section 7.2 holds for the key that is used: the caller's key is changed
 * during the draw of m, after the check, and the ciphertext is still the one
 * the checked key gives. The draw is the one moment between check and use
 * that a test can reach. */
TEST_P(Mlkem, TheKeyCheckedIsTheKeyUsed) {
  const Set & ps = GetParam();
  Fixture f(ps, 9);
  Bytes ek = f.ek;
  Bytes ct(ps.ct);
  Bytes ss(kSs);
  g_caller_ek = ek.data();
  g_caller_ek_len = ek.size();
  g_during_draw = corrupt_caller_ek;
  g_supply = f.m.data();
  g_supply_left = f.m.size();
  ASSERT_EQ(ps.encaps(ek.data(), ps.ek, ct.data(), ss.data()),
      GSEC_OK);
  ASSERT_EQ(g_during_draw, nullptr) << "the hook did not run";
  ASSERT_NE(ek, f.ek) << "the hook did not change the key";
  EXPECT_EQ(ct, f.ct);
  EXPECT_EQ(ss, f.key);
  EXPECT_EQ(mlkem_check_ek(ps.p, ek.data()), 0);
}

TEST_P(Mlkem, GeneratorFailureWipesEveryOutput) {
  const Set & ps = GetParam();
  Fixture f(ps, 7);
  Bytes ek(ps.ek, 0xee);
  Bytes dk(ps.dk, 0xee);
  Bytes ct(ps.ct, 0xee);
  Bytes ss(kSs, 0xee);
  g_fail_random = true;
  GSEC_Result keygen = ps.keygen(ek.data(), dk.data());
  GSEC_Result encaps = ps.encaps(f.ek.data(), ps.ek, ct.data(),
      ss.data());
  g_fail_random = false;
  EXPECT_EQ(keygen, GSEC_ERR_IO);
  EXPECT_EQ(encaps, GSEC_ERR_IO);
  EXPECT_TRUE(all_zero(ek.data(), ps.ek));
  EXPECT_TRUE(all_zero(dk.data(), ps.dk));
  EXPECT_TRUE(all_zero(ct.data(), ps.ct));
  EXPECT_TRUE(all_zero(ss.data(), kSs));
  /* And the override is a pass-through otherwise. */
  EXPECT_EQ(ps.keygen(ek.data(), dk.data()), GSEC_OK);
  EXPECT_FALSE(all_zero(ek.data(), ps.ek));
}
#else
TEST_P(Mlkem, GeneratorFailureWipesEveryOutput) {
  GTEST_SKIP() << "the generator is replaced through the Linux getrandom";
}
#endif

/* Section 7.3 asks decapsulation for the key's length and its hash check,
 * nothing more, and ByteDecode12 reads every coefficient modulo q. A key
 * whose s holds c + q in place of c (every one of its 256k coefficients below
 * 4096 - q, at once) is the same key, so it decapsulates an honest
 * ciphertext and a changed one exactly as the original does; and a key whose
 * embedded encapsulation key has a coefficient of q or more, with the hash
 * of that key stored, is decapsulated, while encapsulation to that embedded
 * key is refused by section 7.2. OpenSSL refuses both at import; this
 * library follows the standard, and the design document says so. */
TEST_P(Mlkem, DecapsulationKeyIsReadModuloQ) {
  const Set & ps = GetParam();
  Fixture f(ps, 11);
  auto coef = [](const Bytes & b, size_t off, size_t i) -> unsigned {
    const unsigned char * p = b.data() + off + 3 * (i / 2);
    return i % 2 == 0 ? (p[0] | ((p[1] & 15u) << 8))
                      : ((p[1] >> 4) | (static_cast<unsigned>(p[2]) << 4));
  };
  auto set = [](Bytes * b, size_t off, size_t i, unsigned v) {
    unsigned char * p = b->data() + off + 3 * (i / 2);
    if (i % 2 == 0) {
      p[0] = static_cast<unsigned char>(v);
      p[1] = static_cast<unsigned char>((p[1] & 0xf0u) | (v >> 8));
    } else {
      p[1] = static_cast<unsigned char>((p[1] & 0x0fu) | ((v & 15u) << 4));
      p[2] = static_cast<unsigned char>(v >> 4);
    }
  };
  Bytes wide = f.dk;
  size_t raised = 0;
  for (size_t i = 0; i < 256 * ps.p->k; i++) {
    unsigned c = coef(f.dk, 0, i);
    if (c + kQ < 4096) {
      set(&wide, 0, i, c + kQ);
      raised++;
    }
  }
  ASSERT_GT(raised, 100u);
  ASSERT_NE(wide, f.dk);
  Bytes ss(kSs);
  ASSERT_EQ(ps.decaps(wide.data(), ps.dk, f.ct.data(), ps.ct,
      ss.data()), GSEC_OK);
  EXPECT_EQ(ss, f.key);
  Bytes changed = f.ct;
  changed[700] ^= 0x10;
  Bytes want(kSs);
  ASSERT_EQ(ps.decaps(f.dk.data(), ps.dk, changed.data(), ps.ct,
      want.data()), GSEC_OK);
  ASSERT_EQ(ps.decaps(wide.data(), ps.dk, changed.data(), ps.ct,
      ss.data()), GSEC_OK);
  EXPECT_EQ(ss, want);
  EXPECT_NE(ss, f.key);

  /* The embedded encapsulation key starts at 384k; its first coefficient
   * becomes c + q (or 4095 when c + q does not fit) and its hash is
   * stored. */
  Bytes embedded = f.dk;
  const size_t pke = 384 * ps.p->k;
  unsigned c0 = coef(f.dk, pke, 0);
  set(&embedded, pke, 0, c0 + kQ < 4096 ? c0 + kQ : 4095u);
  sha3_256(embedded.data() + pke, ps.ek, embedded.data() + pke + ps.ek);
  ASSERT_EQ(ps.decaps(embedded.data(), ps.dk, f.ct.data(), ps.ct,
      ss.data()), GSEC_OK);
  Bytes ct(ps.ct);
  EXPECT_EQ(ps.encaps(embedded.data() + pke, ps.ek, ct.data(),
      ss.data()), GSEC_ERR_CORRUPT);
}

#if !defined(GSEC_TEST_ASAN)
namespace {

constexpr size_t kStack = 512 * 1024;

struct Residue {
  const Set * ps;
  const Fixture * f;
  const Bytes * bad_ct;
  Bytes dz;
  int call;
  bool ok = false;
};

/* Hand the next draw these bytes. Linux only: elsewhere the generator is not
 * replaced, and the public calls' needles would be the fixture's, not what
 * they drew, so there they are not looked for. */
bool supply(const unsigned char * p, size_t n) {
#if defined(__linux__)
  g_supply = p;
  g_supply_left = n;
  return true;
#else
  (void)p;
  (void)n;
  return false;
#endif
}

/* FIPS 203 algorithm 8, written from the standard: coefficient i is the sum
 * of the eta bits from 2 i eta less the sum of the eta bits after them. */
void cbd(const Bytes & buf, unsigned eta, uint16_t out[256]) {
  auto bit = [&](size_t k) { return (buf[k / 8] >> (k % 8)) & 1u; };
  for (size_t i = 0; i < 256; i++) {
    unsigned x = 0;
    unsigned y = 0;
    for (size_t j = 0; j < eta; j++) {
      x += bit(2 * i * eta + j);
      y += bit(2 * i * eta + eta + j);
    }
    out[i] = static_cast<uint16_t>((x + kQ - y) % kQ);
  }
}

/* PRF_eta(s, b) = SHAKE256(s || b, 64 eta bytes) (section 4.1). */
Bytes prf(const unsigned char s[32], unsigned char b, unsigned eta) {
  unsigned char in[33];
  std::memcpy(in, s, 32);
  in[32] = b;
  Bytes out(64 * eta);
  shake256(in, sizeof in, out.data(), out.size());
  return out;
}

/* Outputs live off the painted stack, so a copy of a secret found on it is
 * residue. */
unsigned char g_ek[MLKEM_MAX_EK_LEN];
unsigned char g_dk[MLKEM_MAX_DK_LEN];
unsigned char g_ct[MLKEM_MAX_CT_LEN];
unsigned char g_key[kSs];

/* The call alone: what it computed is compared in outputs_match, after the
 * stack and the registers have been read. A comparison here reads words at a
 * time, past the end of what it compares and into a neighbor, and leaves
 * them in registers the scan reads on SPARC. */
void one_call(void * arg) {
  Residue * r = static_cast<Residue *>(arg);
  const Set & ps = *r->ps;
  unsigned char * ek = g_ek;
  unsigned char * dk = g_dk;
  unsigned char * ct = g_ct;
  unsigned char * key = g_key;
  switch (r->call) {
  case 0:
    mlkem_keygen_internal(ps.p,
        r->f->d.data(), r->f->z.data(), ek, dk);
    r->ok = true;
    break;
  case 1:
    mlkem_encaps_internal(ps.p,
        r->f->ek.data(), r->f->m.data(), key, ct);
    r->ok = true;
    break;
  case 2:
    r->ok = ps.decaps(r->f->dk.data(), ps.dk, r->f->ct.data(), ps.ct,
        key) == GSEC_OK;
    break;
  case 3:
    r->ok = ps.decaps(r->f->dk.data(), ps.dk, r->bad_ct->data(),
        ps.ct, key) == GSEC_OK;
    break;
  case 4:
    /* The public calls draw the fixture's d || z and m, so the needles the
     * fixture gives are what these calls really held. */
    r->ok = supply(r->dz.data(), r->dz.size()) &&
        ps.keygen(ek, dk) == GSEC_OK;
    break;
  case 5:
    r->ok = supply(r->f->m.data(), r->f->m.size()) &&
        ps.encaps(r->f->ek.data(), ps.ek, ct, key) == GSEC_OK;
    break;
  case 6:
    mlkem_decaps_internal(ps.p, r->f->dk.data(), r->f->ct.data(), key);
    r->ok = true;
    break;
  case 7:
    r->ok = ps.from_seed(r->dz.data(), r->dz.size(), ek, dk) == GSEC_OK;
    break;
  default:
    break;
  }
}

/* Whether a call that draws, or recovers, what the fixture holds gave it. */
bool outputs_match(const Residue & r) {
  switch (r.call) {
  case 4:
  case 7:
    return std::equal(g_ek, g_ek + r.ps->ek, r.f->ek.begin());
  case 5:
    return std::equal(g_ct, g_ct + r.ps->ct, r.f->ct.begin());
  case 6:
    return std::equal(g_key, g_key + kSs, r.f->key.begin());
  default:
    return true;
  }
}

}  /* namespace */

/* Each call runs alone on a stack this test owns, painted first. What is
 * looked for, sixteen bytes (eight coefficients) at a time, as each is held
 * in memory: the seeds d and z; sigma and its six PRF outputs; s and e in the
 * NTT domain; the message m and mu = Decompress_1(m); the encryption
 * randomness r and its seven PRF outputs; y in the NTT domain, e1 and e2;
 * the key K; and the rejection key K-bar. The public calls draw the
 * fixture's d || z and m through the replaced generator, so every needle is
 * something the call really held. After the rejected ciphertext, c' is looked
 * for too.
 *
 * Some needles of e1, e2 and mu are nearly all zeros, so a match means
 * something only inside the stack the call used; stack_scan.h says where
 * that ends. Even there, a piece with one or two nonzero bytes is what a
 * small integer beside zeros looks like, so it is not looked for. */
namespace {

void scan_set(const Set & ps) {
  SCOPED_TRACE(ps.name);
  const unsigned k = ps.p->k;
  Fixture f(ps, 8);
  Bytes bad = f.ct;
  bad[5] ^= 0x20;
  std::vector<std::pair<std::string, Bytes>> needles;
  auto add = [&](const std::string & what, const void * p, size_t n,
      size_t width) {
    const unsigned char * b = static_cast<const unsigned char *>(p);
    for (size_t at = 0; at + width <= n; at += width) {
      if (width - static_cast<size_t>(std::count(b + at, b + at + width, 0))
          >= 3) {
        needles.emplace_back(what + "@" + std::to_string(at),
            Bytes(b + at, b + at + width));
      }
    }
  };
  std::vector<uint16_t> s_hat(256 * k);
  for (size_t i = 0; i < 256 * k; i++) {
    const unsigned char * p = f.dk.data() + i / 2 * 3;
    s_hat[i] = static_cast<uint16_t>(i % 2 == 0 ? p[0] | ((p[1] & 15) << 8)
        : (p[1] >> 4) | (p[2] << 4));
  }
  add("s in the NTT domain", s_hat.data(), s_hat.size() * 2, 16);
  auto fragments = [&](const std::string & what, const unsigned char * p) {
    gsectest::add_fragments(needles, what, Bytes(p, p + 32));
  };
  fragments("d", f.d.data());
  fragments("z", f.z.data());
  unsigned char dk3[33];
  std::copy(f.d.begin(), f.d.end(), dk3);
  dk3[32] = static_cast<unsigned char>(k);
  unsigned char g[64];
  sha3_512(dk3, sizeof dk3, g);
  fragments("sigma", g + 32);
  for (unsigned b = 0; b < 2 * k; b++) {
    const Bytes out = prf(g + 32, static_cast<unsigned char>(b), ps.p->eta1);
    add("PRF(sigma, " + std::to_string(b) + ")", out.data(), out.size(), 16);
    if (b >= k) {
      uint16_t e[256];
      cbd(out, ps.p->eta1, e);
      mlkem_ntt(e);
      add("e[" + std::to_string(b - k) + "] in the NTT domain", e, sizeof e,
          16);
    }
  }
  fragments("m", f.m.data());
  uint16_t mu[256];
  for (size_t i = 0; i < 256; i++) {
    mu[i] = static_cast<uint16_t>(((f.m[i / 8] >> (i % 8)) & 1u) * 1665u);
  }
  add("mu", mu, sizeof mu, 16);
  unsigned char h[32];
  sha3_256(f.ek.data(), ps.ek, h);
  unsigned char mh[64];
  std::copy(f.m.begin(), f.m.end(), mh);
  std::copy(h, h + 32, mh + 32);
  unsigned char kr[64];
  sha3_512(mh, sizeof mh, kr);
  fragments("K", kr);
  fragments("r", kr + 32);
  for (unsigned b = 0; b < 2 * k + 1; b++) {
    const unsigned eta = b < k ? ps.p->eta1 : 2;
    const Bytes out = prf(kr + 32, static_cast<unsigned char>(b), eta);
    add("PRF(r, " + std::to_string(b) + ")", out.data(), out.size(), 16);
    uint16_t v[256];
    cbd(out, eta, v);
    if (b < k) {
      mlkem_ntt(v);
      add("y[" + std::to_string(b) + "] in the NTT domain", v, sizeof v, 16);
    } else {
      add(b < 2 * k ? "e1[" + std::to_string(b - k) + "]" : std::string("e2"),
          v,
          sizeof v, 16);
    }
  }
  Bytes kbar = j_hash(Bytes(f.dk.end() - 32, f.dk.end()), bad);
  add("K-bar", kbar.data(), 32, 16);
  ASSERT_GT(needles.size(), 400u) << needles.size();
  /* A rejected ciphertext is re-encrypted to c', which is secret (FIPS 203
   * section 3.3). The one flipped bit moves u too little to change m', so c'
   * is the honest ciphertext. It is looked for after that call only: after an
   * accepted one it is the caller's public input. */
  const size_t secret_in_every_call = needles.size();
  add("c'", f.ct.data(), ps.ct, 16);
  const std::vector<std::pair<std::string, Bytes>> reencrypted(
      needles.begin() + secret_in_every_call, needles.end());
  needles.erase(needles.begin() + secret_in_every_call, needles.end());
  ASSERT_FALSE(reencrypted.empty());

  const char * names[] = {"keygen_internal", "encaps_internal", "decaps",
      "decaps of a rejected ciphertext", "keygen", "encaps", "decaps_internal",
      "keygen_from_seed"};
  gsectest::ScanStack stack(kStack);
  /* The scan is shown a call that does leave a needle before it is trusted
   * to say that no other one did. */
  stack.run(gsectest::leave_on_stack, &needles.front().second);
  ASSERT_TRUE(stack.holds(needles.front().second))
      << "the scan cannot see what a call leaves";
  for (int call = 0; call < 8; call++) {
    SCOPED_TRACE(names[call]);
    Residue r{&ps, &f, &bad, {}, call};
    r.dz = f.d;
    r.dz.insert(r.dz.end(), f.z.begin(), f.z.end());
#if !defined(__linux__)
    if (call == 4 || call == 5) {
      continue;
    }
#endif
    stack.run(one_call, &r);
    ASSERT_FALSE(::testing::Test::HasFatalFailure());
    ASSERT_TRUE(r.ok);
    ASSERT_TRUE(outputs_match(r));
    /* The deepest bytes the call reached are its callees' frames, and they
     * hold what no needle names: return addresses, saved registers, spilled
     * temporaries, and at -O0 every scalar a loop kept, products of secret
     * coefficients among them. Each call, public or section 6, clears the
     * stack below its frame as its last act, so that region must be zero. The clear's own
     * call to gsec_wipe is the one frame below it, and leaves its return
     * address and saved registers in the lowest few dozen bytes; the
     * kilobyte above those 128 must be zero, and it is not when the clear is
     * missing or does not reach as deep as the callees went. */
#if defined(__sparc__) && defined(__arch64__)
    /* The clear zeroes the register windows last, in frames below its bytes,
     * 5,456 of them, each with a frame pointer in it. */
    constexpr size_t kBelow = 6144;
#elif defined(__s390x__) || defined(__powerpc64__)
    /* The frames of the clear's call to gsec_wipe are over a hundred bytes
     * each here. */
    constexpr size_t kBelow = 320;
#else
    constexpr size_t kBelow = 128;
#endif
    size_t from = std::min(stack.deepest() + kBelow, stack.top());
    size_t to = std::min(from + size_t(1024), stack.top());
    size_t residue = static_cast<size_t>(std::count_if(stack.data() + from,
        stack.data() + to, [](unsigned char c) { return c != 0; }));
    EXPECT_EQ(residue, 0u) << "nonzero bytes in the kilobyte above the "
        "deepest 128 the call reached (" << stack.top() - stack.deepest()
        << " deep in all)";
    std::string found;
    for (const auto & needle : needles) {
      if (stack.holds(needle.second)) {
        found += " [" + needle.first + "]";
      }
    }
    if (call == 3) {
      for (const auto & needle : reencrypted) {
        if (stack.holds(needle.second)) {
          found += " [" + needle.first + "]";
        }
      }
    }
    EXPECT_EQ(found, "") << "secret left on the stack, of " << needles.size()
        << " pieces looked for";
  }
}

}  /* namespace */

TEST(MlkemStack, NoSecretIsLeftOnTheStack) {
  const gsectest::PrivateStackOff off;
  for (const Set & ps : kSets) {
    scan_set(ps);
    ASSERT_FALSE(HasFatalFailure());
  }
}
#else
TEST(MlkemStack, NoSecretIsLeftOnTheStack) {
  GTEST_SKIP() << "needs a stack the test can read, and ASan moves "
      "locals off the stack";
}
#endif

INSTANTIATE_TEST_SUITE_P(Sets, Mlkem, ::testing::ValuesIn(kSets),
    [](const ::testing::TestParamInfo<Set> & info) {
      return std::string(info.param.name);
    });

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
