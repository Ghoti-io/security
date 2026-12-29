/**
 * @file
 *
 * P-521 against NIST's ACVP sets: key generation from a private key, public
 * key validation, ECDSA verification, deterministic signing, and the KAS-ECC
 * shared secret, which the set gives as its SHA-512. tools/acvp_vec.py writes the files and says what it leaves
 * out. The counts are asserted, so a file that lost cases does not pass.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "vec_reader.h"

#include <cstring>

namespace {

using gsectest::Bytes;
using gsectest::VecCase;
using gsectest::vec_bytes;

Bytes digest_of(const std::string & hash, const Bytes & message) {
  GSEC_Result result = GSEC_ERR_INVALID;
  Bytes out;
  const unsigned char * m = message.empty() ? nullptr : message.data();
  if (hash == "sha224") {
    out.resize(28);
    result = gsec_sha224(m, message.size(), out.data());
  } else if (hash == "sha3_224") {
    out.resize(28);
    result = gsec_sha3_224(m, message.size(), out.data());
  } else if (hash == "sha3_256") {
    out.resize(32);
    result = gsec_sha3_256(m, message.size(), out.data());
  } else if (hash == "sha3_384") {
    out.resize(48);
    result = gsec_sha3_384(m, message.size(), out.data());
  } else if (hash == "sha3_512") {
    out.resize(64);
    result = gsec_sha3_512(m, message.size(), out.data());
  } else if (hash == "shake128") {
    out.resize(32);
    result = gsec_shake128(m, message.size(), out.data(), out.size());
  } else if (hash == "shake256") {
    out.resize(64);
    result = gsec_shake256(m, message.size(), out.data(), out.size());
  } else if (hash == "sha256") {
    out.resize(32);
    result = gsec_sha256(m, message.size(), out.data());
  } else if (hash == "sha384") {
    out.resize(48);
    result = gsec_sha384(m, message.size(), out.data());
  } else if (hash == "sha512") {
    out.resize(64);
    result = gsec_sha512(m, message.size(), out.data());
  } else if (hash == "sha512_256") {
    out.resize(32);
    result = gsec_sha512_256(m, message.size(), out.data());
  }
  EXPECT_EQ(result, GSEC_OK) << hash;
  return out;
}

uint32_t hmac_of(const std::string & hash) {
  static const std::pair<const char *, uint32_t> ids[] = {
    {"sha224", GSEC_HMAC_SHA224}, {"sha256", GSEC_HMAC_SHA256},
    {"sha384", GSEC_HMAC_SHA384}, {"sha512", GSEC_HMAC_SHA512},
    {"sha3_224", GSEC_HMAC_SHA3_224}, {"sha3_256", GSEC_HMAC_SHA3_256},
    {"sha3_384", GSEC_HMAC_SHA3_384}, {"sha3_512", GSEC_HMAC_SHA3_512},
  };
  for (const auto & id : ids) {
    if (hash == id.first) {
      return id.second;
    }
  }
  ADD_FAILURE() << "no HMAC id for " << hash;
  return 0;
}

/* r then the low s, which is what signing emits. */
Bytes with_low_s(Bytes sig) {
  static const unsigned char order[66] = {
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfa, 0x51, 0x86,
    0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09,
    0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f,
    0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09
  };
  Bytes other(66);
  int borrow = 0;
  for (size_t i = 66; i-- > 0;) {
    int d = order[i] - sig[66 + i] - borrow;
    borrow = d < 0 ? 1 : 0;
    other[i] = static_cast<unsigned char>(d + (borrow << 8));
  }
  if (std::memcmp(other.data(), sig.data() + 66, 66) < 0) {
    std::memcpy(sig.data() + 66, other.data(), 66);
  }
  return sig;
}

std::vector<VecCase> load(const char * file, const char * primitive) {
  std::vector<VecCase> cases;
  std::string error;
  EXPECT_TRUE(gsectest::read_vec(file, primitive, {"kind", "hash", "d", "q",
      "msg", "sig", "expect", "peer_d", "peer", "hash_z"}, {}, &cases, &error))
      << error;
  return cases;
}

}  /* namespace */

TEST(EcAcvp, EcdsaP521) {
  size_t keygen = 0, keyver = 0, verify = 0, refused = 0, sign = 0;
  Bytes one(66, 0);
  one[65] = 1;
  for (const VecCase & c : load("ecdsa_p521_acvp.vec", "ecdsa_p521_acvp")) {
    SCOPED_TRACE(c.name);
    const std::string kind = c.one("kind");
    Bytes out(132);
    if (kind == "keygen") {
      Bytes d = vec_bytes(c, "d");
      Bytes q = vec_bytes(c, "q");
      ASSERT_EQ(d.size(), 66u);
      ASSERT_EQ(gsec_ecdsa_p521_public(d.data(), out.data()), GSEC_OK);
      EXPECT_EQ(out, q);
      keygen++;
    } else if (kind == "keyver") {
      /* Agreeing with 1 is decoding the point. */
      Bytes q = vec_bytes(c, "q");
      Bytes shared(66);
      ASSERT_EQ(q.size(), 132u);
      EXPECT_EQ(gsec_ecdh_p521(one.data(), q.data(), shared.data()),
          c.one("expect") == "ok" ? GSEC_OK : GSEC_ERR_INVALID);
      keyver++;
    } else if (kind == "verify") {
      Bytes q = vec_bytes(c, "q");
      Bytes sig = vec_bytes(c, "sig");
      Bytes digest = digest_of(c.one("hash"), vec_bytes(c, "msg"));
      ASSERT_EQ(q.size(), 132u);
      ASSERT_EQ(sig.size(), 132u);
      GSEC_Result want = c.one("expect") == "ok" ? GSEC_OK
          : GSEC_ERR_MISMATCH;
      EXPECT_EQ(gsec_ecdsa_p521_verify_digest(q.data(), digest.data(),
          digest.size(), sig.data()), want);
      refused += want == GSEC_OK ? 0u : 1u;
      verify++;
    } else {
      ASSERT_EQ(kind, "sign");
      Bytes d = vec_bytes(c, "d");
      Bytes sig = vec_bytes(c, "sig");
      Bytes digest = digest_of(c.one("hash"), vec_bytes(c, "msg"));
      ASSERT_EQ(d.size(), 66u);
      ASSERT_EQ(sig.size(), 132u);
      ASSERT_EQ(gsec_ecdsa_p521_sign_digest(d.data(), hmac_of(c.one("hash")),
          digest.data(), digest.size(), out.data()), GSEC_OK);
      EXPECT_EQ(out, with_low_s(sig));
      sign++;
    }
  }
  EXPECT_EQ(keygen, 6u);
  EXPECT_EQ(keyver, 3u);
  EXPECT_EQ(verify, 159u);
  EXPECT_GT(refused, 0u);
  EXPECT_EQ(sign, 88u);
}

TEST(EcAcvp, EcdhP521) {
  size_t agreed = 0, differed = 0, refused = 0;
  for (const VecCase & c : load("ecdh_p521_acvp.vec", "ecdh_p521_acvp")) {
    SCOPED_TRACE(c.name);
    Bytes d = vec_bytes(c, "d");
    Bytes q = vec_bytes(c, "q");
    Bytes peer_d = vec_bytes(c, "peer_d");
    Bytes peer = vec_bytes(c, "peer");
    Bytes hash_z = vec_bytes(c, "hash_z");
    Bytes out(132);
    Bytes shared(66);
    ASSERT_EQ(d.size(), 66u);
    ASSERT_EQ(peer.size(), 132u);
    ASSERT_EQ(hash_z.size(), 64u);
    ASSERT_EQ(gsec_ecdh_p521_public(d.data(), out.data()), GSEC_OK);
    EXPECT_EQ(out, q);
    const std::string expect = c.one("expect");
    GSEC_Result got = gsec_ecdh_p521(d.data(), peer.data(), shared.data());
    if (expect == "refused") {
      EXPECT_EQ(got, GSEC_ERR_INVALID);
      refused++;
      continue;
    }
    ASSERT_EQ(got, GSEC_OK);
    if (expect == "differ") {
      EXPECT_NE(digest_of("sha512", shared), hash_z);
      differed++;
      continue;
    }
    ASSERT_EQ(expect, "ok");
    EXPECT_EQ(digest_of("sha512", shared), hash_z);
    /* The other side of the same agreement. */
    Bytes other(66);
    ASSERT_EQ(gsec_ecdh_p521(peer_d.data(), q.data(), other.data()), GSEC_OK);
    EXPECT_EQ(other, shared);
    agreed++;
  }
  EXPECT_EQ(agreed, 58u);
  EXPECT_EQ(differed, 8u);
  EXPECT_EQ(refused, 4u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
