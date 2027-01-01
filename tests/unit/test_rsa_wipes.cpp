/**
 * @file
 *
 * That implicit rejection wipes what it derives. A wipe missing from it cannot
 * be seen on the stack afterwards, because the clear below the call zeroes the
 * frame it would be in, so this looks at the wipes instead. It needs a library
 * built with GSEC_WIPE_PROBE, which `make check-rsa-wipes` makes; in any other
 * build it is skipped.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/sha256.h>

extern "C" {
#include "../../src/rsa/bn.h"
}
#include "../vec_reader.h"

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

bool g_recording = false;
std::vector<Bytes> g_wiped;

}  // namespace

extern "C" void gsec_wipe_record(const void * p, size_t n) {
  if (g_recording) {
    const unsigned char * at = static_cast<const unsigned char *>(p);
    g_wiped.emplace_back(at, at + n);
  }
}

namespace {

/* A buffer is wiped at its whole size, which may be more than what it held. */
bool wiped(const Bytes & what) {
  return std::any_of(g_wiped.begin(), g_wiped.end(), [&](const Bytes & b) {
    return b.size() >= what.size() &&
        std::equal(what.begin(), what.end(), b.begin());
  });
}

/* The encoded message of a good padding around `message`, of which only the
 * padding string is not known here. */
bool wiped_encoded(size_t k, const Bytes & message) {
  return std::any_of(g_wiped.begin(), g_wiped.end(), [&](const Bytes & b) {
    return b.size() >= k && b[0] == 0x00 && b[1] == 0x02 &&
        b[k - message.size() - 1] == 0x00 &&
        std::equal(message.begin(), message.end(),
            b.begin() + (k - message.size()));
  });
}

/* A private exponent as the arithmetic holds it. */
bool wiped_exponent(const Bytes & d) {
  bn exponent;
  std::memset(&exponent, 0, sizeof exponent);
  EXPECT_EQ(bn_from_be(&exponent, d.data(), d.size()), 1);
  const size_t used = static_cast<size_t>(exponent.n) * sizeof exponent.v[0];
  const unsigned char * limbs =
      reinterpret_cast<const unsigned char *>(exponent.v);
  return std::any_of(g_wiped.begin(), g_wiped.end(), [&](const Bytes & b) {
    return b.size() == sizeof exponent && std::equal(limbs, limbs + used,
        b.begin() + offsetof(bn, v));
  });
}

}  // namespace

TEST(RsaWipes, ImplicitRejectionWipesWhatItDerives) {
  if (std::getenv("GSEC_WIPE_PROBE") == nullptr) {
    GTEST_SKIP() << "needs the library make check-rsa-wipes builds";
  }
  std::vector<gsectest::VecCase> cases;
  std::string error;
  ASSERT_TRUE(gsectest::read_vec("rsa_crt.vec", "rsa_crt",
      {"hash", "n", "e", "d", "dphi", "p", "q", "dp", "dq", "qinv", "msg",
          "salt", "pkcs1", "pss", "hidden_dp", "hidden_dp_d", "hidden_dq",
          "hidden_dq_d"},
      {}, &cases, &error))
      << error;
  ASSERT_FALSE(cases.empty());
  const gsectest::VecCase & c = cases.front();
  const Bytes n = gsectest::vec_bytes(c, "n");
  const Bytes e = gsectest::vec_bytes(c, "e");
  const Bytes d = gsectest::vec_bytes(c, "d");
  const Bytes p = gsectest::vec_bytes(c, "p");
  const Bytes q = gsectest::vec_bytes(c, "q");
  const Bytes dp = gsectest::vec_bytes(c, "dp");
  const Bytes dq = gsectest::vec_bytes(c, "dq");
  const Bytes qinv = gsectest::vec_bytes(c, "qinv");
  const size_t k = n.size() - (n[0] == 0 ? 1u : 0u);
  const GSEC_RsaPrivateParts parts = {n.data(), n.size(), e.data(), e.size(),
      d.data(), d.size(), p.data(), p.size(), q.data(), q.size(), dp.data(),
      dp.size(), dq.data(), dq.size(), qinv.data(), qinv.size()};
  GSEC_RsaPrivateKey * key = nullptr;
  ASSERT_EQ(gsec_rsa_private_key_new(&parts, &key), GSEC_OK);

  /* Longer than one block of the PRF, so that the block's own wipe cannot be
   * taken for the substitute's. */
  Bytes message(48);
  for (size_t i = 0; i < message.size(); i++) {
    message[i] = static_cast<unsigned char>(0x41 + i * 7);
  }
  Bytes cipher(k);
  ASSERT_EQ(gsec_rsa_pkcs1_v15_encrypt(n.data(), n.size(), e.data(), e.size(),
      message.data(), message.size(), cipher.data(), cipher.size()), GSEC_OK);

  /* What the call derives, computed here. */
  Bytes wide(k, 0);
  const size_t held = std::min(d.size(), k);
  std::copy(d.end() - held, d.end(), wide.end() - held);
  Bytes hash(32);
  Bytes kdk(32);
  ASSERT_EQ(gsec_sha256(wide.data(), wide.size(), hash.data()), GSEC_OK);
  ASSERT_EQ(gsec_hmac(GSEC_HMAC_SHA256, hash.data(), hash.size(),
      cipher.data(), cipher.size(), kdk.data()), GSEC_OK);
  Bytes stand_in;
  for (unsigned i = 0; stand_in.size() < message.size(); i++) {
    const Bytes in = {static_cast<unsigned char>(i >> 8),
        static_cast<unsigned char>(i), 'f', 'i', 'x', 'e', 'd', ' ', 'l', 'e',
        'n', 'g', 't', 'h',
        static_cast<unsigned char>((message.size() * 8) >> 8),
        static_cast<unsigned char>(message.size() * 8)};
    Bytes block(32);
    ASSERT_EQ(gsec_hmac(GSEC_HMAC_SHA256, kdk.data(), kdk.size(), in.data(),
        in.size(), block.data()), GSEC_OK);
    stand_in.insert(stand_in.end(), block.begin(), block.end());
  }
  stand_in.resize(message.size());

  for (const bool one_shot : {true, false}) {
    SCOPED_TRACE(one_shot ? "one-shot" : "key object");
    Bytes out(message.size());
    g_wiped.clear();
    g_recording = true;
    const GSEC_Result result = one_shot
        ? gsec_rsa_pkcs1_v15_decrypt_implicit(n.data(), n.size(), e.data(),
            e.size(), d.data(), d.size(), cipher.data(), cipher.size(),
            out.data(), out.size())
        : gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(key, cipher.data(),
            cipher.size(), out.data(), out.size());
    g_recording = false;
    ASSERT_EQ(result, GSEC_OK);
    ASSERT_EQ(out, message);
    EXPECT_TRUE(wiped(wide)) << "d";
    EXPECT_TRUE(wiped(hash)) << "the hash of d";
    EXPECT_TRUE(wiped(kdk)) << "the key derivation key";
    EXPECT_TRUE(wiped(stand_in)) << "the substitute";
    EXPECT_TRUE(wiped_encoded(k, message)) << "the encoded message";
    if (one_shot) {
      EXPECT_TRUE(wiped_exponent(d)) << "the exponent";
    }
  }
  gsec_rsa_private_key_free(key);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
