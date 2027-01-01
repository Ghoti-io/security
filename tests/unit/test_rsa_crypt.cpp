/**
 * @file
 *
 * RSA encryption against one OpenSSL 3.5.7 ciphertext, and a round trip.
 *
 * PKCS#1 v1.5 is the TLS 1.2 key-transport encoding. OAEP uses SHA-256
 * and an empty label, which is OpenSSL's default. A bad ciphertext is
 * rejected and the output is wiped.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/sha256.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace {

int nibble(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  return -1;
}

std::vector<unsigned char> unhex(const char * text) {
  std::string hex(text);
  std::vector<unsigned char> out;
  EXPECT_EQ(hex.size() % 2, 0u);
  for (size_t i = 0; i < hex.size(); i += 2) {
    int hi = nibble(hex[i]);
    int lo = nibble(hex[i + 1]);
    EXPECT_GE(hi, 0);
    EXPECT_GE(lo, 0);
    out.push_back(static_cast<unsigned char>((hi << 4) | lo));
  }
  return out;
}

const char * kN =
    "00aae20ff85bc842f982733037c8fce3572dfa87141ce65be166b981a1237286"
    "d2ccdfc276fdc661d0dce90f8f1d00a135b27c49c29ff6f99c455c233e510b61"
    "460b408a7d4465c4e8dbb42e728f14ea3a2e1460a508e310d8db1a19cd462f89"
    "d539c4f5805abb8d078608738644357722927c7418def1a8babd09b2b8c77b3799";
const char * kD =
    "0efd77b32cb1fb9611a8732161a3357a2f515bca1ae2e64a768d6d5eaa52609b"
    "5b5781a2988e6f8437ecc5eda2f8ac2b9eb5a26ecd43880ffa51a3d1d2a031ef"
    "2357909ff729cf5bd781bc57b0ac0761c6085fce9202103c46730d123c43f15a"
    "1bb3785f5bea7086a386a0d94fac4bc4187fd78e089a0edd20703c2fb76fdf11";
const char * kMsg =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f";
const char * kPkcs1 =
    "6785abefb8a0d07245c49d05d255ccfa77e4625788efa30532ac52d5e111f332"
    "15967d24ad7561426fd45691fd58d11a85e4d6da278ebb9de2ac6af63838c4a2"
    "93543dee932a8e2ea8bd4d1bf29ea5191fdf1eeb49768832b09a7e2768d8951e"
    "5a165512edbcdf370080450e2dfc33875e4f55ee73374861e8d3d5e757a4b3a7";
const char * kOaep =
    "84d68ad865f5c4825d6ca733fe4962abad72d09fc3251ddc8fc959c858a7854c"
    "98fc424dd4eb1cb5d8cc72c279796eb3f4d963abd6c28d3cedf19fd573af9be5"
    "8e87c627ebc84eafe4f1e4ccedd7fc679f90fe61f78b336767a1ccf17b1a8468"
    "1fc7fad0aee06b346f84412eb8e186b01b948119a40f673840bfc61027857403";
const char * kShort = "6f6165702d6c6162656c2d6d7367";

/* What OpenSSL 3.5.9 decrypts each of these to under the same key, with
 * `pkeyutl -decrypt -pkeyopt rsa_padding_mode:pkcs1`. It substitutes a message
 * for a bad padding by the same construction, so the bytes and the length are
 * a second implementation's. */
struct Implicit {
  const char * name;
  bool good;
  const char * cipher;
  const char * message;
};

const Implicit kImplicit[] = {
  {"a flipped bit", false,
    "6785abefb8a0d07245c49d05d255ccfa77e4625789efa30532ac52d5e111f332"
    "15967d24ad7561426fd45691fd58d11a85e4d6da278ebb9de2ac6af63838c4a2"
    "93543dee932a8e2ea8bd4d1bf29ea5191fdf1eeb49768832b09a7e2768d8951e"
    "5a165512edbcdf370080450e2dfc33875e4f55ee73374861e8d3d5e757a4b3a7",
    "d93fa6d2ac8d0e22b14cd81a4e856d5d91fec8071d0cc15b10534c69f3ef0e15"
    "49780b"},
  {"seven bytes of padding", false,
    "892aa2ff16476f2578688603819a72d2842a4b92ad9cd420e5c2523778751e50"
    "816374df9dc46ea7b522cb52a842ca41e15cdd413c5016922760f444048a332e"
    "65789da8c473de8602a1eb496faf94fcf378c120cfa9c60a1a242f1140697a23"
    "7dd385fbdfa0f01b8d93f25d4ed2de1f67072f3a20ce3f7e37ee9b927c6ee3d8",
    "5940415d82963441dc893ebcc9af9ea9ae8ce1aaef09a087b506040f2355a90d"
    "a5f2ae5381b270fd266dd8af25dfb6423a0e650868afe054865ca5930b13f089"
    "177458174815af2ffa2b26adc2a9886afe54a49c93bd253d33ac584d4df18e14"
    "d25cb968f5c0"},
  {"block type 1", false,
    "3acc13a99011b7fd63d2af74f25f0525e573f91bc95cb7fd9738b2fb645381ea"
    "c733d83b9c6628254d2a7166cb1fe5784955cce261d83493ad613a1d345a6fdc"
    "58d5928219570d2aba2a253cb1ec3358543172424afad01a69923533d73eb96b"
    "572aba6da417cbd43cd816eb5911307be7191446c78ae2dddd062d2dc01cfbf8",
    "16585d9be5fdc594bbbccaf2a6c756139e4c0453cd8253ffb06a2cc218941ea1"
    "1ead6d38053e24a4d5bafabbccd61ca1fb6baeeb6aefa6a276a91d1c"},
  {"no separator", false,
    "69a4ecd9ad9d491fb29822010c96f211711b553e9a15af597fa475349a569073"
    "e3f41866f8badd47d7e9d42e5359141edbb0ca6fac61766b92887fd1ae07e7ec"
    "05ca4dd0a335540dbbfd8c29d04e026603a2c09d9458e72e057b9d85e731f737"
    "72b3153ed121431bbb388b80671132dba6f1554f683a406e3be3765159624402",
    "f241d442645ae70d822f8f3de545cf4d55a3cab0406b1e9ef618f3eb8d984ff9"
    "f5620692b85d5a240e7b8863436cf2930afdc53127d8b1f30606cd34aa3d2c72"
    "57ac36fc253090a60bdcc93975cc766b7d2cd3e50a351ea38a8493e7719e08b2"
    "29b010ad7b10f87dc87da53f"},
  {"a first byte that is not zero", false,
    "2c4a143ce1b5310767f59753ca8314520394cea23d92faf27932fe5755e4d188"
    "67db3c463cb1ca7957a3586944a43992ca8c52a0ac8da70855148e614c340338"
    "10962a266664188ea745ee9373fa5ab7ae46a48f5e9f7acc715d6cc71f3e2ea0"
    "a6dc3698e012bd1be038f4a326dfee0a9021c57e85fadab5bd2d779bd7891bfb",
    "bb6a88efcf883f0fed92c3c60adbf36d35f5402be7747ce3b1226bf0daa63ce0"
    "f28705b5c68e219038b59f375d6d01"},
  {"eight bytes of padding, which is enough", true,
    "462b3823a2fcb44e8e97984abb276833da0137e92483871c74b464ec76466e99"
    "d01bacb9ab0808c7f686b50d51f8ea66acd4858bd547343bd68c67d5d61383b3"
    "0e0ace48337129d6a0c4e308c2682b5e6d56b1faf8882d1117fc50f98ede8819"
    "0132f9b92f056d05b5cdafe6f3b53dc945d114b5a0725c8ae0683f4126b34d3a",
    "6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d"
    "6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d"
    "6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d"
    "6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d"},
  {"an empty message", true,
    "5449852a7e443f6e3b8360e2f08633096d3cc8be4b96a2729f122b70b829eb33"
    "467b8295c30f28d70e595cc3ef8c2d7356d1d2eb26d6007f1a8a6b08044cc66f"
    "8e77014b9a8df5cefeba227b452bb71a007385b35710d4bb6748e9ea3615fffe"
    "89b95129a6ecea46978f8afb1bed657dbd8db839ee7c60c7994aef18d84065f0",
    ""},
  {"the ciphertext 1", false,
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000001",
    "9aca6bf9bb0780115eb7f1205611f595e9caf51909289c2277543ccd797881fc"
    "c583a695b1d65ecf8116244bd3a45ae3c25b"}
};

} /* namespace */

TEST(RsaCrypt, DecryptsOpenSslPkcs1) {
  auto n = unhex(kN);
  auto d = unhex(kD);
  auto msg = unhex(kMsg);
  auto ct = unhex(kPkcs1);
  unsigned char e[3] = {0x01, 0x00, 0x01};
  unsigned char got[64];
  size_t got_len = 0;
  std::memset(got, 0xa5, sizeof got);
  ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt(n.data(), n.size(), e, sizeof e,
      d.data(), d.size(), ct.data(), ct.size(), got, sizeof got, &got_len),
      GSEC_OK);
  ASSERT_EQ(got_len, msg.size());
  EXPECT_EQ(std::memcmp(got, msg.data(), msg.size()), 0);
}

TEST(RsaCrypt, DecryptsOpenSslOaep) {
  auto n = unhex(kN);
  auto d = unhex(kD);
  auto ct = unhex(kOaep);
  auto msg = unhex(kShort);
  unsigned char e[3] = {0x01, 0x00, 0x01};
  unsigned char got[64];
  size_t got_len = 0;
  ASSERT_EQ(gsec_rsa_oaep_decrypt(GSEC_RSA_SHA256, n.data(), n.size(), e,
      sizeof e, d.data(), d.size(), nullptr, 0, ct.data(), ct.size(), got,
      sizeof got, &got_len), GSEC_OK);
  ASSERT_EQ(got_len, msg.size());
  EXPECT_EQ(std::memcmp(got, msg.data(), msg.size()), 0);
}

TEST(RsaCrypt, RoundTrip) {
  auto n = unhex(kN);
  auto d = unhex(kD);
  unsigned char e[3] = {0x01, 0x00, 0x01};
  unsigned char msg[16];
  unsigned char ct[128];
  unsigned char got[16];
  size_t got_len = 0;
  static const unsigned char label[5] = {'l', 'a', 'b', 'e', 'l'};
  std::memset(msg, 0x3c, sizeof msg);
  ASSERT_EQ(gsec_rsa_pkcs1_v15_encrypt(n.data(), n.size(), e, sizeof e, msg,
      sizeof msg, ct, sizeof ct), GSEC_OK);
  ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt(n.data(), n.size(), e, sizeof e,
      d.data(), d.size(), ct, sizeof ct, got, sizeof got, &got_len), GSEC_OK);
  EXPECT_EQ(got_len, sizeof msg);
  EXPECT_EQ(std::memcmp(got, msg, sizeof msg), 0);
  ASSERT_EQ(gsec_rsa_oaep_encrypt(GSEC_RSA_SHA256, n.data(), n.size(), e,
      sizeof e, label, sizeof label, msg, sizeof msg, ct, sizeof ct),
      GSEC_OK);
  std::memset(got, 0, sizeof got);
  got_len = 0;
  ASSERT_EQ(gsec_rsa_oaep_decrypt(GSEC_RSA_SHA256, n.data(), n.size(), e,
      sizeof e, d.data(), d.size(), label, sizeof label, ct, sizeof ct, got,
      sizeof got, &got_len), GSEC_OK);
  EXPECT_EQ(got_len, sizeof msg);
  EXPECT_EQ(std::memcmp(got, msg, sizeof msg), 0);
  EXPECT_EQ(gsec_rsa_oaep_decrypt(GSEC_RSA_SHA256, n.data(), n.size(), e,
      sizeof e, d.data(), d.size(), nullptr, 0, ct, sizeof ct, got,
      sizeof got, &got_len), GSEC_ERR_MISMATCH);
}

TEST(RsaCrypt, OaepMgfHashIsSeparate) {
  auto n = unhex(kN);
  auto d = unhex(kD);
  unsigned char e[3] = {0x01, 0x00, 0x01};
  unsigned char msg[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  unsigned char ct[128];
  unsigned char got[8];
  size_t got_len = 0;

  ASSERT_EQ(gsec_rsa_oaep_mgf_encrypt(GSEC_RSA_SHA256, GSEC_RSA_SHA1,
      n.data(), n.size(), e, sizeof e, nullptr, 0, msg, sizeof msg, ct,
      sizeof ct), GSEC_OK);
  ASSERT_EQ(gsec_rsa_oaep_mgf_decrypt(GSEC_RSA_SHA256, GSEC_RSA_SHA1,
      n.data(), n.size(), e, sizeof e, d.data(), d.size(), nullptr, 0, ct,
      sizeof ct, got, sizeof got, &got_len), GSEC_OK);
  EXPECT_EQ(got_len, sizeof msg);
  EXPECT_EQ(std::memcmp(got, msg, sizeof msg), 0);
  EXPECT_EQ(gsec_rsa_oaep_decrypt(GSEC_RSA_SHA256, n.data(), n.size(), e,
      sizeof e, d.data(), d.size(), nullptr, 0, ct, sizeof ct, got,
      sizeof got, &got_len), GSEC_ERR_MISMATCH);
}

TEST(RsaCrypt, ABadPaddingHasAMessageToo) {
  auto n = unhex(kN);
  auto d = unhex(kD);
  unsigned char e[3] = {0x01, 0x00, 0x01};
  unsigned good = 0;
  for (const Implicit & item : kImplicit) {
    SCOPED_TRACE(item.name);
    auto ct = unhex(item.cipher);
    auto want = unhex(item.message);
    std::vector<unsigned char> got(128, 0xa5);
    size_t got_len = 99;
    ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt(n.data(), n.size(), e, sizeof e,
        d.data(), d.size(), ct.data(), ct.size(), got.data(), got.size(),
        &got_len), GSEC_OK);
    ASSERT_EQ(got_len, want.size());
    got.resize(got_len);
    EXPECT_EQ(got, want);
    /* In place, because the substitute depends on the ciphertext. */
    ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt(n.data(), n.size(), e, sizeof e,
        d.data(), d.size(), ct.data(), ct.size(), ct.data(), ct.size(),
        &got_len), GSEC_OK);
    ct.resize(got_len);
    EXPECT_EQ(ct, want);
    good += item.good ? 1u : 0u;
    if (want.size() > 1) {
      std::vector<unsigned char> room(want.size() - 1u, 0xa5);
      ct = unhex(item.cipher);
      got_len = 99;
      EXPECT_EQ(gsec_rsa_pkcs1_v15_decrypt(n.data(), n.size(), e, sizeof e,
          d.data(), d.size(), ct.data(), ct.size(), room.data(), room.size(),
          &got_len), GSEC_ERR_LIMIT);
      EXPECT_EQ(room, std::vector<unsigned char>(room.size()));
      EXPECT_EQ(got_len, 99u);
    }
  }
  EXPECT_EQ(good, 2u);
}

TEST(RsaCrypt, TheFixedLengthFormKeepsOrReplaces) {
  auto n = unhex(kN);
  auto d = unhex(kD);
  unsigned char e[3] = {0x01, 0x00, 0x01};
  std::vector<unsigned char> secret(48);
  for (size_t i = 0; i < secret.size(); i++) {
    secret[i] = static_cast<unsigned char>(i + 1u);
  }
  std::vector<unsigned char> ct(128);
  ASSERT_EQ(gsec_rsa_pkcs1_v15_encrypt(n.data(), n.size(), e, sizeof e,
      secret.data(), secret.size(), ct.data(), ct.size()), GSEC_OK);
  auto run = [&](const std::vector<unsigned char> & cipher, size_t len) {
    std::vector<unsigned char> out(len, 0x77);
    EXPECT_EQ(gsec_rsa_pkcs1_v15_decrypt_fixed(n.data(), n.size(), e, sizeof e,
        d.data(), d.size(), cipher.data(), cipher.size(), out.data(),
        out.size()), GSEC_OK);
    return out;
  };
  auto kept = [](size_t len) { return std::vector<unsigned char>(len, 0x77); };
  EXPECT_EQ(run(ct, 48), secret);
  /* Good padding and another length is not the message that was asked for. */
  EXPECT_EQ(run(ct, 47), kept(47));
  EXPECT_EQ(run(ct, 49), kept(49));
  EXPECT_EQ(run(ct, 1), kept(1));
  EXPECT_EQ(run(ct, 117), kept(117));
  for (const Implicit & item : kImplicit) {
    SCOPED_TRACE(item.name);
    auto want = unhex(item.message);
    if (want.empty()) {
      continue;
    }
    auto got = run(unhex(item.cipher), want.size());
    /* At the substitute's own length, which must not be taken. */
    EXPECT_EQ(got, item.good ? want : kept(want.size()));
  }
  /* What is public is still an error, and the buffer is left alone. */
  std::vector<unsigned char> out(48, 0x77);
  auto call = [&](size_t cipher_len, size_t len) {
    return gsec_rsa_pkcs1_v15_decrypt_fixed(n.data(), n.size(), e, sizeof e,
        d.data(), d.size(), ct.data(), cipher_len, out.data(), len);
  };
  EXPECT_EQ(call(127, 48), GSEC_ERR_MISMATCH);
  EXPECT_EQ(call(128, 0), GSEC_ERR_INVALID);
  EXPECT_EQ(call(128, 118), GSEC_ERR_INVALID);
  EXPECT_EQ(out, kept(48));
  ct.assign(n.end() - 128, n.end());  /* Not below the modulus. */
  EXPECT_EQ(call(128, 48), GSEC_ERR_INVALID);
  EXPECT_EQ(out, kept(48));
}

/* The key derivation key of draft-irtf-cfrg-rsa-guidance section 7, and its
 * PRF, written again here from their text. */
std::vector<unsigned char> derivation_key(const std::vector<unsigned char> & d,
    const std::vector<unsigned char> & cipher) {
  const size_t k = cipher.size();
  std::vector<unsigned char> wide(k, 0);
  std::copy(d.end() - std::min(d.size(), k), d.end(),
      wide.end() - std::min(d.size(), k));
  unsigned char hash[32];
  std::vector<unsigned char> kdk(32);
  EXPECT_EQ(gsec_sha256(wide.data(), wide.size(), hash), GSEC_OK);
  EXPECT_EQ(gsec_hmac(GSEC_HMAC_SHA256, hash, sizeof hash, cipher.data(),
      cipher.size(), kdk.data()), GSEC_OK);
  return kdk;
}

std::vector<unsigned char> prf(const std::vector<unsigned char> & kdk,
    const std::string & label, size_t n) {
  std::vector<unsigned char> out;
  for (unsigned i = 0; out.size() < n; i++) {
    std::vector<unsigned char> in = {static_cast<unsigned char>(i >> 8),
        static_cast<unsigned char>(i)};
    in.insert(in.end(), label.begin(), label.end());
    in.push_back(static_cast<unsigned char>((n * 8) >> 8));
    in.push_back(static_cast<unsigned char>(n * 8));
    unsigned char block[32];
    EXPECT_EQ(gsec_hmac(GSEC_HMAC_SHA256, kdk.data(), kdk.size(), in.data(),
        in.size(), block), GSEC_OK);
    out.insert(out.end(), block, block + sizeof block);
  }
  out.resize(n);
  return out;
}

/* What implicit rejection of a known length gives for a bad padding. */
std::vector<unsigned char> substitute(const std::vector<unsigned char> & d,
    const std::vector<unsigned char> & cipher, size_t n) {
  return prf(derivation_key(d, cipher), "fixed length", n);
}

std::vector<unsigned char> tail(const std::vector<unsigned char> & all,
    size_t n) {
  return std::vector<unsigned char>(all.end() - n, all.end());
}

TEST(RsaCrypt, ImplicitRejectionGivesTheMessageOrTheSubstitute) {
  auto n = unhex(kN);
  auto d = unhex(kD);
  unsigned char e[3] = {0x01, 0x00, 0x01};
  auto run = [&](const std::vector<unsigned char> & cipher, size_t len) {
    std::vector<unsigned char> out(len, 0x77);
    EXPECT_EQ(gsec_rsa_pkcs1_v15_decrypt_implicit(n.data(), n.size(), e,
        sizeof e, d.data(), d.size(), cipher.data(), cipher.size(), out.data(),
        out.size()), GSEC_OK);
    return out;
  };

  std::vector<unsigned char> secret(32);
  for (size_t i = 0; i < secret.size(); i++) {
    secret[i] = static_cast<unsigned char>(i + 1u);
  }
  std::vector<unsigned char> ct(128);
  ASSERT_EQ(gsec_rsa_pkcs1_v15_encrypt(n.data(), n.size(), e, sizeof e,
      secret.data(), secret.size(), ct.data(), ct.size()), GSEC_OK);
  EXPECT_EQ(run(ct, 32), secret);
  /* A good message decrypted into its own ciphertext, at the start of it and
   * inside it: nothing may be written before the private operation has read
   * the whole. */
  for (size_t at : {0u, 1u, 50u, 96u}) {
    SCOPED_TRACE(at);
    auto same = ct;
    ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt_implicit(n.data(), n.size(), e,
        sizeof e, d.data(), d.size(), same.data(), same.size(),
        same.data() + at, secret.size()), GSEC_OK);
    EXPECT_EQ(std::vector<unsigned char>(same.begin() + at,
        same.begin() + at + secret.size()), secret);
  }
  /* A good padding around another length gets the substitute. */
  for (size_t len : {1u, 16u, 31u, 33u, 64u, 117u}) {
    SCOPED_TRACE(len);
    EXPECT_EQ(run(ct, len), substitute(d, ct, len));
  }

  for (const Implicit & item : kImplicit) {
    SCOPED_TRACE(item.name);
    const auto cipher = unhex(item.cipher);
    const auto want = unhex(item.message);
    /* A good message is OpenSSL's. */
    if (item.good && !want.empty()) {
      EXPECT_EQ(run(cipher, want.size()), want);
    }
    for (size_t len : {1u, 16u, 32u, 117u}) {
      SCOPED_TRACE(len);
      if (item.good && len == want.size()) {
        continue;
      }
      const auto got = run(cipher, len);
      EXPECT_EQ(got, substitute(d, cipher, len));
      EXPECT_EQ(run(cipher, len), got);
      /* In place. */
      auto same = cipher;
      EXPECT_EQ(gsec_rsa_pkcs1_v15_decrypt_implicit(n.data(), n.size(), e,
          sizeof e, d.data(), d.size(), same.data(), same.size(), same.data(),
          len), GSEC_OK);
      same.resize(len);
      EXPECT_EQ(same, got);
    }
  }
  /* Substitutes at two lengths are not parts of each other, and none is part
   * of what the variable-length form takes its substitute from. */
  const auto bad = unhex(kImplicit[0].cipher);
  const auto variable = prf(derivation_key(d, bad), "message", bad.size());
  const size_t lengths[] = {5, 8, 16, 24, 32, 48, 117};
  for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
    const auto one = run(bad, lengths[i]);
    EXPECT_NE(one, tail(variable, lengths[i]));
    for (size_t j = i + 1; j < sizeof lengths / sizeof lengths[0]; j++) {
      const auto two = run(bad, lengths[j]);
      EXPECT_NE(one, tail(two, lengths[i])) << lengths[i] << " " << lengths[j];
      EXPECT_NE(one, std::vector<unsigned char>(two.begin(),
          two.begin() + lengths[i])) << lengths[i] << " " << lengths[j];
    }
  }

  /* Another ciphertext, another substitute. */
  auto first = ct;
  first[100] ^= 1u;
  auto second = ct;
  second[100] ^= 2u;
  EXPECT_NE(run(first, 48), run(second, 48));

  /* What is public is still an error. */
  std::vector<unsigned char> out(48, 0x77);
  const std::vector<unsigned char> kept = out;
  auto call = [&](size_t cipher_len, void * msg, size_t len) {
    return gsec_rsa_pkcs1_v15_decrypt_implicit(n.data(), n.size(), e, sizeof e,
        d.data(), d.size(), ct.data(), cipher_len, msg, len);
  };
  EXPECT_EQ(call(127, out.data(), 48), GSEC_ERR_MISMATCH);
  EXPECT_EQ(call(128, out.data(), 0), GSEC_ERR_INVALID);
  EXPECT_EQ(call(128, out.data(), 118), GSEC_ERR_INVALID);
  EXPECT_EQ(call(128, nullptr, 48), GSEC_ERR_INVALID);
  EXPECT_EQ(out, kept);
  ct.assign(n.end() - 128, n.end());  /* Not below the modulus. */
  EXPECT_EQ(call(128, out.data(), 48), GSEC_ERR_INVALID);
  EXPECT_EQ(out, std::vector<unsigned char>(48, 0));
}

TEST(RsaCrypt, OaepRejectsABadCiphertext) {
  auto n = unhex(kN);
  auto d = unhex(kD);
  auto ct = unhex(kOaep);
  unsigned char e[3] = {0x01, 0x00, 0x01};
  unsigned char got[64];
  size_t got_len = 99;
  ct[20] ^= 0x01;
  std::memset(got, 0xa5, sizeof got);
  EXPECT_EQ(gsec_rsa_oaep_decrypt(GSEC_RSA_SHA256, n.data(), n.size(), e,
      sizeof e, d.data(), d.size(), nullptr, 0, ct.data(), ct.size(), got,
      sizeof got, &got_len), GSEC_ERR_MISMATCH);
  EXPECT_EQ(got[0], 0);
  EXPECT_EQ(got_len, 99u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
