/**
 * @file
 *
 * RSA signing against signatures OpenSSL 3.5.7 verifies.
 *
 * The signature is the encoded message raised to the private exponent.
 * Blinding has to leave those bytes unchanged. A private exponent that is
 * zero, or not strictly below the modulus, is not a key.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "vec_reader.h"

#include <ghoti.io/security/md5.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha224.h>
#include <ghoti.io/security/sha3.h>
#include <ghoti.io/security/shake.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>

#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct Case {
  std::string name;
  /* Initialised, because `finish()` below reads `pss` to decide how many
   * fields a case needs, and on the first `case` line it runs before anything
   * has set it. Valgrind reported that as a conditional jump on an
   * uninitialised value; it was right, and it had nothing to do with the
   * library. */
  bool pss = false;
  uint32_t hash = 0;
  uint32_t mgf = 0;
  std::vector<unsigned char> n;
  std::vector<unsigned char> e;
  std::vector<unsigned char> d;
  std::vector<unsigned char> msg;
  std::vector<unsigned char> salt;
  std::vector<unsigned char> sig;
};

int hex_value(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  return -1;
}

bool parse_hex(const std::string & text, std::vector<unsigned char> * out) {
  out->clear();
  if (text == "-") {
    return true;
  }
  if (text.size() % 2 != 0) {
    return false;
  }
  for (size_t i = 0; i < text.size(); i += 2) {
    int hi = hex_value(text[i]);
    int lo = hex_value(text[i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out->push_back(static_cast<unsigned char>((hi << 4) | lo));
  }
  return true;
}

bool hash_id(const std::string & name, uint32_t * id) {
  if (name == "md5") {
    *id = GSEC_RSA_MD5;
  } else if (name == "sha1") {
    *id = GSEC_RSA_SHA1;
  } else if (name == "sha256") {
    *id = GSEC_RSA_SHA256;
  } else if (name == "sha384") {
    *id = GSEC_RSA_SHA384;
  } else if (name == "sha512") {
    *id = GSEC_RSA_SHA512;
  } else {
    return false;
  }
  return true;
}

bool parse_file(const std::string & text, std::vector<Case> * cases,
    std::string * error) {
  cases->clear();
  std::istringstream in(text);
  std::string line;
  bool saw_primitive = false;
  Case current;
  bool in_case = false;
  int saw = 0;

  auto finish = [&]() -> bool {
    if (!in_case) {
      return true;
    }
    int need = current.pss ? 9 : 7;
    if (current.name.empty() || saw != need || current.sig.empty()) {
      *error = "truncated case " + current.name;
      return false;
    }
    cases->push_back(current);
    return true;
  };

  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty() || line[0] == '#') {
      continue;
    }
    std::istringstream row(line);
    std::string key;
    std::string value;
    row >> key;
    std::getline(row, value);
    if (!value.empty() && value[0] == ' ') {
      value.erase(0, 1);
    }
    if (key == "primitive") {
      if (saw_primitive || value != "rsa_private") {
        *error = "primitive";
        return false;
      }
      saw_primitive = true;
      continue;
    }
    if (!saw_primitive) {
      *error = "primitive missing";
      return false;
    }
    if (key == "case") {
      if (!finish()) {
        return false;
      }
      current = Case();
      current.name = value;
      in_case = true;
      saw = 0;
      continue;
    }
    if (!in_case || value.empty()) {
      *error = "orphan field";
      return false;
    }
    if (key == "scheme") {
      if (value == "pkcs1") {
        current.pss = false;
      } else if (value == "pss") {
        current.pss = true;
      } else {
        *error = "scheme";
        return false;
      }
    } else if (key == "hash") {
      if (!hash_id(value, &current.hash)) {
        *error = "hash";
        return false;
      }
    } else if (key == "mgf") {
      if (!hash_id(value, &current.mgf)) {
        *error = "mgf";
        return false;
      }
    } else if (key == "salt") {
      if (!parse_hex(value, &current.salt)) {
        *error = "salt";
        return false;
      }
    } else if (key == "n") {
      if (!parse_hex(value, &current.n)) {
        *error = "n";
        return false;
      }
    } else if (key == "e") {
      if (!parse_hex(value, &current.e)) {
        *error = "e";
        return false;
      }
    } else if (key == "d") {
      if (!parse_hex(value, &current.d)) {
        *error = "d";
        return false;
      }
    } else if (key == "msg") {
      if (!parse_hex(value, &current.msg)) {
        *error = "msg";
        return false;
      }
    } else if (key == "sig") {
      if (!parse_hex(value, &current.sig)) {
        *error = "sig";
        return false;
      }
    } else {
      *error = "unknown field";
      return false;
    }
    saw++;
  }
  if (!saw_primitive) {
    *error = "primitive missing";
    return false;
  }
  return finish();
}

std::string load_file() {
  std::ifstream in(std::string(GSEC_TEST_DATA) + "/vectors/rsa_private.vec");
  std::ostringstream buf;
  buf << in.rdbuf();
  return buf.str();
}

const unsigned char * bytes(const std::vector<unsigned char> & v) {
  return v.empty() ? nullptr : v.data();
}

GSEC_Result sign(const Case & item, unsigned char * sig, size_t sig_len) {
  if (item.pss) {
    return gsec_rsa_private_pss_sign(item.hash, item.mgf, item.n.data(),
        item.n.size(), item.e.data(), item.e.size(), item.d.data(),
        item.d.size(), bytes(item.msg), item.msg.size(), sig, sig_len,
        bytes(item.salt), item.salt.size());
  }
  return gsec_rsa_private_pkcs1_v15_sign(item.hash, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), item.d.data(),
      item.d.size(), bytes(item.msg), item.msg.size(), sig, sig_len);
}

GSEC_Result verify(const Case & item, const unsigned char * sig, size_t sig_len) {
  if (item.pss) {
    return gsec_rsa_pss_verify(item.hash, item.mgf, item.n.data(),
        item.n.size(), item.e.data(), item.e.size(), bytes(item.msg),
        item.msg.size(), sig, sig_len, item.salt.size());
  }
  return gsec_rsa_pkcs1_v15_verify(item.hash, item.n.data(), item.n.size(),
      item.e.data(), item.e.size(), bytes(item.msg), item.msg.size(), sig,
      sig_len);
}

}  /* namespace */

TEST(RsaSign, KnownAnswersAreThePrivateExponent) {
  std::string error;
  std::vector<Case> cases;
  ASSERT_TRUE(parse_file(load_file(), &cases, &error)) << error;
  ASSERT_EQ(cases.size(), 8u);
  unsigned refused = 0;
  for (const Case & item : cases) {
    SCOPED_TRACE(item.name);
    std::vector<unsigned char> sig(item.sig.size());
    std::vector<unsigned char> again(item.sig.size());
    EXPECT_EQ(verify(item, item.sig.data(), item.sig.size()), GSEC_OK);
    if (item.hash == GSEC_RSA_MD5 || item.hash == GSEC_RSA_SHA1) {
      /* Verified above, and not signed: nothing new carries these two. */
      std::memset(sig.data(), 0xa5, sig.size());
      EXPECT_EQ(sign(item, sig.data(), sig.size()), GSEC_ERR_UNSUPPORTED);
      EXPECT_EQ(sig, again);
      refused++;
      continue;
    }
    ASSERT_EQ(sign(item, sig.data(), sig.size()), GSEC_OK);
    EXPECT_EQ(sig, item.sig);
    EXPECT_EQ(verify(item, sig.data(), sig.size()), GSEC_OK);
    ASSERT_EQ(sign(item, again.data(), again.size()), GSEC_OK);
    EXPECT_EQ(again, sig);
  }
  EXPECT_EQ(refused, 2u);
}

namespace {

struct HashInfo {
  uint32_t id;
  size_t len;
};

const HashInfo kHashes[] = {{GSEC_RSA_MD5, 16}, {GSEC_RSA_SHA1, 20},
    {GSEC_RSA_SHA256, 32}, {GSEC_RSA_SHA384, 48}, {GSEC_RSA_SHA512, 64}};

std::vector<unsigned char> digest_of(uint32_t id,
    const std::vector<unsigned char> & msg) {
  unsigned char out[64] = {0};
  GSEC_Result made = GSEC_ERR_INVALID;
  size_t len = 0;
  switch (id) {
  case GSEC_RSA_MD5:
    made = gsec_md5(bytes(msg), msg.size(), out);
    len = 16;
    break;
  case GSEC_RSA_SHA1:
    made = gsec_sha1(bytes(msg), msg.size(), out);
    len = 20;
    break;
  case GSEC_RSA_SHA256:
    made = gsec_sha256(bytes(msg), msg.size(), out);
    len = 32;
    break;
  case GSEC_RSA_SHA384:
    made = gsec_sha384(bytes(msg), msg.size(), out);
    len = 48;
    break;
  default:
    made = gsec_sha512(bytes(msg), msg.size(), out);
    len = 64;
    break;
  }
  EXPECT_EQ(made, GSEC_OK);
  return std::vector<unsigned char>(out, out + len);
}

/* A generated 2048-bit key: room for every digest and salt. */
struct Keys {
  std::vector<unsigned char> buf;
  GSEC_RsaPrivateParts parts;
  GSEC_RsaPrivateKey * priv = nullptr;
  GSEC_RsaPublicKey * pub = nullptr;

  Keys() {
    buf.resize(GSEC_RSA_PRIVATE_KEY_EXPORT_MAX);
    EXPECT_EQ(gsec_rsa_keygen(2048, nullptr, 0, &priv), GSEC_OK);
    EXPECT_EQ(gsec_rsa_private_key_export(priv, buf.data(), buf.size(),
                  &parts),
        GSEC_OK);
    EXPECT_EQ(gsec_rsa_public_key_new(parts.n, parts.n_len, parts.e,
                  parts.e_len, &pub),
        GSEC_OK);
  }
  ~Keys() {
    gsec_rsa_private_key_free(priv);
    gsec_rsa_public_key_free(pub);
  }
};

}  /* namespace */

/* Every digest form, against its message form, for every hash it takes. */
TEST(RsaDigest, GivesTheSameResultAsTheMessageForm) {
  Keys k;
  ASSERT_NE(k.priv, nullptr);
  const GSEC_RsaPrivateParts & p = k.parts;
  const std::vector<unsigned char> msg = {'a', 'b', 'c', 'd'};
  const size_t len = p.n_len;
  std::vector<unsigned char> want(len);
  std::vector<unsigned char> got(len);
  const unsigned char salt[20] = {5, 4, 3, 2, 1};

  for (const HashInfo & h : kHashes) {
    SCOPED_TRACE(h.id);
    const std::vector<unsigned char> dig = digest_of(h.id, msg);
    ASSERT_EQ(dig.size(), h.len);
    const bool signs = h.id != GSEC_RSA_MD5 && h.id != GSEC_RSA_SHA1;
    const GSEC_Result expected = signs ? GSEC_OK : GSEC_ERR_UNSUPPORTED;

    /* PKCS#1 v1.5: signing is deterministic, so the bytes are compared. */
    EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(k.priv, h.id, msg.data(),
                  msg.size(), want.data(), len),
        expected);
    std::memset(got.data(), 0xa5, len);
    EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign_digest(k.priv, h.id,
                  dig.data(), dig.size(), got.data(), len),
        expected);
    EXPECT_EQ(got, want);
    std::memset(got.data(), 0xa5, len);
    EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign_digest(h.id, p.n, p.n_len, p.e,
                  p.e_len, p.d, p.d_len, dig.data(), dig.size(), got.data(),
                  len),
        expected);
    EXPECT_EQ(got, want);
    if (signs) {
      /* PSS with the caller's salt is deterministic too. */
      ASSERT_EQ(gsec_rsa_private_key_pss_sign(k.priv, h.id, h.id, msg.data(),
                    msg.size(), want.data(), len, salt, sizeof salt),
          GSEC_OK);
      ASSERT_EQ(gsec_rsa_private_key_pss_sign_digest(k.priv, h.id, h.id,
                    dig.data(), dig.size(), got.data(), len, salt,
                    sizeof salt),
          GSEC_OK);
      EXPECT_EQ(got, want);
      ASSERT_EQ(gsec_rsa_private_pss_sign_digest(h.id, h.id, p.n, p.n_len,
                    p.e, p.e_len, p.d, p.d_len, dig.data(), dig.size(),
                    got.data(), len, salt, sizeof salt),
          GSEC_OK);
      EXPECT_EQ(got, want);
      /* A random salt is as long as the digest, and both verifiers take it. */
      for (int one_shot = 0; one_shot < 2; one_shot++) {
        const GSEC_Result made = one_shot
            ? gsec_rsa_private_pss_sign_digest_random(h.id, h.id, p.n,
                  p.n_len, p.e, p.e_len, p.d, p.d_len, dig.data(), dig.size(),
                  got.data(), len)
            : gsec_rsa_private_key_pss_sign_digest_random(k.priv, h.id, h.id,
                  dig.data(), dig.size(), got.data(), len);
        ASSERT_EQ(made, GSEC_OK);
        EXPECT_EQ(gsec_rsa_public_key_pss_verify(k.pub, h.id, h.id,
                      msg.data(), msg.size(), got.data(), len, h.len),
            GSEC_OK);
        EXPECT_EQ(gsec_rsa_public_key_pss_verify_digest(k.pub, h.id, h.id,
                      dig.data(), dig.size(), got.data(), len, h.len),
            GSEC_OK);
        EXPECT_EQ(gsec_rsa_pss_verify_digest(h.id, h.id, p.n, p.n_len, p.e,
                      p.e_len, dig.data(), dig.size(), got.data(), len, h.len),
            GSEC_OK);
      }
      ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_sign(k.priv, h.id, msg.data(),
                    msg.size(), want.data(), len),
          GSEC_OK);
      EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify_digest(k.pub, h.id,
                    dig.data(), dig.size(), want.data(), len),
          GSEC_OK);
      EXPECT_EQ(gsec_rsa_pkcs1_v15_verify_digest(h.id, p.n, p.n_len, p.e,
                    p.e_len, dig.data(), dig.size(), want.data(), len),
          GSEC_OK);
      std::vector<unsigned char> other = dig;
      other[0] ^= 1u;
      EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify_digest(k.pub, h.id,
                    other.data(), other.size(), want.data(), len),
          GSEC_ERR_MISMATCH);
    }
  }
}

/* An old MD5 or SHA-1 signature, and one by a key shorter than 2048 bits,
 * verifies through the digest form as through the message form. */
TEST(RsaDigest, VerifiesTheSignaturesTheMessageFormVerifies) {
  std::string error;
  std::vector<Case> cases;
  ASSERT_TRUE(parse_file(load_file(), &cases, &error)) << error;
  size_t short_keys = 0;
  size_t old_hashes = 0;
  for (const Case & item : cases) {
    SCOPED_TRACE(item.name);
    const std::vector<unsigned char> dig = digest_of(item.hash, item.msg);
    const GSEC_Result result = item.pss
        ? gsec_rsa_pss_verify_digest(item.hash, item.mgf, item.n.data(),
              item.n.size(), item.e.data(), item.e.size(), dig.data(),
              dig.size(), item.sig.data(), item.sig.size(), item.salt.size())
        : gsec_rsa_pkcs1_v15_verify_digest(item.hash, item.n.data(),
              item.n.size(), item.e.data(), item.e.size(), dig.data(),
              dig.size(), item.sig.data(), item.sig.size());
    EXPECT_EQ(result, GSEC_OK);
    short_keys += item.n.size() < 256u;
    old_hashes += item.hash == GSEC_RSA_MD5 || item.hash == GSEC_RSA_SHA1;
  }
  EXPECT_GT(short_keys, 0u);
  EXPECT_GT(old_hashes, 0u);
}

TEST(RsaDigest, RefusesADigestOfTheWrongLength) {
  Keys k;
  ASSERT_NE(k.priv, nullptr);
  const GSEC_RsaPrivateParts & p = k.parts;
  const size_t len = p.n_len;
  const std::vector<unsigned char> digest(65, 0x11);
  std::vector<unsigned char> sig(len);
  const std::vector<unsigned char> zero(len);

  for (const HashInfo & h : kHashes) {
    if (h.id == GSEC_RSA_MD5 || h.id == GSEC_RSA_SHA1) {
      continue;
    }
    SCOPED_TRACE(h.id);
    for (size_t wrong : {size_t{0}, h.len - 1u, h.len + 1u}) {
      SCOPED_TRACE(wrong);
      std::memset(sig.data(), 0xa5, len);
      EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign_digest(k.priv, h.id,
                    digest.data(), wrong, sig.data(), len),
          GSEC_ERR_INVALID);
      EXPECT_EQ(sig, zero);
      std::memset(sig.data(), 0xa5, len);
      EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign_digest(h.id, p.n, p.n_len,
                    p.e, p.e_len, p.d, p.d_len, digest.data(), wrong,
                    sig.data(), len),
          GSEC_ERR_INVALID);
      EXPECT_EQ(sig, zero);
      EXPECT_EQ(gsec_rsa_private_key_pss_sign_digest(k.priv, h.id, h.id,
                    digest.data(), wrong, sig.data(), len, nullptr, 0),
          GSEC_ERR_INVALID);
      EXPECT_EQ(gsec_rsa_private_pss_sign_digest(h.id, h.id, p.n, p.n_len,
                    p.e, p.e_len, p.d, p.d_len, digest.data(), wrong,
                    sig.data(), len, nullptr, 0),
          GSEC_ERR_INVALID);
      EXPECT_EQ(gsec_rsa_private_key_pss_sign_digest_random(k.priv, h.id,
                    h.id, digest.data(), wrong, sig.data(), len),
          GSEC_ERR_INVALID);
      EXPECT_EQ(gsec_rsa_private_pss_sign_digest_random(h.id, h.id, p.n,
                    p.n_len, p.e, p.e_len, p.d, p.d_len, digest.data(), wrong,
                    sig.data(), len),
          GSEC_ERR_INVALID);
      EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify_digest(k.pub, h.id,
                    digest.data(), wrong, sig.data(), len),
          GSEC_ERR_INVALID);
      EXPECT_EQ(gsec_rsa_pkcs1_v15_verify_digest(h.id, p.n, p.n_len, p.e,
                    p.e_len, digest.data(), wrong, sig.data(), len),
          GSEC_ERR_INVALID);
      EXPECT_EQ(gsec_rsa_public_key_pss_verify_digest(k.pub, h.id, h.id,
                    digest.data(), wrong, sig.data(), len, 0),
          GSEC_ERR_INVALID);
      EXPECT_EQ(gsec_rsa_pss_verify_digest(h.id, h.id, p.n, p.n_len, p.e,
                    p.e_len, digest.data(), wrong, sig.data(), len, 0),
          GSEC_ERR_INVALID);
    }
    /* No digest at all, at any length, and an unknown hash. */
    std::memset(sig.data(), 0xa5, len);
    EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign_digest(k.priv, h.id,
                  nullptr, 0, sig.data(), len),
        GSEC_ERR_INVALID);
    EXPECT_EQ(sig[0], 0xa5);
    EXPECT_EQ(gsec_rsa_pkcs1_v15_verify_digest(h.id, p.n, p.n_len, p.e,
                  p.e_len, nullptr, h.len, sig.data(), len),
        GSEC_ERR_INVALID);
  }
  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign_digest(k.priv, 99,
                digest.data(), 32, sig.data(), len),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_pkcs1_v15_verify_digest(99, p.n, p.n_len, p.e, p.e_len,
                digest.data(), 32, sig.data(), len),
      GSEC_ERR_INVALID);
  /* A null key object. */
  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign_digest(nullptr,
                GSEC_RSA_SHA256, digest.data(), 32, sig.data(), len),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_public_key_pkcs1_v15_verify_digest(nullptr,
                GSEC_RSA_SHA256, digest.data(), 32, sig.data(), len),
      GSEC_ERR_INVALID);
}

/* The digest may sit where the signature goes. */
TEST(RsaDigest, TheDigestMayAliasTheSignature) {
  Keys k;
  ASSERT_NE(k.priv, nullptr);
  const size_t len = k.parts.n_len;
  const std::vector<unsigned char> digest(32, 0x5c);
  std::vector<unsigned char> want(len);
  ASSERT_EQ(gsec_rsa_private_key_pkcs1_v15_sign_digest(k.priv,
                GSEC_RSA_SHA256, digest.data(), digest.size(), want.data(),
                len),
      GSEC_OK);
  std::vector<unsigned char> buf(len);
  std::memcpy(buf.data(), digest.data(), digest.size());
  EXPECT_EQ(gsec_rsa_private_key_pkcs1_v15_sign_digest(k.priv,
                GSEC_RSA_SHA256, buf.data(), digest.size(), buf.data(), len),
      GSEC_OK);
  EXPECT_EQ(buf, want);
}

TEST(RsaSign, PssRefusesACollidingMessageHash) {
  std::string error;
  std::vector<Case> cases;
  ASSERT_TRUE(parse_file(load_file(), &cases, &error)) << error;
  const Case & item = cases[2];
  std::vector<unsigned char> sig(item.sig.size(), 0xa5u);
  const std::vector<unsigned char> zero(item.sig.size());
  for (uint32_t hash : {GSEC_RSA_MD5, GSEC_RSA_SHA1}) {
    std::memset(sig.data(), 0xa5, sig.size());
    EXPECT_EQ(gsec_rsa_private_pss_sign(hash, GSEC_RSA_SHA256, item.n.data(),
        item.n.size(), item.e.data(), item.e.size(), item.d.data(),
        item.d.size(), "abc", 3, sig.data(), sig.size(), nullptr, 0),
        GSEC_ERR_UNSUPPORTED);
    EXPECT_EQ(sig, zero);
  }
  /* MGF1 with SHA-1 is not the message hash, and is not refused. */
  EXPECT_EQ(gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA1,
      item.n.data(), item.n.size(), item.e.data(), item.e.size(),
      item.d.data(), item.d.size(), "abc", 3, sig.data(), sig.size(), nullptr,
      0), GSEC_OK);
}

TEST(RsaSign, PssRandomSaltVerifiesAndDiffers) {
  /* The 1024-bit case, because a 512-bit modulus has no room for a salt as
   * long as the digest. */
  std::string error;
  std::vector<Case> cases;
  ASSERT_TRUE(parse_file(load_file(), &cases, &error)) << error;
  const Case * wide = nullptr;
  for (const Case & item : cases) {
    if (item.n.size() >= 128u) {
      wide = &item;
    }
  }
  ASSERT_NE(wide, nullptr);
  const Case & narrow = cases[2];
  std::vector<unsigned char> none(narrow.n.size(), 0xa5u);
  EXPECT_EQ(gsec_rsa_private_pss_sign_random(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
      narrow.n.data(), narrow.n.size(), narrow.e.data(), narrow.e.size(),
      narrow.d.data(), narrow.d.size(), "abc", 3, none.data(), none.size()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(none, std::vector<unsigned char>(none.size()));
  std::vector<unsigned char> first(wide->n.size());
  std::vector<unsigned char> second(wide->n.size());
  for (std::vector<unsigned char> * sig : {&first, &second}) {
    ASSERT_EQ(gsec_rsa_private_pss_sign_random(GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, wide->n.data(), wide->n.size(), wide->e.data(),
        wide->e.size(), wide->d.data(), wide->d.size(), "abc", 3, sig->data(),
        sig->size()), GSEC_OK);
    EXPECT_EQ(gsec_rsa_pss_verify(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
        wide->n.data(), wide->n.size(), wide->e.data(), wide->e.size(), "abc",
        3, sig->data(), sig->size(), 32), GSEC_OK);
  }
  EXPECT_NE(first, second);
}

TEST(RsaSign, LeadingZerosAndAnAliasedBuffer) {
  std::string error;
  std::vector<Case> cases;
  ASSERT_TRUE(parse_file(load_file(), &cases, &error)) << error;
  ASSERT_GT(cases.size(), 2u);
  const Case & item = cases[2];
  ASSERT_EQ(item.n.size(), 64u);
  std::vector<unsigned char> n = {0x00};
  std::vector<unsigned char> e = {0x00};
  std::vector<unsigned char> d = {0x00};
  n.insert(n.end(), item.n.begin(), item.n.end());
  e.insert(e.end(), item.e.begin(), item.e.end());
  d.insert(d.end(), item.d.begin(), item.d.end());
  std::vector<unsigned char> sig(item.sig.size());
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, n.data(), n.size(),
      e.data(), e.size(), d.data(), d.size(), bytes(item.msg), item.msg.size(),
      sig.data(), sig.size()), GSEC_OK);
  EXPECT_EQ(sig, item.sig);

  std::vector<unsigned char> aliased(item.sig.size(), 0);
  std::memcpy(aliased.data(), item.msg.data(), item.msg.size());
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), item.d.data(),
      item.d.size(), aliased.data(), item.msg.size(), aliased.data(),
      aliased.size()), GSEC_OK);
  EXPECT_EQ(aliased, item.sig);

  std::vector<unsigned char> empty;
  EXPECT_EQ(gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
      item.n.data(), item.n.size(), item.e.data(), item.e.size(),
      item.d.data(), item.d.size(), bytes(item.msg), item.msg.size(),
      sig.data(), sig.size(), nullptr, 0), GSEC_OK);
  EXPECT_EQ(gsec_rsa_pss_verify(GSEC_RSA_SHA256, GSEC_RSA_SHA256, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), bytes(item.msg),
      item.msg.size(), sig.data(), sig.size(), 0), GSEC_OK);
  EXPECT_EQ(gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
      item.n.data(), item.n.size(), item.e.data(), item.e.size(),
      item.d.data(), item.d.size(), bytes(item.msg), item.msg.size(),
      sig.data(), sig.size(), nullptr, 0), GSEC_OK);
  empty.assign(sig.begin(), sig.end());
  EXPECT_EQ(gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
      item.n.data(), item.n.size(), item.e.data(), item.e.size(),
      item.d.data(), item.d.size(), bytes(item.msg), item.msg.size(),
      sig.data(), sig.size(), nullptr, 0), GSEC_OK);
  EXPECT_EQ(sig, empty);
}

TEST(RsaSign, RejectsABadPrivateKey) {
  std::string error;
  std::vector<Case> cases;
  ASSERT_TRUE(parse_file(load_file(), &cases, &error)) << error;
  ASSERT_GT(cases.size(), 2u);
  const Case & item = cases[2];
  ASSERT_EQ(item.n.size(), 64u);
  unsigned char sig[64];
  unsigned char zero[1] = {0x00};
  unsigned char even[1] = {0x02};
  unsigned char one[1] = {0x01};
  unsigned char msg[1] = {0x61};
  unsigned char huge[GSEC_RSA_MODULUS_MAX + 9u];
  std::memset(sig, 0xa5, sizeof sig);
  std::memset(huge, 0x01, sizeof huge);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), item.d.data(),
      item.d.size(), bytes(item.msg), item.msg.size(), sig, 1),
      GSEC_ERR_INVALID);
  EXPECT_EQ(sig[0], 0xa5);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), nullptr, item.d.size(),
      bytes(item.msg), item.msg.size(), sig, item.sig.size()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), zero, sizeof zero,
      bytes(item.msg), item.msg.size(), sig, item.sig.size()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), item.n.data(),
      item.n.size(), bytes(item.msg), item.msg.size(), sig, item.sig.size()),
      GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, even, sizeof even,
      item.e.data(), item.e.size(), item.d.data(), item.d.size(), nullptr, 0,
      sig, sizeof even), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, item.n.data(),
      item.n.size(), one, sizeof one, item.d.data(), item.d.size(), nullptr, 0,
      sig, item.sig.size()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(99, item.n.data(), item.n.size(),
      item.e.data(), item.e.size(), item.d.data(), item.d.size(), nullptr, 0,
      sig, item.sig.size()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), item.d.data(),
      item.d.size(), nullptr, 1, sig, item.sig.size()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, nullptr, item.n.size(),
      item.e.data(), item.e.size(), item.d.data(), item.d.size(), nullptr, 0,
      sig, item.sig.size()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(GSEC_RSA_SHA512, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), item.d.data(),
      item.d.size(), msg, sizeof msg, sig, item.sig.size()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(item.hash, huge, sizeof huge,
      item.e.data(), item.e.size(), item.d.data(), item.d.size(), nullptr, 0,
      sig, sizeof huge), GSEC_ERR_LIMIT);
  EXPECT_EQ(gsec_rsa_private_pss_sign(item.hash, item.mgf, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), item.d.data(),
      item.d.size(), bytes(item.msg), item.msg.size(), sig, item.sig.size(),
      nullptr, 4), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_rsa_private_pss_sign(item.hash, item.mgf, item.n.data(),
      item.n.size(), item.e.data(), item.e.size(), item.d.data(),
      item.d.size(), bytes(item.msg), item.msg.size(), nullptr, item.sig.size(),
      nullptr, 0), GSEC_ERR_INVALID);
}

TEST(RsaSign, AWrongPrivateExponentIsCaughtRatherThanSigned) {
  /* rsa_blinded verifies its own output with the public exponent before
   * returning, and gives up after eight attempts. That check is the defence
   * against a fault during the exponentiation and against a blinding factor
   * that does not invert, and nothing exercised it: forcing bn_same to return
   * true left `make test` passing, and the GSEC_ERR_INTERNAL arm had never
   * once executed.
   *
   * A private exponent that is in range but is not the key's is the reachable
   * way in. s^e cannot equal m, every attempt fails the check, and the caller
   * gets GSEC_ERR_INTERNAL rather than a signature that does not verify. */
  std::vector<Case> cases;
  std::string error;
  ASSERT_TRUE(parse_file(load_file(), &cases, &error)) << error;
  ASSERT_FALSE(cases.empty());
  const Case & c = cases[0];
  std::vector<unsigned char> wrong = c.d;
  std::vector<unsigned char> sig(c.n.size());
  ASSERT_GT(wrong.size(), 0u);
  wrong[wrong.size() - 1u] = static_cast<unsigned char>(
      wrong[wrong.size() - 1u] ^ 0x02u);

  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(GSEC_RSA_SHA256, c.n.data(),
      c.n.size(), c.e.data(), c.e.size(), wrong.data(), wrong.size(), "abc", 3,
      sig.data(), sig.size()), GSEC_ERR_INTERNAL);
  /* And the buffer is wiped, so a caller that ignores the status does not
   * transmit whatever the arithmetic produced. */
  for (size_t i = 0; i < sig.size(); i++) {
    EXPECT_EQ(sig[i], 0u) << "signature byte " << i << " survived the failure";
  }

  EXPECT_EQ(gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
      c.n.data(), c.n.size(), c.e.data(), c.e.size(), wrong.data(),
      wrong.size(), "abc", 3, sig.data(), sig.size(), nullptr, 0),
      GSEC_ERR_INTERNAL);

  /* The control: the same call with the real exponent succeeds and verifies.
   * Without it, GSEC_ERR_INTERNAL might be coming from anywhere. */
  EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(GSEC_RSA_SHA256, c.n.data(),
      c.n.size(), c.e.data(), c.e.size(), c.d.data(), c.d.size(), "abc", 3,
      sig.data(), sig.size()), GSEC_OK);
  EXPECT_EQ(gsec_rsa_pkcs1_v15_verify(GSEC_RSA_SHA256, c.n.data(), c.n.size(),
      c.e.data(), c.e.size(), "abc", 3, sig.data(), sig.size()), GSEC_OK);
}

/* ---- SHA-224, SHA-3 and SHAKE ---- */

namespace {

using gsectest::VecCase;

struct Wide {
  const char * name;
  uint32_t id;
  size_t len;
};

const Wide WIDE[] = {
  {"sha224", GSEC_RSA_SHA224, 28}, {"sha3_224", GSEC_RSA_SHA3_224, 28},
  {"sha3_256", GSEC_RSA_SHA3_256, 32}, {"sha3_384", GSEC_RSA_SHA3_384, 48},
  {"sha3_512", GSEC_RSA_SHA3_512, 64}, {"shake128", GSEC_RSA_SHAKE128, 32},
  {"shake256", GSEC_RSA_SHAKE256, 64},
};

const Wide * wide(const std::string & name) {
  for (const Wide & w : WIDE) {
    if (name == w.name) {
      return &w;
    }
  }
  ADD_FAILURE() << "no hash " << name;
  return &WIDE[0];
}

gsectest::Bytes wide_digest(const Wide & w, const gsectest::Bytes & m) {
  gsectest::Bytes out(w.len);
  GSEC_Result r = GSEC_ERR_INVALID;
  switch (w.id) {
    case GSEC_RSA_SHA224:
      r = gsec_sha224(m.data(), m.size(), out.data());
      break;
    case GSEC_RSA_SHA3_224:
      r = gsec_sha3_224(m.data(), m.size(), out.data());
      break;
    case GSEC_RSA_SHA3_256:
      r = gsec_sha3_256(m.data(), m.size(), out.data());
      break;
    case GSEC_RSA_SHA3_384:
      r = gsec_sha3_384(m.data(), m.size(), out.data());
      break;
    case GSEC_RSA_SHA3_512:
      r = gsec_sha3_512(m.data(), m.size(), out.data());
      break;
    case GSEC_RSA_SHAKE128:
      r = gsec_shake128(m.data(), m.size(), out.data(), out.size());
      break;
    case GSEC_RSA_SHAKE256:
      r = gsec_shake256(m.data(), m.size(), out.data(), out.size());
      break;
  }
  EXPECT_EQ(r, GSEC_OK);
  return out;
}

std::vector<VecCase> wide_cases() {
  std::vector<VecCase> cases;
  std::string error;
  EXPECT_TRUE(gsectest::read_vec("rsa_hashes.vec", "rsa_hashes",
      {"kind", "hash", "n", "e", "d", "msg", "out", "salt", "saltbytes",
       "expect"}, {},
      &cases, &error)) << error;
  return cases;
}

}  /* namespace */

/* OpenSSL's signatures and ciphertexts, NIST's PSS cases, and PSS with SHAKE
 * as tools/rsa_hash_vec.py encodes it, apart from this library. */
TEST(RsaHashes, MatchesOpenSslAndAcvp) {
  size_t signed_same = 0, verified = 0, refused = 0, opened = 0;
  for (const VecCase & c : wide_cases()) {
    SCOPED_TRACE(c.name);
    const std::string kind = c.one("kind");
    const Wide & h = *wide(c.one("hash"));
    gsectest::Bytes n = gsectest::vec_bytes(c, "n");
    gsectest::Bytes e = gsectest::vec_bytes(c, "e");
    gsectest::Bytes msg = gsectest::vec_bytes(c, "msg");
    gsectest::Bytes in = gsectest::vec_bytes(c, "out");
    size_t k = n.size();
    for (size_t i = 0; i < n.size() && n[i] == 0; i++) {
      k--;
    }
    if (kind == "oaep") {
      gsectest::Bytes d = gsectest::vec_bytes(c, "d");
      gsectest::Bytes got(k);
      size_t got_len = 0;
      ASSERT_EQ(gsec_rsa_oaep_decrypt(h.id, n.data(), n.size(), e.data(),
          e.size(), d.data(), d.size(), nullptr, 0, in.data(), in.size(),
          got.data(), got.size(), &got_len), GSEC_OK);
      got.resize(got_len);
      EXPECT_EQ(got, msg);
      opened++;
      continue;
    }
    const bool pss = kind != "pkcs1";
    const size_t salt = pss
        ? static_cast<size_t>(std::stoul(c.one("salt"))) : 0u;
    const bool good = kind != "verify" || c.one("expect") == "ok";
    gsectest::Bytes digest = wide_digest(h, msg);
    GSEC_Result by_message = pss
        ? gsec_rsa_pss_verify(h.id, h.id, n.data(), n.size(), e.data(),
              e.size(), msg.data(), msg.size(), in.data(), in.size(), salt)
        : gsec_rsa_pkcs1_v15_verify(h.id, n.data(), n.size(), e.data(),
              e.size(), msg.data(), msg.size(), in.data(), in.size());
    GSEC_Result by_digest = pss
        ? gsec_rsa_pss_verify_digest(h.id, h.id, n.data(), n.size(), e.data(),
              e.size(), digest.data(), digest.size(), in.data(), in.size(),
              salt)
        : gsec_rsa_pkcs1_v15_verify_digest(h.id, n.data(), n.size(), e.data(),
              e.size(), digest.data(), digest.size(), in.data(), in.size());
    EXPECT_EQ(by_message, good ? GSEC_OK : GSEC_ERR_MISMATCH);
    EXPECT_EQ(by_digest, by_message);
    (good ? verified : refused)++;
    if (kind != "verify") {
      gsectest::Bytes d = gsectest::vec_bytes(c, "d");
      gsectest::Bytes sig(k);
      const gsectest::Bytes salt_bytes = kind == "pss-shake"
          ? gsectest::vec_bytes(c, "saltbytes") : gsectest::Bytes();
      ASSERT_EQ(salt_bytes.size(), salt);
      ASSERT_EQ(pss
          ? gsec_rsa_private_pss_sign(h.id, h.id, n.data(), n.size(), e.data(),
                e.size(), d.data(), d.size(), msg.data(), msg.size(),
                sig.data(), sig.size(), salt_bytes.data(), salt_bytes.size())
          : gsec_rsa_private_pkcs1_v15_sign(h.id, n.data(), n.size(), e.data(),
                e.size(), d.data(), d.size(), msg.data(), msg.size(),
                sig.data(), sig.size()), GSEC_OK);
      EXPECT_EQ(sig, in);
      signed_same++;
    }
  }
  EXPECT_EQ(signed_same, 10u + 8u);
  EXPECT_EQ(verified + refused, 10u + 8u + 54u);
  EXPECT_GE(refused, 9u);
  EXPECT_EQ(opened, 5u);
}

/* The random-salt form under each new hash, whose signature has no known
 * answer and is checked by the verifier; and a SHAKE goes only with itself,
 * and only PSS takes one. */
TEST(RsaHashes, ShakeSignsUnderPssAndNowhereElse) {
  VecCase key;
  for (const VecCase & c : wide_cases()) {
    if (c.one("kind") == "pkcs1") {
      key = c;
      break;
    }
  }
  gsectest::Bytes n = gsectest::vec_bytes(key, "n");
  gsectest::Bytes e = gsectest::vec_bytes(key, "e");
  gsectest::Bytes d = gsectest::vec_bytes(key, "d");
  gsectest::Bytes msg = {'s', 'a', 'm', 'p', 'l', 'e'};
  gsectest::Bytes sig(256), out(256);
  size_t got = 0;
  for (const Wide & h : WIDE) {
    SCOPED_TRACE(h.name);
    ASSERT_EQ(gsec_rsa_private_pss_sign_random(h.id, h.id, n.data(), n.size(),
        e.data(), e.size(), d.data(), d.size(), msg.data(), msg.size(),
        sig.data(), sig.size()), GSEC_OK);
    EXPECT_EQ(gsec_rsa_pss_verify(h.id, h.id, n.data(), n.size(), e.data(),
        e.size(), msg.data(), msg.size(), sig.data(), sig.size(), h.len),
        GSEC_OK);
  }
  for (uint32_t shake : {GSEC_RSA_SHAKE128, GSEC_RSA_SHAKE256}) {
    SCOPED_TRACE(shake);
    const uint32_t other = shake == GSEC_RSA_SHAKE128 ? GSEC_RSA_SHAKE256
        : GSEC_RSA_SHAKE128;
    for (auto pair : {std::make_pair(shake, uint32_t{GSEC_RSA_SHA256}),
             std::make_pair(uint32_t{GSEC_RSA_SHA256}, shake),
             std::make_pair(shake, other)}) {
      EXPECT_EQ(gsec_rsa_private_pss_sign(pair.first, pair.second, n.data(),
          n.size(), e.data(), e.size(), d.data(), d.size(), msg.data(),
          msg.size(), out.data(), out.size(), nullptr, 0), GSEC_ERR_INVALID);
      EXPECT_EQ(gsec_rsa_pss_verify(pair.first, pair.second, n.data(),
          n.size(), e.data(), e.size(), msg.data(), msg.size(), sig.data(),
          sig.size(), 32), GSEC_ERR_INVALID);
    }
    EXPECT_EQ(gsec_rsa_private_pkcs1_v15_sign(shake, n.data(), n.size(),
        e.data(), e.size(), d.data(), d.size(), msg.data(), msg.size(),
        out.data(), out.size()), GSEC_ERR_INVALID);
    EXPECT_EQ(gsec_rsa_pkcs1_v15_verify(shake, n.data(), n.size(), e.data(),
        e.size(), msg.data(), msg.size(), sig.data(), sig.size()),
        GSEC_ERR_INVALID);
    EXPECT_EQ(gsec_rsa_oaep_encrypt(shake, n.data(), n.size(), e.data(),
        e.size(), nullptr, 0, msg.data(), msg.size(), out.data(), out.size()),
        GSEC_ERR_INVALID);
    EXPECT_EQ(gsec_rsa_oaep_decrypt(shake, n.data(), n.size(), e.data(),
        e.size(), d.data(), d.size(), nullptr, 0, sig.data(), sig.size(),
        out.data(), out.size(), &got), GSEC_ERR_INVALID);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
