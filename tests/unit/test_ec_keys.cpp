/**
 * @file
 *
 * ECDSA over digests, and the key pairs. The signatures are OpenSSL 3.5.9's,
 * made with `pkeyutl -sign -pkeyopt nonce-type:1`, whose nonce is RFC 6979's,
 * from the private keys of RFC 6979 A.2.5 and A.2.6 over its two messages.
 * Each has the low s, because that is the one this library emits.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstring>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

Bytes unhex(const std::string & text) {
  Bytes out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) {
    out.push_back(static_cast<unsigned char>(
        std::stoul(text.substr(i, 2), nullptr, 16)));
  }
  return out;
}

struct Signed {
  uint32_t hash;
  const char * message;
  const char * sig;
};

const char * const kP256Key =
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
const char * const kP256Pub =
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
const Signed kP256[] = {
  {GSEC_HMAC_SHA256, "sample",
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9"},
  {GSEC_HMAC_SHA256, "test",
    "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
    "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"},
  {GSEC_HMAC_SHA384, "sample",
    "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef7719"
    "4861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954"},
  {GSEC_HMAC_SHA384, "test",
    "83910e8b48bb0c74244ebdf7f07a1c5413d61472bd941ef3920e623fbccebeb6"
    "722413aa30732a79b77c7be28edebd5a5259eb8c17c79ab9f123140df3018625"},
  {GSEC_HMAC_SHA512, "sample",
    "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00"
    "2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe"},
  {GSEC_HMAC_SHA512, "test",
    "461d93f31b6540894788fd206c07cfa0cc35f46fa3c91816fff1040ad1581a04"
    "39af9f15de0db8d97e72719c74820d304ce5226e32dedae67519e840d1194e55"}
};
const char * const kP256Sha1 =
    "61340c88c3aaebeb4f6d667f672ca9759a6ccaa9fa8811313039ee4a35471d32"
    "6d7f147dac089441bb2e2fe8f7a3fa264b9c475098fdcf6e00d7c996e1b8b7eb";

const char * const kP384Key =
    "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8"
    "96d5724e4c70a825f872c9ea60d2edf5";
const char * const kP384Pub =
    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64"
    "def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c62189"
    "6708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720";
const Signed kP384[] = {
  {GSEC_HMAC_SHA256, "sample",
    "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33"
    "bde1e888e63355d92fa2b3c36d8fb2cd0c55bbc04ef88ba40b428834c76e98b9"
    "cdf975ef35981c2b69b127124c652ef3683da9c57b95e34c2c20930227cb1ec3"},
  {GSEC_HMAC_SHA256, "test",
    "6d6defac9ab64dabafe36c6bf510352a4cc27001263638e5b16d9bb51d451559"
    "f918eedaf2293be5b475cc8f0188636b2d46f3becbcc523d5f1a1256bf0c9b02"
    "4d879ba9e838144c8ba6baeb4b53b47d51ab373f9845c0514eefb14024787265"},
  {GSEC_HMAC_SHA384, "sample",
    "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c"
    "81a648152e44acf96e36dd1e80fabe466610b514ea0e87315e01bf24d9fcec70"
    "ecf18bf5e69dbad9a727ea302393848fb4f04c6cd0423fdc7169525094629eab"},
  {GSEC_HMAC_SHA384, "test",
    "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb"
    "0542a7f0812998da8f1dd3ca3cf023db222f89fbb72bd275bc50ba507c9031b2"
    "1741f94b7a1649e444e71e6edcfe09feeda66eae426701132db096e8860a83ce"},
  {GSEC_HMAC_SHA512, "sample",
    "ed0959d5880ab2d869ae7f6c2915c6d60f96507f9cb3e047c0046861da4a799c"
    "fe30f35cc900056d7c99cd7882433709512c8cceee3890a84058ce1e22dbc219"
    "8f42323ce8aca9135329f03c068e5112dc7cc3ef3446defceb01a45c2667fdd5"},
  {GSEC_HMAC_SHA512, "test",
    "a0d5d090c9980faf3c2ce57b7ae951d31977dd11c775d314af55f76c676447d0"
    "6fb6495cd21b4b6e340fc236584fb27768967b1a64b3884f171bb9f235c260df"
    "1f84644e09c41104d1ec56cf0b85097c0df97ae5111dc76552124a87566b623d"}
};
const char * const kP384Sha1 =
    "ec748d839243d6fbef4fc5c4859a7dffd7f3abddf72014540c16d73309834fa3"
    "7b9ba002899f6fda3a4a9386790d4eb2a3bcfa947beef4732bf247ac17f71676"
    "cb31a847b9ff0cbc9c9ed4c1a5b3facf26f49ca031d4857570ccb5ca4424a443";

const char * const kP521Key =
    "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75"
    "caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b8"
    "3538";
const char * const kP521Pub =
    "01894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd"
    "371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f50"
    "23a400493101c962cd4d2fddf782285e64584139c2f91b47f87ff82354d6630f"
    "746a28a0db25741b5b34a828008b22acc23f924faafbd4d33f81ea66956dfeaa"
    "2bfdfcf5";
const Signed kP521[] = {
  {GSEC_HMAC_SHA256, "sample",
    "01511bb4d675114fe266fc4372b87682baecc01d3cc62cf2303c92b352601265"
    "9d16876e25c7c1e57648f23b73564d67f61c6f14d527d54972810421e7d87589"
    "e1a7004a171143a83163d6df460aaf61522695f207a58b95c0644d87e52aa1a3"
    "47916e4f7a72930b1bc06dbe22ce3f58264afd23704cbb63b29b931f7de6c9d9"
    "49a7ecfc"},
  {GSEC_HMAC_SHA256, "test",
    "000e871c4a14f993c6c7369501900c4bc1e9c7b0b4ba44e04868b30b41d80710"
    "42eb28c4c250411d0ce08cd197e4188ea4876f279f90b3d8d74a3c76e6f1e465"
    "6aa800cd52dbaa33b063c3a6cd8058a1fb0a46a4754b034fcc644766ca14da8c"
    "a5ca9fde00e88c1ad60ccba759025299079d7a427ec3cc5b619bfbc828e7769b"
    "cd694e86"},
  {GSEC_HMAC_SHA384, "sample",
    "01ea842a0e17d2de4f92c15315c63ddf72685c18195c2bb95e572b9c5136ca4b"
    "4b576ad712a52be9730627d16054ba40cc0b8d3ff035b12ae75168397f5d50c6"
    "7451000de5c311f991e69efda04fb742a01d486db2f328684541f57c4990e1ca"
    "1150a01c3d46df25fb9aee8c9865af156391614b7dc1e9b774fa7f56ed8e0cfe"
    "538206a8"},
  {GSEC_HMAC_SHA384, "test",
    "014bee21a18b6d8b3c93fab08d43e739707953244fdbe924fa926d76669e7ac8"
    "c89df62ed8975c2d8397a65a49dcc09f6b0ac62272741924d479354d74ff6075"
    "578c00ccccf79a3f985f1508dc9d59a1d2843b1b9e173766a3c49dd95de42e55"
    "870f126553331d75f4fa431c72fab03cb5b748b9fbcbf26b7653c5cb6a2dc9c0"
    "02a2aa90"},
  {GSEC_HMAC_SHA512, "sample",
    "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f"
    "174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e3"
    "77fa00617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b"
    "68af282623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e4"
    "4da4a67a"},
  {GSEC_HMAC_SHA512, "test",
    "013e99020abf5cee7525d16b69b229652ab6bdf2affcaef38773b4b7d08725f1"
    "0cdb93482fdcc54edcee91eca4166b2a7c6265ef0ce2bd7051b7cef945babd47"
    "ee6d00042ffec398b558634c67b6ad86e931cfe39915831747f97d879529f067"
    "081875e0871c978df9bb9587cc2b53e229002daeeea20ec39fefe7398bf4a1c0"
    "63538726"}
};
const char * const kP521Sha1 =
    "00343b6ec45728975ea5cba6659bbb6062a5ff89eea58be3c80b619f322c8791"
    "0fe092f7d45bb0f8eee01ed3f20babec079d202ae677b243ab40b5431d497c55"
    "d75d00e7b0e675a9b24413d448b8cc119d2bf7b2d2df032741c096634d6d65d0"
    "dbe3d5694625fb9e8104d3b842c1b0e2d0b98bea19341e8676aef66ae4eba3d5"
    "475d5d16";

Bytes digest_of(uint32_t hash, const std::string & m) {
  Bytes d(64);
  if (hash == GSEC_HMAC_SHA256) {
    d.resize(32);
    EXPECT_EQ(gsec_sha256(m.data(), m.size(), d.data()), GSEC_OK);
  } else if (hash == GSEC_HMAC_SHA384) {
    d.resize(48);
    EXPECT_EQ(gsec_sha384(m.data(), m.size(), d.data()), GSEC_OK);
  } else {
    EXPECT_EQ(gsec_sha512(m.data(), m.size(), d.data()), GSEC_OK);
  }
  return d;
}

struct Curve {
  size_t len;
  uint32_t hash;
  const char * key;
  const char * pub;
  const Signed * cases;
  size_t count;
  const char * sha1;
  const char * order;
  GSEC_Result (*make_public)(const void *, void *);
  GSEC_Result (*keygen)(void *, void *);
  GSEC_Result (*sign)(const void *, const void *, size_t, void *);
  GSEC_Result (*verify)(const void *, const void *, size_t, const void *);
  GSEC_Result (*sign_digest)(const void *, uint32_t, const void *, size_t,
      void *);
  GSEC_Result (*verify_digest)(const void *, const void *, size_t,
      const void *);
  GSEC_Result (*agree_public)(const void *, void *);
  GSEC_Result (*agree_keygen)(void *, void *);
  GSEC_Result (*agree)(const void *, const void *, void *);
};

const Curve kCurves[] = {
  {32, GSEC_HMAC_SHA256, kP256Key, kP256Pub, kP256,
      sizeof kP256 / sizeof kP256[0], kP256Sha1,
      "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
      gsec_ecdsa_p256_public, gsec_ecdsa_p256_keygen, gsec_ecdsa_p256_sign,
      gsec_ecdsa_p256_verify, gsec_ecdsa_p256_sign_digest,
      gsec_ecdsa_p256_verify_digest, gsec_ecdh_p256_public,
      gsec_ecdh_p256_keygen, gsec_ecdh_p256},
  {48, GSEC_HMAC_SHA384, kP384Key, kP384Pub, kP384,
      sizeof kP384 / sizeof kP384[0], kP384Sha1,
      "ffffffffffffffffffffffffffffffffffffffffffffffff"
      "c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
      gsec_ecdsa_p384_public, gsec_ecdsa_p384_keygen, gsec_ecdsa_p384_sign,
      gsec_ecdsa_p384_verify, gsec_ecdsa_p384_sign_digest,
      gsec_ecdsa_p384_verify_digest, gsec_ecdh_p384_public,
      gsec_ecdh_p384_keygen, gsec_ecdh_p384},
  {66, GSEC_HMAC_SHA512, kP521Key, kP521Pub, kP521,
      sizeof kP521 / sizeof kP521[0], kP521Sha1,
      "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
      "fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138"
      "6409",
      gsec_ecdsa_p521_public, gsec_ecdsa_p521_keygen, gsec_ecdsa_p521_sign,
      gsec_ecdsa_p521_verify, gsec_ecdsa_p521_sign_digest,
      gsec_ecdsa_p521_verify_digest, gsec_ecdh_p521_public,
      gsec_ecdh_p521_keygen, gsec_ecdh_p521},
};

}  /* namespace */

TEST(EcdsaDigest, EveryHashOnEachCurve) {
  for (const Curve & c : kCurves) {
    Bytes key = unhex(c.key);
    Bytes pub = unhex(c.pub);
    Bytes made(2 * c.len);
    ASSERT_EQ(key.size(), c.len);
    ASSERT_EQ(c.make_public(key.data(), made.data()), GSEC_OK);
    ASSERT_EQ(made, pub);
    ASSERT_EQ(c.count, 6u);
    for (size_t i = 0; i < c.count; i++) {
      const Signed & item = c.cases[i];
      SCOPED_TRACE(std::string(item.message) + " " + std::to_string(item.hash)
          + " on " + std::to_string(c.len * 8));
      Bytes want = unhex(item.sig);
      Bytes digest = digest_of(item.hash, item.message);
      Bytes sig(2 * c.len);
      ASSERT_EQ(c.sign_digest(key.data(), item.hash, digest.data(),
          digest.size(), sig.data()), GSEC_OK);
      EXPECT_EQ(sig, want);
      EXPECT_EQ(c.verify_digest(pub.data(), digest.data(), digest.size(),
          want.data()), GSEC_OK);
      if (item.hash == c.hash) {
        ASSERT_EQ(c.sign(key.data(), item.message, std::strlen(item.message),
            sig.data()), GSEC_OK);
        EXPECT_EQ(sig, want);
        EXPECT_EQ(c.verify(pub.data(), item.message,
            std::strlen(item.message), want.data()), GSEC_OK);
      } else {
        EXPECT_EQ(c.verify(pub.data(), item.message,
            std::strlen(item.message), want.data()), GSEC_ERR_MISMATCH);
      }
      /* A bit the curve looks at. The tail of a digest longer than the order
       * is cut off, so it is not part of what is signed. */
      digest[0] ^= 1u;
      EXPECT_EQ(c.verify_digest(pub.data(), digest.data(), digest.size(),
          want.data()), GSEC_ERR_MISMATCH);
      digest[0] ^= 1u;
      digest.back() ^= 1u;
      EXPECT_EQ(c.verify_digest(pub.data(), digest.data(), digest.size(),
          want.data()), digest.size() > c.len ? GSEC_OK : GSEC_ERR_MISMATCH);
    }
  }
}

TEST(EcdsaDigest, ASha1SignatureIsIdentifiedAndNotMade) {
  Bytes digest(20);
  ASSERT_EQ(gsec_sha1("sample", 6, digest.data()), GSEC_OK);
  for (const Curve & c : kCurves) {
    Bytes key = unhex(c.key);
    Bytes pub = unhex(c.pub);
    Bytes sig(2 * c.len, 0xa5);
    EXPECT_EQ(c.verify_digest(pub.data(), digest.data(), digest.size(),
        unhex(c.sha1).data()), GSEC_OK);
    EXPECT_EQ(c.sign_digest(key.data(), GSEC_HMAC_SHA1, digest.data(),
        digest.size(), sig.data()), GSEC_ERR_INVALID);
  }
}

TEST(EcdsaDigest, TheDigestLengthIsTheHashs) {
  Bytes digest(65, 7);
  for (const Curve & c : kCurves) {
    Bytes key = unhex(c.key);
    Bytes pub = unhex(c.pub);
    Bytes sig(2 * c.len, 0xa5);
    EXPECT_EQ(c.sign_digest(key.data(), GSEC_HMAC_SHA256, digest.data(), 48,
        sig.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(c.sign_digest(key.data(), GSEC_HMAC_SHA256, digest.data(), 0,
        sig.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(c.sign_digest(key.data(), 0, digest.data(), 0, sig.data()),
        GSEC_ERR_INVALID);
    EXPECT_EQ(sig[0], 0xa5);
    EXPECT_EQ(c.verify_digest(pub.data(), digest.data(), 19, sig.data()),
        GSEC_ERR_INVALID);
    EXPECT_EQ(c.verify_digest(pub.data(), digest.data(), 65, sig.data()),
        GSEC_ERR_INVALID);
    EXPECT_EQ(c.verify_digest(nullptr, digest.data(), 32, sig.data()),
        GSEC_ERR_INVALID);
    EXPECT_EQ(c.verify_digest(pub.data(), nullptr, 32, sig.data()),
        GSEC_ERR_INVALID);
    EXPECT_EQ(c.sign_digest(key.data(), GSEC_HMAC_SHA256, nullptr, 32,
        sig.data()), GSEC_ERR_INVALID);
    /* The output may be the digest or the key. */
    Bytes d = digest_of(GSEC_HMAC_SHA512, "sample");
    Bytes both(2 * c.len + 64);
    std::memcpy(both.data(), d.data(), d.size());
    ASSERT_EQ(c.sign_digest(key.data(), GSEC_HMAC_SHA512, both.data(), 64,
        both.data()), GSEC_OK);
    EXPECT_EQ(Bytes(both.begin(), both.begin() + 2 * c.len),
        unhex(c.cases[4].sig));
  }
}

TEST(EcdhScalar, IsInRangeOrRefused) {
  for (const Curve & c : kCurves) {
    Bytes order = unhex(c.order);
    Bytes below = order;
    Bytes above = order;
    Bytes zero(c.len, 0);
    Bytes one(c.len, 0);
    Bytes ones(c.len, 0xff);
    Bytes pub = unhex(c.pub);
    one.back() = 1;
    below.back() = static_cast<unsigned char>(below.back() - 1u);
    above.back() = static_cast<unsigned char>(above.back() + 1u);
    for (const Bytes & s : {zero, order, above, ones}) {
      Bytes out(2 * c.len, 0xa5);
      EXPECT_EQ(c.agree_public(s.data(), out.data()), GSEC_ERR_INVALID);
      EXPECT_EQ(out, Bytes(2 * c.len, 0));
      out.assign(c.len, 0xa5);
      EXPECT_EQ(c.agree(s.data(), pub.data(), out.data()), GSEC_ERR_INVALID);
      EXPECT_EQ(out, Bytes(c.len, 0));
    }
    for (const Bytes & s : {one, below}) {
      Bytes out(2 * c.len);
      EXPECT_EQ(c.agree_public(s.data(), out.data()), GSEC_OK);
      Bytes shared(c.len);
      ASSERT_EQ(c.agree(s.data(), pub.data(), shared.data()), GSEC_OK);
      /* 1 and n - 1 give the point and its negative, which share an x. */
      EXPECT_EQ(shared, Bytes(pub.begin(), pub.begin() + c.len));
    }
  }
}

TEST(KeyPairs, AgreeAndSignAndDiffer) {
  for (const Curve & c : kCurves) {
    Bytes a(c.len), b(c.len), ap(2 * c.len), bp(2 * c.len);
    Bytes s1(c.len), s2(c.len), check(2 * c.len);
    ASSERT_EQ(c.agree_keygen(a.data(), ap.data()), GSEC_OK);
    ASSERT_EQ(c.agree_keygen(b.data(), bp.data()), GSEC_OK);
    EXPECT_NE(a, b);
    ASSERT_EQ(c.agree(a.data(), bp.data(), s1.data()), GSEC_OK);
    ASSERT_EQ(c.agree(b.data(), ap.data(), s2.data()), GSEC_OK);
    EXPECT_EQ(s1, s2);
    ASSERT_EQ(c.keygen(a.data(), ap.data()), GSEC_OK);
    ASSERT_EQ(c.make_public(a.data(), check.data()), GSEC_OK);
    EXPECT_EQ(check, ap);
    Bytes sig(2 * c.len);
    ASSERT_EQ(c.sign(a.data(), "m", 1, sig.data()), GSEC_OK);
    EXPECT_EQ(c.verify(ap.data(), "m", 1, sig.data()), GSEC_OK);
    EXPECT_EQ(c.verify(bp.data(), "m", 1, sig.data()), GSEC_ERR_MISMATCH);
    EXPECT_EQ(c.keygen(nullptr, ap.data()), GSEC_ERR_INVALID);
    EXPECT_EQ(c.keygen(a.data(), nullptr), GSEC_ERR_INVALID);
    EXPECT_EQ(c.agree_keygen(nullptr, ap.data()), GSEC_ERR_INVALID);
  }
  Bytes a(32), b(32), ap(32), bp(32), s1(32), s2(32);
  ASSERT_EQ(gsec_x25519_keygen(a.data(), ap.data()), GSEC_OK);
  ASSERT_EQ(gsec_x25519_keygen(b.data(), bp.data()), GSEC_OK);
  EXPECT_NE(a, b);
  ASSERT_EQ(gsec_x25519(a.data(), bp.data(), s1.data()), GSEC_OK);
  ASSERT_EQ(gsec_x25519(b.data(), ap.data(), s2.data()), GSEC_OK);
  EXPECT_EQ(s1, s2);
  EXPECT_EQ(gsec_x25519_keygen(nullptr, ap.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_x25519_keygen(a.data(), nullptr), GSEC_ERR_INVALID);
  Bytes sig(64);
  ASSERT_EQ(gsec_ed25519_keygen(a.data(), ap.data()), GSEC_OK);
  ASSERT_EQ(gsec_ed25519_sign(a.data(), "m", 1, sig.data()), GSEC_OK);
  EXPECT_EQ(gsec_ed25519_verify(ap.data(), "m", 1, sig.data()), GSEC_OK);
  EXPECT_EQ(gsec_ed25519_keygen(nullptr, ap.data()), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_ed25519_keygen(a.data(), nullptr), GSEC_ERR_INVALID);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
