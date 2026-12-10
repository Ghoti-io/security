/**
 * @file
 *
 * The AES modes against a second AES, written here from FIPS 197 and
 * SP 800-38D one byte and one bit at a time. The library works on four blocks
 * of bit planes and multiplies GHASH with integers, so the two share no code
 * and no shape. The lengths walk across the four-block boundary, which a file
 * of known answers does not, and past the eight blocks the instruction paths
 * take at once. Each comparison runs on every implementation. The overlap
 * rules of every mode are here too.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "aes_impl_param.h"
#include "test_helpers.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <random>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

unsigned char gf_mul(unsigned char a, unsigned char b) {
  unsigned char r = 0;
  while (b != 0) {
    if ((b & 1u) != 0) {
      r = static_cast<unsigned char>(r ^ a);
    }
    a = static_cast<unsigned char>((a << 1) ^ ((a & 0x80u) != 0 ? 0x1b : 0));
    b = static_cast<unsigned char>(b >> 1);
  }
  return r;
}

struct RefAes {
  unsigned char sbox[256];
  unsigned char inv[256];
  unsigned char rk[15][16];
  unsigned rounds = 0;

  explicit RefAes(const Bytes & key) {
    for (unsigned x = 0; x < 256; x++) {
      unsigned char i = 0;
      for (unsigned y = 1; y < 256 && x != 0; y++) {
        if (gf_mul(static_cast<unsigned char>(x),
                static_cast<unsigned char>(y)) == 1) {
          i = static_cast<unsigned char>(y);
        }
      }
      unsigned char r = 0x63;
      for (unsigned k = 0; k < 5; k++) {
        r = static_cast<unsigned char>(r ^ ((i << k) | (i >> (8 - k))));
      }
      sbox[x] = r;
      inv[r] = static_cast<unsigned char>(x);
    }
    size_t nk = key.size() / 4;
    rounds = static_cast<unsigned>(nk + 6);
    unsigned char w[60][4];
    unsigned char rcon = 1;
    for (size_t i = 0; i < 4u * (rounds + 1); i++) {
      if (i < nk) {
        std::memcpy(w[i], &key[4 * i], 4);
        continue;
      }
      unsigned char t[4];
      std::memcpy(t, w[i - 1], 4);
      if (i % nk == 0) {
        unsigned char u[4] = {t[1], t[2], t[3], t[0]};
        for (int b = 0; b < 4; b++) {
          t[b] = sbox[u[b]];
        }
        t[0] = static_cast<unsigned char>(t[0] ^ rcon);
        rcon = gf_mul(rcon, 2);
      } else if (nk > 6 && i % nk == 4) {
        for (int b = 0; b < 4; b++) {
          t[b] = sbox[t[b]];
        }
      }
      for (int b = 0; b < 4; b++) {
        w[i][b] = static_cast<unsigned char>(w[i - nk][b] ^ t[b]);
      }
    }
    for (unsigned r = 0; r <= rounds; r++) {
      std::memcpy(rk[r], w[4 * r], 16);
    }
  }

  void add(unsigned char s[16], unsigned r) const {
    for (int i = 0; i < 16; i++) {
      s[i] = static_cast<unsigned char>(s[i] ^ rk[r][i]);
    }
  }

  static void mix(unsigned char s[16], const unsigned char m[4]) {
    for (int c = 0; c < 4; c++) {
      unsigned char in[4];
      std::memcpy(in, s + 4 * c, 4);
      for (int r = 0; r < 4; r++) {
        unsigned char v = 0;
        for (int k = 0; k < 4; k++) {
          v = static_cast<unsigned char>(v ^ gf_mul(in[k], m[(k - r + 4) % 4]));
        }
        s[4 * c + r] = v;
      }
    }
  }

  void encrypt(const unsigned char * in, unsigned char * out) const {
    static const unsigned char M[4] = {2, 3, 1, 1};
    unsigned char s[16];
    std::memcpy(s, in, 16);
    add(s, 0);
    for (unsigned round = 1; round <= rounds; round++) {
      unsigned char t[16];
      for (int c = 0; c < 4; c++) {
        for (int r = 0; r < 4; r++) {
          t[4 * c + r] = sbox[s[4 * ((c + r) % 4) + r]];
        }
      }
      std::memcpy(s, t, 16);
      if (round != rounds) {
        mix(s, M);
      }
      add(s, round);
    }
    std::memcpy(out, s, 16);
  }

  void decrypt(const unsigned char * in, unsigned char * out) const {
    static const unsigned char M[4] = {14, 11, 13, 9};
    unsigned char s[16];
    std::memcpy(s, in, 16);
    for (unsigned round = rounds; round > 0; round--) {
      add(s, round);
      if (round != rounds) {
        mix(s, M);
      }
      unsigned char t[16];
      for (int c = 0; c < 4; c++) {
        for (int r = 0; r < 4; r++) {
          t[4 * ((c + r) % 4) + r] = inv[s[4 * c + r]];
        }
      }
      std::memcpy(s, t, 16);
    }
    add(s, 0);
    std::memcpy(out, s, 16);
  }
};

/* SP 800-38D algorithm 1, bit by bit. */
void ref_mul(unsigned char x[16], const unsigned char h[16]) {
  unsigned char z[16] = {0};
  unsigned char v[16];
  std::memcpy(v, h, 16);
  for (int i = 0; i < 128; i++) {
    if (((x[i / 8] >> (7 - i % 8)) & 1) != 0) {
      for (int j = 0; j < 16; j++) {
        z[j] = static_cast<unsigned char>(z[j] ^ v[j]);
      }
    }
    bool low = (v[15] & 1) != 0;
    for (int j = 15; j >= 0; j--) {
      v[j] = static_cast<unsigned char>((v[j] >> 1) |
          (j > 0 ? (v[j - 1] & 1) << 7 : 0));
    }
    if (low) {
      v[0] = static_cast<unsigned char>(v[0] ^ 0xe1);
    }
  }
  std::memcpy(x, z, 16);
}

void ref_ghash(unsigned char y[16], const unsigned char h[16],
    const Bytes & data) {
  for (size_t off = 0; off < data.size(); off += 16) {
    for (size_t i = 0; i < 16 && off + i < data.size(); i++) {
      y[i] = static_cast<unsigned char>(y[i] ^ data[off + i]);
    }
    ref_mul(y, h);
  }
}

void ref_lengths(unsigned char y[16], const unsigned char h[16], size_t a,
    size_t c) {
  for (int i = 0; i < 8; i++) {
    y[7 - i] = static_cast<unsigned char>(y[7 - i] ^
        ((static_cast<uint64_t>(a) * 8) >> (8 * i)));
    y[15 - i] = static_cast<unsigned char>(y[15 - i] ^
        ((static_cast<uint64_t>(c) * 8) >> (8 * i)));
  }
  ref_mul(y, h);
}

void ref_gcm(const Bytes & key, const Bytes & iv, const Bytes & aad,
    const Bytes & pt, Bytes * ct, unsigned char tag[16]) {
  RefAes aes(key);
  unsigned char h[16] = {0};
  unsigned char j0[16] = {0};
  aes.encrypt(h, h);
  if (iv.size() == 12) {
    std::memcpy(j0, iv.data(), 12);
    j0[15] = 1;
  } else {
    ref_ghash(j0, h, iv);
    ref_lengths(j0, h, 0, iv.size());
  }
  unsigned char counter[16];
  std::memcpy(counter, j0, 16);
  ct->resize(pt.size());
  for (size_t off = 0; off < pt.size(); off += 16) {
    unsigned char ks[16];
    for (int i = 15; i >= 12 && ++counter[i] == 0; i--) {
    }
    aes.encrypt(counter, ks);
    for (size_t i = 0; i < 16 && off + i < pt.size(); i++) {
      (*ct)[off + i] = static_cast<unsigned char>(pt[off + i] ^ ks[i]);
    }
  }
  unsigned char y[16] = {0};
  ref_ghash(y, h, aad);
  ref_ghash(y, h, *ct);
  ref_lengths(y, h, aad.size(), pt.size());
  aes.encrypt(j0, tag);
  for (int i = 0; i < 16; i++) {
    tag[i] = static_cast<unsigned char>(tag[i] ^ y[i]);
  }
}

struct Random {
  std::mt19937 gen{20261125};

  Bytes operator()(size_t n) {
    Bytes out(n);
    for (unsigned char & b : out) {
      b = static_cast<unsigned char>(gen());
    }
    return out;
  }
};

const unsigned char * ptr(const Bytes & v) {
  return v.empty() ? nullptr : v.data();
}

const size_t kKeys[] = {16, 24, 32};

}  /* namespace */

using AesReference = gsectest::GsecAesImpl;

TEST_P(AesReference, EveryByteAndBothDirections) {
  Random random;
  for (size_t key_len : kKeys) {
    Bytes key = random(key_len);
    RefAes ref(key);
    for (unsigned x = 0; x < 256; x++) {
      /* Every byte value in every position. */
      unsigned char in[16];
      unsigned char want[16];
      unsigned char got[16];
      for (unsigned i = 0; i < 16; i++) {
        in[i] = static_cast<unsigned char>(x + 17u * i);
      }
      ref.encrypt(in, want);
      ASSERT_EQ(gsec_aes_encrypt(key.data(), key.size(), in, got), GSEC_OK);
      ASSERT_EQ(std::memcmp(got, want, 16), 0) << x;
      ref.decrypt(in, want);
      ASSERT_EQ(gsec_aes_decrypt(key.data(), key.size(), in, got), GSEC_OK);
      ASSERT_EQ(std::memcmp(got, want, 16), 0) << x;
    }
  }
}

TEST_P(AesReference, CtrAcrossBatchesAndWraps) {
  Random random;
  for (size_t key_len : kKeys) {
    Bytes key = random(key_len);
    RefAes ref(key);
    for (uint32_t direction : {GSEC_AES_CTR_BE, GSEC_AES_CTR_LE}) {
      /* All ones, so the first increment carries through every byte. */
      Bytes counter(16, 0xff);
      Bytes pt = random(16 * 9 + 5);
      Bytes want(pt.size());
      Bytes c = counter;
      for (size_t off = 0; off < pt.size(); off += 16) {
        unsigned char ks[16];
        ref.encrypt(c.data(), ks);
        for (size_t i = 0; i < 16 && off + i < pt.size(); i++) {
          want[off + i] = static_cast<unsigned char>(pt[off + i] ^ ks[i]);
        }
        for (int i = 0; i < 16; i++) {
          size_t at = direction == GSEC_AES_CTR_LE ? static_cast<size_t>(i) :
              static_cast<size_t>(15 - i);
          if (++c[at] != 0) {
            break;
          }
        }
      }
      for (size_t chunk = 1; chunk <= pt.size(); chunk++) {
        GSEC_Aes_Ctr ctx;
        Bytes got(pt.size());
        ASSERT_EQ(gsec_aes_ctr_init(&ctx, key.data(), key.size(),
            counter.data(), direction), GSEC_OK);
        for (size_t off = 0; off < pt.size(); off += chunk) {
          size_t n = std::min(chunk, pt.size() - off);
          ASSERT_EQ(gsec_aes_ctr_update(&ctx, &pt[off], &got[off], n),
              GSEC_OK);
        }
        ASSERT_EQ(got, want) << chunk;
        gsec_aes_ctr_wipe(&ctx);
      }
    }
  }
}

TEST_P(AesReference, CbcAcrossBatchesInPlaceAndNot) {
  Random random;
  for (size_t key_len : kKeys) {
    Bytes key = random(key_len);
    Bytes iv = random(16);
    RefAes ref(key);
    for (size_t blocks = 1; blocks <= 11; blocks++) {
      Bytes pt = random(16 * blocks);
      Bytes want(pt.size());
      Bytes prev = iv;
      for (size_t off = 0; off < pt.size(); off += 16) {
        for (size_t i = 0; i < 16; i++) {
          prev[i] = static_cast<unsigned char>(prev[i] ^ pt[off + i]);
        }
        ref.encrypt(prev.data(), &want[off]);
        std::memcpy(prev.data(), &want[off], 16);
      }
      Bytes got(pt.size());
      ASSERT_EQ(gsec_aes_cbc_encrypt(key.data(), key.size(), iv.data(),
          pt.data(), pt.size(), got.data()), GSEC_OK);
      ASSERT_EQ(got, want) << blocks;
      Bytes back(pt.size());
      ASSERT_EQ(gsec_aes_cbc_decrypt(key.data(), key.size(), iv.data(),
          got.data(), got.size(), back.data()), GSEC_OK);
      ASSERT_EQ(back, pt) << blocks;
      ASSERT_EQ(gsec_aes_cbc_decrypt(key.data(), key.size(), iv.data(),
          got.data(), got.size(), got.data()), GSEC_OK);
      ASSERT_EQ(got, pt) << blocks;
    }
  }
}

TEST_P(AesReference, GcmOfEveryLengthAndNonceLength) {
  Random random;
  for (size_t key_len : kKeys) {
    Bytes key = random(key_len);
    GSEC_Aes_Gcm ctx;
    ASSERT_EQ(gsec_aes_gcm_init(&ctx, key.data(), key.size()), GSEC_OK);
    for (size_t n = 0; n <= 150; n++) {
      Bytes iv = random(n % 3 == 0 ? 12 : 1 + n % 40);
      Bytes aad = random(n * 7 % 53);
      Bytes pt = random(n);
      Bytes want;
      unsigned char want_tag[16];
      unsigned char tag[16];
      ref_gcm(key, iv, aad, pt, &want, want_tag);
      Bytes ct(n);
      ASSERT_EQ(gsec_aes_gcm_seal(&ctx, iv.data(), iv.size(), ptr(aad),
          aad.size(), ptr(pt), n, n == 0 ? nullptr : ct.data(), tag, 16),
          GSEC_OK);
      ASSERT_EQ(ct, want) << n;
      ASSERT_EQ(std::memcmp(tag, want_tag, 16), 0) << n;
      /* In place, and opened by the one-shot call. */
      ASSERT_EQ(gsec_aes_gcm_decrypt(key.data(), key.size(), iv.data(),
          iv.size(), ptr(aad), aad.size(), ptr(ct), n,
          n == 0 ? nullptr : ct.data(), tag, 16), GSEC_OK);
      ASSERT_EQ(ct, pt) << n;
      ASSERT_EQ(gsec_aes_gcm_encrypt(key.data(), key.size(), iv.data(),
          iv.size(), ptr(aad), aad.size(), ptr(ct), n,
          n == 0 ? nullptr : ct.data(), tag, 16), GSEC_OK);
      ASSERT_EQ(ct, want) << n;
      ASSERT_EQ(gsec_aes_gcm_open(&ctx, iv.data(), iv.size(), ptr(aad),
          aad.size(), ptr(ct), n, n == 0 ? nullptr : ct.data(), tag, 16),
          GSEC_OK);
      ASSERT_EQ(ct, pt) << n;
    }
    EXPECT_EQ(gsec_aes_gcm_wipe(&ctx), GSEC_OK);
  }
}

TEST(AesGcmContext, RefusesWhatIsNotAPreparedKey) {
  GSEC_Aes_Gcm ctx;
  unsigned char key[32] = {0};
  unsigned char iv[12] = {0};
  unsigned char tag[16];
  unsigned char zeros[sizeof ctx] = {0};

  EXPECT_EQ(gsec_aes_gcm_init(nullptr, key, 16), GSEC_ERR_INVALID);
  std::memset(static_cast<void *>(&ctx), 0xa5, sizeof ctx);
  EXPECT_EQ(gsec_aes_gcm_init(&ctx, key, 17), GSEC_ERR_INVALID);
  EXPECT_EQ(std::memcmp(&ctx, zeros, sizeof ctx), 0);
  EXPECT_EQ(gsec_aes_gcm_init(&ctx, nullptr, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_seal(&ctx, iv, 12, nullptr, 0, nullptr, 0, nullptr,
      tag, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_seal(nullptr, iv, 12, nullptr, 0, nullptr, 0,
      nullptr, tag, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_open(nullptr, iv, 12, nullptr, 0, nullptr, 0,
      nullptr, tag, 16), GSEC_ERR_INVALID);
  ASSERT_EQ(gsec_aes_gcm_init(&ctx, key, 32), GSEC_OK);
  ASSERT_EQ(gsec_aes_gcm_seal(&ctx, iv, 12, nullptr, 0, nullptr, 0, nullptr,
      tag, 16), GSEC_OK);
  tag[15] ^= 1u;
  EXPECT_EQ(gsec_aes_gcm_open(&ctx, iv, 12, nullptr, 0, nullptr, 0, nullptr,
      tag, 16), GSEC_ERR_MISMATCH);
  EXPECT_EQ(gsec_aes_gcm_wipe(&ctx), GSEC_OK);
  EXPECT_EQ(std::memcmp(&ctx, zeros, sizeof ctx), 0);
  EXPECT_EQ(gsec_aes_gcm_open(&ctx, iv, 12, nullptr, 0, nullptr, 0, nullptr,
      tag, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_wipe(nullptr), GSEC_ERR_INVALID);
}

TEST(Overlap, PartialIsRefusedAndExactAndAdjacentAreNot) {
  /* Every mode, from both sides, at the first and the last shared byte. */
  const unsigned char key[32] = {1};
  const unsigned char iv[16] = {2};
  unsigned char tag[16];
  unsigned char buf[96];
  const size_t n = 32;
  auto modes = [&](const unsigned char * in, unsigned char * out,
      GSEC_Result want) {
    EXPECT_EQ(gsec_aes_ctr(key, 16, iv, GSEC_AES_CTR_BE, in, out, n), want);
    EXPECT_EQ(gsec_aes_cbc_encrypt(key, 16, iv, in, n, out), want);
    EXPECT_EQ(gsec_aes_cbc_decrypt(key, 16, iv, in, n, out), want);
    EXPECT_EQ(gsec_aes_gcm_encrypt(key, 16, iv, 12, nullptr, 0, in, n, out,
        tag, 16), want);
    EXPECT_EQ(gsec_chacha20_poly1305_encrypt(key, iv, nullptr, 0, in, n, out,
        tag), want);
    EXPECT_EQ(gsec_des_cbc_encrypt(key, iv, in, n, out), want);
    EXPECT_EQ(gsec_rc2_cbc_encrypt(key, 8, 64, iv, in, n, out), want);
    EXPECT_EQ(gsec_rc4(key, 16, in, n, out), want);
  };
  std::memset(buf, 7, sizeof buf);
  modes(buf + 32, buf + 33, GSEC_ERR_INVALID);
  modes(buf + 33, buf + 32, GSEC_ERR_INVALID);
  modes(buf + 32, buf + 63, GSEC_ERR_INVALID);
  modes(buf + 63, buf + 32, GSEC_ERR_INVALID);
  modes(buf + 32, buf + 64, GSEC_OK);
  modes(buf + 64, buf + 32, GSEC_OK);
  modes(buf + 32, buf + 32, GSEC_OK);
  /* A tag inside either buffer, or touching its edge. */
  EXPECT_EQ(gsec_aes_gcm_encrypt(key, 16, iv, 12, nullptr, 0, buf, n, buf + 48,
      buf + 31, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_encrypt(key, 16, iv, 12, nullptr, 0, buf, n, buf + 48,
      buf + 79, 16), GSEC_ERR_INVALID);
  EXPECT_EQ(gsec_aes_gcm_encrypt(key, 16, iv, 12, nullptr, 0, buf, n, buf + 48,
      buf + 32, 16), GSEC_OK);
  EXPECT_EQ(gsec_aes_gcm_encrypt(key, 16, iv, 12, nullptr, 0, buf, n, buf + 48,
      buf + 80, 16), GSEC_OK);
}

TEST(ChaCha20Poly1305, AnOutputOverTheKeyDoesNotChangeIt) {
  /* The key and the nonce are read for every block of keystream. */
  unsigned char buf[200];
  unsigned char key[32];
  unsigned char nonce[12];
  unsigned char want[200];
  unsigned char want_tag[16];
  unsigned char tag[16];
  std::memset(key, 3, sizeof key);
  std::memset(nonce, 4, sizeof nonce);
  std::memset(buf, 3, sizeof buf);
  std::memset(buf + 64, 4, 12);
  std::memset(want, 0, sizeof want);
  Bytes pt(buf, buf + sizeof buf);
  ASSERT_EQ(gsec_chacha20_poly1305_encrypt(key, nonce, nullptr, 0, pt.data(),
      pt.size(), want, want_tag), GSEC_OK);
  ASSERT_EQ(gsec_chacha20_poly1305_encrypt(buf, buf + 64, nullptr, 0, buf,
      sizeof buf, buf, tag), GSEC_OK);
  EXPECT_EQ(std::memcmp(buf, want, sizeof buf), 0);
  EXPECT_EQ(std::memcmp(tag, want_tag, sizeof tag), 0);
}

GSEC_EVERY_AES_IMPL(AesReference);

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
