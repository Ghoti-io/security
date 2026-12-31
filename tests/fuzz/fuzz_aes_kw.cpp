/**
 * @file
 *
 * libFuzzer harness for AES-KW and AES-KWP.
 *
 * The input is unwrapped as it stands, wrapped and unwrapped again, and
 * damaged by one bit and refused. For KWP's single-block form a chosen block
 * is encrypted, so the check of the length and the padding sees every value
 * and is held to a second statement of it. Buffers are exactly sized, so a
 * write past one is a report.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <ghoti.io/security/aes.h>
#include <ghoti.io/security/aes_kw.h>

#define CHECK(x) \
  do { \
    if (!(x)) { \
      __builtin_trap(); \
    } \
  } while (0)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  static const size_t key_lens[] = {16, 24, 32};
  uint8_t kek[32] = {0};
  if (size < 1) {
    return 0;
  }
  const size_t kek_len = key_lens[data[0] % 3];
  data++;
  size--;
  const size_t take = size < kek_len ? size : kek_len;
  std::memcpy(kek, data, take);
  data += take;
  size -= take;
  if (size > 4096) {
    size = 4096;
  }
  std::vector<uint8_t> in(data, data + size);

  /* Hostile input. */
  std::vector<uint8_t> out(size >= 8 ? size - 8 : 0);
  size_t n = SIZE_MAX;
  GSEC_Result r = gsec_aes_kw_unwrap(
      kek, kek_len, in.data(), in.size(), out.data(), out.size());
  CHECK(r == GSEC_OK || r == GSEC_ERR_MISMATCH || r == GSEC_ERR_INVALID);
  r = gsec_aes_kwp_unwrap(
      kek, kek_len, in.data(), in.size(), out.data(), out.size(), &n);
  CHECK(r == GSEC_OK || r == GSEC_ERR_MISMATCH || r == GSEC_ERR_INVALID);
  CHECK(r == GSEC_OK || n == SIZE_MAX);

  /* Round trips, and one flipped bit. */
  if (size >= 16 && size % 8 == 0) {
    std::vector<uint8_t> wrapped(size + 8), back(size);
    CHECK(gsec_aes_kw_wrap(kek, kek_len, in.data(), size, wrapped.data(),
        wrapped.size()) == GSEC_OK);
    CHECK(gsec_aes_kw_unwrap(kek, kek_len, wrapped.data(), wrapped.size(),
        back.data(), back.size()) == GSEC_OK);
    CHECK(back == in);
    wrapped[kek[0] % wrapped.size()] ^= (uint8_t)(1u << (kek[1] & 7));
    CHECK(gsec_aes_kw_unwrap(kek, kek_len, wrapped.data(), wrapped.size(),
        back.data(), back.size()) == GSEC_ERR_MISMATCH);
  }
  if (size >= 1) {
    std::vector<uint8_t> wrapped(GSEC_AES_KWP_WRAPPED_LEN(size));
    std::vector<uint8_t> back(wrapped.size() - 8);
    CHECK(gsec_aes_kwp_wrap(kek, kek_len, in.data(), size, wrapped.data(),
        wrapped.size()) == GSEC_OK);
    CHECK(gsec_aes_kwp_unwrap(kek, kek_len, wrapped.data(), wrapped.size(),
        back.data(), back.size(), &n) == GSEC_OK);
    CHECK(n == size && std::memcmp(back.data(), in.data(), n) == 0);
    wrapped[kek[0] % wrapped.size()] ^= (uint8_t)(1u << (kek[1] & 7));
    CHECK(gsec_aes_kwp_unwrap(kek, kek_len, wrapped.data(), wrapped.size(),
        back.data(), back.size(), &n) == GSEC_ERR_MISMATCH);
  }

  /* A chosen integrity block, so that lengths and padding are reachable. */
  if (size >= 9) {
    uint8_t plain[16] = {0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, 0};
    uint8_t wrapped[16], got[8];
    plain[7] = in[0] & 15;
    std::memcpy(plain + 8, in.data() + 1, 8);
    CHECK(gsec_aes_encrypt(kek, kek_len, plain, wrapped) == GSEC_OK);
    bool good = plain[7] >= 1 && plain[7] <= 8;
    for (size_t i = plain[7]; good && i < 8; i++) {
      good = plain[8 + i] == 0;
    }
    r = gsec_aes_kwp_unwrap(kek, kek_len, wrapped, 16, got, 8, &n);
    CHECK(r == (good ? GSEC_OK : GSEC_ERR_MISMATCH));
    CHECK(!good || (n == plain[7] && std::memcmp(got, plain + 8, 8) == 0));
  }
  return 0;
}
