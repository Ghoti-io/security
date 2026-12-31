/**
 * @file
 *
 * libFuzzer harness for the ANSI X9.63 KDF.
 *
 * A shorter output is a prefix of a longer one, and the first block is the
 * hash of Z, a counter of one and the shared information.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/x963kdf.h>

#define CHECK(x) \
  do { \
    if (!(x)) { \
      __builtin_trap(); \
    } \
  } while (0)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  static const uint32_t ids[] = {GSEC_X963KDF_SHA1, GSEC_X963KDF_SHA224,
      GSEC_X963KDF_SHA256, GSEC_X963KDF_SHA384, GSEC_X963KDF_SHA512};
  if (size < 4) {
    return 0;
  }
  const uint32_t id = ids[data[0] % 5];
  const size_t n = ((size_t)data[1] << 2) + (data[2] & 3) + 1;
  const size_t rest = size - 4;
  const size_t z_len = rest == 0 ? 0 : 1 + data[3] % rest;
  std::vector<uint8_t> z(data + 4, data + 4 + z_len);
  std::vector<uint8_t> info(data + 4 + z_len, data + size);
  std::vector<uint8_t> a(n), b(n + 70);
  GSEC_Result r = gsec_x963kdf(
      id, z.data(), z.size(), info.data(), info.size(), a.data(), n);
  if (z_len == 0) {
    CHECK(r == GSEC_ERR_INVALID);
    return 0;
  }
  CHECK(r == GSEC_OK);
  CHECK(gsec_x963kdf(id, z.data(), z.size(), info.data(), info.size(),
      b.data(), b.size()) == GSEC_OK);
  CHECK(std::memcmp(a.data(), b.data(), n) == 0);
  if (id == GSEC_X963KDF_SHA256) {
    std::vector<uint8_t> m(z);
    const uint8_t one[4] = {0, 0, 0, 1};
    m.insert(m.end(), one, one + 4);
    m.insert(m.end(), info.begin(), info.end());
    uint8_t d[32];
    CHECK(gsec_sha256(m.data(), m.size(), d) == GSEC_OK);
    CHECK(std::memcmp(d, b.data(), n + 70 < 32 ? n + 70 : 32) == 0);
  }
  return 0;
}
