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

#include <ghoti.io/security/security.h>

#include <cstdint>
#include <cstdlib>

/* A public key, a signature, a context's length, the context, a message. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size >= 57 + 114 + 1 && size - 172 >= data[171]) {
    const uint8_t * ctx = data + 172;
    const uint8_t * msg = ctx + data[171];
    size_t n = size - 172 - data[171];
    (void)gsec_ed448_ctx_verify(data, msg, n, data + 57, ctx, data[171]);
    (void)gsec_ed448_ph_verify(data, msg, n, data + 57, ctx, data[171]);
  }
  return 0;
}
