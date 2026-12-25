/**
 * @file
 *
 * libFuzzer harness for ML-KEM-1024 decapsulation. What it checks is in
 * mlkem_decaps_harness.h.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "mlkem_decaps_harness.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  return mlkem_decaps_one(&mlkem1024_params, gsec_mlkem1024_decaps, data, size);
}
