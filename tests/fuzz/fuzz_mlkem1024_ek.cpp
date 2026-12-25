/**
 * @file
 *
 * libFuzzer harness for ML-KEM-1024 encapsulation and its key check. What it
 * checks is in mlkem_ek_harness.h.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "mlkem_ek_harness.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  return mlkem_ek_one(&mlkem1024_params, gsec_mlkem1024_encaps, data, size);
}
