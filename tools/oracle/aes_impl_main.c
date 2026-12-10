/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * An AES example program, run on one AES implementation.
 *
 * `make check-oracle-aes` compiles each AES example with its main renamed to
 * example_main and links it with this file, so the oracle can hold every
 * implementation the host can run to OpenSSL and to Wycheproof, not only the
 * one init would choose. GSEC_ORACLE_AES_IMPL is the implementation's number.
 * Run with the single argument --aes-impl-probe, the program prints that
 * implementation's name and exits 0 when it runs here, 77 when it does not,
 * and 3 when the number is past the last implementation, which is how the
 * target's sweep ends without naming them.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../src/aes/aes_impl.h"

int example_main(int argc, char ** argv);

int main(int argc, char ** argv) {
  const char * text = getenv("GSEC_ORACLE_AES_IMPL");
  const char * why = NULL;
  char * end = NULL;
  unsigned long impl;
  int probe = argc == 2 && strcmp(argv[1], "--aes-impl-probe") == 0;

  if (text == NULL || *text < '0' || *text > '9') {
    fprintf(stderr, "GSEC_ORACLE_AES_IMPL is not a number\n");
    return 2;
  }
  impl = strtoul(text, &end, 10);
  if (*end != '\0') {
    fprintf(stderr, "GSEC_ORACLE_AES_IMPL is not a number\n");
    return 2;
  }
  if (impl >= AES_IMPL_COUNT) {
    if (probe) {
      return 3;
    }
    fprintf(stderr, "GSEC_ORACLE_AES_IMPL is past the last implementation\n");
    return 2;
  }
  if (!aes_impl_usable((unsigned)impl, &why) ||
      !aes_impl_force((unsigned)impl)) {
    if (probe) {
      printf("%s\n", aes_impl_name((unsigned)impl));
      return 77;
    }
    fprintf(stderr, "%s: %s\n", aes_impl_name((unsigned)impl),
        why != NULL ? why : "not usable");
    return 2;
  }
  if (probe) {
    printf("%s\n", aes_impl_name((unsigned)impl));
    return 0;
  }
  return example_main(argc, argv);
}
