/**
 * @file
 *
 * Lets an AES fuzzer run on one AES implementation.
 *
 * Init picks the implementation the processor offers, so a fuzzer that only
 * calls the public functions exercises that one and no other. Given
 * `-ignore_remaining_args=1 aes_impl=<name>` after its libFuzzer flags, a
 * harness that includes this header forces the implementation called <name>
 * (portable, x86-aesni or arm64-ce), or numbered <name> from 0, for every
 * context it initializes. An implementation this build or this host cannot
 * run is reported and the run exits 77, which `make fuzz-replay-aes` reports
 * as skipped; a number past the last implementation exits 3, which is how
 * that target's sweep knows it has seen them all without naming them. An
 * argument rather than an input byte, so the committed corpora mean what they
 * meant.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GSEC_FUZZ_AES_IMPL_ARG_H
#define GHOTI_IO_GSEC_FUZZ_AES_IMPL_ARG_H

#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "../../src/aes/aes_impl.h"
}

extern "C" int LLVMFuzzerInitialize(int * argc, char *** argv) {
  static const char prefix[] = "aes_impl=";
  for (int i = 1; i < *argc; i++) {
    const char * arg = (*argv)[i];
    if (std::strncmp(arg, prefix, sizeof prefix - 1) != 0) {
      continue;
    }
    const char * name = arg + sizeof prefix - 1;
    char * end = nullptr;
    unsigned long number = std::strtoul(name, &end, 10);
    bool numbered = *name >= '0' && *name <= '9' && *end == '\0';
    if (numbered && number >= AES_IMPL_COUNT) {
      std::fprintf(stderr, "aes_impl: %s is past the last implementation\n",
          name);
      std::exit(3);
    }
    for (unsigned impl = 0; impl < AES_IMPL_COUNT; impl++) {
      if (numbered ? number != impl :
          std::strcmp(name, aes_impl_name(impl)) != 0) {
        continue;
      }
      name = aes_impl_name(impl);
      const char * why = nullptr;
      if (!aes_impl_usable(impl, &why) || !aes_impl_force(impl)) {
        std::fprintf(stderr, "aes_impl: %s skipped, %s\n", name,
            why != nullptr ? why : "not usable");
        std::exit(77);
      }
      std::fprintf(stderr, "aes_impl: %s\n", name);
      return 0;
    }
    std::fprintf(stderr, "aes_impl: %s is not an implementation\n", name);
    std::exit(2);
  }
  return 0;
}

#endif
