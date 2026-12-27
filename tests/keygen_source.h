/**
 * @file
 *
 * A random source for rsa_keygen_internal that offers chosen candidates, so a
 * test knows what the generator has to keep. The Miller-Rabin bases are the
 * ones a test offers, and after those from a seeded generator, always inside
 * the range a base must be in.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GSEC_TEST_KEYGEN_SOURCE_H
#define GHOTI_IO_GSEC_TEST_KEYGEN_SOURCE_H

extern "C" {
#include "../src/rsa/rsa_key.h"
}

#include <cstddef>
#include <cstring>
#include <random>
#include <vector>

namespace gsectest {

struct KeygenSource {
  /* The candidates, in the order they are asked for. */
  std::vector<std::vector<unsigned char>> offers;
  size_t next = 0;
  /* The bases to give first, each of the length of a prime. */
  std::vector<std::vector<unsigned char>> base_offers;
  size_t next_base = 0;
  /* The bases drawn after each offer. */
  std::vector<size_t> bases;
  std::mt19937 gen{186};

  static GSEC_Result draw(void * ctx, rsa_draw_kind kind, void * out,
      size_t n) {
    KeygenSource * s = static_cast<KeygenSource *>(ctx);
    unsigned char * to = static_cast<unsigned char *>(out);
    if (kind == RSA_DRAW_PRIME) {
      if (s->next == s->offers.size() || s->offers[s->next].size() > n) {
        return GSEC_ERR_IO;
      }
      const std::vector<unsigned char> & offer = s->offers[s->next++];
      std::memset(to, 0, n - offer.size());
      std::memcpy(to + n - offer.size(), offer.data(), offer.size());
      s->bases.push_back(0);
      return GSEC_OK;
    }
    if (s->next_base < s->base_offers.size()) {
      if (s->base_offers[s->next_base].size() != n) {
        return GSEC_ERR_IO;
      }
      std::memcpy(to, s->base_offers[s->next_base++].data(), n);
    }
    else {
      for (size_t i = 0; i < n; i++) {
        to[i] = static_cast<unsigned char>(s->gen());
      }
      to[0] = 0;
      to[n - 1] |= 2;
    }
    if (!s->bases.empty()) {
      s->bases.back()++;
    }
    return GSEC_OK;
  }
};

}  // namespace gsectest

#endif /* GHOTI_IO_GSEC_TEST_KEYGEN_SOURCE_H */
