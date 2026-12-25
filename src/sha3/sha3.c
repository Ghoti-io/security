/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Security.
 *
 * Ghoti.io Security is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Security is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * Keccak-f[1600] as FIPS 202 section 3 defines its five steps, and the sponge
 * of section 4 with the padding of section 5.1 and the suffixes of section 6.
 * Lane (x, y) is a[x + 5y], and bit z of a lane is bit z of the 64-bit word,
 * which is the byte order section B.1 gives for the state.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>

#include "sha3.h"

#include <string.h>

/* Algorithm 5, rc(t), gathered into the 64-bit constant of algorithm 6 for
 * each of the 24 rounds. tests/unit/test_sha3.cpp derives them again from
 * the linear-feedback register. */
const uint64_t keccak_round_constants[24] = {
  UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
  UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
  UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
  UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
  UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
  UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
  UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
  UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
  UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
  UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
  UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
  UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008),
};

/* Algorithm 2's offsets, (t + 1)(t + 2)/2 mod 64, at lane x + 5y. */
const unsigned keccak_rho_offsets[25] = {
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
};

/* The steps below are loops over the lanes, as the standard writes them. Each
 * has a fixed count, and unrolling them lets the compiler fold the offsets and
 * the reductions modulo 5 into the code. */
#if defined(__GNUC__) || defined(__clang__)
#define UNROLL _Pragma("GCC unroll 25")
#else
#define UNROLL
#endif

static uint64_t rotl(uint64_t v, unsigned n) {
  /* n is a constant from the table, and 0 must not shift by 64. */
  return (v << n) | (v >> ((64u - n) & 63u));
}

void keccak_f1600(uint64_t a[25]) {
  uint64_t b[25];
  uint64_t c[5];
  uint64_t d[5];
  unsigned round;
  unsigned x;
  unsigned y;

  for (round = 0; round < 24; round++) {
    /* theta */
    UNROLL
    for (x = 0; x < 5; x++) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    UNROLL
    for (x = 0; x < 5; x++) {
      d[x] = c[(x + 4u) % 5u] ^ rotl(c[(x + 1u) % 5u], 1);
    }
    UNROLL
    for (y = 0; y < 25; y += 5) {
      UNROLL
      for (x = 0; x < 5; x++) {
        a[y + x] ^= d[x];
      }
    }
    /* rho, then pi: A'[x, y] = A[(x + 3y) mod 5, x]. */
    UNROLL
    for (y = 0; y < 5; y++) {
      UNROLL
      for (x = 0; x < 5; x++) {
        unsigned from = (x + 3u * y) % 5u + 5u * x;

        b[x + 5u * y] = rotl(a[from], keccak_rho_offsets[from]);
      }
    }
    /* chi */
    UNROLL
    for (y = 0; y < 25; y += 5) {
      UNROLL
      for (x = 0; x < 5; x++) {
        a[y + x] = b[y + x] ^ (~b[y + (x + 1u) % 5u] & b[y + (x + 2u) % 5u]);
      }
    }
    /* iota */
    a[0] ^= keccak_round_constants[round];
  }
  gsec_wipe(b, sizeof b);
  gsec_wipe(c, sizeof c);
  gsec_wipe(d, sizeof d);
}

static void xor_byte(uint64_t a[25], size_t i, unsigned char v) {
  a[i >> 3] ^= (uint64_t)v << (8u * (unsigned)(i & 7u));
}

static uint64_t load_le64(const unsigned char * p) {
  uint64_t v = 0;
  unsigned i;

  for (i = 0; i < 8; i++) {
    v |= (uint64_t)p[i] << (8u * i);
  }
  return v;
}

void sha3_init(Sha3 * s, size_t rate, unsigned char domain) {
  memset(s->a, 0, sizeof s->a);
  s->rate = rate;
  s->pos = 0;
  s->domain = domain;
}

void sha3_absorb(Sha3 * s, const unsigned char * in, size_t n) {
  while (n > 0) {
    if (s->pos == 0 && n >= s->rate) {
      size_t i;

      for (i = 0; i < s->rate / 8u; i++) {
        s->a[i] ^= load_le64(in + 8u * i);
      }
      keccak_f1600(s->a);
      in += s->rate;
      n -= s->rate;
      continue;
    }
    xor_byte(s->a, s->pos, *in);
    s->pos++;
    in++;
    n--;
    if (s->pos == s->rate) {
      keccak_f1600(s->a);
      s->pos = 0;
    }
  }
}

void sha3_finish(Sha3 * s) {
  /* The suffix and the first 1 of pad10*1 share the byte after the message;
   * the last 1 is the top bit of the block. When they are the same byte,
   * both land in it. */
  xor_byte(s->a, s->pos, s->domain);
  xor_byte(s->a, s->rate - 1u, 0x80u);
  keccak_f1600(s->a);
  s->pos = 0;
}

void sha3_squeeze(Sha3 * s, unsigned char * out, size_t n) {
  while (n > 0) {
    if (s->pos == s->rate) {
      keccak_f1600(s->a);
      s->pos = 0;
    }
    *out = (unsigned char)(s->a[s->pos >> 3] >> (8u * (unsigned)(s->pos & 7u)));
    s->pos++;
    out++;
    n--;
  }
}

void sha3_wipe(Sha3 * s) {
  gsec_wipe(s, sizeof *s);
}

static void one_shot(size_t rate, unsigned char domain,
    const unsigned char * in, size_t n, unsigned char * out, size_t out_len) {
  Sha3 s;

  sha3_init(&s, rate, domain);
  sha3_absorb(&s, in, n);
  sha3_finish(&s);
  sha3_squeeze(&s, out, out_len);
  sha3_wipe(&s);
}

void sha3_256(const unsigned char * in, size_t n, unsigned char out[32]) {
  one_shot(SHA3_256_RATE, SHA3_DOMAIN, in, n, out, 32);
}

void sha3_512(const unsigned char * in, size_t n, unsigned char out[64]) {
  one_shot(SHA3_512_RATE, SHA3_DOMAIN, in, n, out, 64);
}

void shake128(const unsigned char * in, size_t n, unsigned char * out,
    size_t out_len) {
  one_shot(SHAKE128_RATE, SHAKE_DOMAIN, in, n, out, out_len);
}

void shake256(const unsigned char * in, size_t n, unsigned char * out,
    size_t out_len) {
  one_shot(SHAKE256_RATE, SHAKE_DOMAIN, in, n, out, out_len);
}
