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
 * ML-KEM, FIPS 203. Each function is the algorithm of the same name in the
 * standard, written from its pseudocode, with the parameters of table 2 taken
 * from a MlkemParams. The parameters are public, so a loop they bound and an
 * array index they give depend on no secret. Arrays are sized for the largest
 * set here. eta1 is 3 in ML-KEM-512 and 2 in the others; eta2 is 2 in all.
 *
 * Every coefficient is held in [0, q) between operations, as a uint16_t.
 * Products are reduced by one multiplication by floor(2^32 / q) and one
 * masked subtraction, and the rounding divisions of Compress the same way, so
 * no value selects a branch, a table entry or a division's running time.
 * SampleNTT is the exception, and the only one: its rejection loop runs as
 * many times as the bytes of the public seed rho decide, and the matrix A it
 * makes is public (section 3.3, exception 2).
 *
 * The matrix is not stored. Each entry is sampled where it is used, once per
 * operation, which is the same number of samplings as storing it and leaves
 * k^2 polynomials of 512 bytes off the stack.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/mlkem1024.h>
#include <ghoti.io/security/mlkem512.h>
#include <ghoti.io/security/mlkem768.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>

#include "../core/burn_probe.h"
#include "../core/mask.h"
#include "../core/overlap.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../sha3/sha3.h"
#include "mlkem.h"

#include <string.h>

#define Q MLKEM_Q
/* eta2, and the largest eta1, which sizes the buffer PRF fills. */
#define ETA2 2u
#define MAX_ETA 3u
#define POLY_BYTES 384u
/* The length of dk_PKE, and of ek before rho. */
#define PKE_BYTES(p) ((p)->k * POLY_BYTES)
/* The length of c1, the compressed u. */
#define C1_BYTES(p) (32u * (p)->du * (p)->k)

/* floor(2^32 / q). */
#define BARRETT 1290167u

/* Bytes a call clears below the frame it clears from: the frames of what it
 * called, which hold what no local name reaches (spilled temporaries, and at
 * -O0 every scalar a loop kept, products of secret coefficients among them).
 * Locals are wiped by name. A public call clears once, after everything it did
 * has returned, so the size has to reach past all of it by itself;
 * check-burn-depth fails when it does not. The deepest a call has been seen to
 * reach is about 9 KB on x86-64 and arm64 Linux and 10 KB elsewhere;
 * check-burn-depth-cross measures it on the other targets. */
#if defined(__arm__) || defined(_WIN32) || defined(__i386__) ||                \
    (defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define MLKEM_SCRUB_BYTES 11264u
#elif defined(__powerpc64__) || (defined(__sparc__) && defined(__arch64__))
#define MLKEM_SCRUB_BYTES 10752u
#elif defined(__s390x__)
#define MLKEM_SCRUB_BYTES 10496u
#else
#define MLKEM_SCRUB_BYTES 10240u
#endif

typedef struct {
  uint16_t c[256];
} Poly;

const MlkemParams mlkem512_params = {
  2, 3, 10, 4,
  GSEC_MLKEM512_EK_LEN, GSEC_MLKEM512_DK_LEN, GSEC_MLKEM512_CT_LEN,
};

const MlkemParams mlkem768_params = {
  3, 2, 10, 4,
  GSEC_MLKEM768_EK_LEN, GSEC_MLKEM768_DK_LEN, GSEC_MLKEM768_CT_LEN,
};

const MlkemParams mlkem1024_params = {
  4, 2, 11, 5,
  GSEC_MLKEM1024_EK_LEN, GSEC_MLKEM1024_DK_LEN, GSEC_MLKEM1024_CT_LEN,
};

const uint16_t mlkem_zetas[128] = {
  1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919,
  193, 797, 2786, 3260, 569, 1746, 296, 2447, 1339, 1476,
  3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879,
  1974, 821, 289, 331, 3253, 1756, 1197, 2304, 2277, 2055,
  650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
  807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648,
  2474, 3110, 1227, 910, 17, 2761, 583, 2649, 1637, 723,
  2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
  1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308,
  2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037, 3220,
  375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561,
  2466, 2594, 2804, 1092, 403, 1026, 1143, 2150, 2775, 886,
  1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
};

const uint16_t mlkem_gammas[128] = {
  17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692,
  723, 2606, 2288, 1041, 1100, 2229, 1409, 1920, 2662, 667,
  3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314,
  3050, 279, 1703, 1626, 1651, 1678, 2789, 540, 1789, 1540,
  1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
  2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992,
  268, 3061, 641, 2688, 1584, 1745, 2298, 1031, 2037, 1292,
  3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
  1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230,
  561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
  403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554,
  886, 2443, 1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
  2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
};

/* Not inlined, so the array is below the caller's frame and not in it. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void scrub_stack(void) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_MLKEM, MLKEM_SCRUB_BYTES));
}

/* r - q when r >= q, for r < 2q. */
static uint32_t csubq(uint32_t r) {
  r -= Q;
  return r + (Q & gsec_mask32(r >> 31));
}

uint32_t mlkem_reduce(uint32_t x) {
  /* t is floor(x / q) or one less, so x - tq is below 2q. */
  uint32_t t = (uint32_t)(((uint64_t)x * BARRETT) >> 32);

  return csubq(x - t * Q);
}

/* floor(y / q). */
static uint32_t divq(uint32_t y) {
  uint32_t t = (uint32_t)(((uint64_t)y * BARRETT) >> 32);
  uint32_t r = y - t * Q;

  return t + (1u ^ ((r - Q) >> 31));
}

uint32_t mlkem_compress(uint32_t x, unsigned d) {
  /* round(2^d x / q) is floor((2^d x + (q - 1) / 2) / q): q is odd, so no
   * value of 2^d x / q lies halfway between two integers. */
  return divq((x << d) + (Q - 1u) / 2u) & ((1u << d) - 1u);
}

uint32_t mlkem_decompress(uint32_t y, unsigned d) {
  /* round(q y / 2^d), a half rounded up as section 2.3 defines it. */
  return (Q * y + (1u << (d - 1u))) >> d;
}

void mlkem_ntt(uint16_t f[256]) {
  unsigned i = 1;
  unsigned len;
  unsigned start;
  unsigned j;

  for (len = 128; len >= 2; len >>= 1) {
    for (start = 0; start < 256; start += 2u * len) {
      uint32_t zeta = mlkem_zetas[i++];

      for (j = start; j < start + len; j++) {
        uint32_t t = mlkem_reduce(zeta * f[j + len]);

        f[j + len] = (uint16_t)csubq(f[j] + Q - t);
        f[j] = (uint16_t)csubq(f[j] + t);
      }
    }
  }
}

void mlkem_invntt(uint16_t f[256]) {
  unsigned i = 127;
  unsigned len;
  unsigned start;
  unsigned j;

  for (len = 2; len <= 128; len <<= 1) {
    for (start = 0; start < 256; start += 2u * len) {
      uint32_t zeta = mlkem_zetas[i--];

      for (j = start; j < start + len; j++) {
        uint32_t t = f[j];

        f[j] = (uint16_t)csubq(t + f[j + len]);
        f[j + len] = (uint16_t)mlkem_reduce(zeta * (f[j + len] + Q - t));
      }
    }
  }
  for (j = 0; j < 256; j++) {
    f[j] = (uint16_t)mlkem_reduce(f[j] * 3303u);
  }
}

/* r += a * b in T_q: algorithms 11 and 12. */
static void basemul_acc(Poly * r, const Poly * a, const Poly * b) {
  unsigned i;

  for (i = 0; i < 128; i++) {
    uint32_t a0 = a->c[2 * i];
    uint32_t a1 = a->c[2 * i + 1];
    uint32_t b0 = b->c[2 * i];
    uint32_t b1 = b->c[2 * i + 1];
    uint32_t c0 = mlkem_reduce(a0 * b0 + mlkem_reduce(a1 * b1) *
        mlkem_gammas[i]);
    uint32_t c1 = mlkem_reduce(a0 * b1 + a1 * b0);

    r->c[2 * i] = (uint16_t)csubq(r->c[2 * i] + c0);
    r->c[2 * i + 1] = (uint16_t)csubq(r->c[2 * i + 1] + c1);
  }
}

static void poly_add(Poly * r, const Poly * a) {
  unsigned i;

  for (i = 0; i < 256; i++) {
    r->c[i] = (uint16_t)csubq((uint32_t)r->c[i] + a->c[i]);
  }
}

/* Algorithm 5, for d < 12 after Compress or for d = 12 on [0, q). */
static void byte_encode(unsigned char * out, const Poly * f, unsigned d) {
  uint32_t acc = 0;
  unsigned bits = 0;
  unsigned i;

  for (i = 0; i < 256; i++) {
    acc |= (uint32_t)f->c[i] << bits;
    bits += d;
    while (bits >= 8) {
      *out++ = (unsigned char)acc;
      acc >>= 8;
      bits -= 8;
    }
  }
}

/* Algorithm 6. For d = 12 each value is reduced modulo q. */
static void byte_decode(Poly * f, const unsigned char * in, unsigned d) {
  uint32_t acc = 0;
  unsigned bits = 0;
  unsigned i;

  for (i = 0; i < 256; i++) {
    uint32_t v;

    while (bits < d) {
      acc |= (uint32_t)*in++ << bits;
      bits += 8;
    }
    v = acc & ((1u << d) - 1u);
    acc >>= d;
    bits -= d;
    f->c[i] = (uint16_t)(d == 12 ? csubq(v) : v);
  }
}

static void compress_encode(unsigned char * out, Poly * f, unsigned d) {
  unsigned i;

  for (i = 0; i < 256; i++) {
    f->c[i] = (uint16_t)mlkem_compress(f->c[i], d);
  }
  byte_encode(out, f, d);
}

static void decode_decompress(Poly * f, const unsigned char * in, unsigned d) {
  unsigned i;

  byte_decode(f, in, d);
  for (i = 0; i < 256; i++) {
    f->c[i] = (uint16_t)mlkem_decompress(f->c[i], d);
  }
}

/* Algorithm 7. rho is public: the loop count and the branches depend on it
 * and on nothing else. */
static void sample_ntt(Poly * a, const unsigned char rho[32], unsigned char x,
    unsigned char y) {
  Sha3 xof;
  unsigned char block[SHAKE128_RATE];
  unsigned char index[2];
  unsigned pos = SHAKE128_RATE;
  unsigned j = 0;

  index[0] = x;
  index[1] = y;
  sha3_init(&xof, SHAKE128_RATE, SHAKE_DOMAIN);
  sha3_absorb(&xof, rho, 32);
  sha3_absorb(&xof, index, 2);
  sha3_finish(&xof);
  while (j < 256) {
    uint32_t d1;
    uint32_t d2;

    /* 168 is a multiple of 3, so three bytes never straddle two blocks. */
    if (pos == SHAKE128_RATE) {
      sha3_squeeze(&xof, block, sizeof block);
      pos = 0;
    }
    d1 = block[pos] + 256u * (block[pos + 1] & 15u);
    d2 = (block[pos + 1] >> 4) + 16u * block[pos + 2];
    pos += 3;
    if (d1 < Q) {
      a->c[j++] = (uint16_t)d1;
    }
    if (d2 < Q && j < 256) {
      a->c[j++] = (uint16_t)d2;
    }
  }
}

/* Algorithm 8, after PRF (equation 4.3): 64 eta bytes of SHAKE256(s || b),
 * for eta 2 or 3. Each coefficient takes the next 2 eta bits and is the number
 * of ones in the first eta of them less the number in the rest. eta is public,
 * so the loops it bounds depend on no secret. */
static void sample_cbd(Poly * f, const unsigned char s[32], unsigned char b,
    unsigned eta) {
  Sha3 prf;
  unsigned char buf[64u * MAX_ETA];
  uint32_t acc = 0;
  unsigned bits = 0;
  unsigned next = 0;
  unsigned i;
  unsigned t;

  sha3_init(&prf, SHAKE256_RATE, SHAKE_DOMAIN);
  sha3_absorb(&prf, s, 32);
  sha3_absorb(&prf, &b, 1);
  sha3_finish(&prf);
  sha3_squeeze(&prf, buf, 64u * eta);
  for (i = 0; i < 256; i++) {
    uint32_t x = 0;
    uint32_t y = 0;

    while (bits < 2u * eta) {
      acc |= (uint32_t)buf[next++] << bits;
      bits += 8;
    }
    for (t = 0; t < eta; t++) {
      x += (acc >> t) & 1u;
      y += (acc >> (eta + t)) & 1u;
    }
    acc >>= 2u * eta;
    bits -= 2u * eta;
    f->c[i] = (uint16_t)csubq(x + Q - y);
  }
  gsec_wipe(buf, sizeof buf);
  gsec_wipe(&acc, sizeof acc);
  sha3_wipe(&prf);
}

/* Algorithm 14. ek's first 384k bytes are decoded modulo q, as ByteDecode12
 * does, so a key that skipped the modulus check (the copy inside a
 * decapsulation key) is read the way the standard reads it. */
static void kpke_encrypt(const MlkemParams * p, unsigned char * c,
    const unsigned char * ek, const unsigned char m[32],
    const unsigned char r[32]) {
  const unsigned char * rho = ek + PKE_BYTES(p);
  Poly y[MLKEM_MAX_K];
  Poly u;
  Poly e;
  Poly a;
  unsigned i;
  unsigned j;

  for (i = 0; i < p->k; i++) {
    sample_cbd(&y[i], r, (unsigned char)i, p->eta1);
    mlkem_ntt(y[i].c);
  }
  for (i = 0; i < p->k; i++) {
    memset(&u, 0, sizeof u);
    for (j = 0; j < p->k; j++) {
      /* The transpose: A[j, i] is SampleNTT(rho || i || j). */
      sample_ntt(&a, rho, (unsigned char)i, (unsigned char)j);
      basemul_acc(&u, &a, &y[j]);
    }
    mlkem_invntt(u.c);
    sample_cbd(&e, r, (unsigned char)(p->k + i), ETA2);
    poly_add(&u, &e);
    compress_encode(c + i * 32u * p->du, &u, p->du);
  }
  /* v = NTT^-1(t^T o y) + e2 + mu, with u's storage reused for v. */
  memset(&u, 0, sizeof u);
  for (j = 0; j < p->k; j++) {
    byte_decode(&a, ek + j * POLY_BYTES, 12);
    basemul_acc(&u, &a, &y[j]);
  }
  mlkem_invntt(u.c);
  sample_cbd(&e, r, (unsigned char)(2u * p->k), ETA2);
  poly_add(&u, &e);
  byte_decode(&a, m, 1);
  for (i = 0; i < 256; i++) {
    a.c[i] = (uint16_t)mlkem_decompress(a.c[i], 1);
  }
  poly_add(&u, &a);
  compress_encode(c + C1_BYTES(p), &u, p->dv);
  gsec_wipe(y, sizeof y);
  gsec_wipe(&u, sizeof u);
  gsec_wipe(&e, sizeof e);
  gsec_wipe(&a, sizeof a);
}

/* Algorithm 15. */
static void kpke_decrypt(const MlkemParams * p, unsigned char m[32],
    const unsigned char * dk_pke, const unsigned char * c) {
  Poly u;
  Poly s;
  Poly w;
  unsigned i;

  memset(&w, 0, sizeof w);
  for (i = 0; i < p->k; i++) {
    decode_decompress(&u, c + i * 32u * p->du, p->du);
    mlkem_ntt(u.c);
    byte_decode(&s, dk_pke + i * POLY_BYTES, 12);
    basemul_acc(&w, &s, &u);
  }
  mlkem_invntt(w.c);
  /* w = v' - NTT^-1(s^T o NTT(u')), with u's storage holding v'. */
  decode_decompress(&u, c + C1_BYTES(p), p->dv);
  for (i = 0; i < 256; i++) {
    u.c[i] = (uint16_t)csubq((uint32_t)u.c[i] + Q - w.c[i]);
  }
  compress_encode(m, &u, 1);
  gsec_wipe(&u, sizeof u);
  gsec_wipe(&s, sizeof s);
  gsec_wipe(&w, sizeof w);
}

/* G(a || b) = SHA3-512. */
static void hash_g(unsigned char out[64], const unsigned char * a, size_t an,
    const unsigned char * b, size_t bn) {
  Sha3 g;

  sha3_init(&g, SHA3_512_RATE, SHA3_DOMAIN);
  sha3_absorb(&g, a, an);
  sha3_absorb(&g, b, bn);
  sha3_finish(&g);
  sha3_squeeze(&g, out, 64);
  sha3_wipe(&g);
}

/* Algorithms 16 to 18 as cores that clear nothing. Each is out of line, so
 * that whatever clears after it reaches its whole frame: the public calls go
 * straight to these and clear once, and the section 6 functions below them
 * are the same cores followed by a clear, for a caller that has no public
 * call around it. */
GSEC_OUT_OF_LINE
static void keygen_core(const MlkemParams * p, const unsigned char d[32],
    const unsigned char z[32], unsigned char * ek, unsigned char * dk) {
  const unsigned char k_byte = (unsigned char)p->k;
  unsigned char seeds[64];
  unsigned char hash[32];
  Poly s[MLKEM_MAX_K];
  Poly e[MLKEM_MAX_K];
  Poly t;
  Poly a;
  unsigned i;
  unsigned j;

  /* Algorithm 13. (rho, sigma) = G(d || k). */
  hash_g(seeds, d, 32, &k_byte, 1);
  /* rho goes into the encapsulation key: it is public, and the matrix
   * sampled from it branches on it. Under the constant-time gate, say so. */
  gsec_unpoison(seeds, 32);
  for (i = 0; i < p->k; i++) {
    sample_cbd(&s[i], seeds + 32, (unsigned char)i, p->eta1);
  }
  for (i = 0; i < p->k; i++) {
    sample_cbd(&e[i], seeds + 32, (unsigned char)(p->k + i), p->eta1);
  }
  for (i = 0; i < p->k; i++) {
    mlkem_ntt(s[i].c);
    mlkem_ntt(e[i].c);
  }
  for (i = 0; i < p->k; i++) {
    t = e[i];
    for (j = 0; j < p->k; j++) {
      sample_ntt(&a, seeds, (unsigned char)j, (unsigned char)i);
      basemul_acc(&t, &a, &s[j]);
    }
    byte_encode(ek + i * POLY_BYTES, &t, 12);
  }
  memcpy(ek + PKE_BYTES(p), seeds, 32);
  /* Algorithm 16. dk = dk_PKE || ek || H(ek) || z. The hash is taken before
   * anything is written to dk, so dk may not overlap ek (the caller checks). */
  sha3_256(ek, p->ek_len, hash);
  for (i = 0; i < p->k; i++) {
    byte_encode(dk + i * POLY_BYTES, &s[i], 12);
  }
  memcpy(dk + PKE_BYTES(p), ek, p->ek_len);
  memcpy(dk + PKE_BYTES(p) + p->ek_len, hash, 32);
  memcpy(dk + PKE_BYTES(p) + p->ek_len + 32, z, 32);
  gsec_wipe(seeds, sizeof seeds);
  gsec_wipe(s, sizeof s);
  gsec_wipe(e, sizeof e);
  gsec_wipe(&t, sizeof t);
  gsec_wipe(&a, sizeof a);
}

GSEC_OUT_OF_LINE
static void encaps_core(const MlkemParams * p, const unsigned char * ek,
    const unsigned char m[32], unsigned char key[32], unsigned char * c) {
  unsigned char hash[32];
  unsigned char kr[64];
  unsigned char ct[MLKEM_MAX_CT_LEN];

  /* (K, r) = G(m || H(ek)). */
  sha3_256(ek, p->ek_len, hash);
  hash_g(kr, m, 32, hash, 32);
  kpke_encrypt(p, ct, ek, m, kr + 32);
  memcpy(c, ct, p->ct_len);
  memcpy(key, kr, 32);
  gsec_wipe(kr, sizeof kr);
  gsec_wipe(ct, sizeof ct);
}

GSEC_OUT_OF_LINE
static void decaps_core(const MlkemParams * p, const unsigned char * dk,
    const unsigned char * c, unsigned char key[32]) {
  const unsigned char * ek = dk + PKE_BYTES(p);
  const unsigned char * h = ek + p->ek_len;
  const unsigned char * z = h + 32;
  unsigned char m[32];
  unsigned char kr[64];
  unsigned char reject[32];
  unsigned char again[MLKEM_MAX_CT_LEN];
  Sha3 j;
  uint32_t diff = 0;
  uint32_t same;
  unsigned i;

  kpke_decrypt(p, m, dk, c);
  hash_g(kr, m, 32, h, 32);
  /* K-bar = J(z || c) = SHAKE256(z || c, 256). */
  sha3_init(&j, SHAKE256_RATE, SHAKE_DOMAIN);
  sha3_absorb(&j, z, 32);
  sha3_absorb(&j, c, p->ct_len);
  sha3_finish(&j);
  sha3_squeeze(&j, reject, sizeof reject);
  kpke_encrypt(p, again, ek, m, kr + 32);
  /* c == c', read in full every time and folded into one mask: all ones
   * when they match. */
  for (i = 0; i < p->ct_len; i++) {
    diff |= (uint32_t)(c[i] ^ again[i]);
  }
  same = gsec_mask32((diff - 1u) >> 31);
  for (i = 0; i < 32; i++) {
    key[i] = (unsigned char)(reject[i] ^ (same & (kr[i] ^ reject[i])));
  }
  gsec_wipe(m, sizeof m);
  gsec_wipe(kr, sizeof kr);
  gsec_wipe(reject, sizeof reject);
  gsec_wipe(again, sizeof again);
  gsec_wipe(&diff, sizeof diff);
  gsec_wipe(&same, sizeof same);
  sha3_wipe(&j);
}

void mlkem_keygen_internal(const MlkemParams * p, const unsigned char d[32],
    const unsigned char z[32], unsigned char * ek, unsigned char * dk) {
  keygen_core(p, d, z, ek, dk);
  scrub_stack();
}

void mlkem_encaps_internal(const MlkemParams * p, const unsigned char * ek,
    const unsigned char m[32], unsigned char key[32], unsigned char * c) {
  encaps_core(p, ek, m, key, c);
  scrub_stack();
}

void mlkem_decaps_internal(const MlkemParams * p, const unsigned char * dk,
    const unsigned char * c, unsigned char key[32]) {
  decaps_core(p, dk, c, key);
  scrub_stack();
}

int mlkem_check_ek(const MlkemParams * p, const unsigned char * ek) {
  /* test = ByteEncode12(ByteDecode12(ek[0:384k])), compared with ek. */
  Poly f;
  unsigned char test[POLY_BYTES];
  uint32_t diff = 0;
  unsigned i;
  unsigned b;

  for (i = 0; i < p->k; i++) {
    byte_decode(&f, ek + i * POLY_BYTES, 12);
    byte_encode(test, &f, 12);
    for (b = 0; b < POLY_BYTES; b++) {
      diff |= (uint32_t)(test[b] ^ ek[i * POLY_BYTES + b]);
    }
  }
  return diff == 0;
}

int mlkem_check_dk(const MlkemParams * p, const unsigned char * dk) {
  unsigned char test[32];
  GSEC_Result same;

  sha3_256(dk + PKE_BYTES(p), p->ek_len, test);
  same = gsec_equal(test, dk + PKE_BYTES(p) + p->ek_len, sizeof test);
  return same == GSEC_OK;
}

static void wipe_out(void * p, size_t n) {
  if (p != NULL) {
    gsec_wipe(p, n);
  }
}

/* The bytes an input may occupy: the length the caller gave, or the length
 * the parameter set fixes when that is longer, so a refusal for a wrong
 * length still knows where the caller's real key or ciphertext could be. */
static size_t input_span(size_t given, size_t fixed) {
  return given > fixed ? given : fixed;
}

/* 1 when the output [out, out + n) shares a byte with the input. A null on
 * either side shares nothing. */
static int touches(const void * out, size_t n, const void * in, size_t in_n) {
  return out != NULL && in != NULL && gsec_ranges_overlap(out, n, in, in_n);
}

GSEC_OUT_OF_LINE
static GSEC_Result keygen_body(const MlkemParams * p, void * ek, void * dk) {
  unsigned char dz[64];
  GSEC_Result result;

  if (ek == NULL || dk == NULL ||
      gsec_ranges_overlap(ek, p->ek_len, dk, p->dk_len)) {
    wipe_out(ek, p->ek_len);
    wipe_out(dk, p->dk_len);
    return GSEC_ERR_INVALID;
  }
  /* d and z, 32 bytes each, in one draw. */
  result = gsec_random_bytes(dz, sizeof dz, NULL);
  if (result != GSEC_OK) {
    gsec_wipe(dz, sizeof dz);
    gsec_wipe(ek, p->ek_len);
    gsec_wipe(dk, p->dk_len);
    return result;
  }
  keygen_core(p, dz, dz + 32, (unsigned char *)ek, (unsigned char *)dk);
  gsec_wipe(dz, sizeof dz);
  return GSEC_OK;
}

static GSEC_Result mlkem_keygen(const MlkemParams * p, void * ek, void * dk) {
  GSEC_Result result = keygen_body(p, ek, dk);

  scrub_stack();
  return result;
}

GSEC_OUT_OF_LINE
static GSEC_Result seeded_body(const MlkemParams * p, const void * seed,
    size_t seed_len, void * ek, void * dk) {
  /* The caller's seed is read once, into this copy: d, then z. */
  unsigned char dz[GSEC_MLKEM768_SEED_LEN];
  size_t span = input_span(seed_len, sizeof dz);
  int ek_in = touches(ek, p->ek_len, seed, span);
  int dk_in = touches(dk, p->dk_len, seed, span);

  if (seed == NULL || ek == NULL || dk == NULL || ek_in || dk_in ||
      gsec_ranges_overlap(ek, p->ek_len, dk, p->dk_len) ||
      seed_len != sizeof dz) {
    if (!ek_in) {
      wipe_out(ek, p->ek_len);
    }
    if (!dk_in) {
      wipe_out(dk, p->dk_len);
    }
    return GSEC_ERR_INVALID;
  }
  memcpy(dz, seed, sizeof dz);
  keygen_core(p, dz, dz + 32, (unsigned char *)ek, (unsigned char *)dk);
  gsec_wipe(dz, sizeof dz);
  return GSEC_OK;
}

static GSEC_Result mlkem_keygen_from_seed(const MlkemParams * p,
    const void * seed, size_t seed_len, void * ek, void * dk) {
  GSEC_Result result = seeded_body(p, seed, seed_len, ek, dk);

  scrub_stack();
  return result;
}

/* An output that overlaps an input is refused before anything is written,
 * and the refusal wipes only the outputs that overlap no input: a wipe
 * through an alias would destroy the caller's key. Once past the first
 * check no output overlaps an input, so every later failure wipes both. */
GSEC_OUT_OF_LINE
static GSEC_Result encaps_body(const MlkemParams * p, const void * ek,
    size_t ek_len, void * ct, void * ss) {
  /* The key checked is the key used (section 7.2): the caller's memory is
   * read once, into this copy, and both the check and the encryption read
   * the copy. */
  unsigned char key[MLKEM_MAX_EK_LEN];
  unsigned char m[32];
  size_t ek_span = input_span(ek_len, p->ek_len);
  int ct_in = touches(ct, p->ct_len, ek, ek_span);
  int ss_in = touches(ss, MLKEM_SS_LEN, ek, ek_span);
  GSEC_Result result;

  if (ek == NULL || ct == NULL || ss == NULL || ct_in || ss_in ||
      gsec_ranges_overlap(ct, p->ct_len, ss, MLKEM_SS_LEN) ||
      ek_len != p->ek_len) {
    if (!ct_in) {
      wipe_out(ct, p->ct_len);
    }
    if (!ss_in) {
      wipe_out(ss, MLKEM_SS_LEN);
    }
    return GSEC_ERR_INVALID;
  }
  memcpy(key, ek, p->ek_len);
  if (!mlkem_check_ek(p, key)) {
    gsec_wipe(key, sizeof key);
    gsec_wipe(ct, p->ct_len);
    gsec_wipe(ss, MLKEM_SS_LEN);
    return GSEC_ERR_CORRUPT;
  }
  result = gsec_random_bytes(m, sizeof m, NULL);
  if (result != GSEC_OK) {
    gsec_wipe(key, sizeof key);
    gsec_wipe(m, sizeof m);
    gsec_wipe(ct, p->ct_len);
    gsec_wipe(ss, MLKEM_SS_LEN);
    return result;
  }
  encaps_core(p, key, m, (unsigned char *)ss, (unsigned char *)ct);
  gsec_wipe(key, sizeof key);
  gsec_wipe(m, sizeof m);
  return GSEC_OK;
}

static GSEC_Result mlkem_encaps(const MlkemParams * p, const void * ek,
    size_t ek_len, void * ct, void * ss) {
  GSEC_Result result = encaps_body(p, ek, ek_len, ct, ss);

  scrub_stack();
  return result;
}

/* The same rule: ss overlapping the key or the ciphertext is refused, and
 * then ss is left as it is, because it is the caller's key or ciphertext. */
GSEC_OUT_OF_LINE
static GSEC_Result decaps_body(const MlkemParams * p, const void * dk,
    size_t dk_len, const void * ct, size_t ct_len, void * ss) {
  int ss_in = touches(ss, MLKEM_SS_LEN, dk,
      input_span(dk_len, p->dk_len)) ||
      touches(ss, MLKEM_SS_LEN, ct,
      input_span(ct_len, p->ct_len));

  if (dk == NULL || ct == NULL || ss == NULL || ss_in ||
      ct_len != p->ct_len || dk_len != p->dk_len) {
    if (!ss_in) {
      wipe_out(ss, MLKEM_SS_LEN);
    }
    return GSEC_ERR_INVALID;
  }
  if (!mlkem_check_dk(p, (const unsigned char *)dk)) {
    gsec_wipe(ss, MLKEM_SS_LEN);
    return GSEC_ERR_CORRUPT;
  }
  decaps_core(p, (const unsigned char *)dk, (const unsigned char *)ct,
      (unsigned char *)ss);
  return GSEC_OK;
}

static GSEC_Result mlkem_decaps(const MlkemParams * p, const void * dk,
    size_t dk_len, const void * ct, size_t ct_len, void * ss) {
  GSEC_Result result = decaps_body(p, dk, dk_len, ct, ct_len, ss);

  scrub_stack();
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem512_keygen_body(void * ek, void * dk) {
  return mlkem_keygen(&mlkem512_params, ek, dk);
}

GSEC_ON_PRIVATE_STACK(mlkem512_keygen_body, void *, ek, void *, dk)

GSEC_Result gsec_mlkem512_keygen(void * ek, void * dk) {
  return registers_clear_then(mlkem512_keygen_body_private(ek, dk));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem512_keygen_from_seed_body(
    const void * seed, size_t seed_len, void * ek, void * dk) {
  return mlkem_keygen_from_seed(
      &mlkem512_params, seed, seed_len, ek, dk);
}

GSEC_ON_PRIVATE_STACK(mlkem512_keygen_from_seed_body, const void *, seed,
    size_t, seed_len, void *, ek, void *, dk)

GSEC_Result gsec_mlkem512_keygen_from_seed(
    const void * seed, size_t seed_len, void * ek, void * dk) {
  return registers_clear_then(
      mlkem512_keygen_from_seed_body_private(seed, seed_len, ek, dk));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem512_encaps_body(
    const void * ek, size_t ek_len, void * ct, void * ss) {
  return mlkem_encaps(&mlkem512_params, ek, ek_len, ct, ss);
}

GSEC_Result gsec_mlkem512_encaps(
    const void * ek, size_t ek_len, void * ct, void * ss) {
  return registers_clear_then(mlkem512_encaps_body(ek, ek_len, ct, ss));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem512_decaps_body(
    const void * dk, size_t dk_len, const void * ct, size_t ct_len, void * ss) {
  return mlkem_decaps(&mlkem512_params, dk, dk_len, ct, ct_len, ss);
}

GSEC_ON_PRIVATE_STACK(mlkem512_decaps_body, const void *, dk, size_t, dk_len,
    const void *, ct, size_t, ct_len, void *, ss)

GSEC_Result gsec_mlkem512_decaps(
    const void * dk, size_t dk_len, const void * ct, size_t ct_len, void * ss) {
  return registers_clear_then(
      mlkem512_decaps_body_private(dk, dk_len, ct, ct_len, ss));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem768_keygen_body(void * ek, void * dk) {
  return mlkem_keygen(&mlkem768_params, ek, dk);
}

GSEC_ON_PRIVATE_STACK(mlkem768_keygen_body, void *, ek, void *, dk)

GSEC_Result gsec_mlkem768_keygen(void * ek, void * dk) {
  return registers_clear_then(mlkem768_keygen_body_private(ek, dk));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem768_keygen_from_seed_body(
    const void * seed, size_t seed_len, void * ek, void * dk) {
  return mlkem_keygen_from_seed(
      &mlkem768_params, seed, seed_len, ek, dk);
}

GSEC_ON_PRIVATE_STACK(mlkem768_keygen_from_seed_body, const void *, seed,
    size_t, seed_len, void *, ek, void *, dk)

GSEC_Result gsec_mlkem768_keygen_from_seed(
    const void * seed, size_t seed_len, void * ek, void * dk) {
  return registers_clear_then(
      mlkem768_keygen_from_seed_body_private(seed, seed_len, ek, dk));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem768_encaps_body(
    const void * ek, size_t ek_len, void * ct, void * ss) {
  return mlkem_encaps(&mlkem768_params, ek, ek_len, ct, ss);
}

GSEC_Result gsec_mlkem768_encaps(
    const void * ek, size_t ek_len, void * ct, void * ss) {
  return registers_clear_then(mlkem768_encaps_body(ek, ek_len, ct, ss));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem768_decaps_body(
    const void * dk, size_t dk_len, const void * ct, size_t ct_len, void * ss) {
  return mlkem_decaps(&mlkem768_params, dk, dk_len, ct, ct_len, ss);
}

GSEC_ON_PRIVATE_STACK(mlkem768_decaps_body, const void *, dk, size_t, dk_len,
    const void *, ct, size_t, ct_len, void *, ss)

GSEC_Result gsec_mlkem768_decaps(
    const void * dk, size_t dk_len, const void * ct, size_t ct_len, void * ss) {
  return registers_clear_then(
      mlkem768_decaps_body_private(dk, dk_len, ct, ct_len, ss));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem1024_keygen_body(
    void * ek, void * dk) {
  return mlkem_keygen(&mlkem1024_params, ek, dk);
}

GSEC_ON_PRIVATE_STACK(mlkem1024_keygen_body, void *, ek, void *, dk)

GSEC_Result gsec_mlkem1024_keygen(void * ek, void * dk) {
  return registers_clear_then(mlkem1024_keygen_body_private(ek, dk));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem1024_keygen_from_seed_body(
    const void * seed, size_t seed_len, void * ek, void * dk) {
  return mlkem_keygen_from_seed(
      &mlkem1024_params, seed, seed_len, ek, dk);
}

GSEC_ON_PRIVATE_STACK(mlkem1024_keygen_from_seed_body, const void *, seed,
    size_t, seed_len, void *, ek, void *, dk)

GSEC_Result gsec_mlkem1024_keygen_from_seed(
    const void * seed, size_t seed_len, void * ek, void * dk) {
  return registers_clear_then(
      mlkem1024_keygen_from_seed_body_private(seed, seed_len, ek, dk));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem1024_encaps_body(
    const void * ek, size_t ek_len, void * ct, void * ss) {
  return mlkem_encaps(&mlkem1024_params, ek, ek_len, ct, ss);
}

GSEC_Result gsec_mlkem1024_encaps(
    const void * ek, size_t ek_len, void * ct, void * ss) {
  return registers_clear_then(mlkem1024_encaps_body(ek, ek_len, ct, ss));
}

GSEC_OUT_OF_LINE static GSEC_Result mlkem1024_decaps_body(
    const void * dk, size_t dk_len, const void * ct, size_t ct_len, void * ss) {
  return mlkem_decaps(&mlkem1024_params, dk, dk_len, ct, ct_len, ss);
}

GSEC_ON_PRIVATE_STACK(mlkem1024_decaps_body, const void *, dk, size_t, dk_len,
    const void *, ct, size_t, ct_len, void *, ss)

GSEC_Result gsec_mlkem1024_decaps(
    const void * dk, size_t dk_len, const void * ct, size_t ct_len, void * ss) {
  return registers_clear_then(
      mlkem1024_decaps_body_private(dk, dk_len, ct, ct_len, ss));
}
