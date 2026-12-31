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
 * SLH-DSA, FIPS 205: WOTS+ (section 5), XMSS (6), the hypertree (7), FORS
 * (8), the internal functions (9) and the external ones (10).
 *
 * Signing builds each tree once. The standard writes an authentication path
 * as separate calls to xmss_node and fors_node, one per level; computing the
 * whole tree from its leaves gives the same nodes, its root, and, at the leaf
 * that signs, the WOTS+ signature or the revealed FORS value. So a signature
 * costs no tree twice, and the root that xmss_pkFromSig and fors_pkFromSig
 * would recompute is already in hand.
 *
 * Nothing is allocated. The largest objects are the public values of one
 * WOTS+ key, 2 KiB, and the roots of the FORS trees, 1 KiB.
 *
 * The secrets are SK.seed, SK.prf and the values PRF makes from SK.seed.
 * Every branch and address follows from the message digest, which follows
 * from the randomizer R that the signature carries, and from the roots of the
 * trees, which anyone holding the signature can compute. R and each root are
 * declared with gsec_unpoison where they are made.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/slhdsa.h>

#include "../core/burn_probe.h"
#include "../core/overlap.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../core/unwrapped.h"
#include "../sha3/sha3.h"
#include "slhdsa.h"

#include <string.h>

/* Bytes below its own frame that a call clears before it returns: the frames
 * of the functions it called, which hold what no local name reaches. The
 * stack test fails when this is too small for the frames a compiler builds. */
#define SCRUB_BYTES 12288u

/* Table 2: n, h, d, h', a, k, m, SHA2. */
#define SETS(sha2) \
  {16, 63, 7, 9, 12, 14, 30, sha2}, {16, 66, 22, 3, 6, 33, 34, sha2}, \
  {24, 63, 7, 9, 14, 17, 39, sha2}, {24, 66, 22, 3, 8, 33, 42, sha2}, \
  {32, 64, 8, 8, 14, 22, 47, sha2}, {32, 68, 17, 4, 9, 35, 49, sha2}

const SlhdsaParams slhdsa_params[GSEC_SLHDSA_SET_COUNT] = {
  SETS(1), SETS(0),
};

const SlhdsaParams * slhdsa_lookup(uint32_t set) {
  if (set < 1u || set > GSEC_SLHDSA_SET_COUNT) {
    return NULL;
  }
  return &slhdsa_params[set - 1u];
}

/* Not inlined, so the array is below the caller's frame and not in it. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void scrub_stack(void) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_SLHDSA, SCRUB_BYTES));
}

/* ----------------------------------------------------------------------- */
/* Addresses (section 4.2).                                                */
/* ----------------------------------------------------------------------- */

static void put_word(unsigned char * adrs, unsigned at, uint32_t v) {
  adrs[at] = (unsigned char)(v >> 24);
  adrs[at + 1u] = (unsigned char)(v >> 16);
  adrs[at + 2u] = (unsigned char)(v >> 8);
  adrs[at + 3u] = (unsigned char)v;
}

/* The address of a tree: its layer, its index within the layer, all else
 * zero. */
static void tree_address(unsigned char adrs[32], uint32_t layer,
    uint64_t tree) {
  memset(adrs, 0, 32);
  put_word(adrs, 0, layer);
  put_word(adrs, 8, (uint32_t)(tree >> 32));
  put_word(adrs, 12, (uint32_t)tree);
}

/* setTypeAndClear, then setKeyPairAddress. */
static void set_type(unsigned char adrs[32], uint32_t type, uint32_t keypair) {
  memset(adrs + 16, 0, 16);
  put_word(adrs, 16, type);
  put_word(adrs, 20, keypair);
}

#define set_chain(adrs, i) put_word((adrs), 24, (i))
#define set_hash(adrs, i) put_word((adrs), 28, (i))
#define set_tree_height(adrs, i) put_word((adrs), 24, (i))
#define set_tree_index(adrs, i) put_word((adrs), 28, (i))

/* ----------------------------------------------------------------------- */
/* WOTS+ (section 5).                                                      */
/* ----------------------------------------------------------------------- */

#define WOTS_W 16u

/* The 2n base-16 digits of msg and the three of its checksum (algorithms 4
 * and 7, lines 1 to 7). msg is public. */
static void wots_digits(const SlhdsaParams * p, const unsigned char * msg,
    unsigned char digits[SLHDSA_LEN_MAX]) {
  uint32_t checksum = 0;
  unsigned i;

  for (i = 0; i < p->n; i++) {
    digits[2u * i] = msg[i] >> 4;
    digits[2u * i + 1u] = msg[i] & 0x0fu;
  }
  for (i = 0; i < 2u * p->n; i++) {
    checksum += WOTS_W - 1u - digits[i];
  }
  /* Shifted to the top of its two bytes. */
  checksum <<= 4;
  digits[2u * p->n] = (unsigned char)((checksum >> 12) & 0x0fu);
  digits[2u * p->n + 1u] = (unsigned char)((checksum >> 8) & 0x0fu);
  digits[2u * p->n + 2u] = (unsigned char)((checksum >> 4) & 0x0fu);
}

/* The public key of the WOTS+ key pair at keypair (algorithm 6), and when
 * digits is given, its signature of them (algorithm 7), which passes through
 * the same chains. */
static void wots_leaf(SlhdsaHash * h, const unsigned char * sk_seed,
    const unsigned char tree[32], uint32_t keypair,
    const unsigned char * digits, unsigned char * sig, unsigned char * out) {
  const SlhdsaParams * p = h->p;
  unsigned len = slhdsa_len(p);
  unsigned char ends[SLHDSA_LEN_MAX * SLHDSA_N_MAX] = {0};
  unsigned char value[SLHDSA_N_MAX];
  unsigned char adrs[32];
  unsigned char sk_adrs[32];
  unsigned i;
  unsigned j;

  memcpy(adrs, tree, 32);
  set_type(adrs, SLHDSA_WOTS_HASH, keypair);
  memcpy(sk_adrs, tree, 32);
  set_type(sk_adrs, SLHDSA_WOTS_PRF, keypair);
  for (i = 0; i < len; i++) {
    set_chain(sk_adrs, i);
    slhdsa_prf(h, sk_adrs, sk_seed, value);
    set_chain(adrs, i);
    for (j = 0; j < WOTS_W - 1u; j++) {
      if (digits != NULL && digits[i] == j) {
        memcpy(sig + (size_t)i * p->n, value, p->n);
      }
      set_hash(adrs, j);
      slhdsa_f(h, adrs, value, value);
    }
    if (digits != NULL && digits[i] == WOTS_W - 1u) {
      memcpy(sig + (size_t)i * p->n, value, p->n);
    }
    memcpy(ends + (size_t)i * p->n, value, p->n);
  }
  set_type(adrs, SLHDSA_WOTS_PK, keypair);
  slhdsa_t(h, adrs, ends, (size_t)len * p->n, out);
  /* By now the end of the last chain, which is not a secret. */
  gsec_wipe(value, sizeof value);
}

/* The public key a WOTS+ signature of msg implies (algorithm 8). */
static void wots_pk_from_sig(SlhdsaHash * h, const unsigned char tree[32],
    uint32_t keypair, const unsigned char * msg, const unsigned char * sig,
    unsigned char * out) {
  const SlhdsaParams * p = h->p;
  unsigned len = slhdsa_len(p);
  unsigned char digits[SLHDSA_LEN_MAX];
  unsigned char ends[SLHDSA_LEN_MAX * SLHDSA_N_MAX] = {0};
  unsigned char adrs[32];
  unsigned i;
  unsigned j;

  wots_digits(p, msg, digits);
  memcpy(adrs, tree, 32);
  set_type(adrs, SLHDSA_WOTS_HASH, keypair);
  for (i = 0; i < len; i++) {
    unsigned char * value = ends + (size_t)i * p->n;

    memcpy(value, sig + (size_t)i * p->n, p->n);
    set_chain(adrs, i);
    for (j = digits[i]; j < WOTS_W - 1u; j++) {
      set_hash(adrs, j);
      slhdsa_f(h, adrs, value, value);
    }
  }
  set_type(adrs, SLHDSA_WOTS_PK, keypair);
  slhdsa_t(h, adrs, ends, (size_t)len * p->n, out);
}

/* ----------------------------------------------------------------------- */
/* Merkle trees (XMSS, section 6, and FORS, section 8).                    */
/* ----------------------------------------------------------------------- */

/* A tree to build. adrs is its address with the type set. An XMSS tree's
 * leaves are WOTS+ public keys; a FORS tree's are the hashes of the values
 * PRF makes, and base is the index of its first leaf among all k trees. */
typedef struct Tree {
  const unsigned char * sk_seed;
  unsigned char adrs[32];
  unsigned height;
  uint32_t base;
  uint32_t keypair;
  int fors;
  /* The leaf that signs, when out is not NULL, and what it signs with. */
  uint32_t target;
  const unsigned char * digits;
  unsigned char * out;
} Tree;

static void tree_leaf(SlhdsaHash * h, const Tree * t, uint32_t index,
    unsigned char * out) {
  size_t n = h->p->n;
  int signs = t->out != NULL && index == t->target;

  if (!t->fors) {
    wots_leaf(h, t->sk_seed, t->adrs, index, signs ? t->digits : NULL, t->out,
        out);
  }
  else {
    unsigned char value[SLHDSA_N_MAX];
    unsigned char adrs[32];

    memcpy(adrs, t->adrs, 32);
    set_type(adrs, SLHDSA_FORS_PRF, t->keypair);
    set_tree_index(adrs, t->base + index);
    slhdsa_prf(h, adrs, t->sk_seed, value);
    if (signs) {
      memcpy(t->out, value, n);
    }
    memcpy(adrs, t->adrs, 32);
    set_tree_height(adrs, 0);
    set_tree_index(adrs, t->base + index);
    slhdsa_f(h, adrs, value, out);
    gsec_wipe(value, sizeof value);
  }
}

/* The root of a tree, and in auth, when given, the authentication path of the
 * target leaf. */
static void tree_hash(SlhdsaHash * h, const Tree * t, unsigned char * auth,
    unsigned char * root) {
  size_t n = h->p->n;
  unsigned char stack[(SLHDSA_HEIGHT_MAX + 1u) * SLHDSA_N_MAX];
  unsigned char node[SLHDSA_N_MAX];
  unsigned char adrs[32];
  uint32_t leaf;

  memcpy(adrs, t->adrs, 32);
  if (!t->fors) {
    set_type(adrs, SLHDSA_TREE, 0);
  }
  for (leaf = 0; leaf < (UINT32_C(1) << t->height); leaf++) {
    uint32_t index = leaf;
    unsigned z = 0;

    tree_leaf(h, t, leaf, node);
    for (;;) {
      if (auth != NULL && z < t->height && index == ((t->target >> z) ^ 1u)) {
        memcpy(auth + z * n, node, n);
      }
      if (z == t->height || (index & 1u) == 0) {
        break;
      }
      index >>= 1;
      set_tree_height(adrs, z + 1u);
      set_tree_index(adrs, (t->base >> (z + 1u)) + index);
      slhdsa_h(h, adrs, stack + z * n, node, node);
      z++;
    }
    memcpy(stack + z * n, node, n);
  }
  memcpy(root, stack + t->height * n, n);
}

/* The root an authentication path gives from the leaf at index, in place.
 * base is the index of the tree's first leaf, as above. */
static void climb(SlhdsaHash * h, unsigned char adrs[32], unsigned height,
    uint32_t base, uint32_t index, const unsigned char * auth,
    unsigned char * node) {
  size_t n = h->p->n;
  unsigned z;

  for (z = 0; z < height; z++) {
    const unsigned char * sibling = auth + z * n;

    set_tree_height(adrs, z + 1u);
    set_tree_index(adrs, (base + index) >> (z + 1u));
    if (((index >> z) & 1u) == 0) {
      slhdsa_h(h, adrs, node, sibling, node);
    }
    else {
      slhdsa_h(h, adrs, sibling, node, node);
    }
  }
}

/* ----------------------------------------------------------------------- */
/* The internal functions (section 9).                                     */
/* ----------------------------------------------------------------------- */

/* The root of the single tree of the top layer: PK.root. */
static void top_root(SlhdsaHash * h, const unsigned char * sk_seed,
    unsigned char * root) {
  Tree t = {0};

  t.sk_seed = sk_seed;
  t.height = h->p->hp;
  tree_address(t.adrs, h->p->d - 1u, 0);
  tree_hash(h, &t, NULL, root);
}

void slhdsa_keygen_internal(const SlhdsaParams * p,
    const unsigned char * seeds, unsigned char * pk, unsigned char * sk) {
  size_t n = p->n;
  SlhdsaHash h;
  unsigned char root[SLHDSA_N_MAX];

  slhdsa_hash_init(&h, p, seeds + 2u * n);
  top_root(&h, seeds, root);
  /* The public key is public from here on. */
  gsec_unpoison(root, n);
  memcpy(sk, seeds, 3u * n);
  memcpy(sk + 3u * n, root, n);
  memcpy(pk, seeds + 2u * n, n);
  memcpy(pk + n, root, n);
  gsec_unpoison(pk, 2u * n);
  slhdsa_hash_wipe(&h);
}

/* What the digest of H_msg selects (algorithm 19 lines 6 to 10). */
typedef struct Indices {
  uint32_t fors[SLHDSA_K_MAX];
  uint64_t tree;
  uint32_t leaf;
} Indices;

static void split_digest(const SlhdsaParams * p, const unsigned char * digest,
    Indices * x) {
  size_t md_len = ((size_t)p->k * p->a + 7u) / 8u;
  unsigned tree_bits = p->h - p->hp;
  size_t tree_len = (tree_bits + 7u) / 8u;
  size_t leaf_len = (p->hp + 7u) / 8u;
  uint32_t total = 0;
  unsigned bits = 0;
  size_t in = 0;
  size_t i;

  /* base_2b(md, a, k). */
  for (i = 0; i < p->k; i++) {
    while (bits < p->a) {
      total = (total << 8) | digest[in++];
      bits += 8u;
    }
    bits -= p->a;
    x->fors[i] = (total >> bits) & ((UINT32_C(1) << p->a) - 1u);
  }
  x->tree = 0;
  for (i = 0; i < tree_len; i++) {
    x->tree = (x->tree << 8) | digest[md_len + i];
  }
  if (tree_bits < 64u) {
    x->tree &= (UINT64_C(1) << tree_bits) - 1u;
  }
  x->leaf = 0;
  for (i = 0; i < leaf_len; i++) {
    x->leaf = (x->leaf << 8) | digest[md_len + tree_len + i];
  }
  x->leaf &= (UINT32_C(1) << p->hp) - 1u;
}

/* The next layer up signs the root of this one's tree. */
static void next_layer(const SlhdsaParams * p, Indices * x) {
  x->leaf = (uint32_t)(x->tree & ((UINT64_C(1) << p->hp) - 1u));
  x->tree >>= p->hp;
}

GSEC_Result slhdsa_sign_internal(const SlhdsaParams * p,
    const unsigned char * sk, const SlhdsaPart * parts, size_t count,
    const unsigned char * addrnd, unsigned char * sig) {
  size_t n = p->n;
  const unsigned char * sk_seed = sk;
  const unsigned char * sk_prf = sk + n;
  const unsigned char * pk_seed = sk + 2u * n;
  const unsigned char * pk_root = sk + 3u * n;
  unsigned char * out = sig;
  unsigned char digest[SLHDSA_M_MAX];
  unsigned char roots[SLHDSA_K_MAX * SLHDSA_N_MAX] = {0};
  unsigned char msg[SLHDSA_N_MAX];
  unsigned char digits[SLHDSA_LEN_MAX];
  unsigned char adrs[32];
  SlhdsaHash h;
  Indices x;
  GSEC_Result result;
  unsigned i;
  unsigned layer;

  /* R = PRF_msg(SK.prf, opt_rand, M); PK.seed is opt_rand when there is no
   * randomness. */
  result = slhdsa_prf_msg(p, sk_prf, addrnd != NULL ? addrnd : pk_seed,
      parts, count, out);
  if (result == GSEC_OK) {
    /* R is the first part of the signature. */
    gsec_unpoison(out, n);
    result = slhdsa_h_msg(p, out, pk_seed, pk_root, parts, count, digest);
  }
  if (result != GSEC_OK) {
    gsec_wipe(sig, slhdsa_sig_bytes(p));
    return result;
  }
  out += n;
  split_digest(p, digest, &x);
  slhdsa_hash_init(&h, p, pk_seed);

  /* FORS: a revealed value and its path from each of k trees. */
  for (i = 0; i < p->k; i++) {
    Tree t = {0};

    t.sk_seed = sk_seed;
    t.height = p->a;
    t.base = (uint32_t)i << p->a;
    t.keypair = x.leaf;
    t.fors = 1;
    tree_address(t.adrs, 0, x.tree);
    set_type(t.adrs, SLHDSA_FORS_TREE, x.leaf);
    t.target = x.fors[i];
    t.out = out;
    tree_hash(&h, &t, out + n, roots + (size_t)i * n);
    out += (size_t)(1u + p->a) * n;
  }
  tree_address(adrs, 0, x.tree);
  set_type(adrs, SLHDSA_FORS_ROOTS, x.leaf);
  slhdsa_t(&h, adrs, roots, (size_t)p->k * n, msg);
  /* The FORS public key, which the signature implies. */
  gsec_unpoison(msg, n);

  /* The hypertree: each layer signs the root of the one below. */
  for (layer = 0; layer < p->d; layer++) {
    Tree t = {0};

    wots_digits(p, msg, digits);
    t.sk_seed = sk_seed;
    t.height = p->hp;
    tree_address(t.adrs, layer, x.tree);
    t.target = x.leaf;
    t.digits = digits;
    t.out = out;
    tree_hash(&h, &t, out + (size_t)slhdsa_len(p) * n, msg);
    gsec_unpoison(msg, n);
    out += (size_t)(slhdsa_len(p) + p->hp) * n;
    next_layer(p, &x);
  }
  slhdsa_hash_wipe(&h);
  /* Every byte written is what the signature publishes. */
  gsec_unpoison(sig, slhdsa_sig_bytes(p));
  /* A root that is not the key's means the key is not the one its seeds give,
   * or a fault changed the top tree: there is no signature. A fault in a lower
   * layer is not seen here, because the top tree is built from the seeds
   * alone, and its signature is returned. */
  if (gsec_equal(msg, pk_root, n) != GSEC_OK) {
    gsec_wipe(sig, slhdsa_sig_bytes(p));
    return GSEC_ERR_CORRUPT;
  }
  return GSEC_OK;
}

GSEC_Result slhdsa_verify_internal(const SlhdsaParams * p,
    const unsigned char * pk, const SlhdsaPart * parts, size_t count,
    const unsigned char * sig) {
  size_t n = p->n;
  const unsigned char * pk_seed = pk;
  const unsigned char * pk_root = pk + n;
  const unsigned char * in = sig + n;
  unsigned char digest[SLHDSA_M_MAX];
  unsigned char roots[SLHDSA_K_MAX * SLHDSA_N_MAX] = {0};
  unsigned char msg[SLHDSA_N_MAX];
  unsigned char adrs[32];
  SlhdsaHash h;
  Indices x;
  GSEC_Result result;
  unsigned i;
  unsigned layer;

  result = slhdsa_h_msg(p, sig, pk_seed, pk_root, parts, count, digest);
  if (result != GSEC_OK) {
    return result;
  }
  split_digest(p, digest, &x);
  slhdsa_hash_init(&h, p, pk_seed);

  tree_address(adrs, 0, x.tree);
  set_type(adrs, SLHDSA_FORS_TREE, x.leaf);
  for (i = 0; i < p->k; i++) {
    unsigned char * node = roots + (size_t)i * n;
    uint32_t base = (uint32_t)i << p->a;

    set_tree_height(adrs, 0);
    set_tree_index(adrs, base + x.fors[i]);
    slhdsa_f(&h, adrs, in, node);
    climb(&h, adrs, p->a, base, x.fors[i], in + n, node);
    in += (size_t)(1u + p->a) * n;
  }
  set_type(adrs, SLHDSA_FORS_ROOTS, x.leaf);
  slhdsa_t(&h, adrs, roots, (size_t)p->k * n, msg);

  for (layer = 0; layer < p->d; layer++) {
    unsigned char tree[32];

    tree_address(tree, layer, x.tree);
    wots_pk_from_sig(&h, tree, x.leaf, msg, in, msg);
    in += (size_t)slhdsa_len(p) * n;
    set_type(tree, SLHDSA_TREE, 0);
    climb(&h, tree, p->hp, 0, x.leaf, in, msg);
    in += (size_t)p->hp * n;
    next_layer(p, &x);
  }
  slhdsa_hash_wipe(&h);
  return gsec_equal(msg, pk_root, n);
}

/* ----------------------------------------------------------------------- */
/* The external functions (section 10).                                    */
/* ----------------------------------------------------------------------- */

size_t gsec_slhdsa_public_key_len(uint32_t set) {
  const SlhdsaParams * p = slhdsa_lookup(set);

  return p == NULL ? 0 : 2u * p->n;
}

size_t gsec_slhdsa_private_key_len(uint32_t set) {
  const SlhdsaParams * p = slhdsa_lookup(set);

  return p == NULL ? 0 : 4u * p->n;
}

size_t gsec_slhdsa_seed_len(uint32_t set) {
  const SlhdsaParams * p = slhdsa_lookup(set);

  return p == NULL ? 0 : 3u * p->n;
}

size_t gsec_slhdsa_signature_len(uint32_t set) {
  const SlhdsaParams * p = slhdsa_lookup(set);

  return p == NULL ? 0 : slhdsa_sig_bytes(p);
}

static void wipe_out(void * p, size_t n) {
  if (p != NULL) {
    gsec_wipe(p, n);
  }
}

/* The bytes an input may occupy: the length the caller gave, or the length the
 * parameter set fixes when that is longer. */
static size_t input_span(size_t given, size_t fixed) {
  return given > fixed ? given : fixed;
}

/* 1 when the output [out, out + n) shares a byte with the input. A null on
 * either side shares nothing. */
static int touches(const void * out, size_t n, const void * in, size_t in_n) {
  return out != NULL && in != NULL && gsec_ranges_overlap(out, n, in, in_n);
}

/* Key generation from 3n bytes of seed, or from the kernel when seed is
 * NULL. */
GSEC_OUT_OF_LINE
static GSEC_Result keygen_body(uint32_t set, const void * seed, size_t seed_len,
    int from_seed, void * pk, size_t pk_len, void * sk, size_t sk_len) {
  const SlhdsaParams * p = slhdsa_lookup(set);
  size_t span = p == NULL ? seed_len : input_span(seed_len, 3u * p->n);
  int pk_in = from_seed && touches(pk, pk_len, seed, span);
  int sk_in = from_seed && touches(sk, sk_len, seed, span);
  unsigned char seeds[3u * SLHDSA_N_MAX];
  GSEC_Result result = GSEC_OK;

  if (p == NULL || pk == NULL || sk == NULL || pk_in || sk_in ||
      touches(pk, pk_len, sk, sk_len) || pk_len != 2u * p->n ||
      sk_len != 4u * p->n ||
      (from_seed && (seed == NULL || seed_len != 3u * p->n))) {
    if (!pk_in) {
      wipe_out(pk, pk_len);
    }
    if (!sk_in) {
      wipe_out(sk, sk_len);
    }
    return GSEC_ERR_INVALID;
  }
  if (from_seed) {
    memcpy(seeds, seed, 3u * p->n);
  }
  else {
    result = gsec_random_bytes(seeds, 3u * p->n, NULL);
  }
  if (result == GSEC_OK) {
    slhdsa_keygen_internal(p, seeds, (unsigned char *)pk,
        (unsigned char *)sk);
  }
  else {
    gsec_wipe(pk, pk_len);
    gsec_wipe(sk, sk_len);
  }
  gsec_wipe(seeds, sizeof seeds);
  return result;
}

static GSEC_Result keygen(uint32_t set, const void * seed, size_t seed_len,
    int from_seed, void * pk, size_t pk_len, void * sk, size_t sk_len) {
  GSEC_Result result = keygen_body(set, seed, seed_len, from_seed, pk, pk_len, sk, sk_len);

  scrub_stack();
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result slhdsa_keygen_body(
    uint32_t set, void * pk, size_t pk_len, void * sk, size_t sk_len) {
  return keygen(set, NULL, 0, 0, pk, pk_len, sk, sk_len);
}

GSEC_ON_PRIVATE_STACK(slhdsa_keygen_body, uint32_t, set, void *, pk, size_t,
    pk_len, void *, sk, size_t, sk_len)

GSEC_Result gsec_slhdsa_keygen(
    uint32_t set, void * pk, size_t pk_len, void * sk, size_t sk_len) {
  return registers_clear_then(
      slhdsa_keygen_body_private(set, pk, pk_len, sk, sk_len));
}

GSEC_OUT_OF_LINE static GSEC_Result slhdsa_keygen_from_seed_body(uint32_t set,
    const void * seed, size_t seed_len, void * pk, size_t pk_len, void * sk,
    size_t sk_len) {
  return keygen(set, seed, seed_len, 1, pk, pk_len, sk, sk_len);
}

GSEC_ON_PRIVATE_STACK(slhdsa_keygen_from_seed_body, uint32_t, set, const void *,
    seed, size_t, seed_len, void *, pk, size_t, pk_len, void *, sk, size_t,
    sk_len)

GSEC_Result gsec_slhdsa_keygen_from_seed(uint32_t set, const void * seed,
    size_t seed_len, void * pk, size_t pk_len, void * sk, size_t sk_len) {
  return registers_clear_then(slhdsa_keygen_from_seed_body_private(
      set, seed, seed_len, pk, pk_len, sk, sk_len));
}

GSEC_OUT_OF_LINE
static GSEC_Result public_body(uint32_t set, const void * sk, size_t sk_len,
    void * pk, size_t pk_len) {
  const SlhdsaParams * p = slhdsa_lookup(set);
  size_t span = p == NULL ? sk_len : input_span(sk_len, 4u * p->n);
  int pk_in = touches(pk, pk_len, sk, span);
  const unsigned char * key = (const unsigned char *)sk;
  unsigned char root[SLHDSA_N_MAX];
  SlhdsaHash h;
  GSEC_Result result;

  if (p == NULL || sk == NULL || pk == NULL || pk_in || sk_len != 4u * p->n ||
      pk_len != 2u * p->n) {
    if (!pk_in) {
      wipe_out(pk, pk_len);
    }
    return GSEC_ERR_INVALID;
  }
  slhdsa_hash_init(&h, p, key + 2u * p->n);
  top_root(&h, key, root);
  slhdsa_hash_wipe(&h);
  /* What the seeds give is the public key, when the key is good. */
  gsec_unpoison(root, p->n);
  result = gsec_equal(root, key + 3u * p->n, p->n);
  if (result == GSEC_OK) {
    memcpy(pk, key + 2u * p->n, p->n);
    memcpy((unsigned char *)pk + p->n, root, p->n);
    gsec_unpoison(pk, pk_len);
  }
  else {
    gsec_wipe(pk, pk_len);
    result = GSEC_ERR_CORRUPT;
  }
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result slhdsa_public_body(
    uint32_t set, const void * sk, size_t sk_len, void * pk, size_t pk_len) {
  GSEC_Result result = public_body(set, sk, sk_len, pk, pk_len);

  scrub_stack();
  return result;
}

GSEC_ON_PRIVATE_STACK(slhdsa_public_body, uint32_t, set, const void *, sk,
    size_t, sk_len, void *, pk, size_t, pk_len)

GSEC_Result gsec_slhdsa_public(
    uint32_t set, const void * sk, size_t sk_len, void * pk, size_t pk_len) {
  return registers_clear_then(
      slhdsa_public_body_private(set, sk, sk_len, pk, pk_len));
}

/* The DER of each pre-hash function's object identifier (algorithm 23), tag
 * and length included, and the length of its output. */
typedef struct Prehash {
  unsigned char last;
  size_t digest_len;
  unsigned strength_n; /**< The largest n it is strong enough for. */
} Prehash;

static const Prehash prehashes[GSEC_SLHDSA_PREHASH_COUNT] = {
  {0x01, 32, 16}, /* SHA-256 */
  {0x03, 64, 32}, /* SHA-512 */
  {0x0b, 32, 16}, /* SHAKE128, 256 bits */
  {0x0c, 64, 32}, /* SHAKE256, 512 bits */
};

#define OID_LEN 11u

/* The longest M' prefix: the domain byte, the context's length, the context,
 * the OID and the pre-hash. */
#define PREFIX_LEN (2u + GSEC_SLHDSA_CONTEXT_MAX + OID_LEN + 64u)

/* M' as pieces (algorithms 22 to 25). prehash is 0 for pure SLH-DSA, when the
 * message is the second piece; otherwise the whole of M' is built in pre. */
static GSEC_Result make_message(uint32_t prehash, const void * data, size_t n,
    const void * ctx, size_t ctx_len, unsigned char pre[PREFIX_LEN],
    SlhdsaPart parts[2], size_t * count) {
  static const unsigned char oid[OID_LEN - 1u] = {
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
  };
  const Prehash * ph;
  unsigned char * at;

  pre[0] = prehash == 0 ? 0 : 1;
  pre[1] = (unsigned char)ctx_len;
  if (ctx_len != 0) {
    memcpy(pre + 2, ctx, ctx_len);
  }
  parts[0].data = pre;
  parts[0].n = 2u + ctx_len;
  if (prehash == 0) {
    parts[1].data = (const unsigned char *)data;
    parts[1].n = n;
    *count = 2;
    return GSEC_OK;
  }
  ph = &prehashes[prehash - 1u];
  at = pre + 2u + ctx_len;
  memcpy(at, oid, sizeof oid);
  at[sizeof oid] = ph->last;
  at += OID_LEN;
  parts[0].n += OID_LEN + ph->digest_len;
  *count = 1;
  switch (prehash) {
  case GSEC_SLHDSA_PREHASH_SHA256:
    return sha256_body(data, n, at);
  case GSEC_SLHDSA_PREHASH_SHA512:
    return sha512_body(data, n, at);
  case GSEC_SLHDSA_PREHASH_SHAKE128:
    shake128((const unsigned char *)data, n, at, ph->digest_len);
    return GSEC_OK;
  default:
    shake256((const unsigned char *)data, n, at, ph->digest_len);
    return GSEC_OK;
  }
}

/* Whether a set may be used with a pre-hash: FIPS 205 section 10.2.2 asks for
 * 8n bits of collision strength. */
static int prehash_fits(const SlhdsaParams * p, uint32_t prehash) {
  return prehash >= 1u && prehash <= GSEC_SLHDSA_PREHASH_COUNT &&
      p->n <= prehashes[prehash - 1u].strength_n;
}

GSEC_OUT_OF_LINE
static GSEC_Result sign_body(uint32_t set, int use_prehash, uint32_t prehash,
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig, size_t sig_len,
    int hedged) {
  const SlhdsaParams * p = slhdsa_lookup(set);
  size_t span = p == NULL ? sk_len : input_span(sk_len, 4u * p->n);
  int sig_in = touches(sig, sig_len, sk, span) ||
      touches(sig, sig_len, data, n) || touches(sig, sig_len, ctx, ctx_len);
  unsigned char pre[PREFIX_LEN];
  unsigned char addrnd[SLHDSA_N_MAX];
  SlhdsaPart parts[2];
  size_t count = 0;
  GSEC_Result result;

  if (p == NULL || sk == NULL || sig == NULL || sig_in ||
      sk_len != 4u * p->n || sig_len != slhdsa_sig_bytes(p) ||
      (data == NULL && n != 0) || (ctx == NULL && ctx_len != 0) ||
      ctx_len > GSEC_SLHDSA_CONTEXT_MAX ||
      (use_prehash && !prehash_fits(p, prehash))) {
    if (!sig_in) {
      wipe_out(sig, sig_len);
    }
    return GSEC_ERR_INVALID;
  }
  result = make_message(use_prehash ? prehash : 0, data, n, ctx, ctx_len, pre,
      parts, &count);
  if (result == GSEC_OK && hedged) {
    result = gsec_random_bytes(addrnd, p->n, NULL);
  }
  if (result == GSEC_OK) {
    result = slhdsa_sign_internal(p, (const unsigned char *)sk, parts, count,
        hedged ? addrnd : NULL, (unsigned char *)sig);
  }
  if (result != GSEC_OK) {
    gsec_wipe(sig, sig_len);
  }
  gsec_wipe(addrnd, sizeof addrnd);
  return result;
}

static GSEC_Result sign(uint32_t set, int use_prehash, uint32_t prehash,
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig, size_t sig_len,
    int hedged) {
  GSEC_Result result = sign_body(set, use_prehash, prehash, sk, sk_len, data, n, ctx, ctx_len, sig, sig_len, hedged);

  scrub_stack();
  return result;
}

static GSEC_Result verify(uint32_t set, int use_prehash, uint32_t prehash,
    const void * pk, size_t pk_len, const void * data, size_t n,
    const void * sig, size_t sig_len, const void * ctx, size_t ctx_len) {
  const SlhdsaParams * p = slhdsa_lookup(set);
  unsigned char pre[PREFIX_LEN];
  SlhdsaPart parts[2];
  size_t count = 0;
  GSEC_Result result;

  if (p == NULL || pk == NULL || sig == NULL || pk_len != 2u * p->n ||
      sig_len != slhdsa_sig_bytes(p) || (data == NULL && n != 0) ||
      (ctx == NULL && ctx_len != 0) || ctx_len > GSEC_SLHDSA_CONTEXT_MAX ||
      (use_prehash && !prehash_fits(p, prehash))) {
    return GSEC_ERR_INVALID;
  }
  result = make_message(use_prehash ? prehash : 0, data, n, ctx, ctx_len, pre,
      parts, &count);
  if (result != GSEC_OK) {
    return result;
  }
  return slhdsa_verify_internal(p, (const unsigned char *)pk, parts, count,
      (const unsigned char *)sig);
}

GSEC_OUT_OF_LINE static GSEC_Result slhdsa_sign_body(uint32_t set,
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig, size_t sig_len) {
  return sign(set, 0, 0, sk, sk_len, data, n, ctx, ctx_len, sig, sig_len, 1);
}

GSEC_ON_PRIVATE_STACK(slhdsa_sign_body, uint32_t, set, const void *, sk, size_t,
    sk_len, const void *, data, size_t, n, const void *, ctx, size_t, ctx_len,
    void *, sig, size_t, sig_len)

GSEC_Result gsec_slhdsa_sign(uint32_t set, const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len, void * sig,
    size_t sig_len) {
  return registers_clear_then(slhdsa_sign_body_private(
      set, sk, sk_len, data, n, ctx, ctx_len, sig, sig_len));
}

GSEC_OUT_OF_LINE static GSEC_Result slhdsa_sign_deterministic_body(uint32_t set,
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig, size_t sig_len) {
  return sign(set, 0, 0, sk, sk_len, data, n, ctx, ctx_len, sig, sig_len, 0);
}

GSEC_ON_PRIVATE_STACK(slhdsa_sign_deterministic_body, uint32_t, set,
    const void *, sk, size_t, sk_len, const void *, data, size_t, n,
    const void *, ctx, size_t, ctx_len, void *, sig, size_t, sig_len)

GSEC_Result gsec_slhdsa_sign_deterministic(uint32_t set, const void * sk,
    size_t sk_len, const void * data, size_t n, const void * ctx,
    size_t ctx_len, void * sig, size_t sig_len) {
  return registers_clear_then(slhdsa_sign_deterministic_body_private(
      set, sk, sk_len, data, n, ctx, ctx_len, sig, sig_len));
}

GSEC_Result gsec_slhdsa_verify(uint32_t set, const void * pk, size_t pk_len,
    const void * data, size_t n, const void * sig, size_t sig_len,
    const void * ctx, size_t ctx_len) {
  return verify(set, 0, 0, pk, pk_len, data, n, sig, sig_len, ctx, ctx_len);
}

GSEC_OUT_OF_LINE static GSEC_Result slhdsa_sign_prehash_body(uint32_t set,
    uint32_t prehash, const void * sk, size_t sk_len, const void * data,
    size_t n, const void * ctx, size_t ctx_len, void * sig, size_t sig_len) {
  return sign(set, 1, prehash, sk, sk_len, data, n, ctx, ctx_len, sig,
      sig_len, 1);
}

GSEC_ON_PRIVATE_STACK(slhdsa_sign_prehash_body, uint32_t, set, uint32_t,
    prehash, const void *, sk, size_t, sk_len, const void *, data, size_t, n,
    const void *, ctx, size_t, ctx_len, void *, sig, size_t, sig_len)

GSEC_Result gsec_slhdsa_sign_prehash(uint32_t set, uint32_t prehash,
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig, size_t sig_len) {
  return registers_clear_then(slhdsa_sign_prehash_body_private(
      set, prehash, sk, sk_len, data, n, ctx, ctx_len, sig, sig_len));
}

GSEC_OUT_OF_LINE static GSEC_Result slhdsa_sign_prehash_deterministic_body(
    uint32_t set, uint32_t prehash, const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len, void * sig,
    size_t sig_len) {
  return sign(set, 1, prehash, sk, sk_len, data, n, ctx, ctx_len, sig,
      sig_len, 0);
}

GSEC_ON_PRIVATE_STACK(slhdsa_sign_prehash_deterministic_body, uint32_t, set,
    uint32_t, prehash, const void *, sk, size_t, sk_len, const void *, data,
    size_t, n, const void *, ctx, size_t, ctx_len, void *, sig, size_t, sig_len)

GSEC_Result gsec_slhdsa_sign_prehash_deterministic(uint32_t set,
    uint32_t prehash, const void * sk, size_t sk_len, const void * data,
    size_t n, const void * ctx, size_t ctx_len, void * sig, size_t sig_len) {
  return registers_clear_then(slhdsa_sign_prehash_deterministic_body_private(
      set, prehash, sk, sk_len, data, n, ctx, ctx_len, sig, sig_len));
}

GSEC_Result gsec_slhdsa_verify_prehash(uint32_t set, uint32_t prehash,
    const void * pk, size_t pk_len, const void * data, size_t n,
    const void * sig, size_t sig_len, const void * ctx, size_t ctx_len) {
  return verify(set, 1, prehash, pk, pk_len, data, n, sig, sig_len, ctx,
      ctx_len);
}
