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
 * How fast each primitive is, for a person to read. Nothing gates on the
 * figures: they are this machine's. Each row runs for at least
 * BENCH_SECONDS and prints a rate. `make bench` builds and runs it, and
 * `make bench BENCH_ARGS=gcm` prints only the rows whose name holds `gcm`.
 *
 * The AES rows run once for each AES implementation this host can run, named
 * in brackets, and say which ones it cannot. Init would choose only one.
 */

/* clock_gettime is POSIX, and -std=c17 hides it. */
#define _POSIX_C_SOURCE 200809L

#include <ghoti.io/security/security.h>

#include "../src/aes/aes_impl.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BENCH_SECONDS 0.4

static unsigned char input[16384];
static unsigned char output[16384];
static unsigned char key[64];
static unsigned char nonce[16];
static unsigned char tag[64];

static double now(void) {
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static const char * filter;

static int wanted(const char * name) {
  return filter == NULL || strstr(name, filter) != NULL;
}

static GSEC_Aes_Gcm gcm_key;

static void need(GSEC_Result result, const char * name) {
  if (result != GSEC_OK) {
    fprintf(stderr, "bench: %s: %s\n", name, gsec_result_string(result));
    exit(1);
  }
}

/* BODY is one call that gives a GSEC_Result. */
#define RATE(NAME, BODY)                                                      \
  do {                                                                        \
    if (wanted(NAME)) {                                                       \
      double start = now();                                                   \
      double spent = 0;                                                       \
      unsigned long count = 0;                                                \
                                                                              \
      do {                                                                    \
        need((BODY), (NAME));                                                 \
        count++;                                                              \
        spent = now() - start;                                                \
      } while (spent < BENCH_SECONDS);                                        \
      printf("%-34s %12.1f /s %12.1f us\n", (NAME), (double)count / spent,    \
          spent * 1e6 / (double)count);                                       \
      fflush(stdout);                                                         \
    }                                                                         \
  } while (0)

#define BYTES(NAME, N, BODY)                                                  \
  do {                                                                        \
    char label[96];                                                           \
                                                                              \
    snprintf(label, sizeof label, "%s/%lu", (NAME), (unsigned long)(N));      \
    if (wanted(label)) {                                                      \
      double start = now();                                                   \
      double spent = 0;                                                       \
      unsigned long count = 0;                                                \
                                                                              \
      do {                                                                    \
        need((BODY), (NAME));                                                 \
        count++;                                                              \
        spent = now() - start;                                                \
      } while (spent < BENCH_SECONDS);                                        \
      printf("%-34s %12.2f MB/s\n", label,                                    \
          (double)count * (double)(N) / spent / 1e6);                         \
      fflush(stdout);                                                         \
    }                                                                         \
  } while (0)

/* The keys must be real ones: a private result is checked before it is
 * returned. The rows read a key the caller names: n, e and d in hex, one a
 * line, and after them p, q, dP, dQ and qInv for the rows that use a key
 * object. */
static size_t read_hex(FILE * f, unsigned char * out, size_t cap) {
  char line[2100];
  size_t n = 0;
  size_t i;

  if (fgets(line, sizeof line, f) == NULL) {
    return 0;
  }
  for (i = 0; line[i] != 0 && line[i + 1] != 0 && line[i] != '\n'; i += 2) {
    unsigned byte;

    if (n == cap || sscanf(line + i, "%2x", &byte) != 1) {
      return 0;
    }
    out[n++] = (unsigned char)byte;
  }
  return n;
}

static GSEC_Result rsa_make_and_free(const GSEC_RsaPrivateParts * parts) {
  GSEC_RsaPrivateKey * made = NULL;
  GSEC_Result result = gsec_rsa_private_key_new(parts, &made);

  gsec_rsa_private_key_free(made);
  return result;
}

/* A generation's time varies several-fold from one key to the next, so this
 * row is the mean of a stated number of keys and not of a stated time. */
static void rsa_keygen_row(size_t bits, unsigned keys) {
  char name[64];
  double start;
  double spent;
  unsigned i;

  snprintf(name, sizeof name, "rsa-%lu keygen, mean of %u",
      (unsigned long)bits, keys);
  if (!wanted(name)) {
    return;
  }
  start = now();
  for (i = 0; i < keys; i++) {
    GSEC_RsaPrivateKey * made = NULL;

    need(gsec_rsa_keygen(bits, NULL, 0, &made), name);
    gsec_rsa_private_key_free(made);
  }
  spent = now() - start;
  printf("%-34s %12.2f /s %12.1f ms\n", name, (double)keys / spent,
      spent * 1e3 / (double)keys);
  fflush(stdout);
}

static void rsa_rows(const char * path) {
  static unsigned char num[8][512];
  static unsigned char sig[512];
  unsigned char salt[32] = {0};
  size_t len[8];
  unsigned long bits;
  char name[64];
  GSEC_RsaPublicKey * pub = NULL;
  GSEC_RsaPrivateKey * priv = NULL;
  FILE * f = fopen(path, "r");
  int i;

  if (f == NULL) {
    fprintf(stderr, "bench: cannot open %s\n", path);
    exit(1);
  }
  for (i = 0; i < 8; i++) {
    len[i] = read_hex(f, num[i], sizeof num[i]);
  }
  fclose(f);
  if (len[0] == 0 || len[1] == 0 || len[2] == 0) {
    fprintf(stderr, "bench: %s does not hold n, e and d\n", path);
    exit(1);
  }
  bits = (unsigned long)len[0] * 8u;
  snprintf(name, sizeof name, "rsa-%lu pss sign", bits);
  RATE(name, gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256,
      num[0], len[0], num[1], len[1], num[2], len[2], input, 32, sig, len[0],
      salt, sizeof salt));
  need(gsec_rsa_private_pss_sign(GSEC_RSA_SHA256, GSEC_RSA_SHA256, num[0],
      len[0], num[1], len[1], num[2], len[2], input, 32, sig, len[0], salt,
      sizeof salt), name);
  snprintf(name, sizeof name, "rsa-%lu pss verify", bits);
  RATE(name, gsec_rsa_pss_verify(GSEC_RSA_SHA256, GSEC_RSA_SHA256, num[0],
      len[0], num[1], len[1], input, 32, sig, len[0], sizeof salt));
  need(gsec_rsa_public_key_new(num[0], len[0], num[1], len[1], &pub),
      "rsa public key");
  snprintf(name, sizeof name, "rsa-%lu key pss verify", bits);
  RATE(name, gsec_rsa_public_key_pss_verify(pub, GSEC_RSA_SHA256,
      GSEC_RSA_SHA256, input, 32, sig, len[0], sizeof salt));
  if (len[3] != 0) {
    const GSEC_RsaPrivateParts parts = {num[0], len[0], num[1], len[1],
        num[2], len[2], num[3], len[3], num[4], len[4], num[5], len[5],
        num[6], len[6], num[7], len[7]};

    need(gsec_rsa_private_key_new(&parts, &priv), "rsa private key");
    snprintf(name, sizeof name, "rsa-%lu key pss sign", bits);
    RATE(name, gsec_rsa_private_key_pss_sign(priv, GSEC_RSA_SHA256,
        GSEC_RSA_SHA256, input, 32, sig, len[0], salt, sizeof salt));
    need(gsec_rsa_private_key_pss_sign(priv, GSEC_RSA_SHA256, GSEC_RSA_SHA256,
        input, 32, sig, len[0], salt, sizeof salt), name);
    snprintf(name, sizeof name, "rsa-%lu key new", bits);
    RATE(name, rsa_make_and_free(&parts));
  }
  gsec_rsa_private_key_free(priv);
  gsec_rsa_public_key_free(pub);
}

/* What TLS does with a record: seal under a key prepared once. */
static GSEC_Result gcm_prepared(size_t n) {
  return gsec_aes_gcm_seal(&gcm_key, nonce, 12, NULL, 0, input, n, output,
      tag, 16);
}

/* Key generation, signing and verification of every SLH-DSA set. A signature
 * with an `s` set takes longer than the time a row is given, so its row is one
 * operation. */
static void slhdsa_rows(void) {
  static const char * const names[GSEC_SLHDSA_SET_COUNT] = {"sha2-128s",
      "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
      "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s",
      "shake-256f"};
  static unsigned char sig[GSEC_SLHDSA_SIGNATURE_MAX];
  unsigned char pk[GSEC_SLHDSA_PUBLIC_KEY_MAX];
  unsigned char sk[GSEC_SLHDSA_PRIVATE_KEY_MAX];
  unsigned char seed[GSEC_SLHDSA_SEED_MAX] = {1};
  uint32_t set;

  for (set = 1; set <= GSEC_SLHDSA_SET_COUNT; set++) {
    size_t pk_len = gsec_slhdsa_public_key_len(set);
    size_t sk_len = gsec_slhdsa_private_key_len(set);
    size_t sig_len = gsec_slhdsa_signature_len(set);
    size_t seed_len = gsec_slhdsa_seed_len(set);
    char name[64];

    snprintf(name, sizeof name, "slhdsa %s keygen", names[set - 1u]);
    if (filter != NULL && strstr("slhdsa", filter) == NULL &&
        strstr(name, filter) == NULL) {
      continue;
    }
    need(gsec_slhdsa_keygen_from_seed(set, seed, seed_len, pk, pk_len, sk,
        sk_len), name);
    RATE(name, gsec_slhdsa_keygen_from_seed(set, seed, seed_len, pk, pk_len,
        sk, sk_len));
    snprintf(name, sizeof name, "slhdsa %s sign", names[set - 1u]);
    RATE(name, gsec_slhdsa_sign_deterministic(set, sk, sk_len, seed, 32, NULL,
        0, sig, sig_len));
    need(gsec_slhdsa_sign_deterministic(set, sk, sk_len, seed, 32, NULL, 0,
        sig, sig_len), name);
    snprintf(name, sizeof name, "slhdsa %s verify", names[set - 1u]);
    RATE(name, gsec_slhdsa_verify(set, pk, pk_len, seed, 32, sig, sig_len,
        NULL, 0));
  }
}

static void aes_rows(const size_t * sizes, size_t count) {
  unsigned impl;
  size_t i;

  for (impl = 0; impl < AES_IMPL_COUNT; impl++) {
    char name[64];
    const char * why = NULL;
    const char * tagname = aes_impl_name(impl);

    if (!aes_impl_usable(impl, &why) || !aes_impl_force(impl)) {
      snprintf(name, sizeof name, "[%s] aes", tagname);
      if (wanted(name)) {
        printf("[%s] not run here: %s\n", tagname, why);
      }
      continue;
    }
    for (i = 0; i < count; i++) {
      size_t n = sizes[i];

      snprintf(name, sizeof name, "[%s] aes-128-gcm seal", tagname);
      BYTES(name, n, gsec_aes_gcm_encrypt(key, 16, nonce, 12, NULL, 0, input,
          n, output, tag, 16));
      snprintf(name, sizeof name, "[%s] aes-256-gcm seal", tagname);
      BYTES(name, n, gsec_aes_gcm_encrypt(key, 32, nonce, 12, NULL, 0, input,
          n, output, tag, 16));
      need(gsec_aes_gcm_init(&gcm_key, key, 16), "gcm init");
      snprintf(name, sizeof name, "[%s] aes-128-gcm prepared seal", tagname);
      BYTES(name, n, gcm_prepared(n));
      need(gsec_aes_gcm_init(&gcm_key, key, 32), "gcm init");
      snprintf(name, sizeof name, "[%s] aes-256-gcm prepared seal", tagname);
      BYTES(name, n, gcm_prepared(n));
      gsec_aes_gcm_wipe(&gcm_key);
      snprintf(name, sizeof name, "[%s] aes-128-ctr", tagname);
      BYTES(name, n, gsec_aes_ctr(key, 16, nonce, GSEC_AES_CTR_BE, input,
          output, n));
      snprintf(name, sizeof name, "[%s] aes-256-cbc encrypt", tagname);
      BYTES(name, n, gsec_aes_cbc_encrypt(key, 32, nonce, input, n, output));
      snprintf(name, sizeof name, "[%s] aes-256-cbc decrypt", tagname);
      BYTES(name, n, gsec_aes_cbc_decrypt(key, 32, nonce, input, n, output));
    }
  }
  aes_impl_force(AES_IMPL_AUTO);
}

static void brainpool_and_448_rows(void) {
#define BP_ROWS(bits)                                                         \
  do {                                                                        \
    unsigned char priv[GSEC_BRAINPOOLP##bits##R1_LEN];                        \
    unsigned char pub[GSEC_BRAINPOOLP##bits##R1_PUBLIC_LEN];                  \
    unsigned char sig[GSEC_ECDSA_BRAINPOOLP##bits##R1_SIG_LEN];               \
                                                                              \
    RATE("ecdsa brainpoolp" #bits "r1 keygen",                                \
        gsec_ecdsa_brainpoolp##bits##r1_keygen(priv, pub));                   \
    need(gsec_ecdsa_brainpoolp##bits##r1_keygen(priv, pub), "keygen");        \
    RATE("ecdsa brainpoolp" #bits "r1 sign",                                  \
        gsec_ecdsa_brainpoolp##bits##r1_sign(priv, input, 32, sig));          \
    need(gsec_ecdsa_brainpoolp##bits##r1_sign(priv, input, 32, sig), "sign"); \
    RATE("ecdsa brainpoolp" #bits "r1 verify",                                \
        gsec_ecdsa_brainpoolp##bits##r1_verify(pub, input, 32, sig));         \
    RATE("ecdh brainpoolp" #bits "r1 shared",                                 \
        gsec_ecdh_brainpoolp##bits##r1(priv, pub, sig));                      \
    gsec_wipe(priv, sizeof priv);                                             \
  } while (0)
  BP_ROWS(256);
  BP_ROWS(384);
  BP_ROWS(512);
#undef BP_ROWS
  {
    unsigned char seed[GSEC_ED448_LEN];
    unsigned char pub[GSEC_ED448_LEN];
    unsigned char sig[GSEC_ED448_SIG_LEN];
    unsigned char scalar[GSEC_X448_LEN];
    unsigned char point[GSEC_X448_LEN];
    unsigned char shared[GSEC_X448_LEN];

    RATE("ed448 keygen", gsec_ed448_keygen(seed, pub));
    need(gsec_ed448_keygen(seed, pub), "ed448 keygen");
    RATE("ed448 sign", gsec_ed448_sign(seed, input, 32, sig));
    need(gsec_ed448_sign(seed, input, 32, sig), "ed448 sign");
    RATE("ed448 verify", gsec_ed448_verify(pub, input, 32, sig));
    RATE("x448 keygen", gsec_x448_keygen(scalar, point));
    need(gsec_x448_keygen(scalar, point), "x448 keygen");
    RATE("x448 shared", gsec_x448(scalar, point, shared));
    gsec_wipe(seed, sizeof seed);
    gsec_wipe(scalar, sizeof scalar);
    gsec_wipe(shared, sizeof shared);
  }
}

int main(int argc, char ** argv) {
  static const size_t sizes[] = { 64, 1024, 16384 };
  unsigned char pub[96];
  unsigned char sig[96];
  size_t i;
  int arg;

  if (argc > 1 && argv[1][0] != '-') {
    filter = argv[1];
  }
  for (i = 0; i < sizeof key; i++) {
    key[i] = (unsigned char)(i * 7u + 1u);
  }
  aes_rows(sizes, sizeof sizes / sizeof sizes[0]);
  for (i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
    size_t n = sizes[i];

    BYTES("chacha20-poly1305 seal", n, gsec_chacha20_poly1305_encrypt(key,
        nonce, NULL, 0, input, n, output, tag));
    BYTES("sha256", n, gsec_sha256(input, n, tag));
    BYTES("sha512", n, gsec_sha512(input, n, tag));
    BYTES("hmac-sha256", n, gsec_hmac(GSEC_HMAC_SHA256, key, 32, input, n,
        tag));
  }
  RATE("x25519", gsec_x25519_public(key, pub));
  RATE("ed25519 sign", gsec_ed25519_sign(key, input, 32, sig));
  need(gsec_ed25519_public(key, pub), "ed25519 public");
  need(gsec_ed25519_sign(key, input, 32, sig), "ed25519 sign");
  RATE("ed25519 verify", gsec_ed25519_verify(pub, input, 32, sig));
  RATE("ecdh p256", gsec_ecdh_p256_public(key, pub));
  RATE("ecdsa p256 sign", gsec_ecdsa_p256_sign(key, input, 32, sig));
  need(gsec_ecdsa_p256_public(key, pub), "ecdsa p256 public");
  need(gsec_ecdsa_p256_sign(key, input, 32, sig), "ecdsa p256 sign");
  RATE("ecdsa p256 verify", gsec_ecdsa_p256_verify(pub, input, 32, sig));
  RATE("ecdh p384", gsec_ecdh_p384_public(key, pub));
  need(gsec_ecdsa_p384_public(key, pub), "ecdsa p384 public");
  need(gsec_ecdsa_p384_sign(key, input, 32, sig), "ecdsa p384 sign");
  RATE("ecdsa p384 verify", gsec_ecdsa_p384_verify(pub, input, 32, sig));
  RATE("ecdsa p384 sign", gsec_ecdsa_p384_sign(key, input, 32, sig));
  {
    /* The key's bytes with the first cleared, which puts it below the order. */
    unsigned char key521[GSEC_ECDSA_P521_LEN] = {0};
    unsigned char pub521[GSEC_ECDSA_P521_PUBLIC_LEN];
    unsigned char sig521[GSEC_ECDSA_P521_SIG_LEN];

    memcpy(key521 + 2, key, sizeof key521 - 2 < sizeof key ?
        sizeof key521 - 2 : sizeof key);
    RATE("ecdh p521", gsec_ecdh_p521_public(key521, pub521));
    RATE("ecdsa p521 sign", gsec_ecdsa_p521_sign(key521, input, 32, sig521));
    need(gsec_ecdsa_p521_public(key521, pub521), "ecdsa p521 public");
    need(gsec_ecdsa_p521_sign(key521, input, 32, sig521), "ecdsa p521 sign");
    RATE("ecdsa p521 verify",
        gsec_ecdsa_p521_verify(pub521, input, 32, sig521));
  }
  brainpool_and_448_rows();
  {
    static unsigned char ek[GSEC_MLKEM512_EK_LEN];
    static unsigned char dk[GSEC_MLKEM512_DK_LEN];
    static unsigned char ct[GSEC_MLKEM512_CT_LEN];
    unsigned char ss[GSEC_MLKEM512_SS_LEN];

    RATE("mlkem512 keygen", gsec_mlkem512_keygen(ek, dk));
    need(gsec_mlkem512_keygen(ek, dk), "mlkem512 keygen");
    RATE("mlkem512 encaps", gsec_mlkem512_encaps(ek, sizeof ek, ct, ss));
    need(gsec_mlkem512_encaps(ek, sizeof ek, ct, ss), "mlkem512 encaps");
    RATE("mlkem512 decaps", gsec_mlkem512_decaps(dk, sizeof dk, ct,
        sizeof ct, ss));
    gsec_wipe(dk, sizeof dk);
    gsec_wipe(ss, sizeof ss);
  }
  {
    static unsigned char ek[GSEC_MLKEM768_EK_LEN];
    static unsigned char dk[GSEC_MLKEM768_DK_LEN];
    static unsigned char ct[GSEC_MLKEM768_CT_LEN];
    unsigned char ss[GSEC_MLKEM768_SS_LEN];

    RATE("mlkem768 keygen", gsec_mlkem768_keygen(ek, dk));
    need(gsec_mlkem768_keygen(ek, dk), "mlkem768 keygen");
    RATE("mlkem768 encaps", gsec_mlkem768_encaps(ek, sizeof ek, ct, ss));
    need(gsec_mlkem768_encaps(ek, sizeof ek, ct, ss), "mlkem768 encaps");
    RATE("mlkem768 decaps", gsec_mlkem768_decaps(dk, sizeof dk, ct,
        sizeof ct, ss));
    gsec_wipe(dk, sizeof dk);
    gsec_wipe(ss, sizeof ss);
  }
  {
    static unsigned char ek[GSEC_MLKEM1024_EK_LEN];
    static unsigned char dk[GSEC_MLKEM1024_DK_LEN];
    static unsigned char ct[GSEC_MLKEM1024_CT_LEN];
    unsigned char ss[GSEC_MLKEM1024_SS_LEN];

    RATE("mlkem1024 keygen", gsec_mlkem1024_keygen(ek, dk));
    need(gsec_mlkem1024_keygen(ek, dk), "mlkem1024 keygen");
    RATE("mlkem1024 encaps", gsec_mlkem1024_encaps(ek, sizeof ek, ct, ss));
    need(gsec_mlkem1024_encaps(ek, sizeof ek, ct, ss), "mlkem1024 encaps");
    RATE("mlkem1024 decaps", gsec_mlkem1024_decaps(dk, sizeof dk, ct,
        sizeof ct, ss));
    gsec_wipe(dk, sizeof dk);
    gsec_wipe(ss, sizeof ss);
  }
  {
    static unsigned char pk[GSEC_MLDSA87_PK_LEN];
    static unsigned char sk[GSEC_MLDSA87_SK_LEN];
    static unsigned char sig[GSEC_MLDSA87_SIG_LEN];
    unsigned char seed[GSEC_MLDSA_SEED_LEN] = {1};

    need(gsec_mldsa44_keygen_from_seed(seed, pk, sk), "mldsa44 keygen");
    RATE("mldsa44 keygen", gsec_mldsa44_keygen_from_seed(seed, pk, sk));
    /* The signing loop's turns depend on the message, so the message changes
     * from call to call and the rate is the mean over them. */
    RATE("mldsa44 sign", (seed[1]++, gsec_mldsa44_sign_deterministic(sk,
        GSEC_MLDSA44_SK_LEN, seed, sizeof seed, NULL, 0, sig)));
    need(gsec_mldsa44_sign_deterministic(sk, GSEC_MLDSA44_SK_LEN, seed,
        sizeof seed, NULL, 0, sig), "mldsa44 sign");
    RATE("mldsa44 verify", gsec_mldsa44_verify(pk, GSEC_MLDSA44_PK_LEN,
        seed, sizeof seed, sig, GSEC_MLDSA44_SIG_LEN, NULL, 0));
    need(gsec_mldsa65_keygen_from_seed(seed, pk, sk), "mldsa65 keygen");
    RATE("mldsa65 keygen", gsec_mldsa65_keygen_from_seed(seed, pk, sk));
    /* The signing loop's turns depend on the message, so the message changes
     * from call to call and the rate is the mean over them. */
    RATE("mldsa65 sign", (seed[1]++, gsec_mldsa65_sign_deterministic(sk,
        GSEC_MLDSA65_SK_LEN, seed, sizeof seed, NULL, 0, sig)));
    need(gsec_mldsa65_sign_deterministic(sk, GSEC_MLDSA65_SK_LEN, seed,
        sizeof seed, NULL, 0, sig), "mldsa65 sign");
    RATE("mldsa65 verify", gsec_mldsa65_verify(pk, GSEC_MLDSA65_PK_LEN,
        seed, sizeof seed, sig, GSEC_MLDSA65_SIG_LEN, NULL, 0));
    need(gsec_mldsa87_keygen_from_seed(seed, pk, sk), "mldsa87 keygen");
    RATE("mldsa87 keygen", gsec_mldsa87_keygen_from_seed(seed, pk, sk));
    /* The signing loop's turns depend on the message, so the message changes
     * from call to call and the rate is the mean over them. */
    RATE("mldsa87 sign", (seed[1]++, gsec_mldsa87_sign_deterministic(sk,
        GSEC_MLDSA87_SK_LEN, seed, sizeof seed, NULL, 0, sig)));
    need(gsec_mldsa87_sign_deterministic(sk, GSEC_MLDSA87_SK_LEN, seed,
        sizeof seed, NULL, 0, sig), "mldsa87 sign");
    RATE("mldsa87 verify", gsec_mldsa87_verify(pk, GSEC_MLDSA87_PK_LEN,
        seed, sizeof seed, sig, GSEC_MLDSA87_SIG_LEN, NULL, 0));
    gsec_wipe(sk, sizeof sk);
  }
  slhdsa_rows();
  RATE("pbkdf2-sha256 10000, 8-byte pw", gsec_pbkdf2(GSEC_PBKDF2_SHA256, key,
      8, nonce, 16, 10000, tag, 32, NULL));
  RATE("pbkdf2-sha256 1000, 1 KiB pw", gsec_pbkdf2(GSEC_PBKDF2_SHA256, input,
      1024, nonce, 16, 1000, tag, 32, NULL));
  RATE("argon2id 19 MiB t=2 p=1", gsec_argon2(GSEC_ARGON2_ID, key, 8, nonce,
      16, NULL, 0, NULL, 0, 19456, 2, 1, tag, 32, NULL));
  RATE("scrypt 2^14 8 1", gsec_scrypt(key, 8, nonce, 16, 16384, 8, 1, tag,
      32, NULL));
  RATE("bcrypt cost 10", gsec_bcrypt(key, 8, nonce, 16, 10, tag, 24, NULL));
  rsa_keygen_row(2048, 40);
  rsa_keygen_row(3072, 20);
  rsa_keygen_row(4096, 10);
  for (arg = filter != NULL ? 2 : 1; arg < argc; arg++) {
    if (strcmp(argv[arg], "--rsa") == 0 && arg + 1 < argc) {
      arg++;
      rsa_rows(argv[arg]);
    }
  }
  return 0;
}
