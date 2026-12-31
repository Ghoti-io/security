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
 * @file namespace.h
 *
 * Maps every public name of this library into its version namespace.
 *
 * Kept in one file rather than beside each declaration: a type rename has to
 * be in effect before any struct tag that uses the name, and an internal
 * header may define such a tag without including the public header that
 * declares the typedef.
 *
 * `make check-symbols` fails if an exported symbol is missing from this list.
 */

#ifndef GHOTI_IO_GSEC_NAMESPACE_H
#define GHOTI_IO_GSEC_NAMESPACE_H

#include <ghoti.io/security/libver.h>

/// @cond HIDDEN_SYMBOLS

/* Public types. GCU_* names are cutil's; cutil has already renamed them. */
#define GSEC_Aes GHOTIIO_SECURITY(GSEC_Aes)
#define GSEC_Aes_Ctr GHOTIIO_SECURITY(GSEC_Aes_Ctr)
#define GSEC_Aes_Gcm GHOTIIO_SECURITY(GSEC_Aes_Gcm)
#define GSEC_Allocator GHOTIIO_SECURITY(GSEC_Allocator)
#define GSEC_Hmac GHOTIIO_SECURITY(GSEC_Hmac)
#define GSEC_Limits GHOTIIO_SECURITY(GSEC_Limits)
#define GSEC_Md5 GHOTIIO_SECURITY(GSEC_Md5)
#define GSEC_Result GHOTIIO_SECURITY(GSEC_Result)
#define GSEC_RsaPrivateKey GHOTIIO_SECURITY(GSEC_RsaPrivateKey)
#define GSEC_RsaPrivateParts GHOTIIO_SECURITY(GSEC_RsaPrivateParts)
#define GSEC_RsaPublicKey GHOTIIO_SECURITY(GSEC_RsaPublicKey)
#define GSEC_Sha1 GHOTIIO_SECURITY(GSEC_Sha1)
#define GSEC_Sha224 GHOTIIO_SECURITY(GSEC_Sha224)
#define GSEC_Sha256 GHOTIIO_SECURITY(GSEC_Sha256)
#define GSEC_Keccak GHOTIIO_SECURITY(GSEC_Keccak)
#define GSEC_Sha3_224 GHOTIIO_SECURITY(GSEC_Sha3_224)
#define GSEC_Sha3_256 GHOTIIO_SECURITY(GSEC_Sha3_256)
#define GSEC_Sha3_384 GHOTIIO_SECURITY(GSEC_Sha3_384)
#define GSEC_Sha3_512 GHOTIIO_SECURITY(GSEC_Sha3_512)
#define GSEC_Shake128 GHOTIIO_SECURITY(GSEC_Shake128)
#define GSEC_Shake256 GHOTIIO_SECURITY(GSEC_Shake256)
#define GSEC_Sha384 GHOTIIO_SECURITY(GSEC_Sha384)
#define GSEC_Sha512 GHOTIIO_SECURITY(GSEC_Sha512)
#define GSEC_Sha512_256 GHOTIIO_SECURITY(GSEC_Sha512_256)

#define gsec_aes_kw_wrap GHOTIIO_SECURITY(gsec_aes_kw_wrap)
#define gsec_aes_kw_unwrap GHOTIIO_SECURITY(gsec_aes_kw_unwrap)
#define gsec_aes_kwp_wrap GHOTIIO_SECURITY(gsec_aes_kwp_wrap)
#define gsec_aes_kwp_unwrap GHOTIIO_SECURITY(gsec_aes_kwp_unwrap)
#define gsec_x963kdf GHOTIIO_SECURITY(gsec_x963kdf)
#define gsec_aes_decrypt GHOTIIO_SECURITY(gsec_aes_decrypt)
#define gsec_aes_decrypt_block GHOTIIO_SECURITY(gsec_aes_decrypt_block)
#define gsec_aes_encrypt GHOTIIO_SECURITY(gsec_aes_encrypt)
#define gsec_aes_encrypt_block GHOTIIO_SECURITY(gsec_aes_encrypt_block)
#define gsec_aes_encrypt_init GHOTIIO_SECURITY(gsec_aes_encrypt_init)
#define gsec_aes_encrypt_wipe GHOTIIO_SECURITY(gsec_aes_encrypt_wipe)
#define gsec_aes_ctr GHOTIIO_SECURITY(gsec_aes_ctr)
#define gsec_aes_ctr_init GHOTIIO_SECURITY(gsec_aes_ctr_init)
#define gsec_aes_ctr_update GHOTIIO_SECURITY(gsec_aes_ctr_update)
#define gsec_aes_ctr_wipe GHOTIIO_SECURITY(gsec_aes_ctr_wipe)
#define gsec_aes_cbc_decrypt GHOTIIO_SECURITY(gsec_aes_cbc_decrypt)
#define gsec_argon2 GHOTIIO_SECURITY(gsec_argon2)
#define gsec_argon2_phc GHOTIIO_SECURITY(gsec_argon2_phc)
#define gsec_argon2_phc_verify GHOTIIO_SECURITY(gsec_argon2_phc_verify)
#define gsec_argon2_version GHOTIIO_SECURITY(gsec_argon2_version)
#define gsec_bcrypt GHOTIIO_SECURITY(gsec_bcrypt)
#define gsec_bcrypt_2a GHOTIIO_SECURITY(gsec_bcrypt_2a)
#define gsec_bcrypt_2x GHOTIIO_SECURITY(gsec_bcrypt_2x)
#define gsec_aes_cbc_encrypt GHOTIIO_SECURITY(gsec_aes_cbc_encrypt)
#define gsec_aes_gcm_decrypt GHOTIIO_SECURITY(gsec_aes_gcm_decrypt)
#define gsec_aes_gcm_encrypt GHOTIIO_SECURITY(gsec_aes_gcm_encrypt)
#define gsec_aes_gcm_init GHOTIIO_SECURITY(gsec_aes_gcm_init)
#define gsec_aes_gcm_open GHOTIIO_SECURITY(gsec_aes_gcm_open)
#define gsec_aes_gcm_seal GHOTIIO_SECURITY(gsec_aes_gcm_seal)
#define gsec_aes_gcm_wipe GHOTIIO_SECURITY(gsec_aes_gcm_wipe)
#define gsec_chacha20_poly1305_decrypt GHOTIIO_SECURITY(gsec_chacha20_poly1305_decrypt)
#define gsec_chacha20_poly1305_encrypt GHOTIIO_SECURITY(gsec_chacha20_poly1305_encrypt)
#define gsec_des_cbc_decrypt GHOTIIO_SECURITY(gsec_des_cbc_decrypt)
#define gsec_des_cbc_encrypt GHOTIIO_SECURITY(gsec_des_cbc_encrypt)
#define gsec_des_decrypt GHOTIIO_SECURITY(gsec_des_decrypt)
#define gsec_des_ede2_cbc_decrypt GHOTIIO_SECURITY(gsec_des_ede2_cbc_decrypt)
#define gsec_des_ede2_cbc_encrypt GHOTIIO_SECURITY(gsec_des_ede2_cbc_encrypt)
#define gsec_des_ede2_decrypt GHOTIIO_SECURITY(gsec_des_ede2_decrypt)
#define gsec_des_ede2_encrypt GHOTIIO_SECURITY(gsec_des_ede2_encrypt)
#define gsec_des_ede3_cbc_decrypt GHOTIIO_SECURITY(gsec_des_ede3_cbc_decrypt)
#define gsec_des_ede3_cbc_encrypt GHOTIIO_SECURITY(gsec_des_ede3_cbc_encrypt)
#define gsec_des_ede3_decrypt GHOTIIO_SECURITY(gsec_des_ede3_decrypt)
#define gsec_des_ede3_encrypt GHOTIIO_SECURITY(gsec_des_ede3_encrypt)
#define gsec_des_encrypt GHOTIIO_SECURITY(gsec_des_encrypt)
#define gsec_ecdsa_p256_public GHOTIIO_SECURITY(gsec_ecdsa_p256_public)
#define gsec_ecdsa_p256_sign GHOTIIO_SECURITY(gsec_ecdsa_p256_sign)
#define gsec_ecdsa_p256_verify GHOTIIO_SECURITY(gsec_ecdsa_p256_verify)
#define gsec_ecdsa_p384_public GHOTIIO_SECURITY(gsec_ecdsa_p384_public)
#define gsec_ecdsa_p384_sign GHOTIIO_SECURITY(gsec_ecdsa_p384_sign)
#define gsec_ecdsa_p384_verify GHOTIIO_SECURITY(gsec_ecdsa_p384_verify)
#define gsec_ecdsa_p521_public GHOTIIO_SECURITY(gsec_ecdsa_p521_public)
#define gsec_ecdsa_p521_sign GHOTIIO_SECURITY(gsec_ecdsa_p521_sign)
#define gsec_ecdsa_p521_verify GHOTIIO_SECURITY(gsec_ecdsa_p521_verify)
#define gsec_ecdh_p256_keygen GHOTIIO_SECURITY(gsec_ecdh_p256_keygen)
#define gsec_ecdh_p384_keygen GHOTIIO_SECURITY(gsec_ecdh_p384_keygen)
#define gsec_ecdh_p521_keygen GHOTIIO_SECURITY(gsec_ecdh_p521_keygen)
#define gsec_ecdsa_p256_keygen GHOTIIO_SECURITY(gsec_ecdsa_p256_keygen)
#define gsec_ecdsa_p256_sign_digest                                            \
  GHOTIIO_SECURITY(gsec_ecdsa_p256_sign_digest)
#define gsec_ecdsa_p256_verify_digest                                          \
  GHOTIIO_SECURITY(gsec_ecdsa_p256_verify_digest)
#define gsec_ecdsa_p384_keygen GHOTIIO_SECURITY(gsec_ecdsa_p384_keygen)
#define gsec_ecdsa_p384_sign_digest                                            \
  GHOTIIO_SECURITY(gsec_ecdsa_p384_sign_digest)
#define gsec_ecdsa_p384_verify_digest                                          \
  GHOTIIO_SECURITY(gsec_ecdsa_p384_verify_digest)
#define gsec_ecdsa_p521_keygen GHOTIIO_SECURITY(gsec_ecdsa_p521_keygen)
#define gsec_ecdsa_p521_sign_digest                                            \
  GHOTIIO_SECURITY(gsec_ecdsa_p521_sign_digest)
#define gsec_ecdsa_p521_verify_digest                                          \
  GHOTIIO_SECURITY(gsec_ecdsa_p521_verify_digest)
#define gsec_ed25519_keygen GHOTIIO_SECURITY(gsec_ed25519_keygen)
#define gsec_x25519_keygen GHOTIIO_SECURITY(gsec_x25519_keygen)
#define gsec_mldsa44_keygen GHOTIIO_SECURITY(gsec_mldsa44_keygen)
#define gsec_mldsa44_keygen_from_seed GHOTIIO_SECURITY(gsec_mldsa44_keygen_from_seed)
#define gsec_mldsa44_public GHOTIIO_SECURITY(gsec_mldsa44_public)
#define gsec_mldsa44_sign GHOTIIO_SECURITY(gsec_mldsa44_sign)
#define gsec_mldsa44_sign_deterministic GHOTIIO_SECURITY(gsec_mldsa44_sign_deterministic)
#define gsec_mldsa44_verify GHOTIIO_SECURITY(gsec_mldsa44_verify)
#define gsec_mldsa65_keygen GHOTIIO_SECURITY(gsec_mldsa65_keygen)
#define gsec_mldsa65_keygen_from_seed GHOTIIO_SECURITY(gsec_mldsa65_keygen_from_seed)
#define gsec_mldsa65_public GHOTIIO_SECURITY(gsec_mldsa65_public)
#define gsec_mldsa65_sign GHOTIIO_SECURITY(gsec_mldsa65_sign)
#define gsec_mldsa65_sign_deterministic GHOTIIO_SECURITY(gsec_mldsa65_sign_deterministic)
#define gsec_mldsa65_verify GHOTIIO_SECURITY(gsec_mldsa65_verify)
#define gsec_mldsa87_keygen GHOTIIO_SECURITY(gsec_mldsa87_keygen)
#define gsec_mldsa87_keygen_from_seed GHOTIIO_SECURITY(gsec_mldsa87_keygen_from_seed)
#define gsec_mldsa87_public GHOTIIO_SECURITY(gsec_mldsa87_public)
#define gsec_mldsa87_sign GHOTIIO_SECURITY(gsec_mldsa87_sign)
#define gsec_mldsa87_sign_deterministic GHOTIIO_SECURITY(gsec_mldsa87_sign_deterministic)
#define gsec_mldsa87_verify GHOTIIO_SECURITY(gsec_mldsa87_verify)
#define gsec_slhdsa_keygen GHOTIIO_SECURITY(gsec_slhdsa_keygen)
#define gsec_slhdsa_keygen_from_seed GHOTIIO_SECURITY(gsec_slhdsa_keygen_from_seed)
#define gsec_slhdsa_private_key_len GHOTIIO_SECURITY(gsec_slhdsa_private_key_len)
#define gsec_slhdsa_public GHOTIIO_SECURITY(gsec_slhdsa_public)
#define gsec_slhdsa_public_key_len GHOTIIO_SECURITY(gsec_slhdsa_public_key_len)
#define gsec_slhdsa_seed_len GHOTIIO_SECURITY(gsec_slhdsa_seed_len)
#define gsec_slhdsa_sign GHOTIIO_SECURITY(gsec_slhdsa_sign)
#define gsec_slhdsa_sign_deterministic GHOTIIO_SECURITY(gsec_slhdsa_sign_deterministic)
#define gsec_slhdsa_sign_prehash GHOTIIO_SECURITY(gsec_slhdsa_sign_prehash)
#define gsec_slhdsa_sign_prehash_deterministic GHOTIIO_SECURITY(gsec_slhdsa_sign_prehash_deterministic)
#define gsec_slhdsa_signature_len GHOTIIO_SECURITY(gsec_slhdsa_signature_len)
#define gsec_slhdsa_verify GHOTIIO_SECURITY(gsec_slhdsa_verify)
#define gsec_slhdsa_verify_prehash GHOTIIO_SECURITY(gsec_slhdsa_verify_prehash)
#define gsec_mlkem1024_decaps GHOTIIO_SECURITY(gsec_mlkem1024_decaps)
#define gsec_mlkem1024_encaps GHOTIIO_SECURITY(gsec_mlkem1024_encaps)
#define gsec_mlkem1024_keygen GHOTIIO_SECURITY(gsec_mlkem1024_keygen)
#define gsec_mlkem1024_keygen_from_seed \
  GHOTIIO_SECURITY(gsec_mlkem1024_keygen_from_seed)
#define gsec_mlkem512_decaps GHOTIIO_SECURITY(gsec_mlkem512_decaps)
#define gsec_mlkem512_encaps GHOTIIO_SECURITY(gsec_mlkem512_encaps)
#define gsec_mlkem512_keygen GHOTIIO_SECURITY(gsec_mlkem512_keygen)
#define gsec_mlkem512_keygen_from_seed \
  GHOTIIO_SECURITY(gsec_mlkem512_keygen_from_seed)
#define gsec_mlkem768_decaps GHOTIIO_SECURITY(gsec_mlkem768_decaps)
#define gsec_mlkem768_encaps GHOTIIO_SECURITY(gsec_mlkem768_encaps)
#define gsec_mlkem768_keygen GHOTIIO_SECURITY(gsec_mlkem768_keygen)
#define gsec_mlkem768_keygen_from_seed \
  GHOTIIO_SECURITY(gsec_mlkem768_keygen_from_seed)
#define gsec_ecdh_p256 GHOTIIO_SECURITY(gsec_ecdh_p256)
#define gsec_ecdh_p256_public GHOTIIO_SECURITY(gsec_ecdh_p256_public)
#define gsec_ecdh_brainpoolp256r1 GHOTIIO_SECURITY(gsec_ecdh_brainpoolp256r1)
#define gsec_ecdh_brainpoolp256r1_public GHOTIIO_SECURITY(gsec_ecdh_brainpoolp256r1_public)
#define gsec_ecdh_brainpoolp256r1_keygen GHOTIIO_SECURITY(gsec_ecdh_brainpoolp256r1_keygen)
#define gsec_ecdsa_brainpoolp256r1_public GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp256r1_public)
#define gsec_ecdsa_brainpoolp256r1_keygen GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp256r1_keygen)
#define gsec_ecdsa_brainpoolp256r1_sign GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp256r1_sign)
#define gsec_ecdsa_brainpoolp256r1_sign_digest GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp256r1_sign_digest)
#define gsec_ecdsa_brainpoolp256r1_verify GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp256r1_verify)
#define gsec_ecdsa_brainpoolp256r1_verify_digest GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp256r1_verify_digest)
#define gsec_ecdh_brainpoolp384r1 GHOTIIO_SECURITY(gsec_ecdh_brainpoolp384r1)
#define gsec_ecdh_brainpoolp384r1_public GHOTIIO_SECURITY(gsec_ecdh_brainpoolp384r1_public)
#define gsec_ecdh_brainpoolp384r1_keygen GHOTIIO_SECURITY(gsec_ecdh_brainpoolp384r1_keygen)
#define gsec_ecdsa_brainpoolp384r1_public GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp384r1_public)
#define gsec_ecdsa_brainpoolp384r1_keygen GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp384r1_keygen)
#define gsec_ecdsa_brainpoolp384r1_sign GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp384r1_sign)
#define gsec_ecdsa_brainpoolp384r1_sign_digest GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp384r1_sign_digest)
#define gsec_ecdsa_brainpoolp384r1_verify GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp384r1_verify)
#define gsec_ecdsa_brainpoolp384r1_verify_digest GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp384r1_verify_digest)
#define gsec_ecdh_brainpoolp512r1 GHOTIIO_SECURITY(gsec_ecdh_brainpoolp512r1)
#define gsec_ecdh_brainpoolp512r1_public GHOTIIO_SECURITY(gsec_ecdh_brainpoolp512r1_public)
#define gsec_ecdh_brainpoolp512r1_keygen GHOTIIO_SECURITY(gsec_ecdh_brainpoolp512r1_keygen)
#define gsec_ecdsa_brainpoolp512r1_public GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp512r1_public)
#define gsec_ecdsa_brainpoolp512r1_keygen GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp512r1_keygen)
#define gsec_ecdsa_brainpoolp512r1_sign GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp512r1_sign)
#define gsec_ecdsa_brainpoolp512r1_sign_digest GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp512r1_sign_digest)
#define gsec_ecdsa_brainpoolp512r1_verify GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp512r1_verify)
#define gsec_ecdsa_brainpoolp512r1_verify_digest GHOTIIO_SECURITY(gsec_ecdsa_brainpoolp512r1_verify_digest)
#define gsec_ed448_public GHOTIIO_SECURITY(gsec_ed448_public)
#define gsec_ed448_keygen GHOTIIO_SECURITY(gsec_ed448_keygen)
#define gsec_ed448_sign GHOTIIO_SECURITY(gsec_ed448_sign)
#define gsec_ed448_verify GHOTIIO_SECURITY(gsec_ed448_verify)
#define gsec_ed448_ctx_sign GHOTIIO_SECURITY(gsec_ed448_ctx_sign)
#define gsec_ed448_ctx_verify GHOTIIO_SECURITY(gsec_ed448_ctx_verify)
#define gsec_ed448_ph_sign GHOTIIO_SECURITY(gsec_ed448_ph_sign)
#define gsec_ed448_ph_verify GHOTIIO_SECURITY(gsec_ed448_ph_verify)
#define gsec_x448 GHOTIIO_SECURITY(gsec_x448)
#define gsec_x448_public GHOTIIO_SECURITY(gsec_x448_public)
#define gsec_x448_keygen GHOTIIO_SECURITY(gsec_x448_keygen)
#define gsec_ecdh_p384 GHOTIIO_SECURITY(gsec_ecdh_p384)
#define gsec_ecdh_p384_public GHOTIIO_SECURITY(gsec_ecdh_p384_public)
#define gsec_ecdh_p521 GHOTIIO_SECURITY(gsec_ecdh_p521)
#define gsec_ecdh_p521_public GHOTIIO_SECURITY(gsec_ecdh_p521_public)
#define gsec_ed25519_ctx_sign GHOTIIO_SECURITY(gsec_ed25519_ctx_sign)
#define gsec_ed25519_ctx_verify GHOTIIO_SECURITY(gsec_ed25519_ctx_verify)
#define gsec_ed25519_ph_sign GHOTIIO_SECURITY(gsec_ed25519_ph_sign)
#define gsec_ed25519_ph_verify GHOTIIO_SECURITY(gsec_ed25519_ph_verify)
#define gsec_ed25519_public GHOTIIO_SECURITY(gsec_ed25519_public)
#define gsec_ed25519_sign GHOTIIO_SECURITY(gsec_ed25519_sign)
#define gsec_ed25519_verify GHOTIIO_SECURITY(gsec_ed25519_verify)
#define gsec_allocator_default GHOTIIO_SECURITY(gsec_allocator_default)
#define gsec_equal GHOTIIO_SECURITY(gsec_equal)
#define gsec_hmac GHOTIIO_SECURITY(gsec_hmac)
#define gsec_hmac_final GHOTIIO_SECURITY(gsec_hmac_final)
#define gsec_hmac_init GHOTIIO_SECURITY(gsec_hmac_init)
#define gsec_hmac_update GHOTIIO_SECURITY(gsec_hmac_update)
#define gsec_hmac_verify GHOTIIO_SECURITY(gsec_hmac_verify)
#define gsec_hkdf GHOTIIO_SECURITY(gsec_hkdf)
#define gsec_hkdf_expand GHOTIIO_SECURITY(gsec_hkdf_expand)
#define gsec_hkdf_extract GHOTIIO_SECURITY(gsec_hkdf_extract)
#define gsec_limits_default GHOTIIO_SECURITY(gsec_limits_default)
#define gsec_md5 GHOTIIO_SECURITY(gsec_md5)
#define gsec_md5_final GHOTIIO_SECURITY(gsec_md5_final)
#define gsec_md5_init GHOTIIO_SECURITY(gsec_md5_init)
#define gsec_md5_update GHOTIIO_SECURITY(gsec_md5_update)
#define gsec_pbkdf2 GHOTIIO_SECURITY(gsec_pbkdf2)
#define gsec_poison GHOTIIO_SECURITY(gsec_poison)
#define gsec_private_stack_disable GHOTIIO_SECURITY(gsec_private_stack_disable)
#define gsec_private_stack_prepare GHOTIIO_SECURITY(gsec_private_stack_prepare)
#define gsec_registers_clear GHOTIIO_SECURITY(gsec_registers_clear)
#define gsec_random_bytes GHOTIIO_SECURITY(gsec_random_bytes)
#define gsec_random_open GHOTIIO_SECURITY(gsec_random_open)
#define gsec_rc2_cbc_decrypt GHOTIIO_SECURITY(gsec_rc2_cbc_decrypt)
#define gsec_rc2_cbc_encrypt GHOTIIO_SECURITY(gsec_rc2_cbc_encrypt)
#define gsec_rc2_decrypt GHOTIIO_SECURITY(gsec_rc2_decrypt)
#define gsec_rc2_encrypt GHOTIIO_SECURITY(gsec_rc2_encrypt)
#define gsec_rc4 GHOTIIO_SECURITY(gsec_rc4)
#define gsec_result_string GHOTIIO_SECURITY(gsec_result_string)
#define gsec_rsa_oaep_decrypt GHOTIIO_SECURITY(gsec_rsa_oaep_decrypt)
#define gsec_rsa_oaep_encrypt GHOTIIO_SECURITY(gsec_rsa_oaep_encrypt)
#define gsec_rsa_oaep_mgf_decrypt GHOTIIO_SECURITY(gsec_rsa_oaep_mgf_decrypt)
#define gsec_rsa_oaep_mgf_encrypt GHOTIIO_SECURITY(gsec_rsa_oaep_mgf_encrypt)
#define gsec_rsa_pkcs1_v15_decrypt GHOTIIO_SECURITY(gsec_rsa_pkcs1_v15_decrypt)
#define gsec_rsa_pkcs1_v15_decrypt_fixed                                       \
  GHOTIIO_SECURITY(gsec_rsa_pkcs1_v15_decrypt_fixed)
#define gsec_rsa_pkcs1_v15_decrypt_implicit                                    \
  GHOTIIO_SECURITY(gsec_rsa_pkcs1_v15_decrypt_implicit)
#define gsec_rsa_pkcs1_v15_encrypt GHOTIIO_SECURITY(gsec_rsa_pkcs1_v15_encrypt)
#define gsec_rsa_pkcs1_v15_verify GHOTIIO_SECURITY(gsec_rsa_pkcs1_v15_verify)
#define gsec_rsa_pkcs1_v15_verify_digest                                       \
  GHOTIIO_SECURITY(gsec_rsa_pkcs1_v15_verify_digest)
#define gsec_rsa_private_key_pkcs1_v15_sign_digest                             \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pkcs1_v15_sign_digest)
#define gsec_rsa_private_key_pss_sign_digest                                   \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pss_sign_digest)
#define gsec_rsa_private_key_pss_sign_digest_random                            \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pss_sign_digest_random)
#define gsec_rsa_private_pkcs1_v15_sign GHOTIIO_SECURITY(gsec_rsa_private_pkcs1_v15_sign)
#define gsec_rsa_private_pkcs1_v15_sign_digest                                 \
  GHOTIIO_SECURITY(gsec_rsa_private_pkcs1_v15_sign_digest)
#define gsec_rsa_private_pss_sign GHOTIIO_SECURITY(gsec_rsa_private_pss_sign)
#define gsec_rsa_private_pss_sign_digest                                       \
  GHOTIIO_SECURITY(gsec_rsa_private_pss_sign_digest)
#define gsec_rsa_private_pss_sign_digest_random                                \
  GHOTIIO_SECURITY(gsec_rsa_private_pss_sign_digest_random)
#define gsec_rsa_private_pss_sign_random                                       \
  GHOTIIO_SECURITY(gsec_rsa_private_pss_sign_random)
#define gsec_rsa_pss_verify GHOTIIO_SECURITY(gsec_rsa_pss_verify)
#define gsec_rsa_pss_verify_digest GHOTIIO_SECURITY(gsec_rsa_pss_verify_digest)
#define gsec_rsa_public_key_new GHOTIIO_SECURITY(gsec_rsa_public_key_new)
#define gsec_rsa_public_key_free GHOTIIO_SECURITY(gsec_rsa_public_key_free)
#define gsec_rsa_public_key_pkcs1_v15_verify_digest                            \
  GHOTIIO_SECURITY(gsec_rsa_public_key_pkcs1_v15_verify_digest)
#define gsec_rsa_public_key_pss_verify_digest                                  \
  GHOTIIO_SECURITY(gsec_rsa_public_key_pss_verify_digest)
#define gsec_rsa_public_key_size GHOTIIO_SECURITY(gsec_rsa_public_key_size)
#define gsec_rsa_public_key_pkcs1_v15_verify                                   \
  GHOTIIO_SECURITY(gsec_rsa_public_key_pkcs1_v15_verify)
#define gsec_rsa_public_key_pss_verify                                         \
  GHOTIIO_SECURITY(gsec_rsa_public_key_pss_verify)
#define gsec_rsa_public_key_pkcs1_v15_encrypt                                  \
  GHOTIIO_SECURITY(gsec_rsa_public_key_pkcs1_v15_encrypt)
#define gsec_rsa_public_key_oaep_encrypt                                       \
  GHOTIIO_SECURITY(gsec_rsa_public_key_oaep_encrypt)
#define gsec_rsa_keygen GHOTIIO_SECURITY(gsec_rsa_keygen)
#define gsec_rsa_private_key_export                                            \
  GHOTIIO_SECURITY(gsec_rsa_private_key_export)
#define gsec_rsa_private_key_new GHOTIIO_SECURITY(gsec_rsa_private_key_new)
#define gsec_rsa_private_key_free GHOTIIO_SECURITY(gsec_rsa_private_key_free)
#define gsec_rsa_private_key_size GHOTIIO_SECURITY(gsec_rsa_private_key_size)
#define gsec_rsa_private_key_pkcs1_v15_sign                                    \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pkcs1_v15_sign)
#define gsec_rsa_private_key_pss_sign                                          \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pss_sign)
#define gsec_rsa_private_key_pss_sign_random                                   \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pss_sign_random)
#define gsec_rsa_private_key_pkcs1_v15_decrypt                                 \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pkcs1_v15_decrypt)
#define gsec_rsa_private_key_pkcs1_v15_decrypt_fixed                           \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pkcs1_v15_decrypt_fixed)
#define gsec_rsa_private_key_pkcs1_v15_decrypt_implicit                        \
  GHOTIIO_SECURITY(gsec_rsa_private_key_pkcs1_v15_decrypt_implicit)
#define gsec_rsa_private_key_oaep_decrypt                                      \
  GHOTIIO_SECURITY(gsec_rsa_private_key_oaep_decrypt)
#define gsec_scrypt GHOTIIO_SECURITY(gsec_scrypt)
#define gsec_selftest GHOTIIO_SECURITY(gsec_selftest)
#define gsec_sha1 GHOTIIO_SECURITY(gsec_sha1)
#define gsec_sha1_final GHOTIIO_SECURITY(gsec_sha1_final)
#define gsec_sha1_init GHOTIIO_SECURITY(gsec_sha1_init)
#define gsec_sha1_update GHOTIIO_SECURITY(gsec_sha1_update)
#define gsec_sha224 GHOTIIO_SECURITY(gsec_sha224)
#define gsec_sha224_final GHOTIIO_SECURITY(gsec_sha224_final)
#define gsec_sha224_init GHOTIIO_SECURITY(gsec_sha224_init)
#define gsec_sha224_update GHOTIIO_SECURITY(gsec_sha224_update)
#define gsec_sha256 GHOTIIO_SECURITY(gsec_sha256)
#define gsec_sha256_final GHOTIIO_SECURITY(gsec_sha256_final)
#define gsec_sha256_init GHOTIIO_SECURITY(gsec_sha256_init)
#define gsec_sha256_update GHOTIIO_SECURITY(gsec_sha256_update)
#define gsec_sha3_224 GHOTIIO_SECURITY(gsec_sha3_224)
#define gsec_sha3_224_final GHOTIIO_SECURITY(gsec_sha3_224_final)
#define gsec_sha3_224_init GHOTIIO_SECURITY(gsec_sha3_224_init)
#define gsec_sha3_224_update GHOTIIO_SECURITY(gsec_sha3_224_update)
#define gsec_sha3_256 GHOTIIO_SECURITY(gsec_sha3_256)
#define gsec_sha3_256_final GHOTIIO_SECURITY(gsec_sha3_256_final)
#define gsec_sha3_256_init GHOTIIO_SECURITY(gsec_sha3_256_init)
#define gsec_sha3_256_update GHOTIIO_SECURITY(gsec_sha3_256_update)
#define gsec_sha3_384 GHOTIIO_SECURITY(gsec_sha3_384)
#define gsec_sha3_384_final GHOTIIO_SECURITY(gsec_sha3_384_final)
#define gsec_sha3_384_init GHOTIIO_SECURITY(gsec_sha3_384_init)
#define gsec_sha3_384_update GHOTIIO_SECURITY(gsec_sha3_384_update)
#define gsec_sha3_512 GHOTIIO_SECURITY(gsec_sha3_512)
#define gsec_sha3_512_final GHOTIIO_SECURITY(gsec_sha3_512_final)
#define gsec_sha3_512_init GHOTIIO_SECURITY(gsec_sha3_512_init)
#define gsec_sha3_512_update GHOTIIO_SECURITY(gsec_sha3_512_update)
#define gsec_shake128 GHOTIIO_SECURITY(gsec_shake128)
#define gsec_shake128_final GHOTIIO_SECURITY(gsec_shake128_final)
#define gsec_shake128_init GHOTIIO_SECURITY(gsec_shake128_init)
#define gsec_shake128_squeeze GHOTIIO_SECURITY(gsec_shake128_squeeze)
#define gsec_shake128_update GHOTIIO_SECURITY(gsec_shake128_update)
#define gsec_shake256 GHOTIIO_SECURITY(gsec_shake256)
#define gsec_shake256_final GHOTIIO_SECURITY(gsec_shake256_final)
#define gsec_shake256_init GHOTIIO_SECURITY(gsec_shake256_init)
#define gsec_shake256_squeeze GHOTIIO_SECURITY(gsec_shake256_squeeze)
#define gsec_shake256_update GHOTIIO_SECURITY(gsec_shake256_update)
#define gsec_sha384 GHOTIIO_SECURITY(gsec_sha384)
#define gsec_sha384_final GHOTIIO_SECURITY(gsec_sha384_final)
#define gsec_sha384_init GHOTIIO_SECURITY(gsec_sha384_init)
#define gsec_sha384_update GHOTIIO_SECURITY(gsec_sha384_update)
#define gsec_sha512 GHOTIIO_SECURITY(gsec_sha512)
#define gsec_sha512_256 GHOTIIO_SECURITY(gsec_sha512_256)
#define gsec_sha512_256_final GHOTIIO_SECURITY(gsec_sha512_256_final)
#define gsec_sha512_256_init GHOTIIO_SECURITY(gsec_sha512_256_init)
#define gsec_sha512_256_update GHOTIIO_SECURITY(gsec_sha512_256_update)
#define gsec_sha512_final GHOTIIO_SECURITY(gsec_sha512_final)
#define gsec_sha512_init GHOTIIO_SECURITY(gsec_sha512_init)
#define gsec_sha512_update GHOTIIO_SECURITY(gsec_sha512_update)
#define gsec_unpoison GHOTIIO_SECURITY(gsec_unpoison)
#define gsec_version_number GHOTIIO_SECURITY(gsec_version_number)
#define gsec_version_string GHOTIIO_SECURITY(gsec_version_string)
#define gsec_wipe GHOTIIO_SECURITY(gsec_wipe)
#define gsec_x25519 GHOTIIO_SECURITY(gsec_x25519)
#define gsec_x25519_public GHOTIIO_SECURITY(gsec_x25519_public)

/// @endcond

#endif /* GHOTI_IO_GSEC_NAMESPACE_H */
