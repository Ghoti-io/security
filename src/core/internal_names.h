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
 * Maps every internal name that has external linkage into the version
 * namespace. The shared library hides them. The static archive cannot: a
 * program that links it beside other code with a bn_cmp or an fe25519_mul
 * would get a duplicate, or the wrong one.
 *
 * Every internal header includes this first. `make check-symbols` fails on a
 * name in the archive that is not in the namespace.
 */

#ifndef GHOTI_IO_GSEC_CORE_INTERNAL_NAMES_H
#define GHOTI_IO_GSEC_CORE_INTERNAL_NAMES_H

#include <ghoti.io/security/macros.h>

/// @cond HIDDEN_SYMBOLS

#define aes_arm_ctr32 GHOTIIO_SECURITY(aes_arm_ctr32)
#define aes_arm_decrypt GHOTIIO_SECURITY(aes_arm_decrypt)
#define aes_arm_encrypt GHOTIIO_SECURITY(aes_arm_encrypt)
#define aes_arm_ghash GHOTIIO_SECURITY(aes_arm_ghash)
#define aes_arm_ghash_key GHOTIIO_SECURITY(aes_arm_ghash_key)
#define aes_ctr32 GHOTIIO_SECURITY(aes_ctr32)
#define aes_decrypt_batch GHOTIIO_SECURITY(aes_decrypt_batch)
#define aes_decrypt_blocks GHOTIIO_SECURITY(aes_decrypt_blocks)
#define aes_encrypt_batch GHOTIIO_SECURITY(aes_encrypt_batch)
#define aes_encrypt_blocks GHOTIIO_SECURITY(aes_encrypt_blocks)
#define aes_impl_built GHOTIIO_SECURITY(aes_impl_built)
#define aes_impl_current GHOTIIO_SECURITY(aes_impl_current)
#define aes_impl_decide GHOTIIO_SECURITY(aes_impl_decide)
#define aes_impl_force GHOTIIO_SECURITY(aes_impl_force)
#define aes_impl_name GHOTIIO_SECURITY(aes_impl_name)
#define aes_impl_read_facts GHOTIIO_SECURITY(aes_impl_read_facts)
#define aes_impl_redetect GHOTIIO_SECURITY(aes_impl_redetect)
#define aes_impl_usable GHOTIIO_SECURITY(aes_impl_usable)
#define aes_live GHOTIIO_SECURITY(aes_live)
#define aes_scrub_stack GHOTIIO_SECURITY(aes_scrub_stack)
#define aes_x86_ctr32 GHOTIIO_SECURITY(aes_x86_ctr32)
#define aes_x86_decrypt GHOTIIO_SECURITY(aes_x86_decrypt)
#define aes_x86_encrypt GHOTIIO_SECURITY(aes_x86_encrypt)
#define aes_x86_ghash GHOTIIO_SECURITY(aes_x86_ghash)
#define aes_x86_ghash_key GHOTIIO_SECURITY(aes_x86_ghash_key)
#define aes_x86_vex GHOTIIO_SECURITY(aes_x86_vex)
#define bn_below GHOTIIO_SECURITY(bn_below)
#define bn_cmp GHOTIIO_SECURITY(bn_cmp)
#define bn_fold GHOTIIO_SECURITY(bn_fold)
#define bn_from_be GHOTIIO_SECURITY(bn_from_be)
#define bn_limbs_for GHOTIIO_SECURITY(bn_limbs_for)
#define bn_modexp GHOTIIO_SECURITY(bn_modexp)
#define bn_modexp_ct GHOTIIO_SECURITY(bn_modexp_ct)
#define bn_modinv_ct GHOTIIO_SECURITY(bn_modinv_ct)
#define bn_modmul GHOTIIO_SECURITY(bn_modmul)
#define bn_modsub GHOTIIO_SECURITY(bn_modsub)
#define bn_mont_init GHOTIIO_SECURITY(bn_mont_init)
#define bn_mont_mul GHOTIIO_SECURITY(bn_mont_mul)
#define bn_mul_add GHOTIIO_SECURITY(bn_mul_add)
#define bn_nonzero GHOTIIO_SECURITY(bn_nonzero)
#define bn_reduce GHOTIIO_SECURITY(bn_reduce)
#define bn_rem_ct GHOTIIO_SECURITY(bn_rem_ct)
#define bn_same GHOTIIO_SECURITY(bn_same)
#define bn_to_be GHOTIIO_SECURITY(bn_to_be)
#define ec_burn GHOTIIO_SECURITY(ec_burn)
#define fe25519_add GHOTIIO_SECURITY(fe25519_add)
#define fe25519_cmov GHOTIIO_SECURITY(fe25519_cmov)
#define fe25519_cswap GHOTIIO_SECURITY(fe25519_cswap)
#define fe25519_from_bytes GHOTIIO_SECURITY(fe25519_from_bytes)
#define fe25519_invert GHOTIIO_SECURITY(fe25519_invert)
#define fe25519_mul GHOTIIO_SECURITY(fe25519_mul)
#define fe25519_sq GHOTIIO_SECURITY(fe25519_sq)
#define fe25519_sub GHOTIIO_SECURITY(fe25519_sub)
#define fe25519_to_bytes GHOTIIO_SECURITY(fe25519_to_bytes)
#define fe_p256_add GHOTIIO_SECURITY(fe_p256_add)
#define FE_P256_B GHOTIIO_SECURITY(FE_P256_B)
#define fe_p256_cmov GHOTIIO_SECURITY(fe_p256_cmov)
#define fe_p256_from_bytes GHOTIIO_SECURITY(fe_p256_from_bytes)
#define fe_p256_inv GHOTIIO_SECURITY(fe_p256_inv)
#define fe_p256_mul GHOTIIO_SECURITY(fe_p256_mul)
#define fe_p256_set_u32 GHOTIIO_SECURITY(fe_p256_set_u32)
#define fe_p256_sqr GHOTIIO_SECURITY(fe_p256_sqr)
#define fe_p256_sub GHOTIIO_SECURITY(fe_p256_sub)
#define fe_p256_to_bytes GHOTIIO_SECURITY(fe_p256_to_bytes)
#define fe_p384_add GHOTIIO_SECURITY(fe_p384_add)
#define FE_P384_B GHOTIIO_SECURITY(FE_P384_B)
#define fe_p384_cmov GHOTIIO_SECURITY(fe_p384_cmov)
#define fe_p384_from_bytes GHOTIIO_SECURITY(fe_p384_from_bytes)
#define fe_p384_inv GHOTIIO_SECURITY(fe_p384_inv)
#define fe_p384_mul GHOTIIO_SECURITY(fe_p384_mul)
#define fe_p384_set_u32 GHOTIIO_SECURITY(fe_p384_set_u32)
#define fe_p384_sqr GHOTIIO_SECURITY(fe_p384_sqr)
#define fe_p384_sub GHOTIIO_SECURITY(fe_p384_sub)
#define fe_p384_to_bytes GHOTIIO_SECURITY(fe_p384_to_bytes)
#define ghash_absorb GHOTIIO_SECURITY(ghash_absorb)
#define ghash_key GHOTIIO_SECURITY(ghash_key)
#define ghash_lengths GHOTIIO_SECURITY(ghash_lengths)
#define ghash_store GHOTIIO_SECURITY(ghash_store)
#define keccak_f1600 GHOTIIO_SECURITY(keccak_f1600)
#define keccak_rho_offsets GHOTIIO_SECURITY(keccak_rho_offsets)
#define keccak_round_constants GHOTIIO_SECURITY(keccak_round_constants)
#define mldsa44_params GHOTIIO_SECURITY(mldsa44_params)
#define mldsa65_params GHOTIIO_SECURITY(mldsa65_params)
#define mldsa87_params GHOTIIO_SECURITY(mldsa87_params)
#define mldsa_decompose GHOTIIO_SECURITY(mldsa_decompose)
#define mldsa_exceeds GHOTIIO_SECURITY(mldsa_exceeds)
#define mldsa_expand_mask_poly GHOTIIO_SECURITY(mldsa_expand_mask_poly)
#define mldsa_hint_pack GHOTIIO_SECURITY(mldsa_hint_pack)
#define mldsa_hint_unpack GHOTIIO_SECURITY(mldsa_hint_unpack)
#define mldsa_invntt GHOTIIO_SECURITY(mldsa_invntt)
#define mldsa_keygen_internal GHOTIIO_SECURITY(mldsa_keygen_internal)
#define mldsa_mont_reduce GHOTIIO_SECURITY(mldsa_mont_reduce)
#define mldsa_ntt GHOTIIO_SECURITY(mldsa_ntt)
#define mldsa_pack GHOTIIO_SECURITY(mldsa_pack)
#define mldsa_pointwise_acc GHOTIIO_SECURITY(mldsa_pointwise_acc)
#define mldsa_power2round GHOTIIO_SECURITY(mldsa_power2round)
#define mldsa_public_internal GHOTIIO_SECURITY(mldsa_public_internal)
#define mldsa_rej_bounded_poly GHOTIIO_SECURITY(mldsa_rej_bounded_poly)
#define mldsa_rej_ntt_poly GHOTIIO_SECURITY(mldsa_rej_ntt_poly)
#define mldsa_sample_in_ball GHOTIIO_SECURITY(mldsa_sample_in_ball)
#define mldsa_sign_internal GHOTIIO_SECURITY(mldsa_sign_internal)
#define mldsa_sign_mu GHOTIIO_SECURITY(mldsa_sign_mu)
#define mldsa_to_mont GHOTIIO_SECURITY(mldsa_to_mont)
#define mldsa_unpack GHOTIIO_SECURITY(mldsa_unpack)
#define mldsa_use_hint GHOTIIO_SECURITY(mldsa_use_hint)
#define mldsa_verify_internal GHOTIIO_SECURITY(mldsa_verify_internal)
#define mldsa_verify_mu GHOTIIO_SECURITY(mldsa_verify_mu)
#define mldsa_zetas GHOTIIO_SECURITY(mldsa_zetas)
#define mlkem768_check_dk GHOTIIO_SECURITY(mlkem768_check_dk)
#define mlkem768_check_ek GHOTIIO_SECURITY(mlkem768_check_ek)
#define mlkem768_decaps_internal GHOTIIO_SECURITY(mlkem768_decaps_internal)
#define mlkem768_encaps_internal GHOTIIO_SECURITY(mlkem768_encaps_internal)
#define mlkem768_keygen_internal GHOTIIO_SECURITY(mlkem768_keygen_internal)
#define mlkem_compress GHOTIIO_SECURITY(mlkem_compress)
#define mlkem_decompress GHOTIIO_SECURITY(mlkem_decompress)
#define mlkem_gammas GHOTIIO_SECURITY(mlkem_gammas)
#define mlkem_invntt GHOTIIO_SECURITY(mlkem_invntt)
#define mlkem_ntt GHOTIIO_SECURITY(mlkem_ntt)
#define mlkem_reduce GHOTIIO_SECURITY(mlkem_reduce)
#define mlkem_zetas GHOTIIO_SECURITY(mlkem_zetas)
#define P256_COMB GHOTIIO_SECURITY(P256_COMB)
#define P256_ODD GHOTIIO_SECURITY(P256_ODD)
#define p256_verify_vartime GHOTIIO_SECURITY(p256_verify_vartime)
#define p256_point_affine GHOTIIO_SECURITY(p256_point_affine)
#define p256_point_decode GHOTIIO_SECURITY(p256_point_decode)
#define p256_scalarmult GHOTIIO_SECURITY(p256_scalarmult)
#define p256_scalarmult_base GHOTIIO_SECURITY(p256_scalarmult_base)
#define p256_scalarmult_base_proj GHOTIIO_SECURITY(p256_scalarmult_base_proj)
#define p256_scalarmult_proj GHOTIIO_SECURITY(p256_scalarmult_proj)
#define P384_COMB GHOTIIO_SECURITY(P384_COMB)
#define P384_ODD GHOTIIO_SECURITY(P384_ODD)
#define p384_verify_vartime GHOTIIO_SECURITY(p384_verify_vartime)
#define p384_point_affine GHOTIIO_SECURITY(p384_point_affine)
#define p384_point_decode GHOTIIO_SECURITY(p384_point_decode)
#define p384_scalarmult GHOTIIO_SECURITY(p384_scalarmult)
#define p384_scalarmult_base GHOTIIO_SECURITY(p384_scalarmult_base)
#define p384_scalarmult_base_proj GHOTIIO_SECURITY(p384_scalarmult_base_proj)
#define p384_scalarmult_proj GHOTIIO_SECURITY(p384_scalarmult_proj)
#define rfc6979_bits2int GHOTIIO_SECURITY(rfc6979_bits2int)
#define rfc6979_digest_len GHOTIIO_SECURITY(rfc6979_digest_len)
#define rfc6979_init GHOTIIO_SECURITY(rfc6979_init)
#define rfc6979_next GHOTIIO_SECURITY(rfc6979_next)
#define rfc6979_reject GHOTIIO_SECURITY(rfc6979_reject)
#define rsa_blinded GHOTIIO_SECURITY(rsa_blinded)
#define rsa_em_shape GHOTIIO_SECURITY(rsa_em_shape)
#define rsa_hash_one GHOTIIO_SECURITY(rsa_hash_one)
#define rsa_is_product GHOTIIO_SECURITY(rsa_is_product)
#define rsa_load_private GHOTIIO_SECURITY(rsa_load_private)
#define rsa_load_public GHOTIIO_SECURITY(rsa_load_public)
#define rsa_mgf1 GHOTIIO_SECURITY(rsa_mgf1)
#define rsa_private_exp GHOTIIO_SECURITY(rsa_private_exp)
#define rsa_private_key_new_internal \
  GHOTIIO_SECURITY(rsa_private_key_new_internal)
#define rsa_public_init GHOTIIO_SECURITY(rsa_public_init)
#define rsa_public_key_new_internal \
  GHOTIIO_SECURITY(rsa_public_key_new_internal)
#define rsa_publish GHOTIIO_SECURITY(rsa_publish)
#define sc_p256_add GHOTIIO_SECURITY(sc_p256_add)
#define sc_p256_cmov GHOTIIO_SECURITY(sc_p256_cmov)
#define sc_p256_gt_half GHOTIIO_SECURITY(sc_p256_gt_half)
#define sc_p256_inv GHOTIIO_SECURITY(sc_p256_inv)
#define sc_p256_lt_n GHOTIIO_SECURITY(sc_p256_lt_n)
#define sc_p256_mul GHOTIIO_SECURITY(sc_p256_mul)
#define sc_p256_reduce_bytes GHOTIIO_SECURITY(sc_p256_reduce_bytes)
#define sc_p256_set_bytes GHOTIIO_SECURITY(sc_p256_set_bytes)
#define sc_p256_sub GHOTIIO_SECURITY(sc_p256_sub)
#define sc_p256_to_bytes GHOTIIO_SECURITY(sc_p256_to_bytes)
#define sc_p384_add GHOTIIO_SECURITY(sc_p384_add)
#define sc_p384_cmov GHOTIIO_SECURITY(sc_p384_cmov)
#define sc_p384_gt_half GHOTIIO_SECURITY(sc_p384_gt_half)
#define sc_p384_inv GHOTIIO_SECURITY(sc_p384_inv)
#define sc_p384_lt_n GHOTIIO_SECURITY(sc_p384_lt_n)
#define sc_p384_mul GHOTIIO_SECURITY(sc_p384_mul)
#define sc_p384_reduce_bytes GHOTIIO_SECURITY(sc_p384_reduce_bytes)
#define sc_p384_set_bytes GHOTIIO_SECURITY(sc_p384_set_bytes)
#define sc_p384_sub GHOTIIO_SECURITY(sc_p384_sub)
#define sc_p384_to_bytes GHOTIIO_SECURITY(sc_p384_to_bytes)
#define sha3_256 GHOTIIO_SECURITY(sha3_256)
#define sha3_512 GHOTIIO_SECURITY(sha3_512)
#define sha3_absorb GHOTIIO_SECURITY(sha3_absorb)
#define sha3_finish GHOTIIO_SECURITY(sha3_finish)
#define sha3_init GHOTIIO_SECURITY(sha3_init)
#define sha3_squeeze GHOTIIO_SECURITY(sha3_squeeze)
#define sha3_wipe GHOTIIO_SECURITY(sha3_wipe)
#define shake128 GHOTIIO_SECURITY(shake128)
#define shake256 GHOTIIO_SECURITY(shake256)

/// @endcond

#endif /* GHOTI_IO_GSEC_CORE_INTERNAL_NAMES_H */
