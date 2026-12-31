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
 * @file mlkem1024.h
 *
 * ML-KEM-1024, as FIPS 203 specifies it: k = 4, eta1 = eta2 = 2, du = 11,
 * dv = 5. It is the ML-KEM set the Commercial National Security Algorithm
 * Suite 2.0 names.
 *
 * The caller is TLS 1.3's SecP384r1MLKEM1024 group (RFC 10024), which
 * concatenates P-384's shared secret (::gsec_ecdh_p384) and then this key
 * exchange's; that combination is the TLS library's, not this one's.
 * ML-KEM-768 is in mlkem768.h, and ML-KEM-512 in mlkem512.h.
 *
 * gsec_mlkem1024_keygen() draws d and z, and encapsulation draws m, from the
 * kernel generator. Key generation also has a form that takes d and z, for a
 * private key kept as its seed. Encapsulation with a given m is not part of
 * this interface: FIPS 203 section 3.3 keeps it for testing.
 *
 * The input checks of section 7 are made on every call. Encapsulation checks
 * the length of the encapsulation key and that each of its coefficients is
 * below q (the modulus check). Decapsulation checks both lengths and that the
 * hash stored in the decapsulation key is SHA3-256 of the encapsulation key
 * inside it (the hash check). A ciphertext that fails to decrypt is not an
 * error: decapsulation returns ::GSEC_OK with the implicit-rejection key, a
 * hash of the ciphertext and the key's secret z, so the result does not tell
 * a peer whether the ciphertext was well formed.
 *
 * No output may share a byte with an input or with another output of the same
 * call. A call given such an overlap returns ::GSEC_ERR_INVALID before it
 * writes anything, and then wipes only the outputs that overlap no input, so
 * a refused call never changes a key or ciphertext it was given. For a
 * length that is wrong, the input is taken to span the longer of the length
 * given and the length the parameter set fixes. Every other failure wipes
 * every output.
 *
 * The outputs are `void *` and carry no capacity, and the calls of the three
 * sets take the same types: each output must have room for this set's length.
 * A buffer sized with another set's length compiles here, and one that is too
 * small is overrun.
 *
 * A key pair used once, as TLS uses one, is wiped by the caller after that use
 * (::gsec_wipe on the decapsulation key). The decapsulation key and the shared
 * secret are secret; the encapsulation key and the ciphertext are not.
 */

#ifndef GHOTI_IO_GSEC_MLKEM1024_H
#define GHOTI_IO_GSEC_MLKEM1024_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Encapsulation key length, 384k + 32. */
#define GSEC_MLKEM1024_EK_LEN 1568u
/** Decapsulation key length, 768k + 96. */
#define GSEC_MLKEM1024_DK_LEN 3168u
/** Ciphertext length, 32(du k + dv). */
#define GSEC_MLKEM1024_CT_LEN 1568u
/** Shared secret length. */
#define GSEC_MLKEM1024_SS_LEN 32u
/** Key generation seed length: d, then z. */
#define GSEC_MLKEM1024_SEED_LEN 64u

/**
 * @brief Generate a key pair (FIPS 203 algorithm 19).
 *
 * @param ek Receives the encapsulation key, ::GSEC_MLKEM1024_EK_LEN bytes.
 * @param dk Receives the decapsulation key, ::GSEC_MLKEM1024_DK_LEN bytes. Must
 *   not overlap @p ek.
 * @return ::GSEC_OK; ::GSEC_ERR_INVALID for a null or overlapping output; or
 *   ::GSEC_ERR_IO when the kernel generator failed. Both outputs are wiped on
 *   failure.
 */
GSEC_API GSEC_Result gsec_mlkem1024_keygen(void * ek, void * dk);

/**
 * @brief Make the key pair a 64-byte seed stands for (FIPS 203 algorithm 16).
 *
 * For a private key that is kept as its seed, the form RFC 9936 gives in a
 * certificate library's private-key structures. FIPS 203 section 3.3 allows
 * the seed to be stored and expanded again; it is as secret as the
 * decapsulation key, and a new one must come from a cryptographic generator.
 * To generate a new pair, call gsec_mlkem1024_keygen().
 *
 * @param seed d followed by z, as that algorithm names them.
 * @param seed_len Its length; anything but ::GSEC_MLKEM1024_SEED_LEN fails.
 * @param ek Receives the encapsulation key, ::GSEC_MLKEM1024_EK_LEN bytes.
 * @param dk Receives the decapsulation key, ::GSEC_MLKEM1024_DK_LEN bytes.
 *   Neither output may overlap @p seed or the other.
 * @return ::GSEC_OK; or ::GSEC_ERR_INVALID for a null argument, an overlap or
 *   a wrong length. A refusal wipes the outputs that do not overlap @p seed.
 */
GSEC_API GSEC_Result gsec_mlkem1024_keygen_from_seed(
    const void * seed, size_t seed_len, void * ek, void * dk);

/**
 * @brief Encapsulate to an encapsulation key (algorithm 20, after the
 *   section 7.2 check).
 *
 * @param ek The peer's encapsulation key.
 * @param ek_len Its length; anything but ::GSEC_MLKEM1024_EK_LEN fails.
 * @param ct Receives the ciphertext, ::GSEC_MLKEM1024_CT_LEN bytes. Must not
 *   overlap @p ek or @p ss.
 * @param ss Receives the shared secret, ::GSEC_MLKEM1024_SS_LEN bytes. Must
 *   not overlap @p ek or @p ct.
 * @return ::GSEC_OK; ::GSEC_ERR_INVALID for a null argument, an overlap, or a
 *   wrong length; ::GSEC_ERR_CORRUPT when a coefficient of the
 *   key is not below q; or ::GSEC_ERR_IO when the kernel generator failed.
 *   @p ct and @p ss are wiped on failure, except one that overlaps @p ek.
 *   The key is copied once, and the copy is both checked and used.
 */
GSEC_API GSEC_Result gsec_mlkem1024_encaps(const void * ek, size_t ek_len,
    void * ct, void * ss);

/**
 * @brief Decapsulate a ciphertext (algorithm 21, after the section 7.3
 *   checks).
 *
 * @param dk The decapsulation key.
 * @param dk_len Its length; anything but ::GSEC_MLKEM1024_DK_LEN fails.
 * @param ct The ciphertext.
 * @param ct_len Its length; anything but ::GSEC_MLKEM1024_CT_LEN fails.
 * @param ss Receives the shared secret, ::GSEC_MLKEM1024_SS_LEN bytes. Must
 *   not overlap @p dk or @p ct.
 * @return ::GSEC_OK, for a ciphertext that decrypts and for one that does not;
 *   ::GSEC_ERR_INVALID for a null argument, an overlap, or a wrong length; or
 *   ::GSEC_ERR_CORRUPT when the key's stored hash is not the hash of its
 *   encapsulation key. @p ss is wiped on failure, except when it overlaps
 *   @p dk or @p ct.
 */
GSEC_API GSEC_Result gsec_mlkem1024_decaps(const void * dk, size_t dk_len,
    const void * ct, size_t ct_len, void * ss);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_MLKEM1024_H */
