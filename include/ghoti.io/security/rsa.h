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
 * @file rsa.h
 *
 * RSA key generation, signatures and encryption. FIPS 186-5 keys, PKCS#1 v1.5
 * and PSS signatures, and PKCS#1 v1.5 and OAEP encryption.
 *
 * The modulus is at most 4096 bits. A leading zero byte is ignored, which
 * is how an ASN.1 integer is written when its top bit is set. The
 * signature is the same length as the modulus after those zeros are
 * removed. PKCS#1 v1.5 accepts only the DER DigestInfo, including the
 * NULL, and at least eight 0xff padding bytes. PSS takes the salt length
 * as a parameter and encodes one bit shorter than the modulus, which is
 * what RFC 8017 specifies. MD5 and SHA-1 are accepted so an old
 * certificate can be checked and then rejected for the algorithm.
 *
 * The DigestInfo of a SHA-3 carries the NULL parameters, as that of a SHA-2
 * does and as OpenSSL writes it, and one without is refused. RFC 9688, which
 * names the SHA-3 for CMS, says that an AlgorithmIdentifier has no
 * parameters; it does not define the DigestInfo inside the padding.
 *
 * The hashes are MD5, SHA-1, SHA-224 to SHA-512, the four SHA-3 (RFC 9688),
 * and, for PSS alone, SHAKE128 and SHAKE256 (RFC 8702). With a SHAKE the
 * digest is 32 or 64 bytes, the mask is that SHAKE's own output rather than
 * MGF1, and @p hash and @p mgf_hash must be the same id; any other pairing
 * is ::GSEC_ERR_INVALID. RFC 8702 also sets the salt to the digest length,
 * which the salt parameter leaves to the caller. PKCS#1 v1.5 and OAEP have no
 * SHAKE form, and refuse one with ::GSEC_ERR_INVALID.
 *
 * Signing takes the private exponent as well as the public exponent. The
 * exponentiation does not branch on the private exponent, and each
 * signature is blinded with a fresh value from the kernel generator. The
 * blinding does not change the signature bytes: they are still the
 * encoded message raised to the private exponent. The PSS salt is the
 * caller's, the same rule as every other nonce in this library. A
 * modulus past 4096 bits is rejected.
 *
 * Each sign and verify operation also comes in a digest form, ending in
 * _digest, which takes the digest of the message and not the message: for a
 * caller that hashes a large or external document itself, or is handed the
 * hash. The digest must be exactly as long as the digest of the hash named,
 * and any other length is ::GSEC_ERR_INVALID. For the same input it gives the
 * result of the message form, byte for byte where no randomness is drawn. The
 * library cannot tell which hash made a digest, so the caller must name the one
 * that did.
 *
 * A call that takes the private key uses about 26 KB of stack, and needs all
 * of it even when it refuses its arguments, because it clears the stack below
 * itself before it returns, whatever it did. That includes making a private
 * key object.
 *
 * Encryption uses the same modulus rules. PKCS#1 v1.5 type 2 is what TLS
 * 1.2 RSA key transport decrypts. Neither the time it takes nor its result
 * says whether the padding was good. Do not use it for a new design. A new RSA
 * encryption is OAEP. A new key agreement is X25519 or P-256. A new RSA
 * signature is PSS, with SHA-256 or stronger. MD5 and SHA-1 are for
 * checking an old signature and then rejecting the algorithm.
 * The label hash and the MGF1 hash are separate on
 * ::gsec_rsa_oaep_mgf_encrypt. ::gsec_rsa_oaep_encrypt uses one hash for
 * both, which is what TLS does.
 *
 * Every operation comes in two forms. The one-shot functions take the key as
 * byte strings; their private operations have only d, so they are a single
 * exponentiation modulo n. The other form uses a key object, made once from
 * the key and used for any number of operations: ::GSEC_RsaPublicKey keeps
 * what a public operation would otherwise compute again on every call, and
 * ::GSEC_RsaPrivateKey holds the primes too and uses the Chinese remainder
 * theorem, which makes a private operation several times faster. The two forms
 * give the same answers, byte for byte where no randomness is drawn. A private
 * result of either form is checked with the public exponent before anything is
 * made of it, so a fault in the arithmetic is an error and not an answer.
 *
 * A key object is not changed after it is made, and any number of threads may
 * use one at the same time.
 */

#ifndef GHOTI_IO_GSEC_RSA_H
#define GHOTI_IO_GSEC_RSA_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** MD5. Not collision resistant. */
#define GSEC_RSA_MD5 1u

/** SHA-1. Not collision resistant. */
#define GSEC_RSA_SHA1 2u

/** SHA-256. */
#define GSEC_RSA_SHA256 3u

/** SHA-384. */
#define GSEC_RSA_SHA384 4u

/** SHA-512. */
#define GSEC_RSA_SHA512 5u

/** SHA-224. */
#define GSEC_RSA_SHA224 6u

/** SHA3-224. */
#define GSEC_RSA_SHA3_224 7u

/** SHA3-256. */
#define GSEC_RSA_SHA3_256 8u

/** SHA3-384. */
#define GSEC_RSA_SHA3_384 9u

/** SHA3-512. */
#define GSEC_RSA_SHA3_512 10u

/** SHAKE128 with 32 bytes of output, for PSS only (RFC 8702). */
#define GSEC_RSA_SHAKE128 11u

/** SHAKE256 with 64 bytes of output, for PSS only (RFC 8702). */
#define GSEC_RSA_SHAKE256 12u

/** Largest modulus, in bytes, after a leading zero is removed. */
#define GSEC_RSA_MODULUS_MAX 512u

/**
 * Largest public exponent, in bytes, after leading zeros are removed. The
 * work of a verification is proportional to this length and the peer picks
 * it, so a longer one is ::GSEC_ERR_LIMIT. Keys in use have an exponent of
 * 65537 or 3.
 */
#define GSEC_RSA_EXPONENT_MAX 8u

/**
 * The most bytes ::gsec_rsa_private_key_export writes for any key, so that a
 * buffer of this size always serves.
 */
#define GSEC_RSA_PRIVATE_KEY_EXPORT_MAX (5u * GSEC_RSA_MODULUS_MAX + 16u)

/** A public key, made by ::gsec_rsa_public_key_new. */
typedef struct GSEC_RsaPublicKey GSEC_RsaPublicKey;

/** A private key, made by ::gsec_rsa_private_key_new or ::gsec_rsa_keygen. */
typedef struct GSEC_RsaPrivateKey GSEC_RsaPrivateKey;

/**
 * @brief The numbers of a private key, as ::gsec_rsa_private_key_new takes
 * them.
 *
 * These are the fields of RFC 8017's RSAPrivateKey (appendix A.1.2), for a key
 * with two primes. Each is big-endian, and a leading 0x00, which an ASN.1
 * integer has when its top bit is set, is ignored.
 */
typedef struct {
  const void * n;     /**< Modulus. */
  size_t n_len;       /**< Length of @p n. */
  const void * e;     /**< Public exponent. */
  size_t e_len;       /**< Length of @p e. */
  const void * d;     /**< Private exponent. */
  size_t d_len;       /**< Length of @p d. */
  const void * p;     /**< First prime, prime1. */
  size_t p_len;       /**< Length of @p p. */
  const void * q;     /**< Second prime, prime2. */
  size_t q_len;       /**< Length of @p q. */
  const void * dp;    /**< d mod (p - 1), exponent1. */
  size_t dp_len;      /**< Length of @p dp. */
  const void * dq;    /**< d mod (q - 1), exponent2. */
  size_t dq_len;      /**< Length of @p dq. */
  const void * qinv;  /**< 1 / q mod p, the coefficient. */
  size_t qinv_len;    /**< Length of @p qinv. */
} GSEC_RsaPrivateParts;

/**
 * @brief Verify an RSASSA-PKCS1-v1_5 signature.
 *
 * @param hash One of the GSEC_RSA_ hash ids above, other than the two
 *   SHAKEs.
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian. It must be odd, at least 3, and at
 *   most ::GSEC_RSA_EXPONENT_MAX bytes.
 * @param e_len Length of @p e.
 * @param msg Message. NULL only when @p msg_len is 0.
 * @param msg_len Message length in bytes.
 * @param sig Signature, big-endian, the same length as the modulus after
 *   a leading zero is removed.
 * @param sig_len Length of @p sig.
 * @return ::GSEC_OK, ::GSEC_ERR_MISMATCH, ::GSEC_ERR_INVALID, or
 *   ::GSEC_ERR_LIMIT.
 */
GSEC_API GSEC_Result gsec_rsa_pkcs1_v15_verify(uint32_t hash, const void * n,
    size_t n_len, const void * e, size_t e_len, const void * msg,
    size_t msg_len, const void * sig, size_t sig_len);

/**
 * @brief Verify an RSASSA-PSS signature.
 *
 * @p mgf_hash is the MGF1 hash. TLS uses the same hash as @p hash, and
 * the salt length equal to that hash's digest length.
 *
 * @param hash The message hash. Any of the GSEC_RSA_ hash ids above.
 * @param mgf_hash The MGF1 hash. The same set, except that a SHAKE goes
 *   only with itself.
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian. It must be odd, at least 3, and at
 *   most ::GSEC_RSA_EXPONENT_MAX bytes.
 * @param e_len Length of @p e.
 * @param msg Message. NULL only when @p msg_len is 0.
 * @param msg_len Message length in bytes.
 * @param sig Signature, big-endian.
 * @param sig_len Length of @p sig.
 * @param salt_len Expected salt length in bytes.
 * @return ::GSEC_OK, ::GSEC_ERR_MISMATCH, ::GSEC_ERR_INVALID, or
 *   ::GSEC_ERR_LIMIT.
 */
GSEC_API GSEC_Result gsec_rsa_pss_verify(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * msg, size_t msg_len, const void * sig, size_t sig_len,
    size_t salt_len);

/**
 * @brief ::gsec_rsa_pkcs1_v15_verify over a digest of the message.
 *
 * MD5 and SHA-1 digests are accepted, so an old signature can be identified
 * before it is rejected, and so is a key of any length up to the limit,
 * shorter than 2048 bits included. A caller that must not rely on such a
 * signature refuses the hash or the length itself.
 *
 * @param hash The hash that made @p digest.
 * @param digest The digest. It is never NULL.
 * @param digest_len Its length, which must be that hash's.
 * @return The results of ::gsec_rsa_pkcs1_v15_verify, and
 *   ::GSEC_ERR_INVALID for a wrong @p digest_len. The other arguments are
 *   that function's.
 */
GSEC_API GSEC_Result gsec_rsa_pkcs1_v15_verify_digest(uint32_t hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * digest, size_t digest_len, const void * sig, size_t sig_len);

/**
 * @brief ::gsec_rsa_pss_verify over a digest of the message.
 *
 * @p digest and @p digest_len are as ::gsec_rsa_pkcs1_v15_verify_digest takes
 * them, and the other arguments and results are ::gsec_rsa_pss_verify's.
 */
GSEC_API GSEC_Result gsec_rsa_pss_verify_digest(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * digest, size_t digest_len, const void * sig,
    size_t sig_len, size_t salt_len);

/**
 * @brief Sign with RSASSA-PKCS1-v1_5.
 *
 * A new RSA signature is ::gsec_rsa_private_pss_sign_random.
 *
 * @param hash The message hash, SHA-224 to SHA-512 or a SHA-3. MD5 and SHA-1
 *   are ::GSEC_ERR_UNSUPPORTED: they verify, so an old signature can be
 *   identified, and nothing new is signed with a hash that collides.
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian. It must be odd, at least 3, and at
 *   most ::GSEC_RSA_EXPONENT_MAX bytes.
 *   Blinding raises the random factor to this exponent.
 * @param e_len Length of @p e.
 * @param d Private exponent, big-endian. A leading 0x00 is ignored. The
 *   integer must be nonzero and strictly less than the modulus. Up to
 *   eight leading zero bytes are accepted; a longer buffer is
 *   ::GSEC_ERR_LIMIT.
 * @param d_len Length of @p d.
 * @param msg Message. NULL only when @p msg_len is 0. Hashed before
 *   @p sig is written, so the two may alias.
 * @param msg_len Message length in bytes.
 * @param sig Signature buffer. Its length is the modulus length after a
 *   leading zero is removed. A failure after that length has been checked
 *   wipes the buffer. A failure before it - a bad argument, or the wrong
 *   length - leaves it alone, because its size is then not known.
 * @param sig_len Length of @p sig. Any other length is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT,
 *   ::GSEC_ERR_UNSUPPORTED, ::GSEC_ERR_IO, or ::GSEC_ERR_INTERNAL. ::GSEC_ERR_IO means the kernel generator
 *   failed. ::GSEC_ERR_INTERNAL means eight blinding values were unusable.
 */
GSEC_API GSEC_Result gsec_rsa_private_pkcs1_v15_sign(uint32_t hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * d, size_t d_len, const void * msg, size_t msg_len,
    void * sig, size_t sig_len);

/**
 * @brief Sign with RSASSA-PSS.
 *
 * @p salt is the caller's nonce. An empty salt is @p salt_len 0, and
 * @p salt may be NULL in that case. TLS uses @p mgf_hash equal to
 * @p hash and a salt as long as the digest. A caller with no reason to
 * choose the salt wants ::gsec_rsa_private_pss_sign_random.
 *
 * @param hash The message hash, SHA-224 to SHA-512, a SHA-3 or a SHAKE. MD5
 *   and SHA-1 are ::GSEC_ERR_UNSUPPORTED, as for
 *   ::gsec_rsa_private_pkcs1_v15_sign.
 * @param mgf_hash The MGF1 hash. Any id ::gsec_rsa_pss_verify takes, except
 *   that a SHAKE goes only with itself: if either of @p hash and @p mgf_hash
 *   is a SHAKE, the two must be the same id, and anything else is
 *   ::GSEC_ERR_INVALID.
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian. Odd and at least 3.
 * @param e_len Length of @p e.
 * @param d Private exponent, big-endian. Same rules as
 *   ::gsec_rsa_private_pkcs1_v15_sign.
 * @param d_len Length of @p d.
 * @param msg Message. NULL only when @p msg_len is 0.
 * @param msg_len Message length in bytes.
 * @param sig Signature buffer, wiped on failure by the same rule.
 * @param sig_len Length of @p sig, the stripped modulus length.
 * @param salt Salt bytes. NULL only when @p salt_len is 0.
 * @param salt_len Salt length in bytes.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT,
 *   ::GSEC_ERR_UNSUPPORTED, ::GSEC_ERR_IO, or ::GSEC_ERR_INTERNAL.
 */
GSEC_API GSEC_Result gsec_rsa_private_pss_sign(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * d, size_t d_len, const void * msg,
    size_t msg_len, void * sig, size_t sig_len, const void * salt,
    size_t salt_len);

/**
 * @brief Sign with RSASSA-PSS and a salt from the kernel generator.
 *
 * The salt is as long as the digest of @p hash, which is the length TLS
 * requires, so ::gsec_rsa_pss_verify takes that length. Every other argument
 * is ::gsec_rsa_private_pss_sign's.
 *
 * @param hash The message hash.
 * @param mgf_hash The MGF1 hash.
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian.
 * @param e_len Length of @p e.
 * @param d Private exponent, big-endian.
 * @param d_len Length of @p d.
 * @param msg Message. NULL only when @p msg_len is 0.
 * @param msg_len Message length in bytes.
 * @param sig Signature buffer, wiped on failure by the same rule.
 * @param sig_len Length of @p sig, the stripped modulus length.
 * @return What ::gsec_rsa_private_pss_sign returns. ::GSEC_ERR_IO also means
 *   the salt could not be drawn.
 */
GSEC_API GSEC_Result gsec_rsa_private_pss_sign_random(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * d, size_t d_len, const void * msg,
    size_t msg_len, void * sig, size_t sig_len);

/**
 * @brief ::gsec_rsa_private_pkcs1_v15_sign over a digest of the message.
 *
 * MD5 and SHA-1 are ::GSEC_ERR_UNSUPPORTED, as for a message. @p digest may
 * alias @p sig. The other arguments are that function's.
 *
 * @param hash The hash that made @p digest.
 * @param digest The digest. It is never NULL.
 * @param digest_len Its length, which must be that hash's; any other is
 *   ::GSEC_ERR_INVALID, and @p sig is wiped.
 * @return The results of ::gsec_rsa_private_pkcs1_v15_sign.
 */
GSEC_API GSEC_Result gsec_rsa_private_pkcs1_v15_sign_digest(uint32_t hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * d, size_t d_len, const void * digest, size_t digest_len,
    void * sig, size_t sig_len);

/**
 * @brief ::gsec_rsa_private_pss_sign over a digest of the message.
 *
 * @p digest and @p digest_len are as
 * ::gsec_rsa_private_pkcs1_v15_sign_digest takes them; the salt is the
 * caller's, and the other arguments and results are
 * ::gsec_rsa_private_pss_sign's.
 */
GSEC_API GSEC_Result gsec_rsa_private_pss_sign_digest(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * d, size_t d_len, const void * digest,
    size_t digest_len, void * sig, size_t sig_len, const void * salt,
    size_t salt_len);

/**
 * @brief ::gsec_rsa_private_pss_sign_random over a digest of the message.
 *
 * The salt is from the kernel generator and is as long as the digest.
 * @p digest and @p digest_len are as
 * ::gsec_rsa_private_pkcs1_v15_sign_digest takes them.
 */
GSEC_API GSEC_Result gsec_rsa_private_pss_sign_digest_random(uint32_t hash,
    uint32_t mgf_hash, const void * n, size_t n_len, const void * e,
    size_t e_len, const void * d, size_t d_len, const void * digest,
    size_t digest_len, void * sig, size_t sig_len);

/**
 * @brief Encrypt with RSAES-PKCS1-v1_5.
 *
 * Do not use this for a new design. A new encryption is
 * ::gsec_rsa_oaep_encrypt. A new key agreement is X25519 or P-256. The
 * padding is random nonzero bytes from the kernel generator. The
 * message must be at least eleven bytes shorter than the stripped
 * modulus.
 *
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian. Odd and at least 3.
 * @param e_len Length of @p e.
 * @param msg Message. NULL only when @p msg_len is 0.
 * @param msg_len Message length in bytes.
 * @param out Ciphertext buffer, the stripped modulus length. Wiped on
 *   failure.
 * @param out_len Length of @p out. Any other length is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT, or
 *   ::GSEC_ERR_IO.
 */
GSEC_API GSEC_Result gsec_rsa_pkcs1_v15_encrypt(const void * n, size_t n_len,
    const void * e, size_t e_len, const void * msg, size_t msg_len, void * out,
    size_t out_len);

/**
 * @brief Decrypt with RSAES-PKCS1-v1_5.
 *
 * A bad padding is not an error. Whether the padding was good is exactly what
 * a peer must not learn: one that can ask that question of many ciphertexts
 * can decrypt a message it was never sent. So a ciphertext with a bad padding
 * gives ::GSEC_OK and a message too, of a length and with bytes derived from
 * the private exponent and the ciphertext. The same ciphertext always gives
 * the same message, and only the holder of the key can tell it from a real
 * one. A caller finds out the way it finds out that a real message is wrong:
 * the thing it was used for does not verify.
 *
 * A caller that knows how long the message must be, as TLS does, wants
 * ::gsec_rsa_pkcs1_v15_decrypt_implicit, or
 * ::gsec_rsa_pkcs1_v15_decrypt_fixed to choose the substitute itself: here the
 * length is an answer, and a caller that acts differently on an unexpected
 * length has told the peer something.
 *
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian. Used to check the blinded result.
 * @param e_len Length of @p e.
 * @param d Private exponent, big-endian. Same rules as
 *   ::gsec_rsa_private_pkcs1_v15_sign.
 * @param d_len Length of @p d.
 * @param cipher Ciphertext, big-endian.
 * @param cipher_len Length of @p cipher.
 * @param msg Output buffer. May alias @p cipher.
 * @param msg_cap Capacity of @p msg. A message that does not fit is
 *   ::GSEC_ERR_LIMIT, and @p msg is wiped.
 * @param msg_len Receives the message length. Not written on failure.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT, ::GSEC_ERR_IO,
 *   or ::GSEC_ERR_INTERNAL. ::GSEC_ERR_MISMATCH is a ciphertext that is not
 *   the modulus length, which the peer can see for itself.
 */
GSEC_API GSEC_Result gsec_rsa_pkcs1_v15_decrypt(const void * n, size_t n_len,
    const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len);

/**
 * @brief Decrypt a message of a known length with RSAES-PKCS1-v1_5, or keep
 * the bytes already there.
 *
 * This is RSA key transport in TLS 1.2. The caller fills @p msg with random
 * bytes first. When the padding is good and the message is exactly
 * @p msg_len bytes, they are replaced; otherwise they stay. Both are
 * ::GSEC_OK, and neither the time nor the result says which happened.
 *
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian. Used to check the blinded result.
 * @param e_len Length of @p e.
 * @param d Private exponent, big-endian. Same rules as
 *   ::gsec_rsa_private_pkcs1_v15_sign.
 * @param d_len Length of @p d.
 * @param cipher Ciphertext, big-endian.
 * @param cipher_len Length of @p cipher.
 * @param msg In: the bytes to keep. Out: them, or the message. Must not
 *   overlap @p cipher. Not changed when the result is not ::GSEC_OK.
 * @param msg_len The length the message must have, at least 1 and at most
 *   eleven less than the stripped modulus.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT, ::GSEC_ERR_IO, or
 *   ::GSEC_ERR_INTERNAL. ::GSEC_ERR_MISMATCH is a ciphertext that is not the
 *   modulus length.
 */
GSEC_API GSEC_Result gsec_rsa_pkcs1_v15_decrypt_fixed(const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len);

/**
 * @brief Decrypt a message of a known length with RSAES-PKCS1-v1_5, with
 * implicit rejection.
 *
 * For a key that was encrypted to this one, as in CMS EnvelopedData: the
 * caller knows how long it must be. @p msg always receives @p msg_len bytes.
 * When the padding is good and the message is exactly @p msg_len bytes, they
 * are the message. Otherwise they are a substitute that only the holder of the
 * key can compute and that is the same every time for the same key,
 * ciphertext and length. Both are ::GSEC_OK, and neither the time nor the
 * result says which happened. A caller finds out the way it finds out that a
 * real key is wrong: what it was used for does not verify.
 *
 * The substitute is made as the IRTF's draft-irtf-cfrg-rsa-guidance makes its
 * alternative message: the last @p msg_len bytes of the string derived from
 * the SHA-256 of @p d and the ciphertext. So wherever
 * ::gsec_rsa_pkcs1_v15_decrypt gives a message of @p msg_len bytes for a
 * ciphertext, this gives the same bytes. It depends on the value of @p d, so
 * two private exponents that are both right for one public key, one reduced
 * modulo lambda(n) and one modulo phi(n), give different substitutes. Keep
 * using the @p d the key was stored with.
 *
 * With a bad padding, the results at two lengths are not independent: the
 * shorter substitute is the last bytes of the longer one, and
 * ::gsec_rsa_pkcs1_v15_decrypt gives a tail of the same string. A real message
 * has no such relation to a substitute. So whoever can have one ciphertext
 * decrypted at two lengths under one key, and compare the bytes, learns that
 * the padding was good. Let nothing that reveals a result's bytes, or relates
 * two results, reach the sender of the ciphertext, and that includes what the
 * variable-length decryption of it gives.
 *
 * ::gsec_rsa_pkcs1_v15_decrypt_fixed differs in that the caller supplies the
 * substitute, which TLS 1.2 requires.
 *
 * @param n Modulus, big-endian. A leading 0x00 is ignored.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian. Used to check the blinded result.
 * @param e_len Length of @p e.
 * @param d Private exponent, big-endian. Same rules as
 *   ::gsec_rsa_private_pkcs1_v15_sign.
 * @param d_len Length of @p d.
 * @param cipher Ciphertext, big-endian.
 * @param cipher_len Length of @p cipher.
 * @param msg Output buffer of @p msg_len bytes. May alias @p cipher. Holds a
 *   result only on ::GSEC_OK. A refused argument leaves it alone, and a
 *   failure after that, a ciphertext not below the modulus among them, wipes
 *   it.
 * @param msg_len The length the message must have, at least 1 and at most
 *   eleven less than the stripped modulus.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT, ::GSEC_ERR_IO, or
 *   ::GSEC_ERR_INTERNAL. ::GSEC_ERR_MISMATCH is a ciphertext that is not the
 *   modulus length.
 */
GSEC_API GSEC_Result gsec_rsa_pkcs1_v15_decrypt_implicit(const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len);

/**
 * @brief Encrypt with RSAES-OAEP.
 *
 * @p hash is both the label hash and MGF1. A ciphertext whose MGF1 hash
 * differs is ::gsec_rsa_oaep_mgf_encrypt. An empty label is @p label_len
 * 0, and @p label may be NULL in that case. The message must be shorter
 * than the modulus by two digests plus two bytes.
 *
 * @param hash One of the ids accepted by ::gsec_rsa_pkcs1_v15_verify, which
 *   leaves out the SHAKEs.
 * @param n Modulus, big-endian.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian.
 * @param e_len Length of @p e.
 * @param label Label. NULL only when @p label_len is 0.
 * @param label_len Label length in bytes.
 * @param msg Message. NULL only when @p msg_len is 0.
 * @param msg_len Message length in bytes.
 * @param out Ciphertext buffer, the stripped modulus length. Wiped on
 *   failure.
 * @param out_len Length of @p out.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT, or
 *   ::GSEC_ERR_IO.
 */
GSEC_API GSEC_Result gsec_rsa_oaep_encrypt(uint32_t hash, const void * n,
    size_t n_len, const void * e, size_t e_len, const void * label,
    size_t label_len, const void * msg, size_t msg_len, void * out,
    size_t out_len);

/**
 * @brief Decrypt with RSAES-OAEP.
 *
 * The label check and the 0x01 separator scan do not branch on the encoded
 * message. A bad label, bad padding, and a ciphertext of the wrong length
 * are all ::GSEC_ERR_MISMATCH. @p msg is wiped on failure.
 *
 * @param hash The hash used to encrypt. The same ids as
 *   ::gsec_rsa_oaep_encrypt.
 * @param n Modulus, big-endian.
 * @param n_len Length of @p n.
 * @param e Public exponent, big-endian.
 * @param e_len Length of @p e.
 * @param d Private exponent, big-endian.
 * @param d_len Length of @p d.
 * @param label Label. NULL only when @p label_len is 0. A different label
 *   from the one used to encrypt is ::GSEC_ERR_MISMATCH.
 * @param label_len Label length in bytes.
 * @param cipher Ciphertext, big-endian.
 * @param cipher_len Length of @p cipher.
 * @param msg Output buffer. May alias @p cipher.
 * @param msg_cap Capacity of @p msg.
 * @param msg_len Receives the message length. Not written on failure.
 * @return ::GSEC_OK, ::GSEC_ERR_MISMATCH, ::GSEC_ERR_INVALID,
 *   ::GSEC_ERR_LIMIT, ::GSEC_ERR_IO, or ::GSEC_ERR_INTERNAL.
 */
GSEC_API GSEC_Result gsec_rsa_oaep_decrypt(uint32_t hash, const void * n,
    size_t n_len, const void * e, size_t e_len, const void * d, size_t d_len,
    const void * label, size_t label_len, const void * cipher,
    size_t cipher_len, void * msg, size_t msg_cap, size_t * msg_len);

/**
 * @brief Encrypt with RSAES-OAEP and a separate MGF1 hash.
 *
 * @p hash is the label hash. @p mgf_hash is MGF1. They may differ.
 * The rest of the arguments match ::gsec_rsa_oaep_encrypt. The seed is
 * @p hash's digest length, not @p mgf_hash's.
 */
GSEC_API GSEC_Result gsec_rsa_oaep_mgf_encrypt(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * label, size_t label_len, const void * msg, size_t msg_len,
    void * out, size_t out_len);

/**
 * @brief Decrypt with RSAES-OAEP and a separate MGF1 hash.
 *
 * @p hash and @p mgf_hash are the hashes used to encrypt. A mismatch of
 * either, bad padding, and a ciphertext of the wrong length are all
 * ::GSEC_ERR_MISMATCH. @p msg is wiped on failure.
 */
GSEC_API GSEC_Result gsec_rsa_oaep_mgf_decrypt(uint32_t hash, uint32_t mgf_hash,
    const void * n, size_t n_len, const void * e, size_t e_len,
    const void * d, size_t d_len, const void * label, size_t label_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len);

/**
 * @brief Make a public key.
 *
 * @param n Modulus, as ::gsec_rsa_pkcs1_v15_verify takes it.
 * @param n_len Length of @p n.
 * @param e Public exponent, the same.
 * @param e_len Length of @p e.
 * @param key Receives the key, and NULL on any failure. Free it with
 *   ::gsec_rsa_public_key_free. The numbers are copied: @p n and @p e need
 *   not outlive the call.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT, or
 *   ::GSEC_ERR_OOM. The key is allocated with ::gsec_allocator_default.
 */
GSEC_API GSEC_Result gsec_rsa_public_key_new(const void * n, size_t n_len,
    const void * e, size_t e_len, GSEC_RsaPublicKey ** key);

/** Wipe and free a public key. NULL is allowed. */
GSEC_API void gsec_rsa_public_key_free(GSEC_RsaPublicKey * key);

/** The modulus length in bytes, which is the length of a signature and of a
 * ciphertext. 0 for NULL. */
GSEC_API size_t gsec_rsa_public_key_size(const GSEC_RsaPublicKey * key);

/**
 * @brief ::gsec_rsa_pkcs1_v15_verify with a key object.
 *
 * The arguments after @p key and the results are that function's. A NULL
 * @p key is ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_rsa_public_key_pkcs1_v15_verify(
    const GSEC_RsaPublicKey * key, uint32_t hash, const void * msg,
    size_t msg_len, const void * sig, size_t sig_len);

/** ::gsec_rsa_pss_verify with a key object. */
GSEC_API GSEC_Result gsec_rsa_public_key_pss_verify(
    const GSEC_RsaPublicKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * msg, size_t msg_len, const void * sig, size_t sig_len,
    size_t salt_len);

/** ::gsec_rsa_pkcs1_v15_verify_digest with a key object. */
GSEC_API GSEC_Result gsec_rsa_public_key_pkcs1_v15_verify_digest(
    const GSEC_RsaPublicKey * key, uint32_t hash, const void * digest,
    size_t digest_len, const void * sig, size_t sig_len);

/** ::gsec_rsa_pss_verify_digest with a key object. */
GSEC_API GSEC_Result gsec_rsa_public_key_pss_verify_digest(
    const GSEC_RsaPublicKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * digest, size_t digest_len, const void * sig, size_t sig_len,
    size_t salt_len);

/** ::gsec_rsa_pkcs1_v15_encrypt with a key object. */
GSEC_API GSEC_Result gsec_rsa_public_key_pkcs1_v15_encrypt(
    const GSEC_RsaPublicKey * key, const void * msg, size_t msg_len,
    void * out, size_t out_len);

/** ::gsec_rsa_oaep_mgf_encrypt with a key object. Give @p hash twice for what
 * ::gsec_rsa_oaep_encrypt does. */
GSEC_API GSEC_Result gsec_rsa_public_key_oaep_encrypt(
    const GSEC_RsaPublicKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * label, size_t label_len, const void * msg, size_t msg_len,
    void * out, size_t out_len);

/**
 * @brief Make a private key from all the numbers of one.
 *
 * The key is checked: @p n is @p p times @p q, @p qinv is the inverse of @p q
 * modulo @p p, @p d, @p dp, @p dq and @p qinv are nonzero and below the
 * modulus or prime they belong to, @p e times @p dp is 1 modulo @p p - 1, @p e
 * times @p dq is 1 modulo @p q - 1, @p d is @p dp modulo @p p - 1 and @p dq
 * modulo @p q - 1, and a private operation on a fixed value is undone by @p e.
 * So @p d may have been reduced modulo lambda(n), as RFC 8017 has it, or
 * modulo phi(n). It matters although the operations of a key object do not
 * raise to it: the message ::gsec_rsa_private_key_pkcs1_v15_decrypt gives for
 * a bad padding, and the substitute of
 * ::gsec_rsa_private_key_pkcs1_v15_decrypt_implicit, are made from it. @p p
 * and @p q are not tested for being prime.
 * The time taken does not depend on the values, except that the lengths of the
 * primes are public and a key that fails a check is refused early.
 *
 * @param parts The numbers. They are copied.
 * @param key Receives the key, and NULL on any failure. Free it with
 *   ::gsec_rsa_private_key_free.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID for numbers that are not one key,
 *   ::GSEC_ERR_LIMIT, or ::GSEC_ERR_OOM.
 */
GSEC_API GSEC_Result gsec_rsa_private_key_new(
    const GSEC_RsaPrivateParts * parts, GSEC_RsaPrivateKey ** key);

/**
 * @brief Generate a private key (FIPS 186-5 appendix A.1.3, NIST SP 800-56B
 * Rev. 2 section 6.3).
 *
 * The two primes are random probable primes of half the modulus's length each,
 * drawn from the kernel generator: every candidate is a fresh draw, is at
 * least the square root of two times 2^(bits/2 - 1), so that the modulus is
 * exactly @p bits long, has p - 1 coprime to @p e, is not divisible by a small
 * prime, and passes as many rounds of the Miller-Rabin test with random bases
 * as FIPS 186-5 table B.1 gives: 5 at 2048 bits and 4 at 3072 and 4096, for an
 * error probability of at most 2^-112, 2^-128 and 2^-144. (NIST SP 800-56B
 * Rev. 2 table 2 rates a 4096-bit modulus at 152 bits of security strength,
 * more than the last of those.) The primes are more than 2^(bits/2 - 100)
 * apart. d is the inverse of @p e modulo lcm(p - 1, q - 1) and is above
 * 2^(bits/2). The key is then checked as ::gsec_rsa_private_key_new checks
 * one, which includes the pairwise consistency test.
 *
 * The standard gives up on a prime after 5 nlen candidates for p or 10 nlen
 * for q, nlen being @p bits. An @p e with many small factors leaves fewer
 * primes usable, p - 1 having to be coprime to it: at the worst, for the
 * product of the odd primes through 53, about 18 in 100, so that the search
 * needs about 5.5 times as many candidates and about one run in 180 reaches
 * the limit. The call then runs the procedure again from the start, as its
 * caller would be free to, up to 32 runs in all, so that every exponent
 * accepted here yields a key.
 *
 * The call takes as long as the search does, which varies widely from one key
 * to the next: see the design notes for figures. That time, and the memory
 * touched, depend on how many candidates were refused and at what step, and
 * not on the two primes that are kept, with one small exception: a
 * Miller-Rabin base that falls outside 2 to p - 2 is drawn again, as the
 * standard has it, and how often that happens depends a little on how large
 * the prime is.
 *
 * The call uses the stack a private-key call does, about 26 KB.
 *
 * @param bits The modulus length: 2048, 3072 or 4096. Any other is
 *   ::GSEC_ERR_UNSUPPORTED.
 * @param e Public exponent, big-endian, odd, at least 65537 and at most
 *   ::GSEC_RSA_EXPONENT_MAX bytes; a leading 0x00 is ignored. NULL with
 *   @p e_len 0 means 65537, the usual choice.
 * @param e_len Length of @p e.
 * @param key Receives the key, and NULL on any failure. Free it with
 *   ::gsec_rsa_private_key_free. ::gsec_rsa_private_key_export gives its
 *   numbers.
 * @return ::GSEC_OK; ::GSEC_ERR_UNSUPPORTED for another length;
 *   ::GSEC_ERR_INVALID for a null @p key or an exponent that is even or below
 *   65537; ::GSEC_ERR_LIMIT for a longer exponent; ::GSEC_ERR_OOM;
 *   ::GSEC_ERR_IO when the kernel generator failed; or ::GSEC_ERR_INTERNAL
 *   when the generator's draws led to no key or the final check failed, which
 *   a working generator does not come to.
 */
GSEC_API GSEC_Result gsec_rsa_keygen(size_t bits, const void * e,
    size_t e_len, GSEC_RsaPrivateKey ** key);

/**
 * @brief The numbers of a private key.
 *
 * They are written one after another into @p buf, and @p parts is filled in to
 * point at each, in the form ::gsec_rsa_private_key_new takes and RFC 8017's
 * RSAPrivateKey has. Each is big-endian and has a fixed length: n and d that
 * of the modulus, e its own, p, dP and qInv that of p, q and dQ that of q. A
 * number below its field starts with zero bytes, which an ASN.1 writer drops
 * or adds as DER requires. @p buf then holds the private key: the caller wipes
 * it with ::gsec_wipe when done.
 *
 * @param key The key.
 * @param buf Receives the numbers. ::GSEC_RSA_PRIVATE_KEY_EXPORT_MAX bytes
 *   always suffice.
 * @param buf_len Length of @p buf. A buffer too small is ::GSEC_ERR_LIMIT and
 *   nothing is written to it.
 * @param parts Receives the pointers into @p buf and the lengths, and zeros on
 *   any failure.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID for a null argument, or
 *   ::GSEC_ERR_LIMIT.
 */
GSEC_API GSEC_Result gsec_rsa_private_key_export(
    const GSEC_RsaPrivateKey * key, void * buf, size_t buf_len,
    GSEC_RsaPrivateParts * parts);

/** Wipe and free a private key. NULL is allowed. */
GSEC_API void gsec_rsa_private_key_free(GSEC_RsaPrivateKey * key);

/** The modulus length in bytes. 0 for NULL. */
GSEC_API size_t gsec_rsa_private_key_size(const GSEC_RsaPrivateKey * key);

/**
 * @brief ::gsec_rsa_private_pkcs1_v15_sign with a key object.
 *
 * The arguments after @p key and the results are that function's. A NULL
 * @p key is ::GSEC_ERR_INVALID. ::GSEC_ERR_INTERNAL also means that the
 * result did not pass its check.
 */
GSEC_API GSEC_Result gsec_rsa_private_key_pkcs1_v15_sign(
    const GSEC_RsaPrivateKey * key, uint32_t hash, const void * msg,
    size_t msg_len, void * sig, size_t sig_len);

/** ::gsec_rsa_private_pss_sign with a key object. */
GSEC_API GSEC_Result gsec_rsa_private_key_pss_sign(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * msg, size_t msg_len, void * sig, size_t sig_len,
    const void * salt, size_t salt_len);

/** ::gsec_rsa_private_pss_sign_random with a key object. */
GSEC_API GSEC_Result gsec_rsa_private_key_pss_sign_random(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * msg, size_t msg_len, void * sig, size_t sig_len);

/** ::gsec_rsa_private_pkcs1_v15_sign_digest with a key object. */
GSEC_API GSEC_Result gsec_rsa_private_key_pkcs1_v15_sign_digest(
    const GSEC_RsaPrivateKey * key, uint32_t hash, const void * digest,
    size_t digest_len, void * sig, size_t sig_len);

/** ::gsec_rsa_private_pss_sign_digest with a key object. */
GSEC_API GSEC_Result gsec_rsa_private_key_pss_sign_digest(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * digest, size_t digest_len, void * sig, size_t sig_len,
    const void * salt, size_t salt_len);

/** ::gsec_rsa_private_pss_sign_digest_random with a key object. */
GSEC_API GSEC_Result gsec_rsa_private_key_pss_sign_digest_random(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * digest, size_t digest_len, void * sig, size_t sig_len);

/** ::gsec_rsa_pkcs1_v15_decrypt with a key object. */
GSEC_API GSEC_Result gsec_rsa_private_key_pkcs1_v15_decrypt(
    const GSEC_RsaPrivateKey * key, const void * cipher, size_t cipher_len,
    void * msg, size_t msg_cap, size_t * msg_len);

/** ::gsec_rsa_pkcs1_v15_decrypt_fixed with a key object. */
GSEC_API GSEC_Result gsec_rsa_private_key_pkcs1_v15_decrypt_fixed(
    const GSEC_RsaPrivateKey * key, const void * cipher, size_t cipher_len,
    void * msg, size_t msg_len);

/** ::gsec_rsa_pkcs1_v15_decrypt_implicit with a key object. The substitute is
 * made from the @p d the key object was made with. */
GSEC_API GSEC_Result gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(
    const GSEC_RsaPrivateKey * key, const void * cipher, size_t cipher_len,
    void * msg, size_t msg_len);

/** ::gsec_rsa_oaep_mgf_decrypt with a key object. Give @p hash twice for what
 * ::gsec_rsa_oaep_decrypt does. */
GSEC_API GSEC_Result gsec_rsa_private_key_oaep_decrypt(
    const GSEC_RsaPrivateKey * key, uint32_t hash, uint32_t mgf_hash,
    const void * label, size_t label_len, const void * cipher,
    size_t cipher_len, void * msg, size_t msg_cap, size_t * msg_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_RSA_H */
