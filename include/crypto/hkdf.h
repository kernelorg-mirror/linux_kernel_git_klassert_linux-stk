/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HKDF-Expand (RFC 5869) key derivation function
 */
#ifndef _CRYPTO_HKDF_H
#define _CRYPTO_HKDF_H

#include <crypto/hash.h>
#include <linux/uio.h>

/**
 * crypto_hkdf_expand - HKDF-Expand operation according to RFC 5869 section 2.3
 *
 * @kmd Keyed message digest whose PRK was set with crypto_hkdf_setkey
 * @info Context and application specific information, usually a salt
 * @info_nvec Number of information entries
 * @dst Destination buffer that the caller already allocated
 * @dlen Length of the destination buffer - the KDF derives that amount of
 *	 bytes.
 *
 * @return 0 on success, < 0 on error
 */
int crypto_hkdf_expand(struct crypto_shash *kmd,
		       const struct kvec *info, unsigned int info_nvec,
		       u8 *dst, unsigned int dlen);

/**
 * crypto_hkdf_setkey - HKDF-Expand setkey operation
 *
 * @kmd Keyed message digest allocated by the caller. The key should not have
 *	been set.
 * @key Pseudorandom key (PRK) to be used as the HMAC key.
 * @keylen Length of the PRK buffer.
 * @ikm Unsupported - this parameter must be NULL
 * @ikmlen Unsupported - this parameter must be 0.
 *
 * HKDF-Expand uses the PRK directly, HKDF-Extract is not part of this
 * operation.
 *
 * @return 0 on success, < 0 on error
 */
int crypto_hkdf_setkey(struct crypto_shash *kmd,
		       const u8 *key, size_t keylen,
		       const u8 *ikm, size_t ikmlen);

#endif /* _CRYPTO_HKDF_H */
