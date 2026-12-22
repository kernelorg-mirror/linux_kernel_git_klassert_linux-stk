// SPDX-License-Identifier: GPL-2.0
/*
 * HKDF-Expand key derivation function (RFC 5869)
 */

#include <linux/fips.h>
#include <linux/module.h>
#include <crypto/hkdf.h>
#include <crypto/internal/kdf_selftest.h>

int crypto_hkdf_expand(struct crypto_shash *kmd,
		       const struct kvec *info, unsigned int info_nvec,
		       u8 *dst, unsigned int dlen)
{
	SHASH_DESC_ON_STACK(desc, kmd);
	const unsigned int h = crypto_shash_digestsize(kmd), dlen_orig = dlen;
	unsigned int i;
	u8 *dst_orig = dst;
	const u8 *prev = NULL;
	u8 counter = 1;
	int err = 0;

	/* RFC 5869 limits the output to 255 hash blocks. */
	if (dlen > 255 * h)
		return -EINVAL;

	desc->tfm = kmd;

	while (dlen) {
		err = crypto_shash_init(desc);
		if (err)
			goto out;

		if (prev) {
			err = crypto_shash_update(desc, prev, h);
			if (err)
				goto out;
		}

		for (i = 0; i < info_nvec; i++) {
			if (!info[i].iov_len)
				continue;

			err = crypto_shash_update(desc, info[i].iov_base,
						  info[i].iov_len);
			if (err)
				goto out;
		}

		err = crypto_shash_update(desc, &counter, sizeof(counter));
		if (err)
			goto out;

		if (dlen < h) {
			u8 tmpbuffer[HASH_MAX_DIGESTSIZE];

			err = crypto_shash_final(desc, tmpbuffer);
			if (err)
				goto out;
			memcpy(dst, tmpbuffer, dlen);
			memzero_explicit(tmpbuffer, h);
			goto out;
		}

		err = crypto_shash_final(desc, dst);
		if (err)
			goto out;

		prev = dst;
		dlen -= h;
		dst += h;
		counter++;
	}

out:
	if (err)
		memzero_explicit(dst_orig, dlen_orig);
	shash_desc_zero(desc);
	return err;
}
EXPORT_SYMBOL_GPL(crypto_hkdf_expand);

int crypto_hkdf_setkey(struct crypto_shash *kmd,
		       const u8 *key, size_t keylen,
		       const u8 *ikm, size_t ikmlen)
{
	/* HKDF-Extract is not part of HKDF-Expand. */
	if (ikm || ikmlen)
		return -EINVAL;

	return crypto_shash_setkey(kmd, key, keylen);
}
EXPORT_SYMBOL_GPL(crypto_hkdf_setkey);

/*
 * RFC 5869 test vectors (SHA-256), the test covers the HKDF-Expand step only.
 * The PRK values are taken from the published test vectors.
 */
static const struct kdf_testvec hkdf_expand_tv[] = {
	{
		.key = "\x07\x77\x09\x36\x2c\x2e\x32\xdf"
		       "\x0d\xdc\x3f\x0d\xc4\x7b\xba\x63"
		       "\x90\xb6\xc7\x3b\xb5\x0f\x9c\x31"
		       "\x22\xec\x84\x4a\xd7\xc2\xb3\xe5",
		.keylen = 32,
		.ikm = NULL,
		.ikmlen = 0,
		.info = {
			.iov_base = "\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9",
			.iov_len = 10,
		},
		.expected = "\x3c\xb2\x5f\x25\xfa\xac\xd5\x7a"
			    "\x90\x43\x4f\x64\xd0\x36\x2f\x2a"
			    "\x2d\x2d\x0a\x90\xcf\x1a\x5a\x4c"
			    "\x5d\xb0\x2d\x56\xec\xc4\xc5\xbf"
			    "\x34\x00\x72\x08\xd5\xb8\x87\x18"
			    "\x58\x65",
		.expectedlen = 42,
	},
	{
		.key = "\x06\xa6\xb8\x8c\x58\x53\x36\x1a"
		       "\x06\x10\x4c\x9c\xeb\x35\xb4\x5c"
		       "\xef\x76\x00\x14\x90\x46\x71\x01"
		       "\x4a\x19\x3f\x40\xc1\x5f\xc2\x44",
		.keylen = 32,
		.ikm = NULL,
		.ikmlen = 0,
		.info = {
			.iov_base = "\xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7"
				    "\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf"
				    "\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7"
				    "\xc8\xc9\xca\xcb\xcc\xcd\xce\xcf"
				    "\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7"
				    "\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf"
				    "\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7"
				    "\xe8\xe9\xea\xeb\xec\xed\xee\xef"
				    "\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7"
				    "\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff",
			.iov_len = 80,
		},
		.expected = "\xb1\x1e\x39\x8d\xc8\x03\x27\xa1"
			    "\xc8\xe7\xf7\x8c\x59\x6a\x49\x34"
			    "\x4f\x01\x2e\xda\x2d\x4e\xfa\xd8"
			    "\xa0\x50\xcc\x4c\x19\xaf\xa9\x7c"
			    "\x59\x04\x5a\x99\xca\xc7\x82\x72"
			    "\x71\xcb\x41\xc6\x5e\x59\x0e\x09"
			    "\xda\x32\x75\x60\x0c\x2f\x09\xb8"
			    "\x36\x77\x93\xa9\xac\xa3\xdb\x71"
			    "\xcc\x30\xc5\x81\x79\xec\x3e\x87"
			    "\xc1\x4c\x01\xd5\xc1\xf3\x43\x4f"
			    "\x1d\x87",
		.expectedlen = 82,
	},
	{
		.key = "\x19\xef\x24\xa3\x2c\x71\x7b\x16"
		       "\x7f\x33\xa9\x1d\x6f\x64\x8b\xdf"
		       "\x96\x59\x67\x76\xaf\xdb\x63\x77"
		       "\xac\x43\x4c\x1c\x29\x3c\xcb\x04",
		.keylen = 32,
		.ikm = NULL,
		.ikmlen = 0,
		.info = {
			.iov_base = NULL,
			.iov_len = 0,
		},
		.expected = "\x8d\xa4\xe7\x75\xa5\x63\xc1\x8f"
			    "\x71\x5f\x80\x2a\x06\x3c\x5a\x31"
			    "\xb8\xa1\x1f\x5c\x5e\xe1\x87\x9e"
			    "\xc3\x45\x4e\x5f\x3c\x73\x8d\x2d"
			    "\x9d\x20\x13\x95\xfa\xa4\xb6\x1a"
			    "\x96\xc8",
		.expectedlen = 42,
	},
};

static int __init crypto_hkdf_init(void)
{
	unsigned int i;
	int ret;

	if (!IS_ENABLED(CONFIG_CRYPTO_SELFTESTS))
		return 0;

	for (i = 0; i < ARRAY_SIZE(hkdf_expand_tv); i++) {
		ret = kdf_test(&hkdf_expand_tv[i], "hmac(sha256)",
			       crypto_hkdf_setkey, crypto_hkdf_expand);
		if (ret) {
			if (fips_enabled)
				panic("alg: self-tests for HKDF-Expand (hmac(sha256)) failed (rc=%d)\n",
				      ret);

			WARN(1,
			     "alg: self-tests for HKDF-Expand (hmac(sha256)) failed (rc=%d)\n",
			     ret);
			return ret;
		}
	}

	if (fips_enabled)
		pr_info("alg: self-tests for HKDF-Expand (hmac(sha256)) passed\n");

	return 0;
}

static void __exit crypto_hkdf_exit(void) { }

module_init(crypto_hkdf_init);
module_exit(crypto_hkdf_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("HKDF-Expand key derivation function (RFC 5869)");
