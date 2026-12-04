/*
 * minicrypto: Clean-room DES (FIPS PUB 46-3) and Triple DES / TDEA
 * (NIST SP 800-67 Rev. 2, EDE 2-key and 3-key) in ECB and CBC modes, plus
 * weak/semi-weak key detection and odd-parity adjustment.
 *
 * Included directly by mc_provider.c (no osfmk/conf/files edit required) and
 * also compiled standalone by host ASan/UBSan tests.
 *
 * Pure integer, zero dynamic allocation, bounded small stack frames, and
 * context sizes strictly within XNU's DES_ECB_CTX_MAX_SIZE (256 B),
 * DES3_ECB_CTX_MAX_SIZE (768 B), and CCCBC_MAX_CTX_SIZE (512 B).
 */

#ifndef _MC_DES_INC_
#define _MC_DES_INC_

#ifndef MC_DES_UNUSED
#if defined(__unused)
#define MC_DES_UNUSED __unused
#else
#define MC_DES_UNUSED __attribute__((unused))
#endif
#endif

struct mc_des_key {
	uint64_t rk[16]; /* 16 x 48-bit round subkeys (low 48 bits used) */
};

struct mc_des3_key {
	struct mc_des_key k[3]; /* K1, K2, K3 for EDE */
};

_Static_assert(sizeof(struct mc_des_key) <= 256u, "mc_des_key exceeds DES_ECB_CTX_MAX_SIZE");
_Static_assert(sizeof(struct mc_des3_key) <= 512u, "mc_des3_key exceeds CCCBC_MAX_CTX_SIZE");
_Static_assert(sizeof(struct mc_des3_key) <= 768u, "mc_des3_key exceeds DES3_ECB_CTX_MAX_SIZE");

/* ---- FIPS PUB 46-3 standard tables (1-based MSB-first bit positions) --- */

static const uint8_t mc_des_ip[64] = {
	58, 50, 42, 34, 26, 18, 10,  2,
	60, 52, 44, 36, 28, 20, 12,  4,
	62, 54, 46, 38, 30, 22, 14,  6,
	64, 56, 48, 40, 32, 24, 16,  8,
	57, 49, 41, 33, 25, 17,  9,  1,
	59, 51, 43, 35, 27, 19, 11,  3,
	61, 53, 45, 37, 29, 21, 13,  5,
	63, 55, 47, 39, 31, 23, 15,  7,
};

static const uint8_t mc_des_fp[64] = {
	40,  8, 48, 16, 56, 24, 64, 32,
	39,  7, 47, 15, 55, 23, 63, 31,
	38,  6, 46, 14, 54, 22, 62, 30,
	37,  5, 45, 13, 53, 21, 61, 29,
	36,  4, 44, 12, 52, 20, 60, 28,
	35,  3, 43, 11, 51, 19, 59, 27,
	34,  2, 42, 10, 50, 18, 58, 26,
	33,  1, 41,  9, 49, 17, 57, 25,
};

static const uint8_t mc_des_e[48] = {
	32,  1,  2,  3,  4,  5,
	 4,  5,  6,  7,  8,  9,
	 8,  9, 10, 11, 12, 13,
	12, 13, 14, 15, 16, 17,
	16, 17, 18, 19, 20, 21,
	20, 21, 22, 23, 24, 25,
	24, 25, 26, 27, 28, 29,
	28, 29, 30, 31, 32,  1,
};

static const uint8_t mc_des_p[32] = {
	16,  7, 20, 21, 29, 12, 28, 17,
	 1, 15, 23, 26,  5, 18, 31, 10,
	 2,  8, 24, 14, 32, 27,  3,  9,
	19, 13, 30,  6, 22, 11,  4, 25,
};

static const uint8_t mc_des_pc1[56] = {
	57, 49, 41, 33, 25, 17,  9,
	 1, 58, 50, 42, 34, 26, 18,
	10,  2, 59, 51, 43, 35, 27,
	19, 11,  3, 60, 52, 44, 36,
	63, 55, 47, 39, 31, 23, 15,
	 7, 62, 54, 46, 38, 30, 22,
	14,  6, 61, 53, 45, 37, 29,
	21, 13,  5, 28, 20, 12,  4,
};

static const uint8_t mc_des_pc2[48] = {
	14, 17, 11, 24,  1,  5,  3, 28,
	15,  6, 21, 10, 23, 19, 12,  4,
	26,  8, 16,  7, 27, 20, 13,  2,
	41, 52, 31, 37, 47, 55, 30, 40,
	51, 45, 33, 48, 44, 49, 39, 56,
	34, 53, 46, 42, 50, 36, 29, 32,
};

static const uint8_t mc_des_shifts[16] = {
	1, 1, 2, 2, 2, 2, 2, 2,
	1, 2, 2, 2, 2, 2, 2, 1,
};

static const uint8_t mc_des_sbox[8][64] = {
	{ /* S1 */
		14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7,
		 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8,
		 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0,
		15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13,
	},
	{ /* S2 */
		15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10,
		 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5,
		 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15,
		13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9,
	},
	{ /* S3 */
		10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8,
		13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1,
		13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7,
		 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12,
	},
	{ /* S4 */
		 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15,
		13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9,
		10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4,
		 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14,
	},
	{ /* S5 */
		 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9,
		14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6,
		 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14,
		11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3,
	},
	{ /* S6 */
		12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11,
		10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8,
		 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6,
		 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13,
	},
	{ /* S7 */
		 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1,
		13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6,
		 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2,
		 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12,
	},
	{ /* S8 */
		13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7,
		 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2,
		 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8,
		 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11,
	},
};

/*
 * 4 weak keys + 12 semi-weak keys (parity-masked with 0xFE per byte so
 * comparison is strictly parity-insensitive per FIPS 46-3 / NIST SP 800-67).
 */
static const uint64_t mc_des_weak_table[16] = {
	/* 4 weak keys */
	0x0101010101010101ULL & 0xFEFEFEFEFEFEFEFEULL,
	0xFEFEFEFEFEFEFEFEULL & 0xFEFEFEFEFEFEFEFEULL,
	0x1F1F1F1F0E0E0E0EULL & 0xFEFEFEFEFEFEFEFEULL,
	0xE0E0E0E0F1F1F1F1ULL & 0xFEFEFEFEFEFEFEFEULL,
	/* 6 semi-weak key pairs (12 keys) */
	0x01FE01FE01FE01FEULL & 0xFEFEFEFEFEFEFEFEULL,
	0xFE01FE01FE01FE01ULL & 0xFEFEFEFEFEFEFEFEULL,
	0x1FE01FE00EF10EF1ULL & 0xFEFEFEFEFEFEFEFEULL,
	0xE01FE01FF10EF10EULL & 0xFEFEFEFEFEFEFEFEULL,
	0x01E001E001F101F1ULL & 0xFEFEFEFEFEFEFEFEULL,
	0xE001E001F101F101ULL & 0xFEFEFEFEFEFEFEFEULL,
	0x1FFE1FFE0EFE0EFEULL & 0xFEFEFEFEFEFEFEFEULL,
	0xFE1FFE1FFE0EFE0EULL & 0xFEFEFEFEFEFEFEFEULL,
	0x011F011F010E010EULL & 0xFEFEFEFEFEFEFEFEULL,
	0x1F011F010E010E01ULL & 0xFEFEFEFEFEFEFEFEULL,
	0xE0FEE0FEF1FEF1FEULL & 0xFEFEFEFEFEFEFEFEULL,
	0xFEE0FEE0FEF1FEF1ULL & 0xFEFEFEFEFEFEFEFEULL,
};

/* ---- Core DES helpers -------------------------------------------------- */

static inline uint64_t
mc_des_load_be64(const uint8_t *p)
{
	return ((uint64_t)p[0] << 56) |
	       ((uint64_t)p[1] << 48) |
	       ((uint64_t)p[2] << 40) |
	       ((uint64_t)p[3] << 32) |
	       ((uint64_t)p[4] << 24) |
	       ((uint64_t)p[5] << 16) |
	       ((uint64_t)p[6] <<  8) |
	       ((uint64_t)p[7]);
}

static inline void
mc_des_store_be64(uint8_t *p, uint64_t v)
{
	p[0] = (uint8_t)(v >> 56);
	p[1] = (uint8_t)(v >> 48);
	p[2] = (uint8_t)(v >> 40);
	p[3] = (uint8_t)(v >> 32);
	p[4] = (uint8_t)(v >> 24);
	p[5] = (uint8_t)(v >> 16);
	p[6] = (uint8_t)(v >>  8);
	p[7] = (uint8_t)(v);
}

static inline uint64_t
mc_des_permute(uint64_t in, const uint8_t *table, unsigned in_bits, unsigned out_bits)
{
	uint64_t out = 0;

	for (unsigned i = 0; i < out_bits; i++) {
		unsigned shift = in_bits - (unsigned)table[i];
		out = (out << 1) | ((in >> shift) & 1ULL);
	}
	return out;
}

static void
mc_des_setkey_raw(struct mc_des_key *ks, const uint8_t *key8)
{
	uint64_t k64 = mc_des_load_be64(key8);
	uint64_t cd = mc_des_permute(k64, mc_des_pc1, 64u, 56u);
	uint32_t c = (uint32_t)((cd >> 28) & 0x0FFFFFFFu);
	uint32_t d = (uint32_t)(cd & 0x0FFFFFFFu);

	for (unsigned r = 0; r < 16u; r++) {
		unsigned s = mc_des_shifts[r];
		c = ((c << s) | (c >> (28u - s))) & 0x0FFFFFFFu;
		d = ((d << s) | (d >> (28u - s))) & 0x0FFFFFFFu;
		uint64_t combined = ((uint64_t)c << 28) | (uint64_t)d;
		ks->rk[r] = mc_des_permute(combined, mc_des_pc2, 56u, 48u);
	}
}

static uint32_t
mc_des_feistel(uint32_t r, uint64_t subkey)
{
	uint64_t er = mc_des_permute((uint64_t)r, mc_des_e, 32u, 48u) ^ subkey;
	uint32_t s_out = 0;

	for (unsigned box = 0; box < 8u; box++) {
		uint32_t six = (uint32_t)((er >> (42u - 6u * box)) & 0x3Fu);
		uint32_t row = ((six & 0x20u) >> 4) | (six & 0x01u);
		uint32_t col = (six >> 1) & 0x0Fu;
		s_out = (s_out << 4) | (uint32_t)mc_des_sbox[box][(row << 4) | col];
	}
	return (uint32_t)mc_des_permute((uint64_t)s_out, mc_des_p, 32u, 32u);
}

static uint64_t
mc_des_crypt_u64(const struct mc_des_key *ks, uint64_t block, bool decrypt)
{
	uint64_t perm = mc_des_permute(block, mc_des_ip, 64u, 64u);
	uint32_t left = (uint32_t)(perm >> 32);
	uint32_t right = (uint32_t)(perm & 0xFFFFFFFFu);

	for (unsigned r = 0; r < 16u; r++) {
		uint64_t sk = ks->rk[decrypt ? (15u - r) : r];
		uint32_t next_r = left ^ mc_des_feistel(right, sk);
		left = right;
		right = next_r;
	}
	/* Swap halves before final permutation */
	uint64_t pre_fp = ((uint64_t)right << 32) | (uint64_t)left;
	return mc_des_permute(pre_fp, mc_des_fp, 64u, 64u);
}

static void
mc_des_encrypt_block(const struct mc_des_key *ks, const uint8_t *in, uint8_t *out)
{
	uint64_t v = mc_des_crypt_u64(ks, mc_des_load_be64(in), false);
	mc_des_store_be64(out, v);
}

static void
mc_des_decrypt_block(const struct mc_des_key *ks, const uint8_t *in, uint8_t *out)
{
	uint64_t v = mc_des_crypt_u64(ks, mc_des_load_be64(in), true);
	mc_des_store_be64(out, v);
}

static int
mc_des3_setkey_raw(struct mc_des3_key *ks, size_t key_len, const uint8_t *key)
{
	if (ks == NULL || key == NULL) {
		return -1;
	}
	if (key_len == 16u) {
		/* NIST SP 800-67 Option 2 (2-key TDEA): K3 = K1 */
		mc_des_setkey_raw(&ks->k[0], key);
		mc_des_setkey_raw(&ks->k[1], key + 8);
		mc_des_setkey_raw(&ks->k[2], key);
		return 0;
	}
	if (key_len == 24u) {
		/* NIST SP 800-67 Option 1 (3-key TDEA): K1, K2, K3 */
		mc_des_setkey_raw(&ks->k[0], key);
		mc_des_setkey_raw(&ks->k[1], key + 8);
		mc_des_setkey_raw(&ks->k[2], key + 16);
		return 0;
	}
	return -1;
}

static void
mc_des3_encrypt_block(const struct mc_des3_key *ks, const uint8_t *in, uint8_t *out)
{
	uint64_t v = mc_des_load_be64(in);
	v = mc_des_crypt_u64(&ks->k[0], v, false); /* E_K1 */
	v = mc_des_crypt_u64(&ks->k[1], v, true);  /* D_K2 */
	v = mc_des_crypt_u64(&ks->k[2], v, false); /* E_K3 */
	mc_des_store_be64(out, v);
}

static void
mc_des3_decrypt_block(const struct mc_des3_key *ks, const uint8_t *in, uint8_t *out)
{
	uint64_t v = mc_des_load_be64(in);
	v = mc_des_crypt_u64(&ks->k[2], v, true);  /* D_K3 */
	v = mc_des_crypt_u64(&ks->k[1], v, false); /* E_K2 */
	v = mc_des_crypt_u64(&ks->k[0], v, true);  /* D_K1 */
	mc_des_store_be64(out, v);
}

/* ---- DES key helpers (weak/semi-weak detection & odd parity) ----------- */

static int
mc_des_key_is_weak(void *key, unsigned long length)
{
	const uint8_t *p = (const uint8_t *)key;

	if (p == NULL || length == 0UL || (length % 8UL) != 0UL || length > 24UL) {
		return -1;
	}
	for (unsigned long off = 0; off < length; off += 8UL) {
		uint64_t masked = mc_des_load_be64(p + off) & 0xFEFEFEFEFEFEFEFEULL;
		for (unsigned i = 0; i < 16u; i++) {
			if (masked == mc_des_weak_table[i]) {
				return 1;
			}
		}
	}
	return 0;
}

static void
mc_des_key_set_odd_parity(void *key, unsigned long length)
{
	uint8_t *p = (uint8_t *)key;

	if (p == NULL || length == 0UL) {
		return;
	}
	for (unsigned long i = 0; i < length; i++) {
		uint8_t b = (uint8_t)(p[i] & 0xFEu);
		uint8_t x = b;
		x ^= (uint8_t)(x >> 4);
		x ^= (uint8_t)(x >> 2);
		x ^= (uint8_t)(x >> 1);
		/* Set bit 0 if the upper 7 bits have even popcount, yielding odd parity */
		p[i] = (uint8_t)(b | ((x & 1u) ^ 1u));
	}
}

/* ---- Single DES: ccmode_ecb & ccmode_cbc ------------------------------- */

static int
mc_des_ecb_init(const struct ccmode_ecb *ecb MC_DES_UNUSED, ccecb_ctx *ctx, size_t key_nbytes, const void *key)
{
	if (ctx == NULL || key == NULL || key_nbytes != 8u) {
		return -1;
	}
	mc_des_setkey_raw((struct mc_des_key *)ctx, (const uint8_t *)key);
	return 0;
}

static int
mc_des_ecb_encrypt_blocks(const ccecb_ctx *ctx, size_t nblocks, const void *in, void *out)
{
	const uint8_t *i = (const uint8_t *)in;
	uint8_t *o = (uint8_t *)out;

	if (nblocks == 0u) {
		return 0;
	}
	if (ctx == NULL || i == NULL || o == NULL) {
		return -1;
	}
	for (; nblocks > 0u; nblocks--, i += 8, o += 8) {
		mc_des_encrypt_block((const struct mc_des_key *)ctx, i, o);
	}
	return 0;
}

static int
mc_des_ecb_decrypt_blocks(const ccecb_ctx *ctx, size_t nblocks, const void *in, void *out)
{
	const uint8_t *i = (const uint8_t *)in;
	uint8_t *o = (uint8_t *)out;

	if (nblocks == 0u) {
		return 0;
	}
	if (ctx == NULL || i == NULL || o == NULL) {
		return -1;
	}
	for (; nblocks > 0u; nblocks--, i += 8, o += 8) {
		mc_des_decrypt_block((const struct mc_des_key *)ctx, i, o);
	}
	return 0;
}

static const struct ccmode_ecb mc_des_ecb_encrypt = {
	.size = sizeof(struct mc_des_key),
	.block_size = 8,
	.init = mc_des_ecb_init,
	.ecb = mc_des_ecb_encrypt_blocks,
};

static const struct ccmode_ecb mc_des_ecb_decrypt = {
	.size = sizeof(struct mc_des_key),
	.block_size = 8,
	.init = mc_des_ecb_init,
	.ecb = mc_des_ecb_decrypt_blocks,
};

static int
mc_des_cbc_init(const struct ccmode_cbc *cbc MC_DES_UNUSED, cccbc_ctx *ctx, size_t key_len, const void *key)
{
	if (ctx == NULL || key == NULL || key_len != 8u) {
		return -1;
	}
	mc_des_setkey_raw((struct mc_des_key *)ctx, (const uint8_t *)key);
	return 0;
}

static int
mc_des_cbc_encrypt_blocks(const cccbc_ctx *ctx, cccbc_iv *iv, size_t nblocks, const void *in, void *out)
{
	const uint8_t *i = (const uint8_t *)in;
	uint8_t *o = (uint8_t *)out;
	uint8_t *chain = (uint8_t *)iv;

	if (nblocks == 0u) {
		return 0;
	}
	if (ctx == NULL || chain == NULL || i == NULL || o == NULL) {
		return -1;
	}
	for (; nblocks > 0u; nblocks--, i += 8, o += 8) {
		for (unsigned b = 0; b < 8u; b++) {
			chain[b] ^= i[b];
		}
		mc_des_encrypt_block((const struct mc_des_key *)ctx, chain, chain);
		memcpy(o, chain, 8u);
	}
	return 0;
}

static int
mc_des_cbc_decrypt_blocks(const cccbc_ctx *ctx, cccbc_iv *iv, size_t nblocks, const void *in, void *out)
{
	const uint8_t *i = (const uint8_t *)in;
	uint8_t *o = (uint8_t *)out;
	uint8_t *chain = (uint8_t *)iv;

	if (nblocks == 0u) {
		return 0;
	}
	if (ctx == NULL || chain == NULL || i == NULL || o == NULL) {
		return -1;
	}
	for (; nblocks > 0u; nblocks--, i += 8, o += 8) {
		uint8_t cipher[8], plain[8];
		memcpy(cipher, i, 8u); /* safe when in == out */
		mc_des_decrypt_block((const struct mc_des_key *)ctx, cipher, plain);
		for (unsigned b = 0; b < 8u; b++) {
			o[b] = (uint8_t)(plain[b] ^ chain[b]);
		}
		memcpy(chain, cipher, 8u);
	}
	return 0;
}

static const struct ccmode_cbc mc_des_cbc_encrypt = {
	.size = sizeof(struct mc_des_key),
	.block_size = 8,
	.init = mc_des_cbc_init,
	.cbc = mc_des_cbc_encrypt_blocks,
};

static const struct ccmode_cbc mc_des_cbc_decrypt = {
	.size = sizeof(struct mc_des_key),
	.block_size = 8,
	.init = mc_des_cbc_init,
	.cbc = mc_des_cbc_decrypt_blocks,
};

/* ---- Triple DES (TDEA EDE): ccmode_ecb & ccmode_cbc -------------------- */

static int
mc_des3_ecb_init(const struct ccmode_ecb *ecb MC_DES_UNUSED, ccecb_ctx *ctx, size_t key_nbytes, const void *key)
{
	return mc_des3_setkey_raw((struct mc_des3_key *)ctx, key_nbytes, (const uint8_t *)key);
}

static int
mc_des3_ecb_encrypt_blocks(const ccecb_ctx *ctx, size_t nblocks, const void *in, void *out)
{
	const uint8_t *i = (const uint8_t *)in;
	uint8_t *o = (uint8_t *)out;

	if (nblocks == 0u) {
		return 0;
	}
	if (ctx == NULL || i == NULL || o == NULL) {
		return -1;
	}
	for (; nblocks > 0u; nblocks--, i += 8, o += 8) {
		mc_des3_encrypt_block((const struct mc_des3_key *)ctx, i, o);
	}
	return 0;
}

static int
mc_des3_ecb_decrypt_blocks(const ccecb_ctx *ctx, size_t nblocks, const void *in, void *out)
{
	const uint8_t *i = (const uint8_t *)in;
	uint8_t *o = (uint8_t *)out;

	if (nblocks == 0u) {
		return 0;
	}
	if (ctx == NULL || i == NULL || o == NULL) {
		return -1;
	}
	for (; nblocks > 0u; nblocks--, i += 8, o += 8) {
		mc_des3_decrypt_block((const struct mc_des3_key *)ctx, i, o);
	}
	return 0;
}

static const struct ccmode_ecb mc_des3_ecb_encrypt = {
	.size = sizeof(struct mc_des3_key),
	.block_size = 8,
	.init = mc_des3_ecb_init,
	.ecb = mc_des3_ecb_encrypt_blocks,
};

static const struct ccmode_ecb mc_des3_ecb_decrypt = {
	.size = sizeof(struct mc_des3_key),
	.block_size = 8,
	.init = mc_des3_ecb_init,
	.ecb = mc_des3_ecb_decrypt_blocks,
};

static int
mc_des3_cbc_init(const struct ccmode_cbc *cbc MC_DES_UNUSED, cccbc_ctx *ctx, size_t key_len, const void *key)
{
	return mc_des3_setkey_raw((struct mc_des3_key *)ctx, key_len, (const uint8_t *)key);
}

static int
mc_des3_cbc_encrypt_blocks(const cccbc_ctx *ctx, cccbc_iv *iv, size_t nblocks, const void *in, void *out)
{
	const uint8_t *i = (const uint8_t *)in;
	uint8_t *o = (uint8_t *)out;
	uint8_t *chain = (uint8_t *)iv;

	if (nblocks == 0u) {
		return 0;
	}
	if (ctx == NULL || chain == NULL || i == NULL || o == NULL) {
		return -1;
	}
	for (; nblocks > 0u; nblocks--, i += 8, o += 8) {
		for (unsigned b = 0; b < 8u; b++) {
			chain[b] ^= i[b];
		}
		mc_des3_encrypt_block((const struct mc_des3_key *)ctx, chain, chain);
		memcpy(o, chain, 8u);
	}
	return 0;
}

static int
mc_des3_cbc_decrypt_blocks(const cccbc_ctx *ctx, cccbc_iv *iv, size_t nblocks, const void *in, void *out)
{
	const uint8_t *i = (const uint8_t *)in;
	uint8_t *o = (uint8_t *)out;
	uint8_t *chain = (uint8_t *)iv;

	if (nblocks == 0u) {
		return 0;
	}
	if (ctx == NULL || chain == NULL || i == NULL || o == NULL) {
		return -1;
	}
	for (; nblocks > 0u; nblocks--, i += 8, o += 8) {
		uint8_t cipher[8], plain[8];
		memcpy(cipher, i, 8u); /* safe when in == out */
		mc_des3_decrypt_block((const struct mc_des3_key *)ctx, cipher, plain);
		for (unsigned b = 0; b < 8u; b++) {
			o[b] = (uint8_t)(plain[b] ^ chain[b]);
		}
		memcpy(chain, cipher, 8u);
	}
	return 0;
}

static const struct ccmode_cbc mc_des3_cbc_encrypt = {
	.size = sizeof(struct mc_des3_key),
	.block_size = 8,
	.init = mc_des3_cbc_init,
	.cbc = mc_des3_cbc_encrypt_blocks,
};

static const struct ccmode_cbc mc_des3_cbc_decrypt = {
	.size = sizeof(struct mc_des3_key),
	.block_size = 8,
	.init = mc_des3_cbc_init,
	.cbc = mc_des3_cbc_decrypt_blocks,
};

/* ---- Boot self-test (FIPS 46-3 DES + NIST SP 800-67 3DES + weak key) --- */

static const char *
mc_des_selftest(void)
{
	/* Classic FIPS 46-3 / NBS SP 500-20 DES-ECB golden vector */
	static const uint8_t des_key[8] = { 0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1 };
	static const uint8_t des_pt[8]  = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
	static const uint8_t des_ct[8]  = { 0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05 };

	/* NIST SP 800-67 / RFC 2451 3-key 3DES-CBC vector */
	static const uint8_t k3[24] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
		0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
	};
	static const uint8_t iv0[8]  = { 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef };
	static const uint8_t pt3[16] = {
		'N', 'o', 'w', ' ', 'i', 's', ' ', 't',
		'h', 'e', ' ', 't', 'i', 'm', 'e', ' ',
	};
	static const uint8_t ct3[16] = {
		0xf3, 0xc0, 0xff, 0x02, 0x6c, 0x02, 0x30, 0x89,
		0x65, 0x6f, 0xbb, 0x16, 0x9d, 0xef, 0x7e, 0xdb,
	};
	uint8_t weak_k[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	uint8_t good_k[8] = { 0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1 };

	struct mc_des_key dk;
	struct mc_des3_key tk;
	uint8_t buf[16], chain[8];

	if (mc_des_ecb_init(&mc_des_ecb_encrypt, (ccecb_ctx *)&dk, 8u, des_key) != 0) {
		return "des-ecb init";
	}
	if (mc_des_ecb_encrypt_blocks((const ccecb_ctx *)&dk, 1u, des_pt, buf) != 0 ||
	    memcmp(buf, des_ct, 8u) != 0) {
		return "des-ecb encrypt";
	}
	if (mc_des_ecb_decrypt_blocks((const ccecb_ctx *)&dk, 1u, buf, buf) != 0 ||
	    memcmp(buf, des_pt, 8u) != 0) {
		return "des-ecb decrypt";
	}

	if (mc_des3_cbc_init(&mc_des3_cbc_encrypt, (cccbc_ctx *)&tk, 24u, k3) != 0) {
		return "3des-cbc init";
	}
	memcpy(chain, iv0, 8u);
	if (mc_des3_cbc_encrypt_blocks((const cccbc_ctx *)&tk, (cccbc_iv *)chain, 2u, pt3, buf) != 0 ||
	    memcmp(buf, ct3, 16u) != 0) {
		return "3des-cbc encrypt";
	}
	memcpy(chain, iv0, 8u);
	if (mc_des3_cbc_decrypt_blocks((const cccbc_ctx *)&tk, (cccbc_iv *)chain, 2u, buf, buf) != 0 ||
	    memcmp(buf, pt3, 16u) != 0) {
		return "3des-cbc decrypt";
	}

	if (mc_des_key_is_weak(weak_k, 8UL) != 1 || mc_des_key_is_weak(good_k, 8UL) != 0) {
		return "des weak key";
	}
	return NULL;
}

#endif /* _MC_DES_INC_ */
