/**
 * scanner.cu — Full GPU Pipeline for easyWallet Worker
 * PBKDF2-HMAC-SHA512 -> BIP32 -> secp256k1 -> HASH160 (+ P2SH-P2WPKH) -> BinaryFuse16
 */

#include <stdint.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;

#include "secp256k1.cuh"
#include "hash160.cuh"
#include "bip32.cuh"

// ========== BinaryFuse16 GPU Filter (bit-for-bit xorf 0.12 BinaryFuse16) ==========

struct GpuBinaryFuse16 {
    u32 segment_length;
    u32 segment_count_length;
    u32 segment_length_mask;
    u64 seed;
    const uint16_t *fingerprints;
};

__device__ __forceinline__ u64 fuse_mix(u64 key, u64 seed) {
    key += seed;
    key ^= key >> 33;
    key *= 0xff51afd7ed558ccdULL;
    key ^= key >> 33;
    key *= 0xc4ceb9fe1a85ec53ULL;
    key ^= key >> 33;
    return key;
}

__device__ __forceinline__ uint16_t fuse16_fingerprint(u64 hash) {
    return (uint16_t)(hash ^ (hash >> 32));
}

__device__ __forceinline__ void fuse_hash_of_hash(
    u64 hash, u32 seg_len, u32 seg_mask, u32 seg_count_len,
    u32 *h0, u32 *h1, u32 *h2
) {
    u64 hi = __umul64hi(hash, (u64)seg_count_len);
    *h0 = (u32)hi;
    *h1 = *h0 + seg_len;
    *h2 = *h1 + seg_len;
    *h1 ^= ((u32)(hash >> 18)) & seg_mask;
    *h2 ^= ((u32)hash) & seg_mask;
}

__device__ __forceinline__ u64 h160_to_u64_le(const uint8_t h160[20]) {
    return ((u64)h160[0])
         | ((u64)h160[1] << 8)
         | ((u64)h160[2] << 16)
         | ((u64)h160[3] << 24)
         | ((u64)h160[4] << 32)
         | ((u64)h160[5] << 40)
         | ((u64)h160[6] << 48)
         | ((u64)h160[7] << 56);
}

__device__ __forceinline__ bool fuse16_contains(const GpuBinaryFuse16 *filter, u64 key) {
    u64 hash = fuse_mix(key, filter->seed);
    uint16_t f = fuse16_fingerprint(hash);
    u32 h0, h1, h2;
    fuse_hash_of_hash(hash, filter->segment_length, filter->segment_length_mask,
                      filter->segment_count_length, &h0, &h1, &h2);
    f ^= filter->fingerprints[h0] ^ filter->fingerprints[h1] ^ filter->fingerprints[h2];
    return f == 0;
}

// ========== Register-Resident PBKDF2-HMAC-SHA512 (empty passphrase, salt="mnemonic") ==========

__device__ void compute_hmac_midstates(const uint8_t *key, u32 klen, u64 ipad_mid[8], u64 opad_mid[8]) {
    uint8_t k_pad[128] = {0};
    if (klen > 128) {
        // Properly streams arbitrary-length keys (e.g. 24-word mnemonics > 128 bytes)
        bip_sha512(key, klen, k_pad);
    } else {
        for (u32 i = 0; i < klen; i++) k_pad[i] = key[i];
    }

    u64 ipad_block[16], opad_block[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) {
        u64 iv = 0, ov = 0;
        #pragma unroll
        for (int j = 0; j < 8; j++) {
            uint8_t b = k_pad[i * 8 + j];
            iv |= ((u64)(b ^ 0x36)) << (56 - j * 8);
            ov |= ((u64)(b ^ 0x5C)) << (56 - j * 8);
        }
        ipad_block[i] = iv;
        opad_block[i] = ov;
    }

    ipad_mid[0] = 0x6a09e667f3bcc908ULL; ipad_mid[1] = 0xbb67ae8584caa73bULL;
    ipad_mid[2] = 0x3c6ef372fe94f82bULL; ipad_mid[3] = 0xa54ff53a5f1d36f1ULL;
    ipad_mid[4] = 0x510e527fade682d1ULL; ipad_mid[5] = 0x9b05688c2b3e6c1fULL;
    ipad_mid[6] = 0x1f83d9abfb41bd6bULL; ipad_mid[7] = 0x5be0cd19137e2179ULL;
    bip_sha512_compress_words(ipad_mid, ipad_block);

    opad_mid[0] = 0x6a09e667f3bcc908ULL; opad_mid[1] = 0xbb67ae8584caa73bULL;
    opad_mid[2] = 0x3c6ef372fe94f82bULL; opad_mid[3] = 0xa54ff53a5f1d36f1ULL;
    opad_mid[4] = 0x510e527fade682d1ULL; opad_mid[5] = 0x9b05688c2b3e6c1fULL;
    opad_mid[6] = 0x1f83d9abfb41bd6bULL; opad_mid[7] = 0x5be0cd19137e2179ULL;
    bip_sha512_compress_words(opad_mid, opad_block);
}

__device__ __forceinline__ void hmac_sha512_midstate_64b(
    const u64 ipad_mid[8], const u64 opad_mid[8],
    const u64 msg[8], u64 out[8]
) {
    u64 w[16];
    u64 inner[8];
    #pragma unroll
    for (int i = 0; i < 8; i++) { inner[i] = ipad_mid[i]; w[i] = msg[i]; }
    w[8] = 0x8000000000000000ULL;
    #pragma unroll
    for (int i = 9; i < 15; i++) w[i] = 0ULL;
    w[15] = 1536ULL; // (128 + 64) * 8 bits
    bip_sha512_compress_words(inner, w);

    #pragma unroll
    for (int i = 0; i < 8; i++) { out[i] = opad_mid[i]; w[i] = inner[i]; }
    w[8] = 0x8000000000000000ULL;
    #pragma unroll
    for (int i = 9; i < 15; i++) w[i] = 0ULL;
    w[15] = 1536ULL;
    bip_sha512_compress_words(out, w);
}

__device__ void pbkdf2_bip39_seed(const uint8_t *mnemonic, u32 mlen, uint8_t dk[64]) {
    u64 ipad_mid[8], opad_mid[8];
    compute_hmac_midstates(mnemonic, mlen, ipad_mid, opad_mid);

    // Iteration 1: salt = "mnemonic" || 0x00000001 (12 bytes total)
    u64 w[16];
    u64 inner[8];
    #pragma unroll
    for (int i = 0; i < 8; i++) inner[i] = ipad_mid[i];
    w[0] = 0x6d6e656d6f6e6963ULL; // "mnemonic"
    w[1] = 0x0000000180000000ULL; // INT(1) || 0x80
    #pragma unroll
    for (int i = 2; i < 15; i++) w[i] = 0ULL;
    w[15] = 1120ULL; // (128 + 12) * 8 bits
    bip_sha512_compress_words(inner, w);

    u64 U[8], T[8];
    #pragma unroll
    for (int i = 0; i < 8; i++) { U[i] = opad_mid[i]; w[i] = inner[i]; }
    w[8] = 0x8000000000000000ULL;
    #pragma unroll
    for (int i = 9; i < 15; i++) w[i] = 0ULL;
    w[15] = 1536ULL;
    bip_sha512_compress_words(U, w);

    #pragma unroll
    for (int i = 0; i < 8; i++) T[i] = U[i];

    // Iterations 2..2048 strictly in 64-bit registers
    for (int iter = 1; iter < 2048; iter++) {
        u64 U_next[8];
        hmac_sha512_midstate_64b(ipad_mid, opad_mid, U, U_next);
        #pragma unroll
        for (int i = 0; i < 8; i++) {
            U[i] = U_next[i];
            T[i] ^= U_next[i];
        }
    }

    #pragma unroll
    for (int i = 0; i < 8; i++) {
        #pragma unroll
        for (int j = 0; j < 8; j++) {
            dk[i * 8 + j] = (uint8_t)((T[i] >> (56 - j * 8)) & 0xFFu);
        }
    }
}

// ========== Derivation Paths ==========

#define NUM_PATHS 3
#define H(x) ((x) | 0x80000000u)

__device__ __constant__ u32 DERIV_PATHS[NUM_PATHS][4] = {
    { H(44), H(0), H(0), 0 },  // BIP44 -> P2PKH
    { H(49), H(0), H(0), 0 },  // BIP49 -> P2SH-P2WPKH
    { H(84), H(0), H(0), 0 },  // BIP84 -> P2WPKH
};

// ========== Production Mnemonic Scan Kernel ==========

extern "C" __global__ void scan_full_pipeline(
    const uint8_t *mnemonics,
    const u32 *mnemonic_lens,
    u32 count,
    u32 max_mnemonic_len,
    u32 depth,
    u32 fuse_segment_length,
    u32 fuse_segment_count_length,
    u32 fuse_segment_length_mask,
    u64 fuse_seed,
    const uint16_t *fuse_fingerprints,
    u32 *hit_indices,
    u32 *hit_count,
    u32 max_hits
) {
    u32 idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= count) return;

    const uint8_t *mnemonic = mnemonics + (u64)idx * (u64)max_mnemonic_len;
    u32 mlen = mnemonic_lens[idx];
    if (mlen == 0) return;

    uint8_t seed[64];
    pbkdf2_bip39_seed(mnemonic, mlen, seed);

    uint8_t master_secret[32], master_chain[32];
    bip32_master_key(seed, master_secret, master_chain);

    GpuBinaryFuse16 filter;
    filter.segment_length = fuse_segment_length;
    filter.segment_count_length = fuse_segment_count_length;
    filter.segment_length_mask = fuse_segment_length_mask;
    filter.seed = fuse_seed;
    filter.fingerprints = fuse_fingerprints;

    bool matched = false;
    u64 bench_sink = 0;

    for (u32 p = 0; p < NUM_PATHS; p++) {
        uint8_t cur_secret[32], cur_chain[32];
        #pragma unroll
        for (int i = 0; i < 32; i++) {
            cur_secret[i] = master_secret[i];
            cur_chain[i] = master_chain[i];
        }

        for (u32 level = 0; level < 4; level++) {
            uint8_t next_s[32], next_c[32];
            bip32_ckd_priv(cur_secret, cur_chain, DERIV_PATHS[p][level], next_s, next_c);
            #pragma unroll
            for (int i = 0; i < 32; i++) {
                cur_secret[i] = next_s[i];
                cur_chain[i] = next_c[i];
            }
        }

        // Compute parent pubkey once per path and reuse across child 0..depth-1
        uint8_t parent_pub[33];
        privkey_to_pubkey(cur_secret, parent_pub);

        for (u32 child = 0; child < depth; child++) {
            uint8_t child_secret[32];
            bip32_ckd_priv_normal_with_pub(cur_secret, parent_pub, cur_chain, child, child_secret);

            uint8_t h160[20];
            privkey_to_hash160(child_secret, h160);

            u64 key;
            if (p == 1) {
                uint8_t p2sh_h160[20];
                p2sh_wpkh_hash160(h160, p2sh_h160);
                key = h160_to_u64_le(p2sh_h160);
            } else {
                key = h160_to_u64_le(h160);
            }

            if (fuse_fingerprints != nullptr) {
                if (fuse16_contains(&filter, key)) {
                    matched = true;
                }
            } else {
                bench_sink ^= key;
            }
        }
    }

    if (matched) {
        u32 slot = atomicAdd(hit_count, 1u);
        if (slot < max_hits) {
            hit_indices[slot] = idx;
        }
    } else if (fuse_fingerprints == nullptr && bench_sink == 0xFFFFFFFFFFFFFFFFULL) {
        // Prevent dead-code elimination during filterless startup benchmark
        atomicAdd(hit_count, 1u);
    }
}

// ========== Production Raw Private Key Scan Kernel ==========

extern "C" __global__ void scan_privkey_pipeline(
    const uint8_t *privkeys,         // 32 bytes per key
    const uint8_t *compressed_flags, // 1 = compressed only, 0 = uncompressed P2PKH + compressed P2SH/P2WPKH
    u32 count,
    u32 fuse_segment_length,
    u32 fuse_segment_count_length,
    u32 fuse_segment_length_mask,
    u64 fuse_seed,
    const uint16_t *fuse_fingerprints,
    u32 *hit_indices,
    u32 *hit_count,
    u32 max_hits
) {
    u32 idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= count) return;

    const uint8_t *secret = privkeys + (u64)idx * 32ULL;
    u32 scalar[8];
    bytes_to_scalar(secret, scalar);

    jpoint_t point;
    point_mul_generator(&point, scalar);

    uint8_t comp[33];
    uint8_t uncomp[65];
    bool is_comp = (compressed_flags[idx] != 0);
    if (is_comp) {
        point_to_compressed(&point, comp);
    } else {
        point_to_both_pubkeys(&point, comp, uncomp);
    }

    uint8_t comp_h160[20];
    hash160(comp, 33, comp_h160);

    uint8_t p2sh_h160[20];
    p2sh_wpkh_hash160(comp_h160, p2sh_h160);

    GpuBinaryFuse16 filter;
    filter.segment_length = fuse_segment_length;
    filter.segment_count_length = fuse_segment_count_length;
    filter.segment_length_mask = fuse_segment_length_mask;
    filter.seed = fuse_seed;
    filter.fingerprints = fuse_fingerprints;

    bool matched = false;
    u64 k_comp = h160_to_u64_le(comp_h160);
    u64 k_p2sh = h160_to_u64_le(p2sh_h160);

    if (fuse_fingerprints != nullptr) {
        if (fuse16_contains(&filter, k_comp) || fuse16_contains(&filter, k_p2sh)) {
            matched = true;
        }
        if (!is_comp && !matched) {
            uint8_t uncomp_h160[20];
            hash160(uncomp, 65, uncomp_h160);
            if (fuse16_contains(&filter, h160_to_u64_le(uncomp_h160))) {
                matched = true;
            }
        }
    }

    if (matched) {
        u32 slot = atomicAdd(hit_count, 1u);
        if (slot < max_hits) {
            hit_indices[slot] = idx;
        }
    }
}

// ========== Startup Cryptographic Self-Test Kernel ==========

extern "C" __global__ void verify_derive_h160(
    const uint8_t *mnemonics,
    const u32 *mnemonic_lens,
    u32 count,
    u32 max_mnemonic_len,
    u32 depth,
    u32 fuse_segment_length,
    u32 fuse_segment_count_length,
    u32 fuse_segment_length_mask,
    u64 fuse_seed,
    const uint16_t *fuse_fingerprints,
    uint8_t *out_h160s,
    u32 *out_fuse_hits
) {
    u32 idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= count) return;

    const uint8_t *mnemonic = mnemonics + (u64)idx * (u64)max_mnemonic_len;
    u32 mlen = mnemonic_lens[idx];

    uint8_t seed[64];
    pbkdf2_bip39_seed(mnemonic, mlen, seed);

    uint8_t master_secret[32], master_chain[32];
    bip32_master_key(seed, master_secret, master_chain);

    GpuBinaryFuse16 filter;
    filter.segment_length = fuse_segment_length;
    filter.segment_count_length = fuse_segment_count_length;
    filter.segment_length_mask = fuse_segment_length_mask;
    filter.seed = fuse_seed;
    filter.fingerprints = fuse_fingerprints;

    for (u32 p = 0; p < NUM_PATHS; p++) {
        uint8_t cur_secret[32], cur_chain[32];
        for (int i = 0; i < 32; i++) {
            cur_secret[i] = master_secret[i];
            cur_chain[i] = master_chain[i];
        }
        for (u32 level = 0; level < 4; level++) {
            uint8_t next_s[32], next_c[32];
            bip32_ckd_priv(cur_secret, cur_chain, DERIV_PATHS[p][level], next_s, next_c);
            for (int i = 0; i < 32; i++) {
                cur_secret[i] = next_s[i];
                cur_chain[i] = next_c[i];
            }
        }
        uint8_t parent_pub[33];
        privkey_to_pubkey(cur_secret, parent_pub);

        for (u32 child = 0; child < depth; child++) {
            uint8_t child_secret[32];
            bip32_ckd_priv_normal_with_pub(cur_secret, parent_pub, cur_chain, child, child_secret);

            uint8_t h160[20];
            privkey_to_hash160(child_secret, h160);

            uint8_t eff[20];
            if (p == 1) {
                p2sh_wpkh_hash160(h160, eff);
            } else {
                for (int i = 0; i < 20; i++) eff[i] = h160[i];
            }

            u32 slot = idx * NUM_PATHS * depth + p * depth + child;
            uint8_t *dst = out_h160s + (u64)slot * 20ULL;
            for (int i = 0; i < 20; i++) dst[i] = eff[i];

            if (fuse_fingerprints != nullptr) {
                out_fuse_hits[slot] = fuse16_contains(&filter, h160_to_u64_le(eff)) ? 1u : 0u;
            } else {
                out_fuse_hits[slot] = 0u;
            }
        }
    }
}
