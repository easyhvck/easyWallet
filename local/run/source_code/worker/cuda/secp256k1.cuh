#ifndef SECP256K1_CUH
#define SECP256K1_CUH

#include <stdint.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;

typedef struct { u32 d[8]; } fe_t;
typedef struct { fe_t x, y, z; } jpoint_t;

__device__ __constant__ u32 SECP256K1_P[8] = {
    0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu
};

__device__ __constant__ u32 SECP256K1_GTAB_X[16][8] = {
    {0,0,0,0,0,0,0,0},
    {0x16F81798u, 0x59F2815Bu, 0x2DCE28D9u, 0x029BFCDBu, 0xCE870B07u, 0x55A06295u, 0xF9DCBBACu, 0x79BE667Eu},
    {0x5C709EE5u, 0xABAC09B9u, 0x8CEF3CA7u, 0x5C778E4Bu, 0x95C07CD8u, 0x3045406Eu, 0x41ED7D6Du, 0xC6047F94u},
    {0xBCE036F9u, 0x8601F113u, 0x836F99B0u, 0xB531C845u, 0xF89D5229u, 0x49344F85u, 0x9258C310u, 0xF9308A01u},
    {0xE8C4CD13u, 0x74FA94ABu, 0x0EE07584u, 0xCC6C1390u, 0x930B1404u, 0x581E4904u, 0xC10D80F3u, 0xE493DBF1u},
    {0xB240EFE4u, 0xCBA8D569u, 0xDC619AB7u, 0xE88B84BDu, 0x0A5C5128u, 0x55B4A725u, 0x1A072093u, 0x2F8BDE4Du},
    {0x60297556u, 0x2F057A14u, 0x8568A18Bu, 0x82F6472Fu, 0x355235D3u, 0x20453A14u, 0x755EEEA4u, 0xFFF97BD5u},
    {0xCAC4F9BCu, 0xE92BDDEDu, 0x0330E39Cu, 0x3D419B7Eu, 0xF2EA7A0Eu, 0xA398F365u, 0x6E5DB4EAu, 0x5CBDF064u},
    {0xE10A2A01u, 0x67784EF3u, 0xE5AF888Au, 0x0A1BDD05u, 0xB70F3C2Fu, 0xAFF3843Fu, 0x5CCA351Du, 0x2F01E5E1u},
    {0xFC27CCBEu, 0xC35F110Du, 0x4C57E714u, 0xE0979697u, 0x9F559ABDu, 0x09AD178Au, 0xF0C7F653u, 0xACD484E2u},
    {0x47E247C7u, 0x52A68E2Au, 0x1943C2B7u, 0x3442D49Bu, 0x1AE6AE5Du, 0x35477C7Bu, 0x47F3C862u, 0xA0434D9Eu},
    {0x5DA008CBu, 0xBBEC1789u, 0xE5C17891u, 0x5649980Bu, 0x70C65AACu, 0x5EF4246Bu, 0x58A9411Eu, 0x774AE7F8u},
    {0x70AFE85Au, 0xC5B0F470u, 0x9620095Bu, 0x687CF441u, 0x4D734633u, 0x15C38F00u, 0x48E7561Bu, 0xD01115D5u},
    {0x19405AA8u, 0xDEEDDF8Fu, 0x610E58CDu, 0xB075FBC6u, 0xC3748651u, 0xC7D1D205u, 0xD975288Bu, 0xF28773C2u},
    {0x60E823E4u, 0xE49B241Au, 0x678949E6u, 0x26AA7B63u, 0x07D38E32u, 0xFD64E67Fu, 0x895E719Cu, 0x499FDF9Eu},
    {0xE27E080Eu, 0x44ADBCF8u, 0x3C85F79Eu, 0x31E5946Fu, 0x095FF411u, 0x5A465AE3u, 0x7D43EA96u, 0xD7924D4Fu},
};

__device__ __constant__ u32 SECP256K1_GTAB_Y[16][8] = {
    {0,0,0,0,0,0,0,0},
    {0xFB10D4B8u, 0x9C47D08Fu, 0xA6855419u, 0xFD17B448u, 0x0E1108A8u, 0x5DA4FBFCu, 0x26A3C465u, 0x483ADA77u},
    {0x50CFE52Au, 0x236431A9u, 0x3266D0E1u, 0xF7F63265u, 0x466CEAEEu, 0xA3C58419u, 0xA63DC339u, 0x1AE168FEu},
    {0x84B8E672u, 0x6CB9FD75u, 0x34C2231Bu, 0x6500A999u, 0x2A37F356u, 0x0FE337E6u, 0x632DE814u, 0x388F7B0Fu},
    {0x47739922u, 0xCFE97BDCu, 0xBFBDFE40u, 0xD967AE33u, 0x8EA51448u, 0x5642E209u, 0xA0D455B7u, 0x51ED993Eu},
    {0xA6AC62D6u, 0xDCA87D3Au, 0xAB0D6840u, 0xF788271Bu, 0xA6C9C426u, 0xD4DBA9DDu, 0x36E5E3D6u, 0xD8AC2226u},
    {0xB075F297u, 0x3C870C36u, 0x518FE4A0u, 0xDE80F0F6u, 0x7F45C560u, 0xF3BE9601u, 0xACFBB620u, 0xAE12777Au},
    {0x087264DAu, 0xA5082628u, 0x13FDE7B5u, 0xA813D0B8u, 0x861A54DBu, 0xA3178D6Du, 0xBA255960u, 0x6AEBCA40u},
    {0x6CBDE904u, 0xB5DA2CB7u, 0xBA5B7617u, 0xC2E213D6u, 0x132D13B4u, 0x293D082Au, 0x41539949u, 0x5C4DA8A7u},
    {0xC64F9C37u, 0x05CC262Au, 0x375F8E0Fu, 0xADD888A4u, 0x763B61E9u, 0x64380971u, 0xB0A7D9FDu, 0xCC338921u},
    {0x037368D7u, 0x3CBEE53Bu, 0xD877A159u, 0x6F794C2Eu, 0x93A24C69u, 0xA3B6C7E6u, 0x5419BC27u, 0x893ABA42u},
    {0xC953C61Bu, 0x301D74C9u, 0xDFF9D6A8u, 0x372DB1E2u, 0xD7B7B365u, 0x0243DD56u, 0xEB6B5E19u, 0xD984A032u},
    {0xF4062327u, 0x6B051B13u, 0xD9A86D52u, 0x79238C5Du, 0xE17BD815u, 0xA8B64537u, 0xC815E0D7u, 0xA9F34FFDu},
    {0xDB03ED81u, 0x29B5CB52u, 0x521FA91Fu, 0x3A1A06DAu, 0x65CDAF47u, 0x758212EBu, 0x8D880A89u, 0x0AB0902Eu},
    {0x03A13F5Bu, 0xC65F40D4u, 0x7A3F95BCu, 0x464279C2u, 0xA7B3D464u, 0x90F044E4u, 0xB54E8551u, 0xCAC2F6C4u},
    {0xF6A26B58u, 0xC504DC9Fu, 0xD896D3A5u, 0xEA40AF2Bu, 0x28CC6DEFu, 0x83842EC2u, 0xA86C72A6u, 0x581E2872u},
};

__device__ __forceinline__ void fe_set(fe_t *r, const u32 *src) {
    #pragma unroll
    for (int i = 0; i < 8; i++) r->d[i] = src[i];
}

__device__ __forceinline__ void fe_zero(fe_t *r) {
    #pragma unroll
    for (int i = 0; i < 8; i++) r->d[i] = 0;
}

__device__ __forceinline__ void fe_one(fe_t *r) {
    r->d[0] = 1;
    #pragma unroll
    for (int i = 1; i < 8; i++) r->d[i] = 0;
}

__device__ __forceinline__ int fe_is_zero(const fe_t *a) {
    u32 v = 0;
    #pragma unroll
    for (int i = 0; i < 8; i++) v |= a->d[i];
    return v == 0;
}

__device__ __forceinline__ void fe_copy(fe_t *r, const fe_t *a) {
    #pragma unroll
    for (int i = 0; i < 8; i++) r->d[i] = a->d[i];
}

__device__ __forceinline__ void fe_normalize(fe_t *r) {
    i64 borrow = 0;
    u32 tmp[8];
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        borrow += (i64)(u64)r->d[i] - (i64)(u64)SECP256K1_P[i];
        tmp[i] = (u32)borrow;
        borrow >>= 32;
    }
    int use_reduced = (borrow >= 0);
    #pragma unroll
    for (int i = 0; i < 8; i++)
        r->d[i] = use_reduced ? tmp[i] : r->d[i];
}

__device__ void fe_add(fe_t *r, const fe_t *a, const fe_t *b) {
    u64 carry = 0;
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        carry += (u64)a->d[i] + (u64)b->d[i];
        r->d[i] = (u32)carry;
        carry >>= 32;
    }
    i64 borrow = 0;
    u32 tmp[8];
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        borrow += (i64)(u64)r->d[i] - (i64)(u64)SECP256K1_P[i];
        tmp[i] = (u32)borrow;
        borrow >>= 32;
    }
    int use_reduced = ((i64)carry + borrow) >= 0;
    #pragma unroll
    for (int i = 0; i < 8; i++)
        r->d[i] = use_reduced ? tmp[i] : r->d[i];
}

__device__ void fe_sub(fe_t *r, const fe_t *a, const fe_t *b) {
    i64 borrow = 0;
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        borrow = (i64)(u64)a->d[i] - (i64)(u64)b->d[i] + borrow;
        r->d[i] = (u32)borrow;
        borrow >>= 32;
    }
    if (borrow < 0) {
        u64 carry = 0;
        #pragma unroll
        for (int i = 0; i < 8; i++) {
            carry += (u64)r->d[i] + (u64)SECP256K1_P[i];
            r->d[i] = (u32)carry;
            carry >>= 32;
        }
    }
}

// Overflow-free 2-pass secp256k1 reduction mod p = 2^256 - (2^32 + 977)
__device__ __noinline__ void fe_mul(fe_t *r, const fe_t *a, const fe_t *b) {
    u32 t[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) t[i] = 0;

    #pragma unroll
    for (int i = 0; i < 8; i++) {
        u64 carry = 0;
        u64 ai = (u64)a->d[i];
        #pragma unroll
        for (int j = 0; j < 8; j++) {
            u64 prod = ai * (u64)b->d[j] + (u64)t[i + j] + carry;
            t[i + j] = (u32)prod;
            carry = prod >> 32;
        }
        t[i + 8] = (u32)carry;
    }

    u64 carry = (u64)t[0] + (u64)t[8] * 977ULL;
    r->d[0] = (u32)carry;
    carry >>= 32;

    #pragma unroll
    for (int i = 1; i < 8; i++) {
        carry += (u64)t[i] + (u64)t[i + 8] * 977ULL + (u64)t[i + 7];
        r->d[i] = (u32)carry;
        carry >>= 32;
    }

    u64 hi = carry + (u64)t[15];
    u64 c = (u64)r->d[0] + hi * 977ULL;
    r->d[0] = (u32)c;
    c >>= 32;

    c += (u64)r->d[1] + hi;
    r->d[1] = (u32)c;
    c >>= 32;

    #pragma unroll
    for (int i = 2; i < 8; i++) {
        c += (u64)r->d[i];
        r->d[i] = (u32)c;
        c >>= 32;
    }

    if (c) {
        u64 c2 = (u64)r->d[0] + 977ULL * c;
        r->d[0] = (u32)c2;
        c2 >>= 32;
        c2 += (u64)r->d[1] + c;
        r->d[1] = (u32)c2;
        c2 >>= 32;
        #pragma unroll
        for (int i = 2; i < 8 && c2; i++) {
            c2 += (u64)r->d[i];
            r->d[i] = (u32)c2;
            c2 >>= 32;
        }
    }

    fe_normalize(r);
}

__device__ __forceinline__ void fe_sqr(fe_t *r, const fe_t *a) {
    fe_mul(r, a, a);
}

__device__ __forceinline__ void fe_sqr_n(fe_t *r, int n) {
    for (int i = 0; i < n; i++) fe_sqr(r, r);
}

// Addition-chain Fermat inversion: a^(p-2) mod p (255 squarings + 14 muls)
__device__ __noinline__ void fe_inv(fe_t *r, const fe_t *a) {
    fe_t x2, x3, x6, x9, x11, x22, x44, x88, x176, x220, x223, t;

    fe_sqr(&x2, a);    fe_mul(&x2, &x2, a);
    fe_sqr(&x3, &x2);  fe_mul(&x3, &x3, a);

    fe_copy(&x6, &x3);   fe_sqr_n(&x6, 3);   fe_mul(&x6, &x6, &x3);
    fe_copy(&x9, &x6);   fe_sqr_n(&x9, 3);   fe_mul(&x9, &x9, &x3);
    fe_copy(&x11, &x9);  fe_sqr_n(&x11, 2);  fe_mul(&x11, &x11, &x2);
    fe_copy(&x22, &x11); fe_sqr_n(&x22, 11); fe_mul(&x22, &x22, &x11);
    fe_copy(&x44, &x22); fe_sqr_n(&x44, 22); fe_mul(&x44, &x44, &x22);
    fe_copy(&x88, &x44); fe_sqr_n(&x88, 44); fe_mul(&x88, &x88, &x44);
    fe_copy(&x176, &x88); fe_sqr_n(&x176, 88); fe_mul(&x176, &x176, &x88);
    fe_copy(&x220, &x176); fe_sqr_n(&x220, 44); fe_mul(&x220, &x220, &x44);
    fe_copy(&x223, &x220); fe_sqr_n(&x223, 3);  fe_mul(&x223, &x223, &x3);

    fe_copy(&t, &x223);
    fe_sqr_n(&t, 23); fe_mul(&t, &t, &x22);
    fe_sqr_n(&t, 5);  fe_mul(&t, &t, a);
    fe_sqr_n(&t, 3);  fe_mul(&t, &t, &x2);
    fe_sqr_n(&t, 2);  fe_mul(r, &t, a);
}

__device__ __forceinline__ void point_set_infinity(jpoint_t *p) {
    fe_zero(&p->x); fe_one(&p->y); fe_zero(&p->z);
}

__device__ __forceinline__ int point_is_infinity(const jpoint_t *p) {
    return fe_is_zero(&p->z);
}

__device__ __noinline__ void point_double(jpoint_t *r, const jpoint_t *p) {
    if (fe_is_zero(&p->z)) { point_set_infinity(r); return; }

    fe_t s, m, t, y2;

    fe_sqr(&y2, &p->y);
    fe_mul(&s, &p->x, &y2);
    fe_add(&s, &s, &s); fe_add(&s, &s, &s);

    fe_sqr(&m, &p->x);
    fe_add(&t, &m, &m); fe_add(&m, &t, &m);

    fe_sqr(&r->x, &m);
    fe_sub(&r->x, &r->x, &s);
    fe_sub(&r->x, &r->x, &s);

    fe_sub(&t, &s, &r->x);
    fe_mul(&r->y, &m, &t);
    fe_sqr(&t, &y2);
    fe_add(&t, &t, &t); fe_add(&t, &t, &t); fe_add(&t, &t, &t);
    fe_sub(&r->y, &r->y, &t);

    fe_mul(&r->z, &p->y, &p->z);
    fe_add(&r->z, &r->z, &r->z);
}

__device__ __noinline__ void point_add_mixed(jpoint_t *r, const jpoint_t *p, const fe_t *qx, const fe_t *qy) {
    if (fe_is_zero(&p->z)) {
        fe_copy(&r->x, qx); fe_copy(&r->y, qy); fe_one(&r->z);
        return;
    }

    fe_t z2, z3, u2, s2, h, hh, hhh, rr;

    fe_sqr(&z2, &p->z);
    fe_mul(&z3, &z2, &p->z);
    fe_mul(&u2, qx, &z2);
    fe_mul(&s2, qy, &z3);

    fe_sub(&h, &u2, &p->x);
    fe_sub(&rr, &s2, &p->y);

    if (fe_is_zero(&h)) {
        if (fe_is_zero(&rr)) {
            point_double(r, p);
        } else {
            point_set_infinity(r);
        }
        return;
    }

    fe_sqr(&hh, &h);
    fe_mul(&hhh, &hh, &h);

    fe_t v;
    fe_mul(&v, &p->x, &hh);

    fe_sqr(&r->x, &rr);
    fe_sub(&r->x, &r->x, &hhh);
    fe_sub(&r->x, &r->x, &v);
    fe_sub(&r->x, &r->x, &v);

    fe_sub(&v, &v, &r->x);
    fe_mul(&r->y, &rr, &v);
    fe_t tmp;
    fe_mul(&tmp, &p->y, &hhh);
    fe_sub(&r->y, &r->y, &tmp);

    fe_mul(&r->z, &p->z, &h);
}

// 4-bit windowed generator scalar multiplication: R = k * G
__device__ __noinline__ void point_mul_generator(jpoint_t *r, const u32 scalar[8]) {
    point_set_infinity(r);

    for (int w = 7; w >= 0; w--) {
        u32 word = scalar[w];
        for (int shift = 28; shift >= 0; shift -= 4) {
            if (!point_is_infinity(r)) {
                jpoint_t tmp;
                point_double(&tmp, r);
                point_double(r, &tmp);
                point_double(&tmp, r);
                point_double(r, &tmp);
            }
            u32 nib = (word >> shift) & 0xFu;
            if (nib != 0) {
                fe_t qx, qy;
                fe_set(&qx, SECP256K1_GTAB_X[nib]);
                fe_set(&qy, SECP256K1_GTAB_Y[nib]);
                jpoint_t tmp;
                point_add_mixed(&tmp, r, &qx, &qy);
                fe_copy(&r->x, &tmp.x);
                fe_copy(&r->y, &tmp.y);
                fe_copy(&r->z, &tmp.z);
            }
        }
    }
}

__device__ void point_to_compressed(const jpoint_t *p, uint8_t pubkey[33]) {
    fe_t z_inv, z2, z3, ax, ay;

    fe_inv(&z_inv, &p->z);
    fe_sqr(&z2, &z_inv);
    fe_mul(&z3, &z2, &z_inv);
    fe_mul(&ax, &p->x, &z2);
    fe_mul(&ay, &p->y, &z3);

    pubkey[0] = (ay.d[0] & 1u) ? 0x03 : 0x02;

    #pragma unroll
    for (int i = 7; i >= 0; i--) {
        int off = 1 + (7 - i) * 4;
        pubkey[off + 0] = (uint8_t)((ax.d[i] >> 24) & 0xFFu);
        pubkey[off + 1] = (uint8_t)((ax.d[i] >> 16) & 0xFFu);
        pubkey[off + 2] = (uint8_t)((ax.d[i] >> 8) & 0xFFu);
        pubkey[off + 3] = (uint8_t)(ax.d[i] & 0xFFu);
    }
}

__device__ void point_to_both_pubkeys(const jpoint_t *p, uint8_t comp[33], uint8_t uncomp[65]) {
    fe_t z_inv, z2, z3, ax, ay;

    fe_inv(&z_inv, &p->z);
    fe_sqr(&z2, &z_inv);
    fe_mul(&z3, &z2, &z_inv);
    fe_mul(&ax, &p->x, &z2);
    fe_mul(&ay, &p->y, &z3);

    comp[0] = (ay.d[0] & 1u) ? 0x03 : 0x02;
    uncomp[0] = 0x04;

    #pragma unroll
    for (int i = 7; i >= 0; i--) {
        int off = 1 + (7 - i) * 4;
        uint8_t xb0 = (uint8_t)((ax.d[i] >> 24) & 0xFFu);
        uint8_t xb1 = (uint8_t)((ax.d[i] >> 16) & 0xFFu);
        uint8_t xb2 = (uint8_t)((ax.d[i] >> 8) & 0xFFu);
        uint8_t xb3 = (uint8_t)(ax.d[i] & 0xFFu);
        comp[off + 0] = xb0;   comp[off + 1] = xb1;   comp[off + 2] = xb2;   comp[off + 3] = xb3;
        uncomp[off + 0] = xb0; uncomp[off + 1] = xb1; uncomp[off + 2] = xb2; uncomp[off + 3] = xb3;

        int yoff = 33 + (7 - i) * 4;
        uncomp[yoff + 0] = (uint8_t)((ay.d[i] >> 24) & 0xFFu);
        uncomp[yoff + 1] = (uint8_t)((ay.d[i] >> 16) & 0xFFu);
        uncomp[yoff + 2] = (uint8_t)((ay.d[i] >> 8) & 0xFFu);
        uncomp[yoff + 3] = (uint8_t)(ay.d[i] & 0xFFu);
    }
}

#endif // SECP256K1_CUH
