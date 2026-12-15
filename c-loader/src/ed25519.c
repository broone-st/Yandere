/* Ed25519 验签（只验，不签）
 *
 * Windows 的 CNG 没有 Ed25519，只能自己实现。
 *
 * 设计取舍：
 *   - 有限域元素用 4×uint64 表示，约简利用 2^256 ≡ 38 (mod p)，p = 2^255-19
 *   - 曲线运算用扩展坐标，避免每次加法都求逆
 *   - 标量取模用二进制长除法：慢，但不会写错（ref10 那种手写展开
 *     错一个下标就是静默失效，代价太大）
 *   - 64×64→128 用 32 位拆半，不依赖 __int128（MSVC 没有）
 *
 * 速度无所谓：一次验签几十毫秒，程序启动只做一次。
 */
#include "ed25519.h"

#include <string.h>

#ifdef YD_SELFTEST
#include <stdio.h>
static void hexdump(const char *tag, const uint8_t *p, size_t n);
#endif

/* ============================ SHA-512 ============================ */

typedef struct {
    uint64_t h[8];
    uint64_t len;
    uint8_t buf[128];
    size_t fill;
} sha512_ctx;

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
    0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
    0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
    0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
    0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
    0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
    0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
    0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
    0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
    0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
    0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static uint64_t ror64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static void sha512_block(sha512_ctx *c, const uint8_t *p) {
    uint64_t w[80];
    uint64_t a, b, cc, d, e, f, g, h;
    int i, j;

    for (i = 0; i < 16; i++) {
        w[i] = 0;
        for (j = 0; j < 8; j++) w[i] = (w[i] << 8) | p[i * 8 + j];
    }
    for (i = 16; i < 80; i++) {
        uint64_t s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];

    for (i = 0; i < 80; i++) {
        uint64_t S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + K512[i] + w[i];
        uint64_t S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }

    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha512_init(sha512_ctx *c) {
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
        0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    memcpy(c->h, iv, sizeof(iv));
    c->len = 0;
    c->fill = 0;
}

static void sha512_update(sha512_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    c->len += (uint64_t)n;
    while (n > 0) {
        size_t take = 128 - c->fill;
        if (take > n) take = n;
        memcpy(c->buf + c->fill, p, take);
        c->fill += take;
        p += take;
        n -= take;
        if (c->fill == 128) {
            sha512_block(c, c->buf);
            c->fill = 0;
        }
    }
}

static void sha512_final(sha512_ctx *c, uint8_t out[64]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, zero = 0;
    int i, j;

    sha512_update(c, &pad, 1);
    while (c->fill != 112) sha512_update(c, &zero, 1);
    for (i = 0; i < 8; i++) sha512_update(c, &zero, 1);
    for (i = 7; i >= 0; i--) {
        uint8_t b = (uint8_t)((bits >> (i * 8)) & 0xFF);
        sha512_update(c, &b, 1);
    }
    for (i = 0; i < 8; i++)
        for (j = 0; j < 8; j++)
            out[i * 8 + j] = (uint8_t)(c->h[i] >> (56 - j * 8));
}

/* ======================= 64 位乘法（可移植） ======================= */

static void mul64(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo) {
    uint64_t a0 = a & 0xFFFFFFFFULL, a1 = a >> 32;
    uint64_t b0 = b & 0xFFFFFFFFULL, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);
    *lo = (mid << 32) | (p00 & 0xFFFFFFFFULL);
    *hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}

/* ============================ 有限域 ============================ */

typedef struct { uint64_t v[4]; } fe;

static const fe FE_P = {{0xFFFFFFFFFFFFFFEDULL, 0xFFFFFFFFFFFFFFFFULL,
                         0xFFFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL}};

/* sqrt(-1) = 2^((p-1)/4)，标准常量。
 * 按字节写，不要手抄成 4 个 64 位字——大小端切错一个就是全盘失败，
 * 而且失败得毫无提示（我第一次就是这么错的）。 */
static const uint8_t SQRTM1_BYTES[32] = {
    0xb0,0xa0,0x0e,0x4a,0x27,0x1b,0xee,0xc4,0x78,0xe4,0x2f,0xad,0x06,0x18,0x43,0x2f,
    0xa7,0xd7,0xfb,0x3d,0x99,0x00,0x4d,0x2b,0x0b,0xdf,0xc1,0x4f,0x80,0x24,0x83,0x2b,
};
static fe FE_SQRTM1;

static void fe_zero(fe *r) { memset(r->v, 0, sizeof(r->v)); }
static void fe_one(fe *r) { fe_zero(r); r->v[0] = 1; }
static void fe_copy(fe *r, const fe *a) { memcpy(r->v, a->v, sizeof(r->v)); }

static int fe_equal(const fe *a, const fe *b) {
    return memcmp(a->v, b->v, sizeof(a->v)) == 0;
}

static int u256_ge(const uint64_t a[4], const uint64_t b[4]) {
    for (int i = 3; i >= 0; i--) {
        if (a[i] > b[i]) return 1;
        if (a[i] < b[i]) return 0;
    }
    return 1;
}

/* 返回借位：1 表示 a < b，结果是 a-b+2^256 */
static uint64_t u256_sub(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]) {
    uint64_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t x = a[i], y = b[i];
        uint64_t d = x - y - borrow;
        borrow = (x < y || (x == y && borrow)) ? 1 : 0;
        r[i] = d;
    }
    return borrow;
}

static void u256_add(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                     uint64_t *carry_out) {
    uint64_t carry = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t s = a[i] + b[i];
        uint64_t c1 = (s < a[i]) ? 1 : 0;
        uint64_t s2 = s + carry;
        uint64_t c2 = (s2 < s) ? 1 : 0;
        r[i] = s2;
        carry = c1 | c2;
    }
    if (carry_out) *carry_out = carry;
}

/* 把第 5 条腿（值很小）折回低 4 条腿 */
static void fold_extra(fe *r, uint64_t extra) {
    uint64_t c = 0;
    for (int i = 0; i < 4 && (extra || c); i++) {
        uint64_t s = r->v[i] + extra + c;
        uint64_t c1 = (s < r->v[i]) ? 1 : 0;
        uint64_t s2 = s;
        c = c1;
        extra = 0;
        r->v[i] = s2;
    }
}

/* 512 位约简：t = t_lo + 2^256 * t_hi，而 2^256 ≡ 38 */
static void fe_reduce8(fe *r, const uint64_t t[8]) {
    uint64_t lo[4], hi[4], m[5], s[5];

    memcpy(lo, t, sizeof(lo));
    memcpy(hi, t + 4, sizeof(hi));

    /* m = 38 * hi */
    {
        uint64_t c = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t p_hi, p_lo;
            mul64(hi[i], 38, &p_hi, &p_lo);
            uint64_t sum = p_lo + c;
            uint64_t c1 = (sum < p_lo) ? 1 : 0;
            m[i] = sum;
            c = p_hi + c1;
        }
        m[4] = c;
    }

    /* s = m + lo */
    {
        uint64_t c = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t sum = m[i] + lo[i];
            uint64_t c1 = (sum < m[i]) ? 1 : 0;
            uint64_t sum2 = sum + c;
            uint64_t c2 = (sum2 < sum) ? 1 : 0;
            s[i] = sum2;
            c = c1 | c2;
        }
        s[4] = m[4] + c;
    }

    /* 把 s[4] 再折一次 */
    {
        uint64_t p_hi, p_lo;
        mul64(s[4], 38, &p_hi, &p_lo);
        for (int i = 0; i < 4; i++) r->v[i] = s[i];
        fold_extra(r, p_lo);
        fold_extra(r, p_hi);
    }

    while (u256_ge(r->v, FE_P.v)) u256_sub(r->v, r->v, FE_P.v);
}

static void fe_mul(fe *r, const fe *a, const fe *b) {
    uint64_t t[8];
    memset(t, 0, sizeof(t));

    for (int i = 0; i < 4; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; j++) {
            uint64_t hi, lo;
            mul64(a->v[i], b->v[j], &hi, &lo);
            uint64_t s1 = t[i + j] + lo;
            uint64_t c1 = (s1 < lo) ? 1 : 0;
            uint64_t s2 = s1 + carry;
            uint64_t c2 = (s2 < s1) ? 1 : 0;
            t[i + j] = s2;
            carry = hi + c1 + c2;
        }
        {
            int k = i + 4;
            uint64_t c = carry;
            while (c && k < 8) {
                uint64_t s = t[k] + c;
                c = (s < c) ? 1 : 0;
                t[k] = s;
                k++;
            }
        }
    }
    fe_reduce8(r, t);
}

static void fe_sq(fe *r, const fe *a) { fe_mul(r, a, a); }

static void fe_add(fe *r, const fe *a, const fe *b) {
    uint64_t carry;
    u256_add(r->v, a->v, b->v, &carry);
    if (carry) fold_extra(r, 38); /* 2^256 ≡ 38 */
    while (u256_ge(r->v, FE_P.v)) u256_sub(r->v, r->v, FE_P.v);
}

static void fe_sub(fe *r, const fe *a, const fe *b) {
    /* 直接减；借位说明 a < b，加一个 p 回到正数区间。
     * 早先写的是「先加 2p 再减」，a 接近 2^256 时相加会溢出，
     * 溢出丢掉的是 2^256 ≡ 38，结果就偏了 —— 这种错不会有任何提示。 */
    uint64_t borrow = u256_sub(r->v, a->v, b->v);
    if (borrow) u256_add(r->v, r->v, FE_P.v, NULL);
    while (u256_ge(r->v, FE_P.v)) u256_sub(r->v, r->v, FE_P.v);
}

static void fe_neg(fe *r, const fe *a) {
    fe zero;
    fe_zero(&zero);
    fe_sub(r, &zero, a);
}

/* 幂运算：把指数按位展开，从最高位往下平方乘 */
static void fe_pow(fe *r, const fe *base, const uint8_t *exp, int expbits) {
    fe acc;
    fe_one(&acc);
    for (int i = expbits - 1; i >= 0; i--) {
        fe_sq(&acc, &acc);
        if ((exp[i >> 3] >> (i & 7)) & 1) fe_mul(&acc, &acc, base);
    }
    fe_copy(r, &acc);
}

static void fe_invert(fe *r, const fe *a) {
    /* a^(p-2)，p-2 = 2^255 - 21 */
    uint8_t exp[32];
    memset(exp, 0, sizeof(exp));
    /* 2^255 - 21 的小端字节 */
    exp[0] = 0xEB; /* 256-21 = 235 */
    memset(exp + 1, 0xFF, 30);
    exp[31] = 0x7F;
    fe_pow(r, a, exp, 255);
}

static void fe_sqrt(fe *r, const fe *a, int *ok) {
    /* x = a^((p+3)/8) = a^(2^252 - 2)，位 1..251 为 1，位 0 为 0 */
    uint8_t exp[32];
    fe t, chk;

    memset(exp, 0, sizeof(exp));
    exp[0] = 0xFE; /* 位 0 清零，位 1..7 置 1 */
    memset(exp + 1, 0xFF, 30);
    exp[31] = 0x0F; /* 位 248..251 */

    fe_pow(&t, a, exp, 252);

    fe_sq(&chk, &t);
    if (fe_equal(&chk, a)) {
        fe_copy(r, &t);
        *ok = 1;
        return;
    }
    /* 不对就乘 sqrt(-1) 再试一次 */
    fe_mul(&t, &t, &FE_SQRTM1);
    fe_sq(&chk, &t);
    fe_copy(r, &t);
    *ok = fe_equal(&chk, a);
}

/* ============================ 曲线运算 ============================ */

typedef struct { fe X, Y, Z, T; } ge;

static fe FE_D, FE_D2;
static int consts_ready = 0;

static void init_consts(void) {
    fe n, t, inv, d;
    if (consts_ready) return;
    fe_zero(&n);
    n.v[0] = 121665;
    fe_zero(&t);
    t.v[0] = 121666;
    fe_invert(&inv, &t);
    fe_mul(&d, &n, &inv);

    for (int i = 0; i < 4; i++) {
        FE_SQRTM1.v[i] = 0;
        for (int j = 0; j < 8; j++)
            FE_SQRTM1.v[i] |= (uint64_t)SQRTM1_BYTES[i * 8 + j] << (8 * j);
    }
    fe_neg(&FE_D, &d);
    fe_add(&FE_D2, &FE_D, &FE_D);
    consts_ready = 1;
}

static void ge_identity(ge *r) {
    fe_zero(&r->X);
    fe_one(&r->Y);
    fe_one(&r->Z);
    fe_zero(&r->T);
}

static void ge_add(ge *r, const ge *p, const ge *q) {
    fe a, b, c, d, e, f, g, h;

    fe_sub(&a, &p->Y, &p->X);
    fe_sub(&b, &q->Y, &q->X);
    fe_mul(&a, &a, &b);

    fe_add(&b, &p->Y, &p->X);
    fe_add(&c, &q->Y, &q->X);
    fe_mul(&b, &b, &c);

    fe_mul(&c, &p->T, &q->T);
    fe_mul(&c, &c, &FE_D2);

    fe_mul(&d, &p->Z, &q->Z);
    fe_add(&d, &d, &d);

    fe_sub(&e, &b, &a);
    fe_sub(&f, &d, &c);
    fe_add(&g, &d, &c);
    fe_add(&h, &b, &a);

    fe_mul(&r->X, &e, &f);
    fe_mul(&r->Y, &g, &h);
    fe_mul(&r->T, &e, &h);
    fe_mul(&r->Z, &f, &g);
}

static void ge_double(ge *r, const ge *p) {
    /* 扩展坐标倍点（a = -1 的 twisted Edwards）：
     *   A = X^2, B = Y^2, C = 2*Z^2
     *   D = -A
     *   E = (X+Y)^2 - A - B      (= 2XY)
     *   G = D + B                (= B - A)
     *   F = G - C
     *   H = D - B                (= -A - B)
     *   X3 = E*F, Y3 = G*H, T3 = E*H, Z3 = F*G
     *
     * 之前这版把 G 写成 A-B、T3 写成 E*E，结果 2*B 算出来不对，
     * 但 1*B 和 B+B 都是对的 —— 所以只有走到倍点才会暴露。
     */
    fe A, B, C, D, E, F, G, H;

    fe_sq(&A, &p->X);
    fe_sq(&B, &p->Y);
    fe_sq(&C, &p->Z);
    fe_add(&C, &C, &C);

    fe_neg(&D, &A);

    fe_add(&E, &p->X, &p->Y);
    fe_sq(&E, &E);
    fe_sub(&E, &E, &A);
    fe_sub(&E, &E, &B);

    fe_add(&G, &D, &B);
    fe_sub(&F, &G, &C);
    fe_sub(&H, &D, &B);

    fe_mul(&r->X, &E, &F);
    fe_mul(&r->Y, &G, &H);
    fe_mul(&r->T, &E, &H);
    fe_mul(&r->Z, &F, &G);
}

static void ge_scalarmult(ge *r, const ge *p, const uint8_t scalar[32]) {
    ge acc, base;
    int started = 0;

    ge_identity(&acc);
    base = *p;

    for (int i = 255; i >= 0; i--) {
        if (started) ge_double(&acc, &acc);
        if ((scalar[i >> 3] >> (i & 7)) & 1) {
            if (!started) {
                acc = base;
                started = 1;
            } else {
                ge_add(&acc, &acc, &base);
            }
        }
    }
    *r = acc;
}

static void ge_tobytes(uint8_t out[32], const ge *p) {
    fe zi, x, y;

    fe_invert(&zi, &p->Z);
    fe_mul(&x, &p->X, &zi);
    fe_mul(&y, &p->Y, &zi);

    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            out[i * 8 + j] = (uint8_t)(y.v[i] >> (8 * j));
    out[31] = (uint8_t)((out[31] & 0x7F) | ((x.v[0] & 1) << 7));
}

static int ge_frombytes(ge *r, const uint8_t in[32]) {
    fe y, y2, u, v, vi, x;
    uint8_t tmp[32];
    int sign, ok;

    memcpy(tmp, in, 32);
    sign = tmp[31] >> 7;
    tmp[31] &= 0x7F;

    for (int i = 0; i < 4; i++) {
        y.v[i] = 0;
        for (int j = 0; j < 8; j++) y.v[i] |= (uint64_t)tmp[i * 8 + j] << (8 * j);
    }
    if (u256_ge(y.v, FE_P.v)) return 0;

    /* x^2 = (y^2 - 1) / (d*y^2 + 1) */
    fe_sq(&y2, &y);
    {
        fe one;
        fe_one(&one);
        fe_sub(&u, &y2, &one);
        fe_mul(&v, &FE_D, &y2);
        fe_add(&v, &v, &one);
    }
    fe_invert(&vi, &v);
    fe_mul(&u, &u, &vi);

    fe_sqrt(&x, &u, &ok);
    if (!ok) return 0;

    if ((int)(x.v[0] & 1) != sign) fe_neg(&x, &x);

    fe_copy(&r->X, &x);
    fe_copy(&r->Y, &y);
    fe_one(&r->Z);
    fe_mul(&r->T, &x, &y);
    return 1;
}

/* 基点 B 的标准压缩编码（y = 4/5，符号位 0） */
static const uint8_t BASE_POINT[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
};

/* ========================= 标量取模 L ========================= */

static const uint8_t L_BYTES[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

/* 32 字节小端整数是否 < L */
static int sc_lt_L(const uint8_t a[32]) {
    for (int i = 31; i >= 0; i--) {
        if (a[i] < L_BYTES[i]) return 1;
        if (a[i] > L_BYTES[i]) return 0;
    }
    return 0;
}

/* 64 字节大数对 L 取模：二进制长除法，512 轮 */
static void sc_reduce64(const uint8_t in[64], uint8_t out[32]) {
    uint8_t r[33];
    memset(r, 0, sizeof(r));

    for (int i = 511; i >= 0; i--) {
        uint8_t carry = (uint8_t)((in[i >> 3] >> (i & 7)) & 1);
        for (int j = 0; j < 33; j++) {
            uint8_t next = (uint8_t)(r[j] >> 7);
            r[j] = (uint8_t)((r[j] << 1) | carry);
            carry = next;
        }
        /* if r >= L then r -= L */
        {
            int ge = 0;
            for (int j = 32; j >= 0; j--) {
                uint8_t lb = (j < 32) ? L_BYTES[j] : 0;
                if (r[j] > lb) { ge = 1; break; }
                if (r[j] < lb) { ge = 0; break; }
                if (j == 0) ge = 1;
            }
            if (ge) {
                int borrow = 0;
                for (int j = 0; j < 33; j++) {
                    int lb = (j < 32) ? L_BYTES[j] : 0;
                    int d = (int)r[j] - lb - borrow;
                    if (d < 0) { d += 256; borrow = 1; } else borrow = 0;
                    r[j] = (uint8_t)d;
                }
            }
        }
    }
    memcpy(out, r, 32);
}

/* ============================ 验签 ============================ */

int ed25519_verify(const uint8_t pub[32], const void *msg, size_t msglen,
                   const uint8_t sig[64]) {
    ge A, R, B, sB, hA, rhs;
    uint8_t h[64], hred[32], a_enc[32], b_enc[32];
    sha512_ctx sc;

    init_consts();

    if (!ge_frombytes(&A, pub)) return 0;
    if (!ge_frombytes(&R, sig)) return 0;
    if (!sc_lt_L(sig + 32)) return 0;

    /* h = SHA512(R || A || M) mod L */
    sha512_init(&sc);
    sha512_update(&sc, sig, 32);
    sha512_update(&sc, pub, 32);
    sha512_update(&sc, msg, msglen);
    sha512_final(&sc, h);
    sc_reduce64(h, hred);

    if (!ge_frombytes(&B, BASE_POINT)) return 0;

    ge_scalarmult(&sB, &B, sig + 32);
    ge_scalarmult(&hA, &A, hred);
    ge_add(&rhs, &R, &hA);

    ge_tobytes(a_enc, &sB);
    ge_tobytes(b_enc, &rhs);
    return memcmp(a_enc, b_enc, 32) == 0;
}

/* ============================ 签名 ============================ */
/* 验签只往外算，签名要用私钥，出错更难发现。
 * 好在这块可以交叉验证：C 签的给 Go 验，Go 签的给 C 验。 */

static void sc_serialize(const uint64_t t[8], uint8_t out[64]) {
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            out[i * 8 + j] = (uint8_t)(t[i] >> (8 * j));
}

static void sc_load64(const uint8_t in[64], uint64_t t[8]) {
    for (int i = 0; i < 8; i++) {
        t[i] = 0;
        for (int j = 0; j < 8; j++) t[i] |= (uint64_t)in[i * 8 + j] << (8 * j);
    }
}

/* out = (a*b + c) mod L */
static void sc_muladd(uint8_t out[32], const uint8_t a[32], const uint8_t b[32],
                      const uint8_t c[32]) {
    uint64_t t[8];
    uint8_t buf[64];

    memset(t, 0, sizeof(t));

    for (int i = 0; i < 4; i++) {
        uint64_t carry = 0;
        uint64_t ai = 0, bi;
        for (int k = 0; k < 8; k++) ai |= (uint64_t)a[i * 8 + k] << (8 * k);
        (void)bi;
        for (int j = 0; j < 4; j++) {
            uint64_t bj = 0, hi, lo;
            for (int k = 0; k < 8; k++) bj |= (uint64_t)b[j * 8 + k] << (8 * k);
            mul64(ai, bj, &hi, &lo);
            {
                uint64_t s1 = t[i + j] + lo;
                uint64_t c1 = (s1 < lo) ? 1 : 0;
                uint64_t s2 = s1 + carry;
                uint64_t c2 = (s2 < s1) ? 1 : 0;
                t[i + j] = s2;
                carry = hi + c1 + c2;
            }
        }
        {
            int k = i + 4;
            uint64_t cc = carry;
            while (cc && k < 8) {
                uint64_t sv = t[k] + cc;
                cc = (sv < cc) ? 1 : 0;
                t[k] = sv;
                k++;
            }
        }
    }

    /* 加上 c（320 位以内，直接进低 4 条腿） */
    {
        uint64_t carry = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t ci = 0;
            for (int k = 0; k < 8; k++) ci |= (uint64_t)c[i * 8 + k] << (8 * k);
            uint64_t s1 = t[i] + ci;
            uint64_t c1 = (s1 < ci) ? 1 : 0;
            uint64_t s2 = s1 + carry;
            uint64_t c2 = (s2 < s1) ? 1 : 0;
            t[i] = s2;
            carry = c1 | c2;
        }
        int k = 4;
        while (carry && k < 8) {
            uint64_t sv = t[k] + carry;
            carry = (sv < carry) ? 1 : 0;
            t[k] = sv;
            k++;
        }
    }

    sc_serialize(t, buf);
    sc_reduce64(buf, out);
}

/* 从 32 字节种子算出公钥 */
void ed25519_public_key(const uint8_t seed[32], uint8_t pub[32]) {
    uint8_t h[64];
    ge A;

    init_consts();
    sha512_ctx sc;
    sha512_init(&sc);
    sha512_update(&sc, seed, 32);
    sha512_final(&sc, h);

    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;

    {
        ge B;
        ge_frombytes(&B, BASE_POINT);
        ge_scalarmult(&A, &B, h);
    }
    ge_tobytes(pub, &A);
}

/* 签名：sig = R || S */
void ed25519_sign(const uint8_t seed[32], const void *msg, size_t msglen,
                  uint8_t sig[64]) {
    uint8_t h[64], a[32], prefix[32], pub[32];
    uint8_t r[32], k[32], S[32];
    sha512_ctx sc;
    ge B, R;

    init_consts();

    sha512_init(&sc);
    sha512_update(&sc, seed, 32);
    sha512_final(&sc, h);

    memcpy(a, h, 32);
    memcpy(prefix, h + 32, 32);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;

    ge_frombytes(&B, BASE_POINT);
    {
        ge A;
        ge_scalarmult(&A, &B, a);
        ge_tobytes(pub, &A);
    }

    /* r = SHA512(prefix || M) mod L */
    sha512_init(&sc);
    sha512_update(&sc, prefix, 32);
    sha512_update(&sc, msg, msglen);
    {
        uint8_t hh[64];
        sha512_final(&sc, hh);
        sc_reduce64(hh, r);
    }

    ge_scalarmult(&R, &B, r);
    ge_tobytes(sig, &R);

    /* k = SHA512(R || A || M) mod L */
    sha512_init(&sc);
    sha512_update(&sc, sig, 32);
    sha512_update(&sc, pub, 32);
    sha512_update(&sc, msg, msglen);
    {
        uint8_t hh[64];
        sha512_final(&sc, hh);
        sc_reduce64(hh, k);
    }

    /* S = (r + k*a) mod L */
    sc_muladd(S, k, a, r);

    memcpy(sig + 32, S, 32);
}

/* ===================== 自测（-DYD_SELFTEST 时才编进来） ===================== */
#ifdef YD_SELFTEST
#include <stdio.h>

/* SHA-512("abc") 的标准值 */
static const uint8_t SHA512_ABC[64] = {
    0xdd,0xaf,0x35,0xa1,0x93,0x61,0x7a,0xba,0xcc,0x41,0x73,0x49,0xae,0x20,0x41,0x31,
    0x12,0xe6,0xfa,0x4e,0x89,0xa9,0x7e,0xa2,0x0a,0x9e,0xee,0xe6,0x4b,0x55,0xd3,0x9a,
    0x21,0x92,0x99,0x2a,0x27,0x4f,0xc1,0xa8,0x36,0xba,0x3c,0x23,0xa3,0xfe,0xeb,0xbd,
    0x45,0x4d,0x44,0x23,0x64,0x3c,0xe8,0x0e,0x2a,0x9a,0xc9,0x4f,0xa5,0x4c,0xa4,0x9f,
};

int ed25519_selftest(void) {
    int fail = 0;

    /* 1. SHA-512 */
    {
        sha512_ctx c;
        uint8_t out[64];
        sha512_init(&c);
        sha512_update(&c, "abc", 3);
        sha512_final(&c, out);
        if (memcmp(out, SHA512_ABC, 64) != 0) {
            printf("  [1] SHA-512 错误\n");
            fail++;
        } else {
            printf("  [1] SHA-512 OK\n");
        }
    }

    init_consts();

    /* 1b. 曲线常数 d 必须等于标准值 */
    {
        static const uint8_t D_STD[32] = {
            0xa3,0x78,0x59,0x13,0xca,0x4d,0xeb,0x75,0xab,0xd8,0x41,0x41,0x4d,0x0a,0x70,0x00,
            0x98,0xe8,0x79,0x77,0x79,0x40,0xc7,0x8c,0x73,0xfe,0x6f,0x2b,0xee,0x6c,0x03,0x52,
        };
        int same = 1;
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 8; j++)
                if (((FE_D.v[i] >> (8 * j)) & 0xFF) != D_STD[i * 8 + j]) same = 0;
        if (!same) {
            printf("  [1b] 常数 d 不对\n");
            hexdump("  期望", D_STD, 32);
            fail++;
        } else {
            printf("  [1b] 常数 d OK\n");
        }
    }

    /* 2. 域运算：5 * (1/5) == 1 */
    {
        fe five, inv, prod;
        fe_zero(&five);
        five.v[0] = 5;
        fe_invert(&inv, &five);
        fe_mul(&prod, &inv, &five);
        if (!(prod.v[0] == 1 && prod.v[1] == 0 && prod.v[2] == 0 && prod.v[3] == 0)) {
            printf("  [2] 域求逆错误\n");
            fail++;
        } else {
            printf("  [2] 域求逆 OK\n");
        }
    }

    /* 3. 开方：sqrt(4) == 2 */
    {
        fe four, root;
        int ok;
        fe_zero(&four);
        four.v[0] = 4;
        fe chk;
        fe_sqrt(&root, &four, &ok);
        fe_sq(&chk, &root);
        if (!ok || !fe_equal(&chk, &four)) {
            printf("  [3] 开方错误 ok=%d\n", ok);
            fail++;
        } else {
            printf("  [3] 开方 OK（根 = %s）\n", fe_equal(&root, &four) ? "同值" : "另一根");
        }
    }

    /* 4. 基点编解码往返 */
    {
        ge B;
        uint8_t enc[32];
        if (!ge_frombytes(&B, BASE_POINT)) {
            printf("  [4] 基点解码失败\n");
            fail++;
        } else {
            ge_tobytes(enc, &B);
            if (memcmp(enc, BASE_POINT, 32) != 0) {
                printf("  [4] 基点往返不一致\n");
                hexdump("  期望", BASE_POINT, 32);
                hexdump("  实得", enc, 32);
                fail++;
            } else {
                printf("  [4] 基点往返 OK\n");
            }
        }
    }

    /* 5. 单位元：0*B == 单位元 */
    {
        ge B, R;
        uint8_t zero[32] = {0}, enc[32];
        ge_frombytes(&B, BASE_POINT);
        ge_scalarmult(&R, &B, zero);
        ge_tobytes(enc, &R);
        /* 单位元的编码是 y=1, sign=0 */
        if (!(enc[0] == 1 && enc[31] == 0)) {
            printf("  [5] 单位元错误\n");
            hexdump("  实得", enc, 32);
            fail++;
        } else {
            printf("  [5] 单位元 OK\n");
        }
    }

    /* 6. 1*B == B */
    {
        ge B, R;
        uint8_t one[32] = {0}, enc[32];
        one[0] = 1;
        ge_frombytes(&B, BASE_POINT);
        ge_scalarmult(&R, &B, one);
        ge_tobytes(enc, &R);
        if (memcmp(enc, BASE_POINT, 32) != 0) {
            printf("  [6] 1*B 错误\n");
            fail++;
        } else {
            printf("  [6] 1*B OK\n");
        }
    }

    /* 7. 2*B 应等于 B+B */
    {
        ge B, R2, Radd;
        uint8_t two[32] = {0}, e1[32], e2[32];
        two[0] = 2;
        ge_frombytes(&B, BASE_POINT);
        ge_scalarmult(&R2, &B, two);
        ge_add(&Radd, &B, &B);
        ge_tobytes(e1, &R2);
        ge_tobytes(e2, &Radd);
        if (memcmp(e1, e2, 32) != 0) {
            printf("  [7] 2*B != B+B\n");
            hexdump("  2*B", e1, 32);
            hexdump("  B+B", e2, 32);
            fail++;
        } else {
            printf("  [7] 2*B == B+B OK\n");
        }
    }

    /* 8. L 边界：L-1 < L，L 自身不小于 L */
    {
        uint8_t lm1[32];
        memcpy(lm1, L_BYTES, 32);
        if (sc_lt_L(lm1)) {
            printf("  [8] L 自身不应小于 L\n");
            fail++;
        }
        lm1[0] -= 1;
        if (!sc_lt_L(lm1)) {
            printf("  [8] L-1 应小于 L\n");
            fail++;
        } else {
            printf("  [8] 标量边界 OK\n");
        }
    }

    printf(fail ? "自测失败 %d 项\n" : "自测全部通过\n", fail);
    return fail;
}

void hexdump(const char *tag, const uint8_t *p, size_t n) {
    printf("%s: ", tag);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}
#endif
