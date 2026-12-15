/* SHA-256 / HMAC-SHA256 / HKDF-SHA256
 *
 * 只做 C 版加载器需要的那几种用法。实现取自 FIPS 180-4，
 * 没有任何分支依赖秘密数据，够用。
 */
#ifndef YD_SHA256_H
#define YD_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t fill;
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t n);
void sha256_final(sha256_ctx *c, uint8_t out[32]);
void sha256(const void *data, size_t n, uint8_t out[32]);

typedef struct {
    sha256_ctx inner;
    sha256_ctx outer;
} hmac_ctx;

void hmac_init(hmac_ctx *h, const uint8_t *key, size_t keylen);
void hmac_update(hmac_ctx *h, const void *data, size_t n);
void hmac_final(hmac_ctx *h, uint8_t out[32]);

/* HKDF-SHA256，salt 固定为空（和 Go 端 hkdf.New(sha256.New, secret, nil, info) 一致）。 */
void hkdf_sha256(const uint8_t *secret, size_t secretlen,
                 const void *info, size_t infolen,
                 uint8_t *out, size_t outlen);

#endif
