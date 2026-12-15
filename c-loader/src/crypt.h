#ifndef YD_CRYPT_H
#define YD_CRYPT_H

#include <stddef.h>
#include <stdint.h>

/* AES-256-GCM 解密（Go 端的 sealBlob 就是 nonce(12) || 密文 || tag(16)）。
 *
 * 用 Windows CNG 的 BCrypt 实现，不自己写 AES：
 * 手写 AES-GCM 出错不会崩，只会「解密失败」，和密钥不对长得一模一样，
 * 排查起来要命。
 *
 * 成功返回 1，明文写进 out（调用者 free），长度写进 outlen。 */
int aes_gcm_open(const uint8_t key[32], const uint8_t *blob, size_t bloblen,
                 uint8_t **out, size_t *outlen);

/* AES-256-GCM 加密，输出 nonce(12) || 密文 || tag(16)，和 Go 的 sealBlob 一致。 */
int aes_gcm_seal(const uint8_t key[32], const uint8_t *plain, size_t plainlen,
                 uint8_t **out, size_t *outlen);

#endif
