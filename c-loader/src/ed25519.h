/* Ed25519 验签（只验，不签）
 *
 * Windows 的 CNG 没有 Ed25519，只能自己实现。
 * 这里用的是「固定 4 个 64 位字的有限域运算」：
 *
 *   - 元素用 4×uint64 表示（小端），值域 < 2^256
 *   - 约简利用 2^256 ≡ 38 (mod p)，p = 2^255 - 19
 *   - 曲线运算用扩展坐标 (X:Y:Z:T)，避免每次加法都求逆
 *   - 标量取模用二进制长除法，慢但绝对正确
 *
 * 为什么不追性能：一次验签几十毫秒，程序启动只做一次。
 * 正确性比速度重要得多——密码学写错了不会报错，只会静默失效。
 */
#ifndef YD_ED25519_H
#define YD_ED25519_H

#include <stddef.h>
#include <stdint.h>

/* msg/sig/pub 都是常见形态：pub 32 字节，sig 64 字节。成功返回 1。 */
int ed25519_verify(const uint8_t pub[32], const void *msg, size_t msglen,
                   const uint8_t sig[64]);

/* 从 32 字节种子推出公钥（签名用） */
void ed25519_public_key(const uint8_t seed[32], uint8_t pub[32]);

/* 用 32 字节种子签名，输出 64 字节 */
void ed25519_sign(const uint8_t seed[32], const void *msg, size_t msglen,
                  uint8_t sig[64]);

#endif
