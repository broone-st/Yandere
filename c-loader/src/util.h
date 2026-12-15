#ifndef YD_UTIL_H
#define YD_UTIL_H

#include <stddef.h>
#include <stdint.h>

/* base64 解码。返回解码后长度，失败返回 -1。 */
int b64_decode(const char *in, size_t inlen, uint8_t *out, size_t outcap);

/* 十六进制编码到字符串（out 至少 2*len+1） */
void hex_encode(const uint8_t *in, size_t len, char *out);

/* base64 编码（不带换行）。out 至少 4*ceil(len/3)+1 */
void b64_encode(const uint8_t *in, size_t len, char *out);

/* 读整个文件。调用者负责 free。失败返回 NULL。 */
uint8_t *read_file(const char *path, size_t *len);

/* 写整个文件。成功返回 0。 */
int write_file(const char *path, const void *data, size_t len);

/* 程序自身的完整路径 */
int self_path(char *out, size_t cap);

#endif
