#ifndef YD_NET_H
#define YD_NET_H

#include <stddef.h>

/* 用 WinHTTP 拉一个 https 地址。
 *
 * 为什么不自己带 TLS：WinHTTP 是系统组件，体积为 0，
 * 而且证书校验走系统信任链，比自己拼 mbedTLS 靠谱得多。
 *
 * 成功返回 1，内容写进 out（调用者 free）。
 * 失败返回 0，err 里是原因。 */
int http_get(const char *url, char **out, size_t *outlen, char *err, size_t errcap);

#endif
