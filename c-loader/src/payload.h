#ifndef YD_PAYLOAD_H
#define YD_PAYLOAD_H

#include <stddef.h>
#include <stdint.h>

/* 交付包的内存视图。
 *
 * 磁盘布局（见 Go 端 internal/deliver/payload.go）：
 *   [加载器镜像][清单长度 u32][清单 JSON][工具长度 u32][工具密文]
 *   [参数长度 u32][参数密文]{[助手长度 u32][助手密文]}
 *   [镜像长度 u64][镜像摘要前 8 字节]
 *
 * 末尾那 16 字节是唯一定位载荷的锚点。早先用的是固定魔法字，
 * 去标识化之后换成「长度 + 摘要」，没有任何可搜索的常量。
 */
typedef struct {
    uint8_t *raw;        /* 整个文件 */
    size_t raw_len;
    uint64_t image_start;
    char *meta;          /* 清单 JSON（NUL 结尾） */
    uint8_t *tool_ct;
    size_t tool_ct_len;
    uint8_t *params_ct;
    size_t params_ct_len;
} package;

int pkg_open(const char *path, package *pkg);
void pkg_close(package *pkg);

/* 校验自身镜像是否被改过：把前 image_start 字节做 sha256，和清单里的摘要比。 */
int pkg_self_ok(const package *pkg, const char *guard_hex);

/* 从清单的分片还原 REK。失败返回 0。 */
int pkg_recover_rek(const package *pkg, uint8_t rek[32]);

#endif
