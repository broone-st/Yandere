#ifndef YD_BEAT_H
#define YD_BEAT_H

#include <stddef.h>

/* 心跳文档。字段名和 Go 端 internal/beat/beat.go 完全对应。
 *
 * 注意：Canonical 必须逐字节一致，差一个换行验签就失败，
 * 而且失败时只会说「签名无效」，极难排查。 */
typedef struct {
    char kid[64];
    long long seq;
    char issued[64];
    char until[64];
    char state[64];
    char sig[256];
    char tool[80];
    char guard[80];
} heartbeat;

/* 从 JSON 文本解析。缺字段就用空值。 */
void beat_parse(const char *json, heartbeat *d);

/* 生成被签名的规范化文本，返回长度。 */
size_t beat_canonical(const heartbeat *d, char *out, size_t cap);

/* 渲染成 JSON 文本（字段顺序和 Go 一致，方便肉眼对比）。返回长度。 */
size_t beat_to_json(const heartbeat *d, char *out, size_t cap);

/* 解析 RFC3339 时间，返回 Unix 秒；失败返回 0。 */
long long beat_time(const char *s);

/* 格式化成 RFC3339（UTC）。 */
void beat_format_time(long long t, char *out, size_t cap);

#endif
