#ifndef YD_JSON_H
#define YD_JSON_H

#include <stddef.h>
#include <stdint.h>

/* 只为读我们自己生成的那几种 JSON 而写，不做通用解析。
 *
 * 输入都是 Go encoding/json 输出的紧凑格式：
 *   {"a":"...","b":"...","c":1,"f":["x","y"],"i":true}
 *
 * 所以按 key 找值就够了，容忍空白，不追求严格。 */

/* 找 "key": 后面的字符串值，去掉引号并处理转义。成功返回 1。 */
int json_str(const char *json, const char *key, char *out, size_t cap);

/* 找整数。找不到返回 -1。 */
long long json_int(const char *json, const char *key);

/* 找布尔。找不到返回 -1。 */
int json_bool(const char *json, const char *key);

/* 遍历字符串数组，对每个元素调用 cb。返回元素个数。 */
int json_str_array(const char *json, const char *key,
                   int (*cb)(const char *item, void *ctx), void *ctx);

#endif
