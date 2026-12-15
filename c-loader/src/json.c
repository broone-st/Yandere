#include "json.h"

#include <stdio.h>
#include <string.h>

/* 找到 "key" 之后、值的起始位置。返回 NULL 表示没有这个 key。 */
static const char *find_value(const char *json, const char *key) {
    char pat[128];
    size_t klen = strlen(key);
    const char *p;

    if (klen + 3 >= sizeof(pat)) return NULL;
    pat[0] = '"';
    memcpy(pat + 1, key, klen);
    pat[klen + 1] = '"';
    pat[klen + 2] = 0;

    p = strstr(json, pat);
    if (!p) return NULL;
    p += klen + 2;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return NULL;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

/* 读一个 JSON 字符串到 out，处理 \\ 和 \" */
static int read_string(const char **pp, char *out, size_t cap) {
    const char *p = *pp;
    size_t o = 0;

    if (*p != '"') return 0;
    p++;
    while (*p && *p != '"') {
        char c = *p;
        if (c == '\\') {
            p++;
            switch (*p) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'u':
                /* 用不到非 ASCII，跳过 4 位十六进制 */
                p += 4;
                c = '?';
                break;
            default: c = *p; break;
            }
        }
        /* 注意：下标只能加一次。早先写成 out[o++] = c; o++; 每读一个字符
         * 下标跳两格，结果字符串隔一个字符丢一个——看上去像乱码，
         * 而且 64 位的十六进制摘要会变成 32 个字节的垃圾。 */
        if (out && o + 1 < cap) out[o] = c;
        o++;
        p++;
    }
    if (*p != '"') return 0;
    p++;
    if (out && cap) out[(o < cap) ? o : cap - 1] = 0;
    *pp = p;
    return 1;
}

int json_str(const char *json, const char *key, char *out, size_t cap) {
    const char *p = find_value(json, key);
    if (!p) return 0;
    return read_string(&p, out, cap);
}

long long json_int(const char *json, const char *key) {
    const char *p = find_value(json, key);
    long long v = 0;
    int neg = 0;

    if (!p) return -1;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return -1;
    while (*p >= '0' && *p <= '9') {
        v = v * 10 + (*p - '0');
        p++;
    }
    return neg ? -v : v;
}

int json_bool(const char *json, const char *key) {
    const char *p = find_value(json, key);
    if (!p) return -1;
    if (strncmp(p, "true", 4) == 0) return 1;
    if (strncmp(p, "false", 5) == 0) return 0;
    return -1;
}

int json_str_array(const char *json, const char *key,
                   int (*cb)(const char *item, void *ctx), void *ctx) {
    const char *p = find_value(json, key);
    int n = 0;

    if (!p || *p != '[') return 0;
    p++;
    while (*p) {
        char item[512];
        while (*p == ' ' || *p == ',') p++;
        if (*p == ']') break;
        if (*p != '"') break;
        if (!read_string(&p, item, sizeof(item))) break;
        if (cb) cb(item, ctx);
        n++;
    }
    return n;
}
