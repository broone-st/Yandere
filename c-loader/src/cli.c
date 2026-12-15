/* 病娇 C 版 —— 打包侧命令行
 *
 * 和 Go 版的 yd 一一对应：
 *   ydc keygen --out yd.key
 *   ydc sign hb.json --key yd.key --days 3650 [--tool X --guard Y] [--state dead]
 *   ydc probe <url> --pub yd.key.pub
 *   ydc deliver 工具.exe --params p --out o --loader ydc.exe --heartbeat URL --key k
 *
 * 和 Go 版能互相验证：C 签的心跳 Go 能验，Go 签的 C 也能验。
 * 这条性质比「多一份备份」有用得多——任何一边算错都会立刻暴露。
 */
#include <windows.h>
#include <bcrypt.h>

#include <stdarg.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "beat.h"
#include "crypt.h"
#include "ed25519.h"
#include "json.h"
#include "net.h"
#include "payload.h"
#include "sha256.h"
#include "util.h"

#define VERSION "1.0.0"

static void say(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

static void errmsg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("错误: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* 取参数值：--name value */
static const char *opt(int argc, char **argv, const char *name) {
    for (int i = 1; i < argc - 1; i++)
        if (strcmp(argv[i], name) == 0) return argv[i + 1];
    return NULL;
}

static int has_flag(int argc, char **argv, const char *name) {
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], name) == 0) return 1;
    return 0;
}

static int random_bytes(uint8_t *buf, size_t n) {
    return BCryptGenRandom(NULL, buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

/* 读种子（base64 文本文件） */
static int load_seed(const char *path, uint8_t seed[32], uint8_t pub[32]) {
    size_t len = 0;
    uint8_t *txt = read_file(path, &len);
    int n;

    if (!txt) {
        errmsg("读不到私钥 %s", path);
        return 0;
    }
    n = b64_decode((char *)txt, len, seed, 32);
    free(txt);
    if (n != 32) {
        errmsg("私钥格式不对（应为 base64 的 32 字节种子）");
        return 0;
    }
    ed25519_public_key(seed, pub);
    return 1;
}

/* ---------- keygen ---------- */

static int cmd_keygen(int argc, char **argv) {
    const char *out = opt(argc, argv, "--out");
    uint8_t seed[32], pub[32];
    char b64[128], pubpath[MAX_PATH];

    if (!out) out = "yd.key";
    if (!random_bytes(seed, 32)) {
        errmsg("取随机数失败");
        return 1;
    }
    ed25519_public_key(seed, pub);

    b64_encode(seed, 32, b64);
    if (write_file(out, b64, strlen(b64)) != 0) {
        errmsg("写私钥失败");
        return 1;
    }
    snprintf(pubpath, sizeof(pubpath), "%s.pub", out);
    b64_encode(pub, 32, b64);
    write_file(pubpath, b64, strlen(b64));

    {
        uint8_t sum[32];
        char hex[17];
        sha256(pub, 32, sum);
        hex_encode(sum, 4, hex);
        say("已生成密钥");
        say("  私钥: %s", out);
        say("  公钥: %s", pubpath);
        say("  key id: %s", hex);
    }
    return 0;
}

/* ---------- sign ---------- */

static int cmd_sign(int argc, char **argv) {
    const char *path = NULL, *key = opt(argc, argv, "--key");
    const char *days_s = opt(argc, argv, "--days");
    const char *state = opt(argc, argv, "--state");
    const char *tool = opt(argc, argv, "--tool");
    const char *guard = opt(argc, argv, "--guard");
    uint8_t seed[32], pub[32];
    heartbeat d;
    char text[2048], json[2048];
    uint8_t sig[64];
    size_t tlen, jlen;
    long long now = (long long)time(NULL);
    int days = days_s ? atoi(days_s) : 16;

    for (int i = 2; i < argc; i++)
        if (argv[i][0] != '-') { path = argv[i]; break; }
    if (!path) {
        errmsg("用法: ydc sign <heartbeat.json> --key yd.key --days N");
        return 1;
    }
    if (!key) key = "yd.key";
    if (!load_seed(key, seed, pub)) return 1;

    /* 在已有文件的基础上续签：seq 递增，保留状态和指纹绑定 */
    memset(&d, 0, sizeof(d));
    {
        size_t len = 0;
        uint8_t *raw = read_file(path, &len);
        if (raw) {
            beat_parse((char *)raw, &d);
            free(raw);
        }
    }
    d.seq = d.seq + 1;
    if (d.seq <= 1) d.seq = 1;
    if (!d.state[0]) strcpy(d.state, "alive");
    if (state) {
        if (strcmp(state, "alive") != 0 && strcmp(state, "dead") != 0) {
            errmsg("--state 只能是 alive 或 dead");
            return 1;
        }
        strcpy(d.state, state);
    }
    if (tool) {
        size_t n = 0;
        uint8_t *b = read_file(tool, &n);
        uint8_t sum[32];
        if (!b) { errmsg("读不到工具 %s", tool); return 1; }
        sha256(b, n, sum);
        hex_encode(sum, 32, d.tool);
        free(b);
    }
    if (guard) {
        size_t n = 0;
        uint8_t *b = read_file(guard, &n);
        uint8_t sum[32];
        if (!b) { errmsg("读不到交付器 %s", guard); return 1; }
        sha256(b, n, sum);
        hex_encode(sum, 32, d.guard);
        free(b);
    }

    {
        uint8_t sum[32];
        char hex[17];
        sha256(pub, 32, sum);
        hex_encode(sum, 4, hex);
        strncpy(d.kid, hex, sizeof(d.kid) - 1);
    }
    beat_format_time(now, d.issued, sizeof(d.issued));
    beat_format_time(now + (long long)days * 86400, d.until, sizeof(d.until));

    tlen = beat_canonical(&d, text, sizeof(text));
    ed25519_sign(seed, text, tlen, sig);
    b64_encode(sig, 64, d.sig);

    jlen = beat_to_json(&d, json, sizeof(json));
    if (write_file(path, json, jlen) != 0) {
        errmsg("写心跳失败");
        return 1;
    }

    say("已签名: %s", path);
    say("");
    say("  状态    : %s", d.state);
    say("  代次 seq: %lld", d.seq);
    say("  签发时间: %s", d.issued);
    say("  失效时间: %s", d.until);
    say("  key id  : %s", d.kid);
    if (d.tool[0]) say("  工具摘要: %.16s…", d.tool);
    if (d.guard[0]) say("  交付器  : %.16s…", d.guard);
    say("");
    say("把文件提交上去，再用 ydc probe <url> 确认能拉到并通过验签。");
    return 0;
}

/* ---------- probe ---------- */

static int cmd_probe(int argc, char **argv) {
    const char *url = NULL, *pubpath = opt(argc, argv, "--pub");
    uint8_t pub[64];
    char *body = NULL;
    size_t blen = 0;
    char err[128], text[2048];
    heartbeat d;
    uint8_t sig[64];
    size_t tlen;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--pub") == 0) { i++; continue; }
        if (argv[i][0] != '-') { url = argv[i]; break; }
    }
    if (!url) {
        errmsg("用法: ydc probe <url> --pub yd.key.pub");
        return 1;
    }
    if (!pubpath) pubpath = "yd.key.pub";
    {
        size_t len = 0;
        uint8_t *txt = read_file(pubpath, &len);
        if (!txt) { errmsg("读不到公钥 %s", pubpath); return 1; }
        if (b64_decode((char *)txt, len, pub, sizeof(pub)) != 32) {
            free(txt);
            errmsg("公钥格式不对");
            return 1;
        }
        free(txt);
    }

    if (!http_get(url, &body, &blen, err, sizeof(err))) {
        errmsg("拉取失败: %s", err);
        return 1;
    }
    beat_parse(body, &d);
    free(body);

    if (b64_decode(d.sig, strlen(d.sig), sig, sizeof(sig)) != 64) {
        errmsg("签名长度不对");
        return 1;
    }
    tlen = beat_canonical(&d, text, sizeof(text));

    say("源      : %s", url);
    say("状态    : %s", d.state);
    say("代次 seq: %lld", d.seq);
    say("签发时间: %s", d.issued);
    say("失效时间: %s", d.until);

    if (!ed25519_verify(pub, text, tlen, sig)) {
        say("签名    : 无效");
        say("判定    : 不可用");
        return 2;
    }
    say("签名    : 有效（key id %s）", d.kid);

    {
        long long left = beat_time(d.until) - (long long)time(NULL);
        say("剩余有效: %.0f 天", (double)left / 86400.0);
        if (strcmp(d.state, "alive") != 0) { say("判定    : 已撤销"); return 2; }
        if (left <= 0) { say("判定    : 已过期"); return 2; }
    }
    say("判定    : 可用");
    return 0;
}

/* ---------- deliver ---------- */

static int cmd_deliver(int argc, char **argv) {
    const char *toolpath = NULL, *params = opt(argc, argv, "--params");
    const char *outpath = opt(argc, argv, "--out");
    const char *loader = opt(argc, argv, "--loader");
    const char *hburl = opt(argc, argv, "--heartbeat");
    const char *keypath = opt(argc, argv, "--key");
    const char *recheck_s = opt(argc, argv, "--recheck");
    const char *maxfails_s = opt(argc, argv, "--max-fails");
    uint8_t seed[32], pub[32];
    uint8_t *tool = NULL, *paramsb = NULL, *loaderb = NULL;
    size_t toollen = 0, paramslen = 0, loaderlen = 0;
    char tool_hex[80], guard_hex[80], pub_b64[128];
    uint8_t rek[32];
    heartbeat doc;
    long long seq = 1;
    uint8_t *toolct = NULL, *paramsct = NULL;
    size_t toolctlen = 0, paramsctlen = 0;
    char meta[4096], shares_json[1024];
    int metasize;

    for (int i = 2; i < argc; i++)
        if (argv[i][0] != '-') { toolpath = argv[i]; break; }
    if (!toolpath) {
        errmsg("用法: ydc deliver <工具> --out <输出> --loader <加载器> --heartbeat <地址> --key <私钥>");
        return 1;
    }
    if (!outpath) outpath = "delivered.exe";
    if (!keypath) keypath = "yd.key";

    if (!load_seed(keypath, seed, pub)) return 1;
    b64_encode(pub, 32, pub_b64);

    tool = read_file(toolpath, &toollen);
    if (!tool) { errmsg("读不到工具 %s", toolpath); return 1; }
    {
        uint8_t sum[32];
        sha256(tool, toollen, sum);
        hex_encode(sum, 32, tool_hex);
    }

    if (!loader) loader = "ydc.exe";
    loaderb = read_file(loader, &loaderlen);
    if (!loaderb) { errmsg("读不到加载器 %s", loader); return 1; }
    {
        uint8_t sum[32];
        sha256(loaderb, loaderlen, sum);
        hex_encode(sum, 32, guard_hex);
    }

    if (params) {
        paramsb = read_file(params, &paramslen);
        if (!paramsb) { errmsg("读不到参数 %s", params); return 1; }
    }

    /* 心跳：正常情况要校验，--no-check 时只取指纹和 seq */
    memset(&doc, 0, sizeof(doc));
    if (has_flag(argc, argv, "--no-check")) {
        seq = 1;
        say("已跳过心跳校验");
        say("  工具摘要  : %.16s", tool_hex);
        say("  交付器摘要: %.16s", guard_hex);
    } else {
        char *body = NULL;
        size_t blen = 0;
        char err[128], text[2048];
        uint8_t sig[64];
        size_t tlen;

        if (!hburl) { errmsg("缺少 --heartbeat"); return 1; }
        if (!http_get(hburl, &body, &blen, err, sizeof(err))) {
            errmsg("拉取心跳失败: %s", err);
            return 1;
        }
        beat_parse(body, &doc);
        free(body);

        if (b64_decode(doc.sig, strlen(doc.sig), sig, sizeof(sig)) != 64) {
            errmsg("心跳签名长度不对");
            return 1;
        }
        tlen = beat_canonical(&doc, text, sizeof(text));
        if (!ed25519_verify(pub, text, tlen, sig)) {
            errmsg("心跳签名无效");
            return 1;
        }
        if (strcmp(doc.state, "alive") != 0) {
            errmsg("心跳状态是 %s，不能打包", doc.state);
            return 1;
        }
        if (doc.guard[0] && strcmp(doc.guard, guard_hex) != 0) {
            errmsg("交付器摘要与心跳不一致");
            errmsg("  心跳里: %.16s…", doc.guard);
            errmsg("  本地  : %.16s…", guard_hex);
            return 1;
        }
        if (doc.tool[0] && strcmp(doc.tool, tool_hex) != 0) {
            errmsg("工具摘要与心跳不一致");
            return 1;
        }
        seq = doc.seq;
        say("校验心跳源 %s ...", hburl);
    }

    /* REK 与两份密钥 */
    if (!random_bytes(rek, 32)) { errmsg("取随机数失败"); return 1; }
    {
        uint8_t tool_key[32], params_key[32];
        char info[256];

        snprintf(info, sizeof(info), "yd/tool/v1%s", guard_hex);
        hkdf_sha256(rek, 32, info, strlen(info), tool_key, 32);
        if (!aes_gcm_seal(tool_key, tool, toollen, &toolct, &toolctlen)) {
            errmsg("加密工具失败");
            return 1;
        }

        snprintf(info, sizeof(info), "yd/params/v1%s%s%lld", tool_hex, guard_hex, seq);
        hkdf_sha256(rek, 32, info, strlen(info), params_key, 32);
        if (paramsb) {
            if (!aes_gcm_seal(params_key, paramsb, paramslen, &paramsct, &paramsctlen)) {
                errmsg("加密参数失败");
                return 1;
            }
        } else {
            if (!aes_gcm_seal(params_key, (const uint8_t *)"", 0, &paramsct, &paramsctlen)) {
                errmsg("加密空参数失败");
                return 1;
            }
        }
    }

    /* 分片：把 REK 拆成 8 份写进清单 */
    {
        uint8_t table[256];
        /* 默认置换表，和加载器里的算法一致 */
        {
            uint8_t h[32];
            sha256("yd-mix-default-v2", 17, h);
            for (int i = 0; i < 256; i++) {
                if (i > 0 && i % 32 == 0) {
                    uint8_t nh[32];
                    sha256(h, 32, nh);
                    memcpy(h, nh, 32);
                }
                table[i] = h[i % 32];
            }
        }
        uint8_t acc[32];
        {
            sha256_ctx c;
            uint8_t b[8];
            for (int i = 0; i < 8; i++) b[i] = (uint8_t)((seq >> (56 - i * 8)) & 0xFF);
            sha256_init(&c);
            sha256_update(&c, "yd-k2\n", 6);
            sha256_update(&c, guard_hex, strlen(guard_hex));
            sha256_update(&c, "\n", 1);
            sha256_update(&c, tool_hex, strlen(tool_hex));
            sha256_update(&c, "\n", 1);
            sha256_update(&c, b, 8);
            sha256_final(&c, acc);
        }

        shares_json[0] = 0;
        strcat(shares_json, "\"f\":[");
        for (int i = 0; i < 8; i++) {
            uint8_t k[32], s4[4], piece[4];
            char b64[16];
            sha256_ctx c;
            uint8_t r[4] = {(uint8_t)((i >> 24) & 0xFF), (uint8_t)((i >> 16) & 0xFF),
                            (uint8_t)((i >> 8) & 0xFF), (uint8_t)(i & 0xFF)};
            sha256_init(&c);
            sha256_update(&c, acc, 32);
            sha256_update(&c, r, 4);
            sha256_update(&c, table, 256);
            sha256_final(&c, k);
            for (int j = 0; j < 4; j++) {
                piece[j] = rek[i * 4 + j];
                s4[j] = (uint8_t)(piece[j] ^ k[j]);
            }
            b64_encode(s4, 4, b64);
            if (i) strcat(shares_json, ",");
            strcat(shares_json, "\"");
            strcat(shares_json, b64);
            strcat(shares_json, "\"");

            {
                uint8_t na[32];
                sha256_init(&c);
                sha256_update(&c, acc, 32);
                sha256_update(&c, piece, 4);
                sha256_final(&c, na);
                memcpy(acc, na, 32);
            }
        }
        strcat(shares_json, "]");
    }

    /* 清单 */
    metasize = snprintf(meta, sizeof(meta),
                        "{\"a\":\"%s\",\"b\":\"%s\",\"c\":%lld,\"d\":\"%s\",\"e\":\"%s\","
                        "%s,\"g\":\"%s\",\"h\":\"%s\",\"i\":%s",
                        hburl ? hburl : "", pub_b64, seq, tool_hex, guard_hex, shares_json,
                        strrchr(toolpath, '\\') ? strrchr(toolpath, '\\') + 1 : toolpath,
                        params ? (strrchr(params, '\\') ? strrchr(params, '\\') + 1 : params) : "",
                        params ? "true" : "false");
    if (recheck_s && atoi(recheck_s) > 0)
        metasize += snprintf(meta + metasize, sizeof(meta) - (size_t)metasize,
                             ",\"j\":%d", atoi(recheck_s));
    if (maxfails_s && atoi(maxfails_s) > 0)
        metasize += snprintf(meta + metasize, sizeof(meta) - (size_t)metasize,
                             ",\"k\":%d", atoi(maxfails_s));
    metasize += snprintf(meta + metasize, sizeof(meta) - (size_t)metasize, "}");

    /* 组装 */
    {
        size_t total = loaderlen + 4 + (size_t)metasize + 4 + toolctlen + 4 + paramsctlen + 16;
        uint8_t *buf = (uint8_t *)malloc(total);
        uint8_t tag[32];
        size_t o = 0;

        if (!buf) { errmsg("内存不足"); return 1; }
        sha256(loaderb, loaderlen, tag);

        memcpy(buf, loaderb, loaderlen);
        o = loaderlen;
#define PUT32(v) do { buf[o++] = (uint8_t)((v) & 0xFF); buf[o++] = (uint8_t)(((v) >> 8) & 0xFF); \
                      buf[o++] = (uint8_t)(((v) >> 16) & 0xFF); buf[o++] = (uint8_t)(((v) >> 24) & 0xFF); } while (0)
        PUT32((unsigned)metasize);
        memcpy(buf + o, meta, (size_t)metasize); o += (size_t)metasize;
        PUT32((unsigned)toolctlen);
        memcpy(buf + o, toolct, toolctlen); o += toolctlen;
        PUT32((unsigned)paramsctlen);
        memcpy(buf + o, paramsct, paramsctlen); o += paramsctlen;
        {
            uint64_t st = (uint64_t)loaderlen;
            for (int i = 0; i < 8; i++) buf[o++] = (uint8_t)((st >> (8 * i)) & 0xFF);
        }
        memcpy(buf + o, tag, 8); o += 8;
#undef PUT32

        if (write_file(outpath, buf, o) != 0) {
            free(buf);
            errmsg("写交付包失败");
            return 1;
        }
        free(buf);

        say("");
        say("交付程序已生成: %s", outpath);
        say("");
        say("  工具      : %s (%.2f KB)", toolpath, (double)toollen / 1024.0);
        say("  体积      : %.2f MB", (double)o / 1048576.0);
        say("  心跳源    : %s", hburl ? hburl : "(未设置)");
        if (recheck_s) say("  运行中复查: 每 %d 秒", atoi(recheck_s));
        if (maxfails_s) say("  失败上限  : 连续 %d 次", atoi(maxfails_s));
        say("  工具摘要  : %.16s…", tool_hex);
        say("  交付器摘要: %.16s…", guard_hex);
    }

    free(tool);
    free(loaderb);
    free(paramsb);
    free(toolct);
    free(paramsct);
    return 0;
}

/* ---------- 入口 ---------- */

int cli_main(int argc, char **argv) {
    const char *cmd = argv[1];

    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "-v") == 0) {
        say("病娇 C 版 v%s", VERSION);
        return 0;
    }
    if (strcmp(cmd, "keygen") == 0) return cmd_keygen(argc, argv);
    if (strcmp(cmd, "sign") == 0) return cmd_sign(argc, argv);
    if (strcmp(cmd, "probe") == 0) return cmd_probe(argc, argv);
    if (strcmp(cmd, "deliver") == 0) return cmd_deliver(argc, argv);

    say("病娇 C 版 v%s", VERSION);
    say("");
    say("用法:");
    say("  ydc keygen --out yd.key");
    say("  ydc sign <heartbeat.json> --key yd.key --days 3650 [--tool X] [--guard Y] [--state dead]");
    say("  ydc probe <url> --pub yd.key.pub");
    say("  ydc deliver <工具> --out <输出> --loader ydc.exe --heartbeat <地址> --key <私钥>");
    say("");
    say("不带参数运行时，本程序就是交付包里的加载器。");
    return 0;
}

/* 供 main.c 判断是不是命令行调用 */
int is_cli_command(const char *s) {
    return strcmp(s, "keygen") == 0 || strcmp(s, "sign") == 0 ||
           strcmp(s, "probe") == 0 || strcmp(s, "deliver") == 0 ||
           strcmp(s, "version") == 0 || strcmp(s, "-v") == 0 || strcmp(s, "help") == 0;
}
