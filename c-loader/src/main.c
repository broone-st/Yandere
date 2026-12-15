/* 病娇 C 版加载器
 *
 * 和 Go 版的关系
 * --------------
 * 打包还是用 Go 的 `yd deliver --loader <这个exe>`，本程序只负责「运行那一侧」：
 * 读包 → 校验自身 → 查墓碑 → 拉心跳验签 → 解密 → 运行 → 定期复查 → 自毁。
 *
 * 已经实现
 *   · 载荷定位、自身完整性校验
 *   · REK 分片还原（和 keyschedule.go 逐字节对称）
 *   · AES-256-GCM 解密工具与参数
 *   · WinHTTP 拉心跳、Ed25519 验签
 *   · 墓碑、失败计数、自毁
 *   · 运行中定期复查
 *
 * 还没实现（Go 版有）
 *   · 内存执行（--memexec）：把 PE 映射进内存跑，不需要落盘
 *   · 文件加密（加密文件.bat 那条线）
 *   · perbuild（每份包现编一个专属加载器，带随机置换表）
 *
 * 没有这三样不影响普通交付。清单里如果写了 MemExec，本程序会直接拒绝，
 * 而不是悄悄按落盘方式跑——宁可报错，也不要让对方以为「内存执行」生效了。
 */
#include <windows.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "beat.h"
#include "crypt.h"
#include "ed25519.h"
#include "json.h"
#include "net.h"
#include "payload.h"
#include "sha256.h"
#include "util.h"

#define MAX_FAILS_DEFAULT 7

static char g_self[MAX_PATH];
static char g_tomb_dir[MAX_PATH];
static char g_tomb_id[32];
static volatile LONG g_dead = 0;

static void diag(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("[yd] ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* ---------- 时间 ---------- */

/* ---------- 墓碑 ---------- */

static void tomb_setup(const uint8_t rek[32]) {
    const char *la = getenv("LOCALAPPDATA");
    uint8_t sum[32];
    char hex[17];

    if (la) snprintf(g_tomb_dir, sizeof(g_tomb_dir), "%s\\cache\\st", la);
    else snprintf(g_tomb_dir, sizeof(g_tomb_dir), "%s", ".");

    sha256(rek, 32, sum);
    hex_encode(sum, 8, hex);
    strncpy(g_tomb_id, hex, sizeof(g_tomb_id) - 1);
}

static int tomb_exists(void) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\%s.d", g_tomb_dir, g_tomb_id);
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

static int fail_count(void) {
    char path[MAX_PATH];
    size_t len = 0;
    uint8_t *b;
    int n = 0;

    snprintf(path, sizeof(path), "%s\\%s.f", g_tomb_dir, g_tomb_id);
    b = read_file(path, &len);
    if (b) {
        if (json_int((char *)b, "n") > 0) n = (int)json_int((char *)b, "n");
        free(b);
    }
    return n;
}

static void fail_write(int n) {
    char path[MAX_PATH], buf[64];
    int len;

    snprintf(path, sizeof(path), "%s\\%s.f", g_tomb_dir, g_tomb_id);
    CreateDirectoryA(g_tomb_dir, NULL);
    len = snprintf(buf, sizeof(buf), "{\"n\":%d}", n);
    write_file(path, buf, (size_t)len);
}

static void fail_clear(void) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\%s.f", g_tomb_dir, g_tomb_id);
    DeleteFileA(path);
}

/* 写墓碑 */
static void bury(const char *reason) {
    char path[MAX_PATH], buf[64];
    int len;

    CreateDirectoryA(g_tomb_dir, NULL);
    snprintf(path, sizeof(path), "%s\\%s.d", g_tomb_dir, g_tomb_id);
    len = snprintf(buf, sizeof(buf), "YDS1%s", reason);
    write_file(path, buf, (size_t)len);
}

/* 派一个脱离的 cmd 删掉自己。
 *
 * 两个坑都在这里踩过：
 *   1. 删除命令不能直接拼进命令行——中文路径会因代码页损坏，
 *      报「文件名、目录名或卷标语法不正确」。要写成 ANSI 编码的 .bat。
 *   2. 进程刚退出时文件还被占着，得循环重试几次。 */
static void self_delete(void) {
    char bat[MAX_PATH], tmp[MAX_PATH], content[2048];
    char ansi_self[MAX_PATH * 2];
    wchar_t wself[MAX_PATH];
    FILE *f;
    DWORD pid = GetCurrentProcessId();
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char cmdline[MAX_PATH + 32];

    /* 关键：批处理里的路径必须转成 ANSI（系统代码页）。
     * cmd 读 .bat 时按系统代码页解释，UTF-8 的中文路径会变成乱码，
     * del 就会报「文件名、目录名或卷标语法不正确」——文件永远删不掉。
     * 这个坑和 Go 版一模一样，只是这里更容易忽略。 */
    if (GetModuleFileNameW(NULL, wself, MAX_PATH) == 0) return;
    if (WideCharToMultiByte(CP_ACP, 0, wself, -1, ansi_self,
                            (int)sizeof(ansi_self), NULL, NULL) == 0)
        return;

    GetTempPathA(sizeof(tmp), tmp);
    snprintf(bat, sizeof(bat), "%s~%lu.bat", tmp, (unsigned long)pid);

    snprintf(content, sizeof(content),
             "@echo off\r\n"
             "set /a n=0\r\n"
             ":retry\r\n"
             "ping -n 2 127.0.0.1 >nul\r\n"
             "del /f /q \"%s\"\r\n"
             "set /a n+=1\r\n"
             "if exist \"%s\" if %%n%% lss 15 goto retry\r\n"
             "del /f /q \"%%~f0\"\r\n",
             ansi_self, ansi_self);

    f = fopen(bat, "wb");
    if (!f) return;
    fwrite(content, 1, strlen(content), f);
    fclose(f);

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    snprintf(cmdline, sizeof(cmdline), "cmd /c \"%s\"", bat);
    if (CreateProcessA(NULL, cmdline, NULL, NULL, FALSE,
                       DETACHED_PROCESS | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

static void die(const char *reason) {
    if (InterlockedExchange(&g_dead, 1)) return;
    bury(reason);
    self_delete();
    ExitProcess(1);
}

/* ---------- 心跳 ---------- */


/* 规范化文本必须和 Go 端 beat.Canonical() 逐字节一致，差一个换行就验不过 */
/* 返回 0 正常；1 表示拉不到；2 表示内容有问题 */
static int check_heartbeat(const char *url, const char *pub_b64,
                           const char *tool_hex, const char *guard_hex,
                           long long *seq_out) {
    char *body = NULL;
    size_t blen = 0;
    char err[128];
    heartbeat d;
    uint8_t pub[64], sig[128];
    char text[1024];
    size_t tlen;

    if (!http_get(url, &body, &blen, err, sizeof(err))) {
        diag("拉取失败: %s", err);
        return 1;
    }

    beat_parse(body, &d);
    free(body);

    if (b64_decode(pub_b64, strlen(pub_b64), pub, sizeof(pub)) != 32) {
        diag("公钥长度不对");
        return 2;
    }
    if (b64_decode(d.sig, strlen(d.sig), sig, sizeof(sig)) != 64) {
        diag("签名长度不对");
        return 2;
    }

    tlen = beat_canonical(&d, text, sizeof(text));
    if (!ed25519_verify(pub, text, tlen, sig)) {
        diag("签名验证失败");
        return 2;
    }

    if (strcmp(d.state, "alive") != 0) {
        diag("状态不是 alive: %s", d.state);
        return 2;
    }
    if (beat_time(d.until) < (long long)time(NULL)) {
        diag("已过期: %s", d.until);
        return 2;
    }
    /* 摘要绑定：心跳必须指的是同一份工具和同一个加载器 */
    if (d.tool[0] && strcmp(d.tool, tool_hex) != 0) {
        diag("工具摘要不匹配");
        return 2;
    }
    if (d.guard[0] && strcmp(d.guard, guard_hex) != 0) {
        diag("交付器摘要不匹配");
        return 2;
    }

    if (seq_out) *seq_out = d.seq;
    return 0;
}

/* ---------- 复查线程 ---------- */

typedef struct {
    char url[1024];
    char pub[128];
    char tool[80];
    char guard[80];
    int interval;
    int max_fails;
} recheck_cfg;

static recheck_cfg g_rc;

static DWORD WINAPI recheck_thread(LPVOID param) {
    (void)param;
    for (;;) {
        Sleep((DWORD)g_rc.interval * 1000);

        if (check_heartbeat(g_rc.url, g_rc.pub, g_rc.tool, g_rc.guard, NULL) == 0) {
            fail_clear();
            continue;
        }
        {
            int n = fail_count() + 1;
            fail_write(n);
            diag("复查失败 %d/%d", n, g_rc.max_fails);
            if (g_rc.max_fails > 0 && n >= g_rc.max_fails) die("revoked");
        }
    }
    return 0;
}

/* ---------- 主流程 ---------- */

int cli_main(int argc, char **argv);
int is_cli_command(const char *s);

/* Windows 给的 argv 是系统代码页（中文系统上是 GBK），
 * 而程序内部一律按 UTF-8 处理路径。不转一道的话，
 * 命令行里带中文的路径全部读不到——而且报错信息本身也会是乱码。
 * 所以直接从 GetCommandLineW 拿宽字符参数，再统一转成 UTF-8。 */
static char g_argbuf[32][2048];
static char *g_argv[32];
static int g_argc;

static void build_utf8_args(void) {
    int wargc = 0, n, i;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (!wargv) return;
    n = wargc < 32 ? wargc : 32;
    for (i = 0; i < n; i++) {
        WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, g_argbuf[i],
                            (int)sizeof(g_argbuf[i]), NULL, NULL);
        g_argv[i] = g_argbuf[i];
    }
    g_argc = n;
    LocalFree(wargv);
}

int main(void) {
    build_utf8_args();

    /* 带参数时当命令行工具用（keygen / sign / probe / deliver），
     * 不带参数时才是交付包里的加载器。一个 exe 两个身份，和 Go 版一致。 */
    if (g_argc > 1 && is_cli_command(g_argv[1])) return cli_main(g_argc, g_argv);

    package pkg;
    char buf[1024];
    char guard_hex[80], tool_hex[80], pub[128];
    uint8_t rek[32];
    long long seq;
    int recheck, max_fails;

    self_path(g_self, sizeof(g_self));

    if (!pkg_open(g_self, &pkg)) {
        /* 不是交付程序，或者文件被截断 */
        return 2;
    }

    if (!json_str(pkg.meta, "e", guard_hex, sizeof(guard_hex)) ||
        !json_str(pkg.meta, "d", tool_hex, sizeof(tool_hex)) ||
        !json_str(pkg.meta, "b", pub, sizeof(pub))) {
        diag("清单字段缺失");
        pkg_close(&pkg);
        return 2;
    }

    /* 1. 自身没被改过 */
    if (!pkg_self_ok(&pkg, guard_hex)) {
        uint8_t sum[32];
        char hx[65];
        sha256(pkg.raw, (size_t)pkg.image_start, sum);
        hex_encode(sum, 32, hx);
        diag("自身校验失败 start=%llu len=%llu", 
             (unsigned long long)pkg.image_start, (unsigned long long)pkg.raw_len);
        diag("  算得 %s", hx);
        diag("  期望 %s", guard_hex);
        pkg_close(&pkg);
        return 2;
    }

    /* 2. 还原 REK，查墓碑 */
    if (!pkg_recover_rek(&pkg, rek)) {
        diag("分片还原失败");
        pkg_close(&pkg);
        return 2;
    }
    tomb_setup(rek);
    if (tomb_exists()) {
        /* 已经判死过，连网络都不查 */
        pkg_close(&pkg);
        return 1;
    }

    /* 3. 内存执行本版不支持，如实拒绝，不要假装跑了 */
    if (json_bool(pkg.meta, "m") == 1) {
        diag("这个包是 --memexec 打的，C 版加载器不支持内存执行；"
             "请改用 Go 版加载器，或者重新打包时不加 --memexec");
        pkg_close(&pkg);
        return 2;
    }

    /* 4. 心跳：拉不到 / 验不过 → 当场销毁（和 Go 版规则一致） */
    seq = json_int(pkg.meta, "c");
    if (!json_str(pkg.meta, "a", buf, sizeof(buf))) {
        diag("清单里没有心跳地址");
        pkg_close(&pkg);
        return 2;
    }
    if (check_heartbeat(buf, pub, tool_hex, guard_hex, &seq) != 0) {
        die("unreachable");
    }

    /* 5. 解密工具与参数 */
    {
        uint8_t tool_key[32], params_key[32];
        char info[256];
        uint8_t *tool_plain = NULL, *params_plain = NULL;
        size_t tool_len = 0, params_len = 0;
        char tool_name[128] = "tool.exe", params_name[128] = "";

        snprintf(info, sizeof(info), "yd/tool/v1%s", guard_hex);
        hkdf_sha256(rek, 32, info, strlen(info), tool_key, 32);

        snprintf(info, sizeof(info), "yd/params/v1%s%s%lld", tool_hex, guard_hex, seq);
        hkdf_sha256(rek, 32, info, strlen(info), params_key, 32);

        json_str(pkg.meta, "g", tool_name, sizeof(tool_name));
        json_str(pkg.meta, "h", params_name, sizeof(params_name));

        if (!aes_gcm_open(tool_key, pkg.tool_ct, pkg.tool_ct_len,
                          &tool_plain, &tool_len)) {
            diag("工具解密失败");
            pkg_close(&pkg);
            return 2;
        }
        if (pkg.params_ct_len > 0) {
            if (!aes_gcm_open(params_key, pkg.params_ct, pkg.params_ct_len,
                              &params_plain, &params_len)) {
                free(tool_plain);
                diag("参数解密失败");
                pkg_close(&pkg);
                return 2;
            }
        }

        /* 6. 落到临时目录并运行 */
        {
            char tmpdir[MAX_PATH], toolpath[MAX_PATH], paramspath[MAX_PATH];
            DWORD n;
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            char cmdline[MAX_PATH * 2];

            n = GetTempPathA(sizeof(tmpdir), tmpdir);
            if (n == 0) {
                free(tool_plain);
                free(params_plain);
                pkg_close(&pkg);
                return 2;
            }
            snprintf(tmpdir + strlen(tmpdir), sizeof(tmpdir) - strlen(tmpdir),
                     "%c%lu", '\\', (unsigned long)GetCurrentProcessId());
            CreateDirectoryA(tmpdir, NULL);

            snprintf(toolpath, sizeof(toolpath), "%s\\%s", tmpdir, tool_name);
            write_file(toolpath, tool_plain, tool_len);
            free(tool_plain);

            if (params_plain && params_name[0]) {
                snprintf(paramspath, sizeof(paramspath), "%s\\%s", tmpdir, params_name);
                write_file(paramspath, params_plain, params_len);
            } else {
                paramspath[0] = 0;
            }
            free(params_plain);

            if (paramspath[0])
                snprintf(cmdline, sizeof(cmdline), "\"%s\" \"%s\"", toolpath, paramspath);
            else
                snprintf(cmdline, sizeof(cmdline), "\"%s\"", toolpath);

            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, tmpdir,
                                &si, &pi)) {
                diag("启动工具失败 %lu", GetLastError());
                pkg_close(&pkg);
                return 2;
            }

            /* 7. 启动复查线程，然后等工具退出 */
            if (json_str(pkg.meta, "a", g_rc.url, sizeof(g_rc.url))) {
                strncpy(g_rc.pub, pub, sizeof(g_rc.pub) - 1);
                strncpy(g_rc.tool, tool_hex, sizeof(g_rc.tool) - 1);
                strncpy(g_rc.guard, guard_hex, sizeof(g_rc.guard) - 1);
                recheck = (int)json_int(pkg.meta, "j");
                max_fails = (int)json_int(pkg.meta, "k");
                if (max_fails <= 0) max_fails = MAX_FAILS_DEFAULT;
                g_rc.interval = recheck > 0 ? recheck : 0;
                if (g_rc.interval > 0) {
                    CreateThread(NULL, 0, recheck_thread, NULL, 0, NULL);
                }
            }

            WaitForSingleObject(pi.hProcess, INFINITE);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);

            /* 收尾：删掉解出来的文件 */
            if (paramspath[0]) DeleteFileA(paramspath);
            DeleteFileA(toolpath);
            RemoveDirectoryA(tmpdir);
        }
    }

    pkg_close(&pkg);
    return 0;
}
