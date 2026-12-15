#include "net.h"

#include "util.h"

#include <windows.h>
#include <winhttp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 把宽字符 URL 拆成 WinHTTP 需要的几段 */
static int split_url(const wchar_t *url, wchar_t *host, size_t hostcap,
                     wchar_t *path, size_t pathcap, int *https) {
    const wchar_t *p = url;
    const wchar_t *start;
    const wchar_t *slash;

    if (wcsncmp(p, L"https://", 8) == 0) {
        *https = 1;
        p += 8;
    } else if (wcsncmp(p, L"http://", 7) == 0) {
        *https = 0;
        p += 7;
    } else {
        return 0;
    }

    start = p;
    slash = wcschr(p, L'/');
    if (!slash) {
        if (wcslen(start) + 1 > hostcap) return 0;
        wcscpy(host, start);
        wcscpy(path, L"/");
        return 1;
    }
    if ((size_t)(slash - start) + 1 > hostcap) return 0;
    wcsncpy(host, start, (size_t)(slash - start));
    host[slash - start] = 0;
    if (wcslen(slash) + 1 > pathcap) return 0;
    wcscpy(path, slash);
    return 1;
}

int http_get(const char *url, char **out, size_t *outlen, char *err, size_t errcap) {
    wchar_t wurl[2048], host[512], path[1024];
    int https = 1;
    HINTERNET ses = NULL, con = NULL, req = NULL;
    int ok = 0;
    DWORD status = 0, got = 0;
    char *buf = NULL;
    size_t cap = 0, len = 0;

    /* 本地路径直接读文件：调试时不用每次都传上网，
     * Go 版的 fetchDoc 也是这么做的。 */
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) {
        size_t n = 0;
        uint8_t *b = read_file(url, &n);
        if (!b) {
            snprintf(err, errcap, "读不到本地文件");
            return 0;
        }
        *out = (char *)b;
        *outlen = n;
        return 1;
    }

    if (MultiByteToWideChar(CP_UTF8, 0, url, -1, wurl, 2048) == 0) {
        snprintf(err, errcap, "url 转换失败");
        return 0;
    }
    if (!split_url(wurl, host, 512, path, 1024, &https)) {
        snprintf(err, errcap, "url 格式不对");
        return 0;
    }

    ses = WinHttpOpen(L"Mozilla/5.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) {
        snprintf(err, errcap, "WinHttpOpen 失败 %lu", GetLastError());
        goto done;
    }

    con = WinHttpConnect(ses, host, https ? INTERNET_DEFAULT_HTTPS_PORT
                                          : INTERNET_DEFAULT_HTTP_PORT, 0);
    if (!con) {
        snprintf(err, errcap, "连接失败 %lu", GetLastError());
        goto done;
    }

    req = WinHttpOpenRequest(con, L"GET", path, NULL, WINHTTP_NO_REFERER,
                             WINHTTP_DEFAULT_ACCEPT_TYPES,
                             https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        snprintf(err, errcap, "建请求失败 %lu", GetLastError());
        goto done;
    }

    if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        snprintf(err, errcap, "发送失败 %lu", GetLastError());
        goto done;
    }
    if (!WinHttpReceiveResponse(req, NULL)) {
        snprintf(err, errcap, "接收失败 %lu", GetLastError());
        goto done;
    }

    {
        DWORD sz = sizeof(status);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz,
                            WINHTTP_NO_HEADER_INDEX);
    }
    if (status != 200) {
        snprintf(err, errcap, "HTTP %lu", status);
        goto done;
    }

    cap = 8192;
    buf = (char *)malloc(cap);
    if (!buf) {
        snprintf(err, errcap, "内存不足");
        goto done;
    }
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req, &avail)) break;
        if (avail == 0) break;
        if (len + avail + 1 > cap) {
            size_t ncap = (len + avail + 1) * 2;
            char *nb = (char *)realloc(buf, ncap);
            if (!nb) break;
            buf = nb;
            cap = ncap;
        }
        if (!WinHttpReadData(req, buf + len, avail, &got)) break;
        len += got;
        if (len > 64 * 1024) break; /* 心跳文件不该这么大 */
    }
    buf[len] = 0;
    *out = buf;
    *outlen = len;
    buf = NULL;
    ok = 1;

done:
    if (buf) free(buf);
    if (req) WinHttpCloseHandle(req);
    if (con) WinHttpCloseHandle(con);
    if (ses) WinHttpCloseHandle(ses);
    return ok;
}
