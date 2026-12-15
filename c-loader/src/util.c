#include "util.h"

#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int b64val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

int b64_decode(const char *in, size_t inlen, uint8_t *out, size_t outcap) {
    size_t o = 0;
    int acc = 0, bits = 0;

    for (size_t i = 0; i < inlen; i++) {
        int v;
        if (in[i] == '=' || in[i] == '\n' || in[i] == '\r' || in[i] == ' ') continue;
        v = b64val((unsigned char)in[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outcap) return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    return (int)o;
}

void hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char *d = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = d[in[i] >> 4];
        out[i * 2 + 1] = d[in[i] & 0x0F];
    }
    out[len * 2] = 0;
}

/* Windows 的 fopen 走 ANSI 代码页，路径里有中文就找不到文件。
 * 统一转成宽字符再用 _wfopen，否则「D://组件//...」这种路径必然失败。 */
static FILE *open_utf8(const char *path, const wchar_t *mode) {
    wchar_t wpath[1024];
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, 1024) == 0) return NULL;
    return _wfopen(wpath, mode);
}

void b64_encode(const uint8_t *in, size_t len, char *out) {
    static const char *t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;
    for (i = 0; i + 2 < len; i += 3) {
        out[o++] = t[in[i] >> 2];
        out[o++] = t[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
        out[o++] = t[((in[i + 1] & 15) << 2) | (in[i + 2] >> 6)];
        out[o++] = t[in[i + 2] & 63];
    }
    if (i < len) {
        out[o++] = t[in[i] >> 2];
        if (i + 1 < len) {
            out[o++] = t[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
            out[o++] = t[(in[i + 1] & 15) << 2];
        } else {
            out[o++] = t[(in[i] & 3) << 4];
            out[o++] = '=';
        }
        out[o++] = '=';
    }
    out[o] = 0;
}

uint8_t *read_file(const char *path, size_t *len) {
    FILE *f = open_utf8(path, L"rb");
    long n;
    uint8_t *buf;

    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    n = ftell(f);
    if (n < 0) { fclose(f); return NULL; }
    rewind(f);

    buf = (uint8_t *)malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[n] = 0;
    fclose(f);
    *len = (size_t)n;
    return buf;
}

int write_file(const char *path, const void *data, size_t len) {
    FILE *f = open_utf8(path, L"wb");
    if (!f) return -1;
    if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    fclose(f);
    return 0;
}

int self_path(char *out, size_t cap) {
    /* 取宽字符路径再转 UTF-8，保证中文目录下也正确 */
    wchar_t wpath[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, wpath, MAX_PATH);
    if (n == 0) return -1;
    if (WideCharToMultiByte(CP_UTF8, 0, wpath, -1, out, (int)cap, NULL, NULL) == 0)
        return -1;
    return 0;
}
