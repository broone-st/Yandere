#include "payload.h"

#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "sha256.h"
#include "util.h"

#define TRAILER_SIZE 16

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

int pkg_open(const char *path, package *pkg) {
    size_t len = 0;
    uint8_t *raw;
    uint64_t start;
    size_t off;
    uint32_t n;

    memset(pkg, 0, sizeof(*pkg));

    raw = read_file(path, &len);
    if (!raw) return 0;
    if (len < TRAILER_SIZE + 8) {
        free(raw);
        return 0;
    }

    start = 0;
    for (int i = 7; i >= 0; i--) start = (start << 8) | raw[len - TRAILER_SIZE + i];

    if (start == 0 || start >= len - TRAILER_SIZE) {
        free(raw);
        return 0;
    }

    pkg->raw = raw;
    pkg->raw_len = len;
    pkg->image_start = start;

    off = (size_t)start;

    /* 清单长度 */
    if (off + 4 > len) goto bad;
    n = rd_u32(raw + off);
    off += 4;
    if (n == 0 || n > 1024 * 1024 || off + n > len) goto bad;
    pkg->meta = (char *)malloc(n + 1);
    if (!pkg->meta) goto bad;
    memcpy(pkg->meta, raw + off, n);
    pkg->meta[n] = 0;
    off += n;

    /* 工具密文 */
    if (off + 4 > len) goto bad;
    n = rd_u32(raw + off);
    off += 4;
    if (off + n > len) goto bad;
    pkg->tool_ct = raw + off;
    pkg->tool_ct_len = n;
    off += n;

    /* 参数密文 */
    if (off + 4 > len) goto bad;
    n = rd_u32(raw + off);
    off += 4;
    if (off + n > len) goto bad;
    pkg->params_ct = raw + off;
    pkg->params_ct_len = n;
    off += n;

    return 1;

bad:
    pkg_close(pkg);
    return 0;
}

void pkg_close(package *pkg) {
    if (pkg->meta) free(pkg->meta);
    if (pkg->raw) free(pkg->raw);
    memset(pkg, 0, sizeof(*pkg));
}

int pkg_self_ok(const package *pkg, const char *guard_hex) {
    uint8_t sum[32];
    char hex[65];

    sha256(pkg->raw, (size_t)pkg->image_start, sum);
    hex_encode(sum, 32, hex);
    return strcmp(hex, guard_hex) == 0;
}

/* ---------- REK 还原（必须和 keyschedule.go 完全对称） ---------- */

static void default_mix_table(uint8_t t[256]) {
    uint8_t h[32];
    size_t off = 0;

    sha256("yd-mix-default-v2", 17, h);
    for (int i = 0; i < 256; i++) {
        if (i > 0 && i % 32 == 0) {
            uint8_t nh[32];
            sha256(h, 32, nh);
            memcpy(h, nh, 32);
        }
        t[i] = h[i % 32];
        off++;
    }
    (void)off;
}

/* mixAtTable：sha256(acc || be32(round) || table) */
static void mix_at(const uint8_t table[256], const uint8_t acc[32], int round,
                   uint8_t out[32]) {
    sha256_ctx c;
    uint8_t r[4];
    r[0] = (uint8_t)((round >> 24) & 0xFF);
    r[1] = (uint8_t)((round >> 16) & 0xFF);
    r[2] = (uint8_t)((round >> 8) & 0xFF);
    r[3] = (uint8_t)(round & 0xFF);

    sha256_init(&c);
    sha256_update(&c, acc, 32);
    sha256_update(&c, r, 4);
    sha256_update(&c, table, 256);
    sha256_final(&c, out);
}

/* nextAcc：sha256(acc || piece) */
static void next_acc(const uint8_t acc[32], const uint8_t *piece, size_t n,
                     uint8_t out[32]) {
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, acc, 32);
    sha256_update(&c, piece, n);
    sha256_final(&c, out);
}

/* ChainBase：sha256("yd-k2\n" + guard + "\n" + tool + "\n" + be64(seq)) */
static void chain_base(const char *guard, const char *tool, uint64_t seq,
                       uint8_t out[32]) {
    sha256_ctx c;
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)((seq >> (56 - i * 8)) & 0xFF);

    sha256_init(&c);
    sha256_update(&c, "yd-k2\n", 6);
    sha256_update(&c, guard, strlen(guard));
    sha256_update(&c, "\n", 1);
    sha256_update(&c, tool, strlen(tool));
    sha256_update(&c, "\n", 1);
    sha256_update(&c, b, 8);
    sha256_final(&c, out);
}

typedef struct {
    uint8_t shares[8][4];
    int count;
} share_set;

static int on_share(const char *item, void *ctx) {
    share_set *s = (share_set *)ctx;
    uint8_t tmp[16];
    int n;

    if (s->count >= 8) return 0;
    n = b64_decode(item, strlen(item), tmp, sizeof(tmp));
    if (n != 4) return 0;
    memcpy(s->shares[s->count], tmp, 4);
    s->count++;
    return 0;
}

int pkg_recover_rek(const package *pkg, uint8_t rek[32]) {
    char guard[80], tool[80];
    uint64_t seq;
    share_set ss;
    uint8_t table[256];
    uint8_t acc[32], k[32], piece[4];
    size_t off = 0;

    if (!json_str(pkg->meta, "e", guard, sizeof(guard))) return 0;
    if (!json_str(pkg->meta, "d", tool, sizeof(tool))) return 0;
    seq = (uint64_t)json_int(pkg->meta, "c");

    memset(&ss, 0, sizeof(ss));
    json_str_array(pkg->meta, "f", on_share, &ss);
    if (ss.count != 8) return 0;

    default_mix_table(table);
    chain_base(guard, tool, seq, acc);

    for (int i = 0; i < 8; i++) {
        mix_at(table, acc, i, k);
        for (int j = 0; j < 4; j++) piece[j] = (uint8_t)(ss.shares[i][j] ^ k[j]);
        memcpy(rek + off, piece, 4);
        off += 4;
        next_acc(acc, piece, 4, acc);
    }
    return 1;
}
