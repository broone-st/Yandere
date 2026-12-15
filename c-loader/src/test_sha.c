#include <stdio.h>
#include "sha256.h"
#include "util.h"
int main(int argc, char **argv) {
    size_t n = 0;
    uint8_t *b = read_file(argv[1], &n);
    uint8_t out[32];
    char hex[65];
    if (!b) { printf("读不到\n"); return 2; }
    sha256(b, n, out);
    hex_encode(out, 32, hex);
    printf("%s  (%lu 字节)\n", hex, (unsigned long)n);
    return 0;
}
