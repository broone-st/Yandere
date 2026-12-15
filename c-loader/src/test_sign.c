#include <stdio.h>
#include <string.h>
#include "ed25519.h"
#include "util.h"

int main(int argc, char **argv) {
    uint8_t *keytxt, *msg;
    size_t keylen = 0, msglen = 0;
    uint8_t seed[64], pub[32], sig[64];
    char b64[128];
    int n;

    if (argc < 3) { printf("用法: test_sign <seed.b64> <msg.bin>\n"); return 2; }
    keytxt = read_file(argv[1], &keylen);
    msg = read_file(argv[2], &msglen);
    if (!keytxt || !msg) { printf("读文件失败\n"); return 2; }

    n = b64_decode((char *)keytxt, keylen, seed, sizeof(seed));
    if (n != 32) { printf("种子长度 %d\n", n); return 2; }

    ed25519_public_key(seed, pub);
    ed25519_sign(seed, msg, msglen, sig);

    b64_encode(pub, 32, b64);
    printf("pub %s\n", b64);
    b64_encode(sig, 64, b64);
    printf("sig %s\n", b64);
    return 0;
}
