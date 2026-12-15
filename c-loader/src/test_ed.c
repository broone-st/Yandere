/* Ed25519 验签自测
 *
 * 用法：test_ed pub.b64 sig.b64 msg.bin
 * 输出 OK / FAIL，退出码 0 / 1。
 *
 * 单独测这一块，是因为密码学写错了不会报错，只会一律返回「验签失败」，
 * 混在加载器里根本分不清是算法错还是流程错。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ed25519.h"
#include "util.h"

int main(int argc, char **argv) {
    uint8_t pub[64], sig[128], *msg;
    size_t msglen = 0;
    int publen, siglen, ok;
    uint8_t *pubtxt, *sigtxt;
    size_t pubtxtlen, sigtxtlen;

    if (argc < 4) {
        printf("用法: test_ed <pub.b64> <sig.b64> <msg.bin>\n");
        return 2;
    }

    pubtxt = read_file(argv[1], &pubtxtlen);
    sigtxt = read_file(argv[2], &sigtxtlen);
    msg = read_file(argv[3], &msglen);
    if (!pubtxt || !sigtxt || !msg) {
        printf("读文件失败\n");
        return 2;
    }

    publen = b64_decode((char *)pubtxt, pubtxtlen, pub, sizeof(pub));
    siglen = b64_decode((char *)sigtxt, sigtxtlen, sig, sizeof(sig));
    if (publen != 32 || siglen != 64) {
        printf("长度不对: pub=%d sig=%d\n", publen, siglen);
        return 2;
    }

    ok = ed25519_verify(pub, msg, msglen, sig);
    printf("%s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}
