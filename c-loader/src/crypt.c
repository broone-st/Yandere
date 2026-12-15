#include "crypt.h"

#include <windows.h>
#include <bcrypt.h>

#include <stdlib.h>
#include <string.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

int aes_gcm_open(const uint8_t key[32], const uint8_t *blob, size_t bloblen,
                 uint8_t **out, size_t *outlen) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE kh = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    uint8_t *plain = NULL;
    ULONG got = 0;
    int ok = 0;
    const size_t NONCE = 12, TAG = 16;
    size_t ctlen;

    if (bloblen < NONCE + TAG) return 0;
    ctlen = bloblen - NONCE - TAG;

    plain = (uint8_t *)malloc(ctlen + 1);
    if (!plain) return 0;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) != STATUS_SUCCESS)
        goto done;

    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != STATUS_SUCCESS)
        goto done;

    if (BCryptGenerateSymmetricKey(alg, &kh, NULL, 0, (PUCHAR)key, 32, 0) != STATUS_SUCCESS)
        goto done;

    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)blob;
    info.cbNonce = (ULONG)NONCE;
    info.pbTag = (PUCHAR)(blob + NONCE + ctlen);
    info.cbTag = (ULONG)TAG;
    info.pbAuthData = NULL;
    info.cbAuthData = 0;

    if (BCryptDecrypt(kh, (PUCHAR)(blob + NONCE), (ULONG)ctlen, &info,
                      NULL, 0, plain, (ULONG)ctlen, &got, 0) != STATUS_SUCCESS)
        goto done;

    plain[got] = 0;
    *out = plain;
    *outlen = (size_t)got;
    plain = NULL;
    ok = 1;

done:
    if (plain) free(plain);
    if (kh) BCryptDestroyKey(kh);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

int aes_gcm_seal(const uint8_t key[32], const uint8_t *plain, size_t plainlen,
                 uint8_t **out, size_t *outlen) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE kh = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    uint8_t *buf = NULL;
    uint8_t nonce[12];
    ULONG got = 0;
    int ok = 0;

    if (BCryptGenRandom(NULL, nonce, sizeof(nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return 0;

    buf = (uint8_t *)malloc(12 + plainlen + 16);
    if (!buf) return 0;
    memcpy(buf, nonce, 12);

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0) goto done;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0) goto done;
    if (BCryptGenerateSymmetricKey(alg, &kh, NULL, 0, (PUCHAR)key, 32, 0) != 0) goto done;

    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce;
    info.cbNonce = 12;
    info.pbAuthData = NULL;
    info.cbAuthData = 0;
    info.pbTag = buf + 12 + plainlen;
    info.cbTag = 16;

    if (BCryptEncrypt(kh, (PUCHAR)plain, (ULONG)plainlen, &info, NULL, 0,
                      buf + 12, (ULONG)plainlen, &got, 0) != 0)
        goto done;

    *out = buf;
    *outlen = 12 + plainlen + 16;
    buf = NULL;
    ok = 1;

done:
    if (buf) free(buf);
    if (kh) BCryptDestroyKey(kh);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}
