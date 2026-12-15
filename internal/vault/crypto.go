package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	// DefaultTime is the Argon2id iteration count.
	DefaultTime uint32 = 3
	// DefaultMem is the Argon2id memory cost in KiB (64 MiB).
	DefaultMem uint32 = 64 * 1024
	// DefaultPar is the Argon2id parallelism.
	DefaultPar uint8 = 4

	infoWrap     = "yd/wrap/v1"
	infoRecovery = "yd/recovery/v1"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// randBytes returns n cryptographically secure random bytes.
func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("随机数生成失败: %w", err)
	}
	return b, nil
}

// deriveHKDF expands secret into a 32-byte subkey bound to info.
func deriveHKDF(secret, salt []byte, info string) ([]byte, error) {
	r := hkdf.New(sha256.New, secret, salt, []byte(info))
	out := make([]byte, KeySize)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// deriveMasterKey stretches a password with Argon2id.
func deriveMasterKey(password, salt []byte, t, m uint32, p uint8) []byte {
	return argon2.IDKey(password, salt, t, m, p, KeySize)
}

// newAEAD builds an AES-256-GCM instance.
func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("密钥长度非法")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealSlot wraps the DEK with key. Output is nonce || ciphertext || tag.
func sealSlot(key, dek []byte) (string, error) {
	g, err := newAEAD(key)
	if err != nil {
		return "", err
	}
	nonce, err := randBytes(NonceSize)
	if err != nil {
		return "", err
	}
	ct := g.Seal(nil, nonce, dek, nil)
	return base64.StdEncoding.EncodeToString(append(nonce, ct...)), nil
}

// openSlot unwraps a DEK. A failure here means wrong password or a tampered slot.
func openSlot(key []byte, s Slot) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s.Data)
	if err != nil {
		return nil, errors.New("密钥槽损坏")
	}
	if len(raw) < NonceSize+TagSize+KeySize {
		return nil, errors.New("密钥槽长度非法")
	}
	g, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	dek, err := g.Open(nil, raw[:NonceSize], raw[NonceSize:], nil)
	if err != nil {
		return nil, ErrTampered
	}
	if len(dek) != KeySize {
		return nil, errors.New("密钥长度非法")
	}
	return dek, nil
}

// chunkNonce derives a unique nonce per chunk by XOR-ing the counter into the
// random base nonce. Chunk indices are unique per container, so nonces never
// repeat under the same key.
func chunkNonce(base []byte, idx uint64) []byte {
	n := make([]byte, NonceSize)
	copy(n, base)
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], idx)
	for i := 0; i < 8; i++ {
		n[NonceSize-8+i] ^= ctr[i]
	}
	return n
}

// chunkAAD binds a chunk to its container and position.
func chunkAAD(hdrHash [32]byte, idx uint64, flags byte) []byte {
	aad := make([]byte, 0, 41)
	aad = append(aad, hdrHash[:]...)
	aad = binary.BigEndian.AppendUint64(aad, idx)
	aad = append(aad, flags)
	return aad
}

// newRecoverySecret returns the raw secret and its human readable form.
func newRecoverySecret() (secret []byte, code string, err error) {
	secret, err = randBytes(RecoverySecretLen)
	if err != nil {
		return nil, "", err
	}
	return secret, formatRecoveryCode(secret), nil
}

// formatRecoveryCode renders the secret as 8 dash separated groups.
func formatRecoveryCode(secret []byte) string {
	s := b32.EncodeToString(secret)
	var parts []string
	for i := 0; i < len(s); i += 4 {
		end := i + 4
		if end > len(s) {
			end = len(s)
		}
		parts = append(parts, s[i:end])
	}
	return strings.Join(parts, "-")
}

// parseRecoveryCode accepts user input in any spacing/case and returns the secret.
func parseRecoveryCode(in string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', '\t', '\r', '\n', '_':
			return -1
		}
		if r >= 'a' && r <= 'z' {
			return r - 32
		}
		return r
	}, in)

	secret, err := b32.DecodeString(clean)
	if err != nil {
		return nil, errors.New("恢复码格式不正确")
	}
	if len(secret) != RecoverySecretLen {
		return nil, errors.New("恢复码长度不正确")
	}
	return secret, nil
}
