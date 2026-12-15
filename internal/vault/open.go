package vault

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// ReadPreambleFile returns the cleartext preamble. No password is needed, so
// this only reveals KDF parameters and whether a recovery slot exists.
func ReadPreambleFile(path string) (*Preamble, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	p, _, err := readPreamble(f)
	return p, err
}

// ReadMetaFile unlocks the container just far enough to return the decrypted
// metadata block (note, timestamps, generation counter).
func ReadMetaFile(path string, password []byte) (*Preamble, *Meta, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	p, pb, err := readPreamble(f)
	if err != nil {
		return nil, nil, err
	}
	dek, err := unlockPassword(p, password)
	if err != nil {
		return nil, nil, err
	}
	blob, err := readMetaFrame(f)
	if err != nil {
		return nil, nil, err
	}
	preHash := sha256.Sum256(pb)
	m, err := openMeta(dek, blob, preHash[:])
	if err != nil {
		return nil, nil, err
	}
	return p, m, nil
}

// unlockPassword derives the wrapping key from the user password.
func unlockPassword(p *Preamble, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("口令不能为空")
	}
	salt, err := base64.StdEncoding.DecodeString(p.Salt)
	if err != nil || len(salt) != SaltSize {
		return nil, errors.New("KDF 盐值损坏")
	}

	mk := deriveMasterKey(password, salt, p.Time, p.Mem, p.Par)
	wk, err := deriveHKDF(mk, nil, infoWrap)
	if err != nil {
		return nil, err
	}
	return openSlot(wk, p.DEK)
}

// unlockRecovery derives the wrapping key from a recovery code.
func unlockRecovery(p *Preamble, code string) ([]byte, error) {
	if !p.hasRecovery() {
		return nil, ErrNoRecovery
	}
	secret, err := parseRecoveryCode(code)
	if err != nil {
		return nil, err
	}
	rk, err := deriveHKDF(secret, nil, infoRecovery)
	if err != nil {
		return nil, err
	}
	return openSlot(rk, *p.Rec)
}

// GateCheck runs after the metadata is unlocked and before a single payload
// byte is decrypted. Returning an error aborts the operation, so a failed
// liveness check never leaves decrypted output behind.
type GateCheck func(*Meta) error

// OpenFile decrypts srcPath into dstPath using the password.
func OpenFile(srcPath, dstPath string, password []byte) error {
	return OpenFileGated(srcPath, dstPath, password, nil)
}

// OpenFileGated is OpenFile with a pre-decryption gate.
func OpenFileGated(srcPath, dstPath string, password []byte, gate GateCheck) error {
	return openFile(srcPath, dstPath, func(p *Preamble) ([]byte, error) {
		return unlockPassword(p, password)
	}, gate)
}

// OpenFileWithRecovery decrypts srcPath into dstPath using a recovery code.
func OpenFileWithRecovery(srcPath, dstPath, code string) error {
	return OpenFileWithRecoveryGated(srcPath, dstPath, code, nil)
}

// OpenFileWithRecoveryGated is OpenFileWithRecovery with a pre-decryption gate.
func OpenFileWithRecoveryGated(srcPath, dstPath, code string, gate GateCheck) error {
	return openFile(srcPath, dstPath, func(p *Preamble) ([]byte, error) {
		return unlockRecovery(p, code)
	}, gate)
}

// container is the parsed, unlocked header of a container.
type container struct {
	preamble *Preamble
	meta     *Meta
	aead     cipher.AEAD
	nonce    []byte
	base     [32]byte
}

// readContainer consumes the header and unlocks the metadata.
func readContainer(r io.Reader, unlock func(*Preamble) ([]byte, error)) (*container, error) {
	p, pb, err := readPreamble(r)
	if err != nil {
		return nil, err
	}

	// Unlock before touching the filesystem, so a wrong password leaves no trace.
	dek, err := unlock(p)
	if err != nil {
		return nil, err
	}

	blob, err := readMetaFrame(r)
	if err != nil {
		return nil, err
	}
	preHash := sha256.Sum256(pb)
	m, err := openMeta(dek, blob, preHash[:])
	if err != nil {
		return nil, err
	}

	nonceBase, err := base64.StdEncoding.DecodeString(p.NonceBase)
	if err != nil || len(nonceBase) != NonceSize {
		return nil, errors.New("nonce 基值损坏")
	}
	g, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}

	return &container{
		preamble: p,
		meta:     m,
		aead:     g,
		nonce:    nonceBase,
		base:     aadBase(pb, blob),
	}, nil
}

// openFile streams the payload into dstPath, writing atomically.
func openFile(srcPath, dstPath string, unlock func(*Preamble) ([]byte, error), gate GateCheck) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	c, err := readContainer(in, unlock)
	if err != nil {
		return err
	}

	// The gate runs before the output file is even created, so a rejected
	// container leaves nothing on disk.
	if gate != nil {
		if err := gate(c.meta); err != nil {
			return err
		}
	}

	tmp := dstPath + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}

	n, err := openPayload(in, out, c)
	if err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if c.meta.PayloadLen >= 0 && n != c.meta.PayloadLen {
		out.Close()
		os.Remove(tmp)
		return fmt.Errorf("长度不符：头部记录 %d 字节，实际解出 %d 字节，容器可能被截断", c.meta.PayloadLen, n)
	}

	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dstPath); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// VerifyFile decrypts the whole container to nowhere and reports the payload
// size. Mismatching tags or a truncated container return an error.
func VerifyFile(srcPath string, password []byte) (*Meta, int64, error) {
	return VerifyFileGated(srcPath, password, nil)
}

// VerifyFileGated is VerifyFile with a pre-decryption gate.
func VerifyFileGated(srcPath string, password []byte, gate GateCheck) (*Meta, int64, error) {
	return verifyFile(srcPath, func(p *Preamble) ([]byte, error) {
		return unlockPassword(p, password)
	}, gate)
}

// VerifyFileWithRecovery is the recovery-code variant of VerifyFile.
func VerifyFileWithRecovery(srcPath, code string) (*Meta, int64, error) {
	return VerifyFileWithRecoveryGated(srcPath, code, nil)
}

// VerifyFileWithRecoveryGated is the gated variant of VerifyFileWithRecovery.
func VerifyFileWithRecoveryGated(srcPath, code string, gate GateCheck) (*Meta, int64, error) {
	return verifyFile(srcPath, func(p *Preamble) ([]byte, error) {
		return unlockRecovery(p, code)
	}, gate)
}

func verifyFile(srcPath string, unlock func(*Preamble) ([]byte, error), gate GateCheck) (*Meta, int64, error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return nil, 0, err
	}
	defer in.Close()

	c, err := readContainer(in, unlock)
	if err != nil {
		return nil, 0, err
	}
	if gate != nil {
		if err := gate(c.meta); err != nil {
			return c.meta, 0, err
		}
	}
	n, err := openPayload(in, io.Discard, c)
	if err != nil {
		return c.meta, n, err
	}
	if c.meta.PayloadLen >= 0 && n != c.meta.PayloadLen {
		return c.meta, n, fmt.Errorf("长度不符：头部记录 %d，实际 %d", c.meta.PayloadLen, n)
	}
	return c.meta, n, nil
}

// openPayload verifies and decrypts every chunk in order.
func openPayload(src io.Reader, dst io.Writer, c *container) (int64, error) {
	hdr := make([]byte, ChunkHdrLen)
	var total int64

	for idx := uint64(0); ; idx++ {
		if _, err := io.ReadFull(src, hdr); err != nil {
			// Hitting EOF here means the previous chunk was not marked final.
			return total, ErrTruncated
		}
		clen := int(binary.LittleEndian.Uint32(hdr[:4]))
		flags := hdr[4]

		if clen < TagSize || clen > c.meta.ChunkSize+TagSize {
			return total, fmt.Errorf("分块长度非法(%d)，容器可能已损坏", clen)
		}

		ct := make([]byte, clen)
		if _, err := io.ReadFull(src, ct); err != nil {
			return total, ErrTruncated
		}

		pt, err := c.aead.Open(nil, chunkNonce(c.nonce, idx), ct, chunkAAD(c.base, idx, flags))
		if err != nil {
			return total, ErrTampered
		}
		if _, err := dst.Write(pt); err != nil {
			return total, err
		}
		total += int64(len(pt))

		if flags&FlagFinal != 0 {
			var extra [1]byte
			if n, _ := io.ReadFull(src, extra[:]); n > 0 {
				return total, ErrTrailing
			}
			return total, nil
		}
	}
}
