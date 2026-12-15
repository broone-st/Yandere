package vault

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// PackOptions configures container creation.
type PackOptions struct {
	Password []byte
	Note     string
	// Gen is the initial generation counter (monotonic heartbeat counter).
	Gen uint64
	// LastBeat is the unix time of the last successful heartbeat. Zero means
	// "not bound to a heartbeat source yet".
	LastBeat int64
	// BeatSig is the detached signature over LastBeat, empty until v0.2.
	BeatSig string
	// HeartbeatURL binds the container to a signed heartbeat document. When
	// set, opening the container requires a live heartbeat.
	HeartbeatURL string
	// PubKey is the base64 Ed25519 key used to verify that document.
	PubKey string
}

// PackFile encrypts srcPath into a new container at dstPath.
//
// It returns the recovery code, which is shown to the user exactly once.
// The container is written to a temporary file first and renamed on success,
// so an interrupted run never leaves a half-written container behind.
func PackFile(srcPath, dstPath string, opt PackOptions) (string, error) {
	if len(opt.Password) == 0 {
		return "", errors.New("口令不能为空")
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer in.Close()

	st, err := in.Stat()
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return "", errors.New("暂不支持打包目录（v0.1 仅支持单文件）")
	}

	if dir := filepath.Dir(dstPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
	}

	tmp := dstPath + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}

	code, err := pack(in, out, opt, st.Size())
	if err != nil {
		out.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dstPath); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return code, nil
}

// pack performs the actual encryption.
func pack(src io.Reader, dst io.Writer, opt PackOptions, plainLen int64) (string, error) {
	salt, err := randBytes(SaltSize)
	if err != nil {
		return "", err
	}
	nonceBase, err := randBytes(NonceSize)
	if err != nil {
		return "", err
	}
	dek, err := randBytes(KeySize)
	if err != nil {
		return "", err
	}

	// Master key from the password, then the key that actually wraps the DEK.
	mk := deriveMasterKey(opt.Password, salt, DefaultTime, DefaultMem, DefaultPar)
	wk, err := deriveHKDF(mk, nil, infoWrap)
	if err != nil {
		return "", err
	}
	dekSlot, err := sealSlot(wk, dek)
	if err != nil {
		return "", err
	}

	// A second, independent way to unlock: the recovery code.
	recSecret, recCode, err := newRecoverySecret()
	if err != nil {
		return "", err
	}
	rk, err := deriveHKDF(recSecret, nil, infoRecovery)
	if err != nil {
		return "", err
	}
	recData, err := sealSlot(rk, dek)
	if err != nil {
		return "", err
	}

	gen := opt.Gen
	if gen == 0 {
		gen = 1
	}

	preamble := &Preamble{
		Version:   FormatVer,
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Time:      DefaultTime,
		Mem:       DefaultMem,
		Par:       DefaultPar,
		NonceBase: base64.StdEncoding.EncodeToString(nonceBase),
		DEK:       Slot{Data: dekSlot},
		Rec:       &Slot{Data: recData},
	}

	metaBytes, err := json.Marshal(&Meta{
		Cipher:       "aes-256-gcm",
		ChunkSize:    ChunkSize,
		PayloadLen:   plainLen,
		Gen:          gen,
		CreatedAt:    time.Now().Unix(),
		LastBeat:     opt.LastBeat,
		BeatSig:      opt.BeatSig,
		Note:         opt.Note,
		HeartbeatURL: opt.HeartbeatURL,
		PubKey:       opt.PubKey,
	})
	if err != nil {
		return "", err
	}

	preBytes, err := writePreamble(dst, preamble)
	if err != nil {
		return "", err
	}

	preHash := sha256.Sum256(preBytes)
	metaBlob, err := sealMeta(dek, metaBytes, preHash[:])
	if err != nil {
		return "", err
	}
	if err := writeMetaFrame(dst, metaBlob); err != nil {
		return "", err
	}

	g, err := newAEAD(dek)
	if err != nil {
		return "", err
	}
	base := aadBase(preBytes, metaBlob)
	if err := sealPayload(dst, src, g, nonceBase, base, ChunkSize); err != nil {
		return "", err
	}
	return recCode, nil
}

// sealPayload streams fixed-size chunks and marks the final one.
func sealPayload(dst io.Writer, src io.Reader, g cipher.AEAD, nonceBase []byte, base [32]byte, chunkSize int) error {
	buf := make([]byte, chunkSize)
	var prev []byte
	var idx uint64

	emit := func(pt []byte, final bool) error {
		var flags byte
		if final {
			flags = FlagFinal
		}
		ct := g.Seal(nil, chunkNonce(nonceBase, idx), pt, chunkAAD(base, idx, flags))

		var hdr [ChunkHdrLen]byte
		binary.LittleEndian.PutUint32(hdr[:4], uint32(len(ct)))
		hdr[4] = flags

		if _, err := dst.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := dst.Write(ct); err != nil {
			return err
		}
		idx++
		return nil
	}

	for {
		n, err := io.ReadFull(src, buf)
		if n > 0 {
			cur := make([]byte, n)
			copy(cur, buf[:n])
			// We only learn that a chunk is final after reading the next one,
			// so hold it back one step.
			if prev != nil {
				if e := emit(prev, false); e != nil {
					return e
				}
			}
			prev = cur
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return fmt.Errorf("读取源数据失败: %w", err)
		}
	}

	if prev == nil {
		// Empty payload still gets one final chunk so the reader always has a
		// well defined terminator.
		return emit(nil, true)
	}
	return emit(prev, true)
}
