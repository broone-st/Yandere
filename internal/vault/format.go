// Package vault implements the 病娇 (.yd) encrypted container format.
//
// Layout:
//
//	offset 0   4  magic "YD01"
//	offset 4   1  format version
//	offset 5   1  flags (reserved, 0)
//	offset 6   2  preamble length, little endian uint16
//	offset 8   n  preamble, JSON: only what is needed to derive the key
//	offset 8+n 4  meta length, little endian uint32
//	...        m  meta, AES-256-GCM sealed with the DEK
//	...           payload: sequence of chunks
//
// The preamble is necessarily readable before unlocking (it carries the salt
// and KDF parameters). Everything sensitive — note, payload length, generation
// counter, timestamps, heartbeat state — lives inside the encrypted meta block,
// so a container on disk reveals nothing but "this file is encrypted".
//
// Chunk layout:
//
//	4  ciphertext length (little endian uint32, includes 16-byte GCM tag)
//	1  flags (bit0 = final chunk)
//	n  ciphertext
//
// Every chunk is sealed with AES-256-GCM. The AAD binds the chunk to the
// container and to its position, so chunks cannot be reordered, truncated or
// transplanted between containers:
//
//	AAD = sha256(preamble || metaCiphertext) || chunkIndex(8, BE) || flags(1)
package vault

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// Magic marks a 病娇 container.
	Magic = "YD01"
	// FormatVer is the container format revision.
	FormatVer = 2
	// ChunkSize is the plaintext size of one chunk.
	ChunkSize = 1 << 20 // 1 MiB
	// NonceSize is the AES-GCM nonce length.
	NonceSize = 12
	// KeySize is the DEK / wrap key length.
	KeySize = 32
	// SaltSize is the Argon2id salt length.
	SaltSize = 16
	// TagSize is the AES-GCM tag length.
	TagSize = 16
	// ChunkHdrLen is the on-disk chunk prefix size.
	ChunkHdrLen = 5
	// FlagFinal marks the last chunk.
	FlagFinal = 1
	// RecoverySecretLen is the entropy of a recovery code.
	RecoverySecretLen = 20

	// fixedLen is magic + version + flags + preambleLen.
	fixedLen = 8
	// metaLenSize is the size of the encrypted meta length field.
	metaLenSize = 4
	// maxPreamble / maxMeta guard against absurd allocations.
	maxPreamble = 1 << 16
	maxMeta     = 1 << 20
)

var (
	// ErrBadMagic is returned when the file is not a 病娇 container.
	ErrBadMagic = errors.New("不是病娇容器（魔数不匹配）")
	// ErrBadVersion is returned for unsupported format revisions.
	ErrBadVersion = errors.New("容器格式版本不支持")
	// ErrTruncated is returned when the container ends mid-chunk.
	ErrTruncated = errors.New("容器被截断")
	// ErrTampered is returned when AEAD authentication fails.
	ErrTampered = errors.New("认证失败：口令/恢复码错误，或数据已被篡改")
	// ErrTrailing is returned when data follows the final chunk.
	ErrTrailing = errors.New("最终分块之后存在多余数据")
	// ErrNoRecovery is returned when no recovery slot is present.
	ErrNoRecovery = errors.New("该容器未设置恢复槽")
)

// Slot is a wrapped copy of the DEK.
type Slot struct {
	// Data is base64( nonce(12) || ciphertext(48) ).
	Data string `json:"d"`
}

// Preamble is the cleartext part of the header. It must stay minimal: only
// what is required to derive the wrapping key and to locate the payload.
type Preamble struct {
	Version   int    `json:"v"`
	Salt      string `json:"s"` // base64, Argon2id salt
	Time      uint32 `json:"t"`
	Mem       uint32 `json:"m"` // KiB
	Par       uint8  `json:"p"`
	NonceBase string `json:"n"`           // base64, 12 bytes, chunk nonce base
	DEK       Slot   `json:"k"`           // DEK wrapped by the password key
	Rec       *Slot  `json:"r,omitempty"` // DEK wrapped by the recovery key
}

// hasRecovery reports whether a recovery slot is present.
func (p *Preamble) hasRecovery() bool {
	return p != nil && p.Rec != nil && p.Rec.Data != ""
}

// Meta is the encrypted part of the header. Everything here is invisible
// without a valid password or recovery code.
type Meta struct {
	Cipher     string `json:"c"`
	ChunkSize  int    `json:"cs"`
	PayloadLen int64  `json:"pl"`
	Gen        uint64 `json:"g"`    // monotonic generation counter
	CreatedAt  int64  `json:"ct"`   // unix seconds
	LastBeat   int64  `json:"beat"` // unix seconds of last successful heartbeat
	BeatSig    string `json:"bsig,omitempty"`
	Note       string `json:"note,omitempty"`

	// Heartbeat binding. Empty HeartbeatURL means the container is offline-only
	// and never contacts the network.
	HeartbeatURL string `json:"hb,omitempty"`
	PubKey       string `json:"pk,omitempty"` // base64 Ed25519 public key
}

// writePreamble serialises p and returns its exact bytes.
func writePreamble(w io.Writer, p *Preamble) ([]byte, error) {
	pb, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("序列化引导块失败: %w", err)
	}
	if len(pb) > maxPreamble {
		return nil, errors.New("引导块过大")
	}

	buf := make([]byte, 0, fixedLen+len(pb))
	buf = append(buf, Magic...)
	buf = append(buf, FormatVer)
	buf = append(buf, 0) // reserved flags
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(pb)))
	buf = append(buf, pb...)

	if _, err := w.Write(buf); err != nil {
		return nil, err
	}
	return pb, nil
}

// readPreamble consumes the container prefix and returns the parsed preamble
// together with its raw bytes.
func readPreamble(r io.Reader) (*Preamble, []byte, error) {
	fixed := make([]byte, fixedLen)
	if _, err := io.ReadFull(r, fixed); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, nil, ErrTruncated
		}
		return nil, nil, err
	}
	if string(fixed[0:4]) != Magic {
		return nil, nil, ErrBadMagic
	}
	if fixed[4] != FormatVer {
		return nil, nil, fmt.Errorf("%w: v%d", ErrBadVersion, fixed[4])
	}

	plen := int(binary.LittleEndian.Uint16(fixed[6:8]))
	if plen <= 0 || plen > maxPreamble {
		return nil, nil, errors.New("引导块长度非法")
	}

	pb := make([]byte, plen)
	if _, err := io.ReadFull(r, pb); err != nil {
		return nil, nil, ErrTruncated
	}

	var p Preamble
	if err := json.Unmarshal(pb, &p); err != nil {
		return nil, nil, fmt.Errorf("解析引导块失败: %w", err)
	}
	if p.Version != FormatVer {
		return nil, nil, fmt.Errorf("%w: preamble v%d", ErrBadVersion, p.Version)
	}
	return &p, pb, nil
}

// sealMeta encrypts the metadata block with the DEK.
func sealMeta(dek, metaBytes, aad []byte) ([]byte, error) {
	g, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}
	nonce, err := randBytes(NonceSize)
	if err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, metaBytes, aad), nil
}

// openMeta decrypts the metadata block. Output is nonce || ciphertext.
func openMeta(dek, blob, aad []byte) (*Meta, error) {
	if len(blob) < NonceSize+TagSize {
		return nil, errors.New("元数据块损坏")
	}
	g, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}
	raw, err := g.Open(nil, blob[:NonceSize], blob[NonceSize:], aad)
	if err != nil {
		return nil, ErrTampered
	}
	var m Meta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("解析元数据失败: %w", err)
	}
	if m.ChunkSize <= 0 || m.ChunkSize > 64<<20 {
		return nil, errors.New("分块大小非法")
	}
	if m.Cipher != "" && m.Cipher != "aes-256-gcm" {
		return nil, fmt.Errorf("不支持的算法: %s", m.Cipher)
	}
	return &m, nil
}

// writeMetaFrame writes the length prefix and the sealed meta block.
func writeMetaFrame(w io.Writer, blob []byte) error {
	if len(blob) > maxMeta {
		return errors.New("元数据块过大")
	}
	var l [metaLenSize]byte
	binary.LittleEndian.PutUint32(l[:], uint32(len(blob)))
	if _, err := w.Write(l[:]); err != nil {
		return err
	}
	_, err := w.Write(blob)
	return err
}

// readMetaFrame reads the length prefix and the sealed meta block.
func readMetaFrame(r io.Reader) ([]byte, error) {
	var l [metaLenSize]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, ErrTruncated
	}
	n := int(binary.LittleEndian.Uint32(l[:]))
	if n < NonceSize+TagSize || n > maxMeta {
		return nil, errors.New("元数据长度非法")
	}
	blob := make([]byte, n)
	if _, err := io.ReadFull(r, blob); err != nil {
		return nil, ErrTruncated
	}
	return blob, nil
}

// aadBase binds every chunk to this exact preamble and meta block.
func aadBase(preambleBytes, metaBlob []byte) [32]byte {
	h := sha256.New()
	h.Write(preambleBytes)
	h.Write(metaBlob)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
