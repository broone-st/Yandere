// Package beat implements the signed heartbeat document.
//
// A heartbeat document is a small JSON file the owner publishes somewhere
// reachable by URL. It proves, cryptographically, two things:
//
//  1. the owner is still alive (state == "alive")
//  2. the owner last confirmed this at "issued", and it stays valid only
//     until "until"
//
// Nothing else is needed: because "until" is signed, replaying an old copy of
// the document only shortens the remaining life. The verifier therefore needs
// no local counter, no TPM and no server-side state. The whole decision is:
//
//	signature valid && state == alive && now <= until
//
// The signature covers a fixed canonical text form rather than the raw JSON,
// so reformatting, reordering or pretty-printing the file never breaks it.
package beat

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// Version is the document schema revision.
	Version = 1
	// CanonTag prefixes the signed payload.
	CanonTag = "yd-hb1"
	// StateAlive means the owner still wants the content usable.
	StateAlive = "alive"
	// StateDead means the owner revoked it explicitly.
	StateDead = "dead"
	// DefaultDays is the default validity window.
	DefaultDays = 16
	// ClockSkew is the tolerated clock skew for "issued".
	ClockSkew = 10 * time.Minute
	// UntilNever marks a document with no expiry. The content stays usable for
	// as long as the document itself is published; deleting it is the kill
	// switch. See the README for what this gives up.
	UntilNever = "never"
)

// Document is the on-disk heartbeat file.
type Document struct {
	V      int    `json:"v"`
	KID    string `json:"kid"`    // key id, 8 hex chars
	Seq    uint64 `json:"seq"`    // monotonic counter
	Issued string `json:"issued"` // RFC3339 UTC
	Until  string `json:"until"`  // RFC3339 UTC
	State  string `json:"state"`  // alive | dead
	Sig    string `json:"sig"`    // base64 Ed25519 signature

	// Optional binary binding. When present they pin the exact build that may
	// run, and they also feed the parameter key derivation, so they cannot be
	// patched away without making decryption fail.
	ToolDigest  string `json:"tool,omitempty"`
	GuardDigest string `json:"guard,omitempty"`
}

// Canonical returns the exact bytes covered by the signature.
//
// The digest lines are only appended when present, so documents signed before
// binary binding existed stay valid. Stripping them from a document that has
// them does not help an attacker: the signature covers the longer text.
func Canonical(d *Document) []byte {
	var b strings.Builder
	b.WriteString(CanonTag)
	b.WriteByte('\n')
	fmt.Fprintf(&b, "kid:%s\n", d.KID)
	fmt.Fprintf(&b, "seq:%d\n", d.Seq)
	fmt.Fprintf(&b, "issued:%s\n", d.Issued)
	fmt.Fprintf(&b, "until:%s\n", d.Until)
	fmt.Fprintf(&b, "state:%s\n", d.State)
	if d.ToolDigest != "" {
		fmt.Fprintf(&b, "tool:%s\n", d.ToolDigest)
	}
	if d.GuardDigest != "" {
		fmt.Fprintf(&b, "guard:%s\n", d.GuardDigest)
	}
	return []byte(b.String())
}

// KeyID derives a short public identifier from a public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:4])
}

// NewKey generates a keypair and returns seed, public key and key id.
func NewKey() (seed []byte, pub ed25519.PublicKey, kid string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	return priv.Seed(), pub, KeyID(pub), nil
}

// Parse decodes a heartbeat document and validates its shape.
func Parse(raw []byte) (*Document, error) {
	var d Document
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		// Tolerate unknown fields: the document may carry extra metadata.
		if err2 := json.Unmarshal(raw, &d); err2 != nil {
			return nil, fmt.Errorf("心跳文件不是合法 JSON: %w", err2)
		}
	}
	if d.V != Version {
		return nil, fmt.Errorf("心跳文件版本不支持: v%d", d.V)
	}
	if d.State != StateAlive && d.State != StateDead {
		return nil, fmt.Errorf("未知状态: %q", d.State)
	}
	if _, err := time.Parse(time.RFC3339, d.Issued); err != nil {
		return nil, fmt.Errorf("issued 时间格式错误: %w", err)
	}
	if d.Until != UntilNever {
		if _, err := time.Parse(time.RFC3339, d.Until); err != nil {
			return nil, fmt.Errorf("until 时间格式错误: %w", err)
		}
	}
	if d.Sig == "" {
		return nil, errors.New("心跳文件没有签名")
	}
	return &d, nil
}

// Verify checks the signature against pub and confirms the key id matches.
//
// This is the only thing standing between the recipient and a forged
// "still alive" message, so it must never be skipped.
func (d *Document) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("公钥长度非法")
	}
	if want := KeyID(pub); d.KID != want {
		return fmt.Errorf("key id 不匹配（文件 %s，公钥 %s）", d.KID, want)
	}
	sig, err := base64.StdEncoding.DecodeString(d.Sig)
	if err != nil {
		return errors.New("签名不是合法 base64")
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("签名长度非法")
	}
	if !ed25519.Verify(pub, Canonical(d), sig) {
		return errors.New("签名无效：心跳文件被篡改，或不是这把私钥签的")
	}
	return nil
}

// Sign fills KID and Sig, and returns the pretty printed document.
func Sign(priv ed25519.PrivateKey, d *Document) ([]byte, error) {
	d.V = Version
	d.KID = KeyID(priv.Public().(ed25519.PublicKey))
	d.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, Canonical(d)))

	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Status is the evaluated liveness verdict.
type Status string

const (
	// StatusAlive means the content may be used.
	StatusAlive Status = "alive"
	// StatusDead means the owner revoked it.
	StatusDead Status = "dead"
	// StatusExpired means the validity window passed.
	StatusExpired Status = "expired"
	// StatusClockSkew means the local clock is behind the signed issue time.
	StatusClockSkew Status = "clock_skew"
)

// Forever reports whether the document has no expiry at all.
func (d *Document) Forever() bool {
	return d != nil && d.Until == UntilNever
}

// Evaluate applies the liveness rule. remain is the time left before expiry.
func Evaluate(d *Document, now time.Time) (s Status, remain time.Duration, err error) {
	issued, _ := time.Parse(time.RFC3339, d.Issued)

	if now.Before(issued.Add(-ClockSkew)) {
		// System clock is behind the signature: either time was rolled back or
		// the local timezone/CMOS is wrong. Treat as suspicious, not as alive.
		return StatusClockSkew, 0, fmt.Errorf("本机时间(%s)早于签发时间(%s)，疑似时间被回拨",
			now.UTC().Format(time.RFC3339), d.Issued)
	}
	if d.State == StateDead {
		return StatusDead, 0, nil
	}
	if d.Forever() {
		// No expiry: alive for as long as this document is still published.
		return StatusAlive, 0, nil
	}

	until, parseErr := time.Parse(time.RFC3339, d.Until)
	if parseErr != nil {
		return StatusExpired, 0, fmt.Errorf("until 无法解析: %w", parseErr)
	}
	if now.After(until) {
		return StatusExpired, 0, nil
	}
	return StatusAlive, until.Sub(now), nil
}

// HumanDuration renders a duration in Chinese, at two units of precision.
func HumanDuration(d time.Duration) string {
	if d < 0 {
		return "已过期"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%d 天 %d 小时", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d 小时 %d 分", hours, mins)
	default:
		return fmt.Sprintf("%d 分钟", mins)
	}
}
