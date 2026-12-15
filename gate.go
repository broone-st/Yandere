package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"core/internal/beat"
	"core/internal/vault"
)

// beatCacheSuffix marks the last locally verified heartbeat document. It sits
// next to the container so it travels with it.
const beatCacheSuffix = ".hbc"

// loadPubSpec accepts either a base64 public key or a path to a .pub file.
func loadPubSpec(spec string) (ed25519.PublicKey, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("公钥不能为空")
	}
	if fi, err := os.Stat(spec); err == nil && !fi.IsDir() {
		return loadPublicKey(spec)
	}
	raw, err := base64.StdEncoding.DecodeString(spec)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("公钥既不是可读文件，也不是合法的 base64 Ed25519 公钥")
	}
	return ed25519.PublicKey(raw), nil
}

// checkDoc verifies the signature and applies the liveness rule.
func checkDoc(doc *beat.Document, pub ed25519.PublicKey) error {
	if doc == nil {
		return errors.New("心跳文档为空")
	}
	if err := doc.Verify(pub); err != nil {
		return err
	}
	st, _, evalErr := beat.Evaluate(doc, time.Now().UTC())
	switch st {
	case beat.StatusAlive:
		return nil
	case beat.StatusDead:
		return errors.New("心跳状态为 dead：内容已被主人主动撤销")
	case beat.StatusExpired:
		return fmt.Errorf("心跳已过期（有效期止于 %s）：内容已失效", doc.Until)
	default:
		if evalErr != nil {
			return evalErr
		}
		return errors.New("心跳判定为失效")
	}
}

// fetchDoc downloads and parses a heartbeat document.
func fetchDoc(url string) (*beat.Document, error) {
	raw, err := fetch(url)
	if err != nil {
		return nil, err
	}
	return beat.Parse(raw)
}

// saveBeatCache stores the last verified document next to the container. It is
// a plaintext signed document, so it holds no secret; tampering is caught by
// the signature check when it is read back.
func saveBeatCache(containerPath string, doc *beat.Document) {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(containerPath+beatCacheSuffix, append(b, '\n'), 0o644)
}

// loadBeatCache reads the locally cached document.
func loadBeatCache(containerPath string) (*beat.Document, error) {
	raw, err := os.ReadFile(containerPath + beatCacheSuffix)
	if err != nil {
		return nil, err
	}
	return beat.Parse(raw)
}

// heartbeatGate builds the pre-decryption check for one container.
//
// Behaviour:
//   - no heartbeat bound  -> pass through, fully offline
//   - source reachable    -> its verdict is final (no cache fallback, otherwise
//     a revoked container could keep opening)
//   - source unreachable  -> fall back to the last verified document, which
//     still expires on its own signed "until"
func heartbeatGate(containerPath string) vault.GateCheck {
	return func(m *vault.Meta) error {
		if m.HeartbeatURL == "" {
			return nil
		}

		pub, err := loadPubSpec(m.PubKey)
		if err != nil {
			return errors.New("容器内的公钥无法解析，拒绝解密")
		}

		doc, ferr := fetchDoc(m.HeartbeatURL)
		if ferr == nil {
			if err := checkDoc(doc, pub); err != nil {
				return err
			}
			saveBeatCache(containerPath, doc)
			return nil
		}

		cached, cerr := loadBeatCache(containerPath)
		if cerr != nil {
			return fmt.Errorf("心跳源不可达（%v），且没有本地凭证：拒绝解密", ferr)
		}
		if err := checkDoc(cached, pub); err != nil {
			return fmt.Errorf("心跳源不可达，本地凭证也已失效：%w", err)
		}
		fmt.Fprintf(os.Stderr, "注意：心跳源暂不可达，使用本地凭证（有效期至 %s）\n", cached.Until)
		return nil
	}
}

// validateHeartbeat checks a source once, at pack time, so a typo cannot end up
// baked into a container.
func validateHeartbeat(url, pubSpec string) (*beat.Document, error) {
	pub, err := loadPubSpec(pubSpec)
	if err != nil {
		return nil, err
	}
	doc, err := fetchDoc(url)
	if err != nil {
		return nil, err
	}
	if err := checkDoc(doc, pub); err != nil {
		return nil, err
	}
	return doc, nil
}
