package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// A tombstone records that one specific delivery has been declared dead.
//
// Once written, the program never contacts the network again — it refuses
// immediately. The only way to hand the content over again is to run
// `yd deliver` once more, which produces a new build (fresh REK, therefore a
// new tombstone id) that starts with a clean slate.
//
// The record lives outside the user's visible folder and is named by an
// opaque id, so nothing about it reads as "this has been revoked".
const tombMagic = "YDS1"

// tombID derives a stable, non-reversible identifier for one delivery.
// It is keyed on the per-delivery REK, so two deliveries of the same tool and
// the same parameters still get different ids.
func tombID(rek []byte) string {
	sum := sha256.Sum256(rek)
	return hex.EncodeToString(sum[:8])
}

// tombDir is %LOCALAPPDATA%\yd\st on Windows.
func tombDir() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return filepath.Join(d, "cache", "st")
	}
	return filepath.Join(os.TempDir(), "ydst")
}

func tombPath(id string) string {
	return filepath.Join(tombDir(), id+".d")
}

// isTombstoned reports whether this delivery has already been killed.
func isTombstoned(id string) bool {
	_, err := os.Stat(tombPath(id))
	return err == nil
}

// bury writes the tombstone. Failure is silently ignored: if the disk is
// read-only the copy simply behaves like the old (revivable) build.
func bury(id, reason string) {
	if err := os.MkdirAll(tombDir(), 0o700); err != nil {
		return
	}
	b := make([]byte, 0, 32)
	b = append(b, tombMagic...)
	b = binary.BigEndian.AppendUint64(b, uint64(time.Now().Unix()))
	b = append(b, reason...)
	_ = os.WriteFile(tombPath(id), b, 0o600)
}

// ---------- 连续失败计数 ----------
//
// 活着的证据是「能拿到一份有效的签名文档」。如果连续多次复查都拿不到，
// 那不是网络问题，而是有人在持续切断这条线 —— 累计到上限就当作死亡处理。
// 只要成功一次就清零，因为那说明线是通的。

func failPath(id string) string {
	return filepath.Join(tombDir(), id+".f")
}

// failState 记录运行中连续失败次数。
//
// 计数只在「运行中复查」时递增，启动时的失败直接销毁、不计数，
// 所以这里的次数天然是「每次复查一次」，不需要再按天去重。
type failState struct {
	N int `json:"n"`
}

func readFailState(id string) failState {
	var st failState
	if b, err := os.ReadFile(failPath(id)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

// loadFails returns the current consecutive-failure count.
func loadFails(id string) int {
	return readFailState(id).N
}

// bumpFails 把运行中的失败计数加一，返回最新值。
func bumpFails(id string) int {
	st := readFailState(id)
	st.N++
	if err := os.MkdirAll(tombDir(), 0o700); err != nil {
		return st.N
	}
	if b, err := json.Marshal(st); err == nil {
		_ = os.WriteFile(failPath(id), b, 0o600)
	}
	return st.N
}

// resetFails clears the counter after a successful check.
func resetFails(id string) {
	_ = os.Remove(failPath(id))
}
