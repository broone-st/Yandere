package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"core/internal/beat"
)

// ---------- keygen ----------

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "yd.key", "私钥输出路径（公钥写在同目录 .pub）")
	force := fs.Bool("force", false, "覆盖已存在的私钥")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"out": true})); err != nil {
		return err
	}

	if !*force {
		if _, err := os.Stat(*out); err == nil {
			return fmt.Errorf("私钥已存在: %s（如需覆盖请加 --force，覆盖后旧容器将无法验签）", *out)
		}
	}

	seed, pub, kid, err := beat.NewKey()
	if err != nil {
		return err
	}

	if dir := filepath.Dir(*out); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(*out, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return err
	}
	pubPath := *out + ".pub"
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := os.WriteFile(pubPath, []byte(pubB64+"\n"), 0o644); err != nil {
		return err
	}

	fmt.Printf("密钥已生成。\n\n")
	fmt.Printf("  私钥    : %s   ← 绝不能外传，泄露等于别人能永远替你续命\n", *out)
	fmt.Printf("  公钥    : %s\n", pubPath)
	fmt.Printf("  key id  : %s\n", kid)
	fmt.Printf("  公钥内容: %s\n", pubB64)
	fmt.Printf("\n下一步：yd sign heartbeat.json --key %s\n", *out)
	return nil
}

// ---------- sign ----------

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "yd.key", "私钥路径")
	days := fs.Int("days", beat.DefaultDays, "有效期天数")
	forever := fs.Bool("forever", false, "永不过期：只要源文件还在就一直有效，删掉源文件即失效")
	state := fs.String("state", "", "强制状态: alive 或 dead")
	toolPath := fs.String("tool", "", "绑定工具主程序（写入其 sha256 摘要）")
	guardPath := fs.String("guard", "", "绑定交付器（写入其 sha256 摘要）")
	if err := fs.Parse(reorderArgs(args, map[string]bool{
		"key": true, "days": true, "state": true, "tool": true, "guard": true,
	})); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("用法: yd sign <heartbeat.json> [--key yd.key] [--days 16] [--state alive|dead]")
	}
	path := fs.Arg(0)

	priv, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}

	now := time.Now().UTC().Truncate(time.Second)

	doc := &beat.Document{V: beat.Version, Seq: 1, State: beat.StateAlive}

	// Reuse the existing counter so the file keeps moving forward.
	if raw, err := os.ReadFile(path); err == nil {
		var old beat.Document
		if jsonErr := json.Unmarshal(raw, &old); jsonErr == nil {
			if old.Seq > 0 {
				doc.Seq = old.Seq + 1
			}
			if old.State == beat.StateAlive || old.State == beat.StateDead {
				doc.State = old.State
			}
			// Keep the binary binding across routine re-signing, otherwise a
			// daily 续命 would silently unbind the delivered builds.
			doc.ToolDigest = old.ToolDigest
			doc.GuardDigest = old.GuardDigest
		}
	}

	if *toolPath != "" {
		d, err := fileDigest(*toolPath)
		if err != nil {
			return fmt.Errorf("计算工具摘要失败: %w", err)
		}
		doc.ToolDigest = d
	}
	if *guardPath != "" {
		d, err := fileDigest(*guardPath)
		if err != nil {
			return fmt.Errorf("计算交付器摘要失败: %w", err)
		}
		doc.GuardDigest = d
	}

	if *state != "" {
		if *state != beat.StateAlive && *state != beat.StateDead {
			return errors.New("--state 只能是 alive 或 dead")
		}
		doc.State = *state
	}

	doc.Issued = now.Format(time.RFC3339)
	if *forever {
		doc.Until = beat.UntilNever
	} else {
		doc.Until = now.AddDate(0, 0, *days).Format(time.RFC3339)
	}

	out, err := beat.Sign(priv, doc)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return err
	}

	fmt.Printf("已签名: %s\n\n", path)
	fmt.Printf("  状态    : %s\n", doc.State)
	fmt.Printf("  代次 seq: %d\n", doc.Seq)
	fmt.Printf("  签发时间: %s\n", doc.Issued)
	if doc.Forever() {
		fmt.Printf("  失效时间: 永不（删除源文件即失效）\n")
		fmt.Printf("  有效窗口: 无限期\n")
	} else {
		fmt.Printf("  失效时间: %s\n", doc.Until)
		fmt.Printf("  有效窗口: %s\n", beat.HumanDuration(time.Until(mustParse(doc.Until))))
	}
	fmt.Printf("  key id  : %s\n", doc.KID)
	if doc.ToolDigest != "" {
		fmt.Printf("  工具摘要: %s…\n", doc.ToolDigest[:16])
	}
	if doc.GuardDigest != "" {
		fmt.Printf("  交付器  : %s…\n", doc.GuardDigest[:16])
	}
	fmt.Printf("\n把文件提交上去，然后用 yd probe <url> 确认能拉到并通过验签。\n")
	return nil
}

// ---------- probe ----------

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	pubB64 := fs.String("pub", "", "公钥 base64（默认读同目录 yd.pub）")
	keyPath := fs.String("key", "", "改为从私钥推导公钥")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"pub": true, "key": true})); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("用法: yd probe <url 或 文件路径> [--pub <base64>] [--key yd.key]")
	}
	target := fs.Arg(0)

	var pub ed25519.PublicKey
	switch {
	case *keyPath != "":
		priv, err := loadPrivateKey(*keyPath)
		if err != nil {
			return err
		}
		pub = priv.Public().(ed25519.PublicKey)
	case *pubB64 != "":
		p, err := loadPubSpec(*pubB64)
		if err != nil {
			return err
		}
		pub = p
	default:
		p, err := loadPublicKey("yd.pub")
		if err != nil {
			return errors.New("未指定公钥，且当前目录没有 yd.pub（用 --pub 或 --key 指定）")
		}
		pub = p
	}

	t0 := time.Now()
	raw, err := fetch(target)
	cost := time.Since(t0)
	if err != nil {
		return err
	}

	doc, err := beat.Parse(raw)
	if err != nil {
		return err
	}
	if err := doc.Verify(pub); err != nil {
		return err
	}

	now := time.Now().UTC()
	st, remain, evalErr := beat.Evaluate(doc, now)

	verdict := "可用"
	switch st {
	case beat.StatusDead:
		verdict = "已撤销（state=dead）→ 内容应立即失效"
	case beat.StatusExpired:
		verdict = "已过期 → 内容应立即失效"
	case beat.StatusClockSkew:
		verdict = "时间异常 → 内容应判定为失效"
	}

	fmt.Printf("源        : %s\n", target)
	fmt.Printf("拉取耗时  : %d ms，%d 字节\n", cost.Milliseconds(), len(raw))
	fmt.Printf("签名      : 有效（key id %s）\n", doc.KID)
	fmt.Printf("状态      : %s\n", doc.State)
	fmt.Printf("代次 seq  : %d\n", doc.Seq)
	fmt.Printf("签发时间  : %s\n", doc.Issued)
	if doc.Forever() {
		fmt.Printf("失效时间  : 永不（删掉源文件即失效）\n")
		fmt.Printf("剩余有效  : 无限期\n")
	} else {
		fmt.Printf("失效时间  : %s\n", doc.Until)
		fmt.Printf("剩余有效  : %s\n", beat.HumanDuration(remain))
	}
	fmt.Printf("判定      : %s\n", verdict)
	if evalErr != nil {
		fmt.Printf("注意      : %v\n", evalErr)
	}
	return nil
}

// ---------- helpers ----------

// beatClient is tuned for flaky, proxied networks (GitHub raw from mainland
// China routinely exceeds Go's default 10s TLS handshake timeout).
var beatClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 25 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConns:          4,
		// Some local proxies mishandle HTTP/2 upgrade; stick to HTTP/1.1.
		ForceAttemptHTTP2: false,
	},
}

func isHTTP(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// fetch reads a heartbeat source. URLs are retried because a single TLS
// handshake timeout is common and should not be read as "the owner is gone".
func fetch(target string) ([]byte, error) {
	if !isHTTP(target) {
		return os.ReadFile(target)
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 700 * time.Millisecond)
		}
		body, err := fetchOnce(target)
		if err == nil {
			return body, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func fetchOnce(target string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	// GitHub raw serves stale content if a CDN cache is warm; ask for fresh.
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "yd-probe/0.1")

	resp, err := beatClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("拉取失败: HTTP %d（GitHub raw 需要文件已提交且路径正确）", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取私钥失败: %w", err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("私钥文件格式不正确")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func loadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("公钥文件格式不正确")
	}
	return ed25519.PublicKey(b), nil
}

func mustParse(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Now()
	}
	return t
}

// fileDigest returns the hex sha256 of a file.
func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
