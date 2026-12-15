package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"core/internal/vault"
)

const (
	version = "0.4.0"
)

// 程序名用 var：发布构建要把这些中文字面量编码掉，const 里做不到。
var progName = "病娇"

func main() {
	// 销毁助手：由交付程序派生，等父进程退出后清理目标。
	if len(os.Args) >= 3 && os.Args[1] == "--cleanup" {
		os.Exit(runCleaner(os.Args[2]))
	}

	initConsole()

	// A delivery executable carries a payload trailer; it runs the delivered
	// tool instead of the CLI.
	if self, ok := deliveryMode(); ok {
		code := runDelivery(self)
		restoreConsole()
		os.Exit(code)
	}

	code := run()
	restoreConsole()
	os.Exit(code)
}

// run wraps the command dispatch so the console code page is always restored,
// even on the error paths (os.Exit skips deferred calls).
func run() int {
	if len(os.Args) < 2 {
		usage()
		return 1
	}

	var err error
	switch os.Args[1] {
	case "pack":
		err = cmdPack(os.Args[2:])
	case "open":
		err = cmdOpen(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "probe":
		err = cmdProbe(os.Args[2:])
	case "deliver":
		err = cmdDeliver(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("%s v%s\n", progName, version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", os.Args[1])
		usage()
		return 1
	}

	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n错误: %v\n", err)
		return 1
	}
	return 0
}

func usage() {
	fmt.Printf(`%s v%s — 心跳驱动的自失效加密容器

用法:
  yd pack    <源文件> <输出.yd> [--note 备注] [--heartbeat URL --pub 公钥] [--force]
  yd open    <容器.yd> <输出文件> [--recovery] [--force]
  yd verify  <容器.yd> [--recovery]
  yd status  <容器.yd> [--meta]

  yd keygen  [--out yd.key] [--force]
  yd sign    <heartbeat.json> [--key yd.key] [--days 16 | --forever] [--state alive|dead]
  yd probe   <url 或 文件> [--pub <base64> | --key yd.key]

说明:
  pack    把文件加密成 .yd 容器，并生成一次性显示的恢复码
  open    用口令（或恢复码）解出容器
  verify  只校验完整性，不写出文件
  status  查看容器信息（加 --meta 并输入口令才显示加密元数据）

  keygen  生成 Ed25519 签名密钥对
  sign    给心跳文件签名，自动递增 seq 并刷新有效期
  probe   拉取心跳源、验签、算出还剩多少有效时间

  yd deliver <工具.exe> --params <参数文件> --out <交付.exe> --heartbeat <URL> --key yd.key
          把工具与关键参数打包成一个自包含的交付程序，对方双击即用、无需口令
          默认给这份包单独编译一个加载器（--perbuild），换算法实例；
          加 --no-perbuild 才复用现成模板（所有包共用默认表，可被离线解包）

口令通过交互输入；非交互场景（脚本/自动化）可设置环境变量 YD_PASSWORD。
`, progName, version)
}

// ---------- pack ----------

func cmdPack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	note := fs.String("note", "", "写入容器头的备注")
	force := fs.Bool("force", false, "覆盖已存在的输出文件")
	hb := fs.String("heartbeat", "", "绑定心跳源 URL（绑定后每次解密前都要验证）")
	pubSpec := fs.String("pub", "", "验签公钥：base64 或 .pub 文件路径")
	if err := fs.Parse(reorderArgs(args, map[string]bool{
		"note": true, "heartbeat": true, "pub": true,
	})); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("用法: yd pack <源文件> <输出.yd> [--heartbeat URL --pub 公钥]")
	}
	src, dst := fs.Arg(0), fs.Arg(1)

	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("源文件不可用: %w", err)
	}
	if !*force {
		if _, err := os.Stat(dst); err == nil {
			return fmt.Errorf("输出文件已存在: %s（如需覆盖请加 --force）", dst)
		}
	}

	// Resolve the heartbeat binding before prompting for a password, so a bad
	// URL or key fails fast instead of after the user has typed twice.
	var pubB64 string
	var lastBeat int64
	var beatSig string
	if *hb != "" {
		if *pubSpec == "" {
			return errors.New("绑定心跳时必须用 --pub 指定公钥")
		}
		pub, err := loadPubSpec(*pubSpec)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "校验心跳源 %s ...\n", *hb)
		doc, err := validateHeartbeat(*hb, *pubSpec)
		if err != nil {
			return fmt.Errorf("心跳源校验失败: %w", err)
		}
		pubB64 = base64.StdEncoding.EncodeToString(pub)
		// Record the moment the owner last proved they were alive.
		if t, err := time.Parse(time.RFC3339, doc.Issued); err == nil {
			lastBeat = t.Unix()
		}
		beatSig = doc.Sig
	}

	pw, err := promptPassword(true)
	if err != nil {
		return err
	}

	st, err := os.Stat(src)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "加密中 (%s)...\n", humanSize(st.Size()))

	code, err := vault.PackFile(src, dst, vault.PackOptions{
		Password:     pw,
		Note:         *note,
		HeartbeatURL: *hb,
		PubKey:       pubB64,
		LastBeat:     lastBeat,
		BeatSig:      beatSig,
	})
	if err != nil {
		return err
	}

	out, err := os.Stat(dst)
	if err != nil {
		return err
	}

	fmt.Printf("\n完成。\n")
	fmt.Printf("  容器    : %s\n", dst)
	fmt.Printf("  明文    : %s\n", humanSize(st.Size()))
	fmt.Printf("  容器体积: %s\n", humanSize(out.Size()))
	if *hb != "" {
		fmt.Printf("  心跳源  : %s\n", *hb)
		fmt.Printf("  绑定状态: 已绑定（心跳失效后拒绝解密）\n")
	} else {
		fmt.Printf("  心跳源  : 未绑定（完全离线）\n")
	}
	fmt.Printf("\n%s\n", strings.Repeat("=", 62))
	fmt.Printf("  恢复码（只显示这一次，请立即抄下来）\n\n")
	for _, ln := range wrapCode(code) {
		fmt.Printf("      %s\n", ln)
	}
	fmt.Printf("\n  这是忘记口令时唯一能救回数据的钥匙。\n")
	fmt.Printf("  病娇不会保存它，丢了就是永久丢数据。\n")
	fmt.Printf("%s\n", strings.Repeat("=", 62))
	return nil
}

// ---------- open ----------

func cmdOpen(args []string) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	recovery := fs.Bool("recovery", false, "使用恢复码而不是口令")
	force := fs.Bool("force", false, "覆盖已存在的输出文件")
	if err := fs.Parse(reorderArgs(args, nil)); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("用法: yd open <容器.yd> <输出文件>")
	}
	src, dst := fs.Arg(0), fs.Arg(1)

	if !*force {
		if _, err := os.Stat(dst); err == nil {
			return fmt.Errorf("输出文件已存在: %s（如需覆盖请加 --force）", dst)
		}
	}

	gate := heartbeatGate(src)

	if *recovery {
		code, err := promptLine("恢复码: ")
		if err != nil {
			return err
		}
		if err := vault.OpenFileWithRecoveryGated(src, dst, code, gate); err != nil {
			return err
		}
	} else {
		pw, err := promptPassword(false)
		if err != nil {
			return err
		}
		if err := vault.OpenFileGated(src, dst, pw, gate); err != nil {
			return err
		}
	}

	st, err := os.Stat(dst)
	if err != nil {
		return err
	}
	fmt.Printf("\n已解出: %s (%s)\n", dst, humanSize(st.Size()))
	return nil
}

// ---------- verify ----------

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	recovery := fs.Bool("recovery", false, "使用恢复码而不是口令")
	if err := fs.Parse(reorderArgs(args, nil)); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("用法: yd verify <容器.yd>")
	}
	src := fs.Arg(0)

	gate := heartbeatGate(src)

	var (
		m   *vault.Meta
		n   int64
		err error
	)
	if *recovery {
		code, e := promptLine("恢复码: ")
		if e != nil {
			return e
		}
		m, n, err = vault.VerifyFileWithRecoveryGated(src, code, gate)
	} else {
		pw, e := promptPassword(false)
		if e != nil {
			return e
		}
		m, n, err = vault.VerifyFileGated(src, pw, gate)
	}
	if err != nil {
		return err
	}
	fmt.Printf("\n校验通过。\n")
	fmt.Printf("  明文字节: %d (%s)\n", n, humanSize(n))
	fmt.Printf("  分块数  : %d\n", (n+int64(m.ChunkSize)-1)/int64(m.ChunkSize)+boolToInt(n == 0))
	if m.HeartbeatURL != "" {
		fmt.Printf("  心跳源  : %s（已验证存活）\n", m.HeartbeatURL)
	} else {
		fmt.Printf("  心跳源  : 未绑定\n")
	}
	return nil
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// ---------- status ----------

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	withMeta := fs.Bool("meta", false, "输入口令后显示加密元数据")
	if err := fs.Parse(reorderArgs(args, nil)); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("用法: yd status <容器.yd> [--meta]")
	}
	path := fs.Arg(0)

	p, err := vault.ReadPreambleFile(path)
	if err != nil {
		return err
	}
	rec := "未设置"
	if p.Rec != nil && p.Rec.Data != "" {
		rec = "已设置"
	}

	fmt.Printf("文件      : %s\n", path)
	fmt.Printf("容器格式  : YD01 v%d\n", p.Version)
	fmt.Printf("恢复槽    : %s\n", rec)
	fmt.Printf("KDF       : argon2id t=%d m=%dKiB p=%d\n", p.Time, p.Mem, p.Par)

	if !*withMeta {
		fmt.Printf("元数据    : 已加密（明文引导块不可读，加 --meta 并输入口令查看）\n")
		return nil
	}

	pw, err := promptPassword(false)
	if err != nil {
		return err
	}
	if _, m, err := vault.ReadMetaFile(path, pw); err != nil {
		return err
	} else {
		beat := "未绑定（不依赖心跳源）"
		if m.LastBeat > 0 {
			beat = time.Unix(m.LastBeat, 0).Format("2006-01-02 15:04:05")
		}
		sig := "无"
		if m.BeatSig != "" {
			sig = "已签名"
		}
		note := m.Note
		if note == "" {
			note = "-"
		}
		fmt.Printf("算法      : %s / 分块 %d 字节\n", m.Cipher, m.ChunkSize)
		fmt.Printf("明文长度  : %s (%d 字节)\n", humanSize(m.PayloadLen), m.PayloadLen)
		fmt.Printf("创建时间  : %s\n", time.Unix(m.CreatedAt, 0).Format("2006-01-02 15:04:05"))
		fmt.Printf("代次 gen  : %d\n", m.Gen)
		fmt.Printf("最后心跳  : %s\n", beat)
		fmt.Printf("心跳签名  : %s\n", sig)
		if m.HeartbeatURL != "" {
			fmt.Printf("心跳源    : %s\n", m.HeartbeatURL)
			fmt.Printf("验签公钥  : %s\n", m.PubKey)
		} else {
			fmt.Printf("心跳源    : 未绑定（完全离线）\n")
		}
		fmt.Printf("备注      : %s\n", note)
	}
	return nil
}

// ---------- helpers ----------

// reorderArgs moves recognised flags (together with their values) in front of
// the positional arguments. Go's flag package stops at the first non-flag, so
// without this `yd pack a b --force` would be rejected. Users type flags at the
// end; the CLI has to cope.
func reorderArgs(args []string, valueFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.ContainsRune(name, '=') {
				continue // value already attached
			}
			if valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flags, positional...)
}

// promptPassword reads the password from the terminal, or from YD_PASSWORD.
func promptPassword(confirm bool) ([]byte, error) {
	if p := os.Getenv("YD_PASSWORD"); p != "" {
		return []byte(p), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("当前不是交互终端，请设置环境变量 YD_PASSWORD")
	}

	fmt.Fprint(os.Stderr, "口令: ")
	first, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if len(first) == 0 {
		return nil, errors.New("口令不能为空")
	}
	if !confirm {
		return first, nil
	}

	fmt.Fprint(os.Stderr, "再输一次: ")
	second, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(first, second) {
		return nil, errors.New("两次口令不一致")
	}
	return first, nil
}

// promptLine reads one visible line (used for recovery codes, which the user
// needs to see while pasting).
func promptLine(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", errors.New("输入为空")
	}
	return line, nil
}

// wrapCode splits a dash separated code into display lines.
func wrapCode(code string) []string {
	parts := strings.Split(code, "-")
	var lines []string
	for i := 0; i < len(parts); i += 8 {
		end := i + 8
		if end > len(parts) {
			end = len(parts)
		}
		lines = append(lines, strings.Join(parts[i:end], "  "))
	}
	return lines
}

// humanSize formats a byte count for humans.
func humanSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	v := float64(n)
	for _, u := range units {
		v /= 1024
		if v < 1024 {
			return fmt.Sprintf("%.2f %s", v, u)
		}
	}
	return fmt.Sprintf("%.2f PiB", v/1024)
}
