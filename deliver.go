package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/hkdf"

	"core/internal/beat"
	"core/internal/deliver"
)

const (
	infoToolKey   = "yd/tool/v1"
	infoHelperKey = "yd/helper/v1"
	infoParamsKey = "yd/params/v1"
)

// debugMode lets the owner watch what the loader does. It only controls
// verbosity, never any check.
func debugMode() bool { return os.Getenv("YD_DELIVER_DEBUG") != "" }

// ---------- deliver ----------

func cmdDeliver(args []string) error {
	fs := flag.NewFlagSet("deliver", flag.ContinueOnError)
	paramsPath := fs.String("params", "", "关键参数文件（会被加密内嵌）")
	outPath := fs.String("out", "", "输出交付程序路径")
	loaderPath := fs.String("loader", "", "交付器模板（默认为当前 yd.exe）")
	keyPath := fs.String("key", "yd.key", "私钥，用于确认心跳文档里绑定的摘要")
	hbURL := fs.String("heartbeat", "", "心跳源 URL")
	toolName := fs.String("name", "", "对方看到的程序名（默认取工具文件名）")
	recheck := fs.Duration("recheck", 24*time.Hour, "运行中复查心跳的间隔（0 = 只在启动时检查一次）")
	maxFails := fs.Int("max-fails", 7, "连续多少次复查失败就锁定（0 = 不计数）")
	force := fs.Bool("force", false, "覆盖已存在的输出文件")
	perbuild := fs.Bool("perbuild", true, "为这次交付单独编译一个加载器（默认开启，每份算法实例不同）")
	noPerbuild := fs.Bool("no-perbuild", false, "不编译专属加载器，改用现成模板（所有包共用一张默认表，能被离线解包）")
	days := fs.Int("days", beat.DefaultDays, "perbuild 时自动签发的心跳有效期")
	srcDir := fs.String("src", "", "perbuild 用的源码目录（默认依次找 yd.exe 所在目录、当前目录）")
	memexec := fs.Bool("memexec", false, "工具不落地：映射进内存执行（包会变大，杀软可能报毒）")
	noCheck := fs.Bool("no-check", false, "跳过打包前的心跳校验（心跳还没上传时用）")
	if err := fs.Parse(reorderArgs(args, map[string]bool{
		"params": true, "out": true, "loader": true, "key": true,
		"heartbeat": true, "name": true, "recheck": true, "max-fails": true,
		"days": true, "src": true,
	})); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("用法: yd deliver <工具.exe> --params <参数文件> --out <交付.exe> --heartbeat <URL> --key yd.key")
	}
	toolPath := fs.Arg(0)

	if *outPath == "" {
		return errors.New("必须用 --out 指定输出路径")
	}
	if *hbURL == "" {
		return errors.New("必须用 --heartbeat 指定心跳源")
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("输出文件已存在: %s（如需覆盖请加 --force）", *outPath)
		}
	}

	// Windows paths are case-insensitive: `--out Tool.exe` would silently
	// overwrite the `tool.exe` we just read. Refuse rather than destroy the
	// source.
	if samePath(toolPath, *outPath) {
		return fmt.Errorf("输出路径与工具路径是同一个文件（Windows 不区分大小写）: %s", *outPath)
	}

	toolBytes, err := os.ReadFile(toolPath)
	if err != nil {
		return fmt.Errorf("读取工具失败: %w", err)
	}
	toolDigest := deliver.DigestBytes(toolBytes)

	// --memexec：把与工具同架构的助手取出来，随包一起发。
	var helperBytes []byte
	if *memexec && !deliver.HasHelper() {
		// 在打包阶段就拦住，不要等发到对方机器上才失败。
		return errors.New("这个 yd.exe 编译时没带内存执行助手，无法使用 --memexec；" +
			"要么去掉 --memexec（工具会落地到临时目录），" +
			"要么用 -tags withhelper 重新编译 yd.exe")
	}
	if *memexec {
		is64, archErr := deliver.Is64Bit(toolBytes)
		if archErr != nil {
			return fmt.Errorf("--memexec 需要能识别的 PE：%w", archErr)
		}
		helperBytes, err = deliver.HelperFor(is64)
		if err != nil {
			return fmt.Errorf("取内存执行助手失败: %w", err)
		}
	}

	// 加载器：默认现编一个只属于这次交付的；显式 --no-perbuild 时才用现成模板。
	var loader string
	var genTable *[256]byte
	usePerbuild := *perbuild && !*noPerbuild
	if usePerbuild {
		fmt.Fprintf(os.Stderr, "为本次交付编译专属加载器 ...\n")
		var tbl [256]byte
		loader, tbl, err = buildCustomLoader(*srcDir)
		if err != nil {
			return err
		}
		genTable = &tbl
		defer os.RemoveAll(filepath.Dir(loader))
	} else {
		fmt.Fprintf(os.Stderr, "警告：--no-perbuild 的包用的是源码里的默认表，任何人拿到源码都能离线解出工具，只适合内部测试。\n")
		loader = *loaderPath
		if loader == "" {
			loader, err = deliver.FindSelf()
			if err != nil {
				return err
			}
		}
	}
	if _, err := deliver.ImageLen(loader); err != nil {
		return err
	}
	loaderBytes, err := os.ReadFile(loader)
	if err != nil {
		return fmt.Errorf("读取交付器模板失败: %w", err)
	}
	guardDigest := deliver.DigestBytes(loaderBytes)

	priv, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)

	var doc *beat.Document
	if *perbuild {
		// 每份交付一个独立心跳：guard 绑的就是这个专属加载器，
		// 所以不能共用别人的心跳文件。
		now := time.Now().UTC().Truncate(time.Second)
		doc = &beat.Document{
			V:           beat.Version,
			KID:         beat.KeyID(pub),
			Seq:         1,
			Issued:      now.Format(time.RFC3339),
			Until:       now.AddDate(0, 0, *days).Format(time.RFC3339),
			State:       beat.StateAlive,
			ToolDigest:  toolDigest,
			GuardDigest: guardDigest,
		}
		raw, err := beat.Sign(priv, doc)
		if err != nil {
			return err
		}
		hbPath := heartbeatSibling(*outPath)
		if err := os.WriteFile(hbPath, raw, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "已生成心跳文件: %s\n请把它上传到 %s\n", hbPath, *hbURL)
	} else if *noCheck {
		// 心跳还没上传时用：跳过握手校验，直接按当前工具和加载器摘要打包。
		// 风险自负——网址写错或摘要对不上，要到对方机器上才会暴露。
		now := time.Now().UTC().Truncate(time.Second)
		doc = &beat.Document{
			V:   beat.Version,
			KID: beat.KeyID(pub),
			Seq: 1, Issued: now.Format(time.RFC3339),
			Until: now.AddDate(0, 0, 30).Format(time.RFC3339),
			State: beat.StateAlive,
		}
		fmt.Fprintf(os.Stderr, "已跳过心跳校验\n  工具摘要  : %s\n  交付器摘要: %s\n",
			toolDigest[:16], guardDigest[:16])
		fmt.Fprintf(os.Stderr, "请确认心跳文件里的 tool/guard 与上面两个一致\n")
	} else {
		fmt.Fprintf(os.Stderr, "校验心跳源 %s ...\n", *hbURL)
		doc, err = fetchDoc(*hbURL)
		if err != nil {
			return fmt.Errorf("拉取心跳失败: %w", err)
		}
		if err := checkDoc(doc, pub); err != nil {
			return err
		}
		if doc.ToolDigest == "" || doc.GuardDigest == "" {
			return errors.New("心跳文档尚未绑定 tool/guard 摘要，先用 yd sign --tool <工具> --guard <交付器> 重新签名")
		}
		if doc.ToolDigest != toolDigest {
			return fmt.Errorf("工具摘要与心跳不一致：心跳为 %s…，当前文件为 %s…（工具被改过，或忘了重新签名）",
				doc.ToolDigest[:16], toolDigest[:16])
		}
		if doc.GuardDigest != guardDigest {
			return fmt.Errorf("交付器摘要与心跳不一致：心跳为 %s…，当前模板为 %s…（换了 yd.exe 就要重新签名）",
				doc.GuardDigest[:16], guardDigest[:16])
		}
	}

	var paramsBytes []byte
	if *paramsPath != "" {
		paramsBytes, err = os.ReadFile(*paramsPath)
		if err != nil {
			return fmt.Errorf("读取参数失败: %w", err)
		}
	}

	// A fresh per-delivery key. Leaking one build must not unlock the others.
	rek, err := newRandom(32)
	if err != nil {
		return err
	}

	toolKey, err := deriveKey(rek, infoToolKey+guardDigest)
	if err != nil {
		return err
	}
	paramsKey, err := deriveKey(rek, fmt.Sprintf("%s%s%s%d", infoParamsKey, toolDigest, guardDigest, doc.Seq))
	if err != nil {
		return err
	}

	toolCT, err := sealBlob(toolKey, toolBytes)
	if err != nil {
		return err
	}
	paramsCT, err := sealBlob(paramsKey, paramsBytes)
	if err != nil {
		return err
	}

	var helperCT []byte
	if *memexec {
		helperKey, kerr := deriveKey(rek, infoHelperKey+guardDigest)
		if kerr != nil {
			return kerr
		}
		helperCT, err = sealBlob(helperKey, helperBytes)
		if err != nil {
			return err
		}
	}

	name := *toolName
	if name == "" {
		name = filepath.Base(toolPath)
	}
	paramsName := ""
	if *paramsPath != "" {
		paramsName = filepath.Base(*paramsPath)
	}

	spec := deliver.Spec{
		Ver:         deliver.FormatVersion,
		HBURL:       *hbURL,
		PubKey:      base64.StdEncoding.EncodeToString(pub),
		Seq:         doc.Seq,
		ToolDigest:  toolDigest,
		GuardDigest: guardDigest,
		ToolName:    name,
		ParamsName:  paramsName,
		HasParams:   *paramsPath != "",
		RecheckSec:  int(recheck.Seconds()),
		MaxFails:    *maxFails,
		MemExec:     *memexec,
	}

	// 钥匙链条要吃掉清单的 sha256，所以清单必须先定稿，再拆分片。
	meta, err := deliver.MarshalSpec(spec)
	if err != nil {
		return err
	}
	base := deliver.ChainBase(guardDigest, toolDigest, doc.Seq, deliver.SpecHash(meta))
	var shares []byte
	if genTable != nil {
		shares, err = deliver.SplitWithTable(rek, base, genTable)
	} else {
		shares, err = deliver.Split(rek, base)
	}
	if err != nil {
		return err
	}

	if err := deliver.Build(loader, *outPath, spec, shares, toolCT, paramsCT, helperCT); err != nil {
		return err
	}

	st, _ := os.Stat(*outPath)
	fmt.Printf("\n交付程序已生成: %s\n\n", *outPath)
	fmt.Printf("  工具      : %s (%s)\n", name, humanSize(int64(len(toolBytes))))
	if spec.HasParams {
		fmt.Printf("  参数      : %s (%s，已加密)\n", paramsName, humanSize(int64(len(paramsBytes))))
	} else {
		fmt.Printf("  参数      : 无\n")
	}
	fmt.Printf("  体积      : %s\n", humanSize(st.Size()))
	fmt.Printf("  格式      : v%d（清单参与钥匙派生）\n", spec.Ver)
	fmt.Printf("  心跳源    : %s\n", spec.HBURL)
	if spec.RecheckSec > 0 {
		fmt.Printf("  运行中复查: 每 %s一次\n", friendlyDuration(time.Duration(spec.RecheckSec)*time.Second))
	} else {
		fmt.Printf("  运行中复查: 不复查（只在启动时校验）\n")
	}
	if spec.MaxFails > 0 {
		fmt.Printf("  失败上限  : 连续 %d 次失败即锁定\n", spec.MaxFails)
	} else {
		fmt.Printf("  失败上限  : 不计数\n")
	}
	fmt.Printf("  工具摘要  : %s…\n", toolDigest[:16])
	fmt.Printf("  交付器摘要: %s…\n", guardDigest[:16])
	fmt.Printf("\n对方双击即可运行，不需要任何口令。\n")
	return nil
}

// ---------- delivery mode ----------

// deliveryMode reports whether the running executable carries a payload.
func deliveryMode() (string, bool) {
	self, err := deliver.FindSelf()
	if err != nil {
		return "", false
	}
	n, err := deliver.ImageLen(self)
	if err != nil || n <= 0 {
		return "", false
	}
	return self, true
}

// runDelivery is the whole life of the recipient's program: verify, decrypt,
// run, clean up.
func runDelivery(self string) int {
	if !debugMode() {
		hideConsole()
	}

	payload, err := deliver.Open(self)
	if err != nil {
		return fail(err)
	}
	spec := payload.Spec
	imageLen := payload.ImageLen

	// 1. Self integrity: the PE image must match what the owner signed.
	got, err := deliver.DigestRange(self, imageLen)
	if err != nil {
		return fail(err)
	}
	if got != spec.GuardDigest {
		return fail(errors.New("交付器已被修改"))
	}

	// 2. Has this copy already been declared dead once? Checked before any
	//    network call: a dead delivery must never talk to the heartbeat again.
	//    身份来自还原出来的 REK，所以先把分片拼回去。
	rek := deliver.Recover(payload.Shares, deliver.ChainBase(
		spec.GuardDigest, spec.ToolDigest, spec.Seq, deliver.SpecHash(payload.Meta)))
	if len(rek) == 0 {
		return fail(errors.New("交付包损坏"))
	}
	id := tombID(rek)
	if isTombstoned(id) {
		return fail(errors.New("已失效"))
	}

	// 3. 启动时必须拿到一份有效且未过期的签名。拿不到就当场销毁：
	//    启动路径不留任何缓冲，因为「打不开」本身就该是终点。
	pub, err := decodePubKey(spec.PubKey)
	if err != nil {
		destroy(self, id, "bad-pubkey")
		return fail(err)
	}
	doc, err := fetchDoc(spec.HBURL)
	if err != nil {
		destroy(self, id, "unreachable")
		return fail(errors.New("已失效：拉取不到心跳"))
	}
	if err := doc.Verify(pub); err != nil {
		destroy(self, id, "bad-signature")
		return fail(errors.New("已失效：心跳签名无效"))
	}
	st, _, evalErr := beat.Evaluate(doc, time.Now().UTC())
	switch st {
	case beat.StatusAlive:
		resetFails(id)
	case beat.StatusDead:
		destroy(self, id, "revoked")
		return fail(errors.New("已失效：已被撤销"))
	case beat.StatusExpired:
		destroy(self, id, "expired")
		return fail(errors.New("已失效：心跳已过期"))
	default:
		destroy(self, id, string(st))
		return fail(evalErr)
	}
	if doc.ToolDigest != spec.ToolDigest || doc.GuardDigest != spec.GuardDigest {
		return fail(errors.New("心跳绑定的版本与本地不一致"))
	}
	// A replayed older document is already useless (it expires sooner), but
	// rejecting it outright makes the attack visible instead of silent.
	if doc.Seq < spec.Seq {
		return fail(errors.New("心跳文档被回滚到旧版本"))
	}

	// 4. Derive and decrypt. The digests are part of the key schedule, so a
	//    modified build yields a wrong key rather than a branch to patch.
	toolKey, err := deriveKey(rek, infoToolKey+spec.GuardDigest)
	if err != nil {
		return fail(err)
	}
	paramsKey, err := deriveKey(rek, fmt.Sprintf("%s%s%s%d", infoParamsKey, spec.ToolDigest, spec.GuardDigest, spec.Seq))
	if err != nil {
		return fail(err)
	}

	toolBytes, err := openBlob(toolKey, payload.ToolCT)
	if err != nil {
		return fail(err)
	}
	paramsBytes, err := openBlob(paramsKey, payload.ParamsCT)
	if err != nil {
		return fail(err)
	}

	// 4. Materialise and launch.
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		return fail(err)
	}
	defer func() {
		cleanupDir(dir)
		// 兜底：进程被强杀时文件句柄可能还没释放，第一轮删不掉。
		// 退出后再派一个脱离的 cmd 扫一遍，确保解密出来的东西不留在磁盘上。
		scheduleDirRemoval(dir)
	}()

	var paramsPath string
	if spec.HasParams {
		paramsPath = filepath.Join(dir, spec.ParamsName)
		if err := os.WriteFile(paramsPath, paramsBytes, 0o600); err != nil {
			return fail(err)
		}
	}

	// An empty string argument would be passed literally to the tool and can
	// make GUI programs fail on startup, so only pass a parameter when there is
	// one.
	var args []string
	if paramsPath != "" {
		args = append(args, paramsPath)
	}

	var cmd *exec.Cmd
	if spec.MemExec {
		// 工具不落盘：写出通用助手，把工具镜像从管道喂进去。
		// 磁盘上只会有一个助手程序，里面不含任何工具内容。
		helperKey, kerr := deriveKey(rek, infoHelperKey+spec.GuardDigest)
		if kerr != nil {
			return fail(kerr)
		}
		helperBytes, herr := openBlob(helperKey, payload.HelperCT)
		if herr != nil {
			return fail(herr)
		}
		helperPath := filepath.Join(dir, "w32run.exe")
		if err := os.WriteFile(helperPath, helperBytes, 0o755); err != nil {
			return fail(err)
		}
		cmd = exec.Command(helperPath, args...)
		cmd.Stdin = bytes.NewReader(toolBytes)
	} else {
		toolPath := filepath.Join(dir, spec.ToolName)
		if err := os.WriteFile(toolPath, toolBytes, 0o755); err != nil {
			return fail(err)
		}
		cmd = exec.Command(toolPath, args...)
	}
	// Run in the directory the user launched us from, so anything the tool
	// writes lands next to the delivery program instead of in the temp dir
	// that gets wiped on exit.
	cmd.Dir = filepath.Dir(self)
	if debugMode() {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		return fail(err)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	// The tool may stay open for hours. Without a periodic re-check it would
	// outlive the heartbeat indefinitely — the window is never closed, so the
	// one-shot check at startup is never revisited.
	interval := time.Duration(spec.RecheckSec) * time.Second
	if interval <= 0 {
		return waitExit(done)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			if err != nil {
				return 1
			}
			return 0
		case <-ticker.C:
			res, reason := recheck(spec, pub)
			switch res {
			case checkFatal:
				if reason == string(beat.StatusDead) {
					// 先杀工具，再销毁：助手要等文件锁释放才写得进去。
					stopTool(cmd, done)
					destroy(self, id, "revoked")
					return fail(errors.New("已失效：已被撤销"))
				}
				// 过期只是漏签，计入失败次数。
				n := bumpFails(id)
				if spec.MaxFails > 0 && n >= spec.MaxFails {
					stopTool(cmd, done)
					destroy(self, id, reason)
					return fail(fmt.Errorf("已失效：连续 %d 次失败，已销毁", n))
				}
			case checkFailed:
				if spec.MaxFails > 0 {
					n := bumpFails(id)
					if n >= spec.MaxFails {
						stopTool(cmd, done)
						destroy(self, id, reason)
						return fail(fmt.Errorf("已失效：连续 %d 次失败，已销毁", n))
					}
					if debugMode() {
						fmt.Fprintf(os.Stderr, "复查失败 %d/%d\n", n, spec.MaxFails)
					}
				}
			default:
				resetFails(id)
			}
		}
	}
}

// waitExit blocks until the tool exits.
func waitExit(done <-chan error) int {
	if err := <-done; err != nil {
		return 1
	}
	return 0
}

// checkResult classifies one liveness re-check.
type checkResult int

const (
	// checkAlive means the owner's document says the content is usable.
	checkAlive checkResult = iota
	// checkFatal means the owner explicitly revoked it or it expired.
	checkFatal
	// checkFailed means we could not get a usable answer this round.
	checkFailed
)

// recheck re-verifies the heartbeat while the tool is running.
//
// A clear revocation is fatal immediately. Anything else that prevents a
// clean "alive" answer counts as one failure — the caller decides how many
// consecutive failures are tolerated before locking.
func recheck(spec *deliver.Spec, pub ed25519.PublicKey) (checkResult, string) {
	doc, err := fetchDoc(spec.HBURL)
	if err != nil {
		if debugMode() {
			fmt.Fprintf(os.Stderr, "复查未通过（网络）: %v\n", err)
		}
		return checkFailed, "network"
	}
	if err := doc.Verify(pub); err != nil {
		if debugMode() {
			fmt.Fprintf(os.Stderr, "复查未通过（签名）: %v\n", err)
		}
		return checkFailed, "signature"
	}
	st, _, _ := beat.Evaluate(doc, time.Now().UTC())
	switch st {
	case beat.StatusDead, beat.StatusExpired:
		return checkFatal, string(st)
	case beat.StatusAlive:
		return checkAlive, ""
	}
	return checkFailed, string(st)
}

// stopTool asks the tool to close itself, then forces it after a grace period.
func stopTool(cmd *exec.Cmd, done <-chan error) {
	if cmd.Process == nil {
		return
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	// /T 必须带：像 PyInstaller 单文件程序那样「启动器 + 子进程」的工具，
	// 只杀父进程会留下真正在干活的那个子进程，心跳停了它照样能用。
	// 不带 /F 时先请求窗口关闭，让工具能保存工作。
	runHidden("taskkill", "/T", "/PID", pid)
	select {
	case <-done:
		return
	case <-time.After(5 * time.Second):
	}
	runHidden("taskkill", "/F", "/T", "/PID", pid)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

// runHidden 执行一个外部命令，并且不弹控制台窗口。
//
// 交付程序平时把自己的控制台藏起来了，但派生 cmd.exe / taskkill 时
// 系统会重新露出一个黑窗口。销毁的瞬间闪一下黑框，看起来像出故障，
// 所以这里显式要求隐藏。
func runHidden(name string, args ...string) {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	_ = c.Run()
}

// fail reports an error only in debug mode; otherwise the program just does
// not start, which is exactly what a corrupted file looks like.
func fail(err error) int {
	if debugMode() {
		fmt.Fprintf(os.Stderr, "交付程序拒绝执行: %v\n", err)
	}
	return 1
}

// cleanupDir overwrites and removes the temporary working directory.
// cleanupDir 覆写并删除临时目录。
//
// 删完还要复查一遍：文件可能被工具进程的句柄吊着，第一轮删不掉。
// 这是「自毁后不能留下能用的东西」的最后一道关，必须确认干净。
func cleanupDir(dir string) {
	for attempt := 0; attempt < 10; attempt++ {
		wipeDir(dir)
		os.RemoveAll(dir)
		if _, err := os.Stat(dir); err != nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func wipeDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
				size := st.Size()
				zeros := make([]byte, 64*1024)
				for size > 0 {
					n := int64(len(zeros))
					if size < n {
						n = size
					}
					f.Write(zeros[:n])
					size -= n
				}
				f.Close()
			}
		}
	}
}

// ---------- crypto helpers ----------

func newRandom(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

func deriveKey(secret []byte, info string) ([]byte, error) {
	r := hkdf.New(sha256.New, secret, nil, []byte(info))
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func sealBlob(key, plain []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce, err := newRandom(g.NonceSize())
	if err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plain, nil), nil
}

func openBlob(key, blob []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < g.NonceSize()+16 {
		return nil, errors.New("数据块损坏")
	}
	plain, err := g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("解密失败：密钥与本次构建不匹配")
	}
	return plain, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func decodePubKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("交付包里的公钥损坏")
	}
	return ed25519.PublicKey(raw), nil
}

// friendlyDuration renders an interval the way a person would say it.
func friendlyDuration(d time.Duration) string {
	if d >= time.Hour && d%time.Hour == 0 {
		return fmt.Sprintf("%d 小时", int(d.Hours()))
	}
	if d >= time.Minute && d%time.Minute == 0 {
		return fmt.Sprintf("%d 分钟", int(d.Minutes()))
	}
	if d >= time.Second && d%time.Second == 0 {
		return fmt.Sprintf("%d 秒", int(d.Seconds()))
	}
	return d.String()
}

// samePath reports whether two paths point at the same file. Windows compares
// case-insensitively, so `Tool.exe` and `tool.exe` are the same target.
func samePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(filepath.Clean(aa), filepath.Clean(bb))
}
