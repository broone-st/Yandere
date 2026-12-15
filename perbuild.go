package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"core/internal/deliver"
)

// buildCustomLoader 编译一份「只属于这次交付」的加载器。
//
// 做法：复制一份源码，写入一个随机种子（覆盖 keyschedule.go 里的 mixTable），
// 再编译。于是每一份交付包的密钥还原路径都不同——源码里只有默认表，
// 对这个包不管用，想还原钥匙得先从加载器里找出那 32 字节种子。
//
// 需要本机装有 Go。编译在临时目录里进行，产物随后作为交付模板使用。
func buildCustomLoader(srcHint string) (string, [256]byte, error) {
	var none [256]byte
	src, err := resolveSourceDir(srcHint)
	if err != nil {
		return "", none, err
	}

	tmp, err := os.MkdirTemp("", "")
	if err != nil {
		return "", none, err
	}

	if err := copyTree(src, tmp); err != nil {
		return "", none, fmt.Errorf("复制源码失败: %w", err)
	}

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return "", none, err
	}
	table := deliver.TableFromSeed(seed[:])

	var g strings.Builder
	g.WriteString("package deliver\n\n// 由 yd deliver --perbuild 生成，不属于源码。\nfunc init() {\n\tmixTable = tableFromSeed([]byte{\n")
	for i, b := range seed {
		if i%16 == 0 {
			g.WriteString("\t\t")
		}
		fmt.Fprintf(&g, "0x%02x, ", b)
		if i%16 == 15 {
			g.WriteString("\n")
		}
	}
	g.WriteString("\t})\n}\n")

	genPath := filepath.Join(tmp, "internal", "deliver", "zz_table_gen.go")
	if err := os.WriteFile(genPath, []byte(g.String()), 0o644); err != nil {
		return "", none, err
	}

	loader := filepath.Join(tmp, "loader.exe")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", loader, ".")
	cmd.Dir = tmp
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", none, fmt.Errorf("编译专属加载器失败（需要本机安装 Go 并在 PATH 里）: %v\n%s", err, string(out))
	}
	return loader, table, nil
}

// resolveSourceDir 依次在 --src、yd.exe 所在目录、当前目录里找含 go.mod 的那个。
func resolveSourceDir(hint string) (string, error) {
	var cands []string
	if hint != "" {
		cands = append(cands, hint)
	}
	if self, err := deliver.FindSelf(); err == nil {
		cands = append(cands, filepath.Dir(self))
	}
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, wd)
	}
	for _, c := range cands {
		if _, err := os.Stat(filepath.Join(c, "go.mod")); err == nil {
			return c, nil
		}
	}
	return "", errors.New("--perbuild 需要源码目录（含 go.mod）：yd.exe 旁边没有源码，请用 --src 指定仓库目录")
}

// copyTree 把源码目录复制一份，跳过 .git 和已经编译出来的可执行文件。
func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		if info.IsDir() {
			if strings.HasPrefix(info.Name(), ".git") {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		// 跳过编译产物（根目录的 yd.exe 之类），但 internal/deliver/assets
		// 下的助手程序是构建必需的，必须原样带过去。
		if strings.HasSuffix(strings.ToLower(rel), ".exe") &&
			!strings.Contains(filepath.ToSlash(rel), "/assets/") {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		outPath := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		outF, err := os.Create(outPath)
		if err != nil {
			return err
		}
		defer outF.Close()
		_, err = io.Copy(outF, in)
		return err
	})
}

// heartbeatSibling 给出与输出程序配套的心跳文件路径。
func heartbeatSibling(out string) string {
	base := strings.TrimSuffix(out, filepath.Ext(out))
	return base + "-hb.json"
}
