//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"core/internal/deliver"
)

// imageLength 返回 PE 镜像部分的长度（不含追加的载荷）。
func imageLength(path string) (int64, error) {
	return deliver.ImageLen(path)
}

// trailerSize 与交付包尾部标记的长度保持一致。
const trailerSize = deliver.TrailerSize

// randomSuffix 给助手副本一个不会撞名的后缀。
func randomSuffix() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// 销毁一个交付物。
//
// 为什么需要一个助手进程：Windows 把运行中的 exe 作为映像锁住，本进程既写
// 不了也删不掉自己（Access is denied）。必须有一个「别人」在退出后动手。
//
// 为什么助手不能直接复制整个文件：那样 %TEMP% 里会躺着一份完整的包，载荷
// 原封不动，谁捡到都能解出工具——这正是上一版最大的泄漏点。所以这里只复制
// PE 镜像部分（不含载荷），助手里面没有任何秘密。
//
// 顺序：先写墓碑（万一助手没跑起来，至少还能拦住启动），再派助手。
func destroy(self, id, reason string) {
	bury(id, "destroy:"+reason)
	sweepTempLeftovers()
	spawnCleaner(self)
}

// spawnCleaner 把「只有程序本体、不含载荷」的副本放到临时目录，派它去清理。
func spawnCleaner(self string) {
	n, err := imageLength(self)
	if err != nil || n <= 0 {
		// 拿不到镜像长度就只能退而求其次：安排重启时删除。
		deleteOnReboot(self)
		return
	}

	f, err := os.Open(self)
	if err != nil {
		deleteOnReboot(self)
		return
	}
	head := make([]byte, n)
	_, err = f.ReadAt(head, 0)
	f.Close()
	if err != nil {
		deleteOnReboot(self)
		return
	}

	// 固定文件名：助手不含载荷，留一个在临时目录无害，但不要每次堆一个新的。
	// 万一被占用写不进去，才退到随机名。
	helper := filepath.Join(os.TempDir(), "w32hlp.exe")
	if err := os.WriteFile(helper, head, 0o755); err != nil {
		helper = filepath.Join(os.TempDir(), "w32hlp-"+randomSuffix()+".exe")
		if err := os.WriteFile(helper, head, 0o755); err != nil {
			deleteOnReboot(self)
			return
		}
	}

	spawnProgram(helper, `--cleanup "`+self+`"`)
}

// runCleaner 是助手进程的入口：等父进程退出，覆盖载荷，删文件，再把自己安排掉。
func runCleaner(target string) int {
	// 父进程退出前还锁着目标，前几次一定失败，多试几轮。
	for attempt := 0; attempt < 40; attempt++ {
		time.Sleep(250 * time.Millisecond)
		if err := shredOnce(target); err == nil {
			break
		}
	}

	// 助手删不掉自己，安排重启时清除。
	deleteOnReboot(os.Args[0])
	return 0
}

// shredOnce 覆盖载荷并删除目标；目标仍被锁住时返回错误，由调用方重试。
func shredOnce(target string) error {
	if _, err := os.Stat(target); err != nil {
		return nil // 已经不在了
	}

	start, err := imageLength(target)
	if err == nil && start > 0 {
		if st, e := os.Stat(target); e == nil {
			if f, e := os.OpenFile(target, os.O_WRONLY, 0); e == nil {
				n := st.Size() - start - trailerSize
				buf := make([]byte, 64*1024)
				var off int64
				for off < n {
					chunk := int64(len(buf))
					if n-off < chunk {
						chunk = n - off
					}
					if _, e := f.WriteAt(buf[:chunk], start+off); e != nil {
						break
					}
					off += chunk
				}
				f.Sync()
				f.Close()
			}
		}
	}

	if err := os.Remove(target); err != nil {
		return err
	}
	return nil
}

// sweepTempLeftovers 清掉旧版本留下的整包副本。
//
// 老版本会把完整的一份包复制成 %TEMP%\ydx-*.exe，那些文件载荷完好，
// 必须一起清掉，否则历史残留仍然可以被解出工具。
func sweepTempLeftovers() {
	matches, _ := filepath.Glob(filepath.Join(os.TempDir(), "ydx-*.exe"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

// spawnProgram 显式指定程序路径去派生，避免命令行首段带引号时的解析歧义。
//
// 之前用 spawnDetached 拼 `"C://...//helper.exe" --cleanup "..."`，结果助手
// 根本没起来——CreateProcess 在没有 lpApplicationName 时会按空格猜路径。
func spawnProgram(exe, args string) {
	app, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return
	}
	cmd, err := syscall.UTF16PtrFromString(`"` + exe + `" ` + args)
	if err != nil {
		return
	}

	si := new(syscall.StartupInfo)
	si.Cb = uint32(unsafe.Sizeof(*si))
	pi := new(syscall.ProcessInformation)

	const (
		detachedProcess = 0x00000008
		createNoWindow  = 0x08000000
	)

	_ = syscall.CreateProcess(
		app, cmd, nil, nil, false,
		detachedProcess|createNoWindow,
		nil, nil, si, pi,
	)
	if pi.Process != 0 {
		syscall.CloseHandle(pi.Process)
	}
	if pi.Thread != 0 {
		syscall.CloseHandle(pi.Thread)
	}
}

// spawnDetached 用一个脱离的隐藏进程执行命令行，不等它结束。
func spawnDetached(cmdline string) {
	cmd, err := syscall.UTF16PtrFromString(cmdline)
	if err != nil {
		return
	}

	si := new(syscall.StartupInfo)
	si.Cb = uint32(unsafe.Sizeof(*si))
	pi := new(syscall.ProcessInformation)

	const (
		detachedProcess = 0x00000008
		createNoWindow  = 0x08000000
	)

	_ = syscall.CreateProcess(
		nil, cmd, nil, nil, false,
		detachedProcess|createNoWindow,
		nil, nil, si, pi,
	)
	if pi.Process != 0 {
		syscall.CloseHandle(pi.Process)
	}
	if pi.Thread != 0 {
		syscall.CloseHandle(pi.Thread)
	}
}

// scheduleDirRemoval 安排进程退出后再扫一遍临时目录。
func scheduleDirRemoval(dir string) {
	spawnDetached(`cmd.exe /c ping -n 4 127.0.0.1 >nul & rd /s /q "` + dir + `"`)
}
