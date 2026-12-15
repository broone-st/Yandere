//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	user32                 = syscall.NewLazyDLL("user32.dll")
	procSetConsoleOutputCP = kernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleCP       = kernel32.NewProc("SetConsoleCP")
	procGetConsoleOutputCP = kernel32.NewProc("GetConsoleOutputCP")
	procGetConsoleCP       = kernel32.NewProc("GetConsoleCP")
	procGetConsoleWindow   = kernel32.NewProc("GetConsoleWindow")
	procShowWindow         = user32.NewProc("ShowWindow")
	procMoveFileExW        = kernel32.NewProc("MoveFileExW")

	savedOutCP uintptr
	savedInCP  uintptr
)

// deleteOnReboot 安排文件在下一次重启时删除。
//
// 销毁助手无法删除自己（映像锁），这是唯一不留垃圾的办法。
func deleteOnReboot(path string) {
	const moveFileDelayUntilReboot = 0x4
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	procMoveFileExW.Call(uintptr(unsafe.Pointer(p)), 0, moveFileDelayUntilReboot)
}

// initConsole switches the Windows console to UTF-8 so this program's Chinese
// output does not turn into mojibake under the default GBK code page.
//
// The previous code page is remembered and restored on exit: a batch file that
// launched us may still need to print its own (GBK encoded) text afterwards.
func initConsole() {
	if v, _, err := procGetConsoleOutputCP.Call(); err == nil {
		savedOutCP = v
	}
	if v, _, err := procGetConsoleCP.Call(); err == nil {
		savedInCP = v
	}
	procSetConsoleOutputCP.Call(65001)
	procSetConsoleCP.Call(65001)
}

// restoreConsole puts the original code page back.
func restoreConsole() {
	if savedOutCP != 0 {
		procSetConsoleOutputCP.Call(savedOutCP)
	}
	if savedInCP != 0 {
		procSetConsoleCP.Call(savedInCP)
	}
}

// hideConsole hides the console window of the current process. Delivery mode
// runs as a normal windowed program, so the terminal must not be visible.
func hideConsole() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd != 0 {
		const swHide = 0
		procShowWindow.Call(hwnd, swHide)
	}
}
