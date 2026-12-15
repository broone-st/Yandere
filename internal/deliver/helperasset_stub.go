//go:build !withhelper

package deliver

import "errors"

// 默认构建不带助手：yd.exe 因此小 3.1 MB。
// 需要 --memexec 时用 -tags withhelper 重新编译。

// HasHelper 报告这个 yd.exe 是否内置了内存执行助手。
func HasHelper() bool { return false }

// HelperFor 在无助手构建里永远失败。
func HelperFor(is64 bool) ([]byte, error) {
	return nil, errors.New("这个 yd.exe 没有内置内存执行助手")
}
