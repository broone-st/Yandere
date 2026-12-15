//go:build withhelper

package deliver

import "embed"

// 带助手的构建（-tags withhelper）才有这两文件。
//
// 每次交付只把「和工具架构匹配的那一个」写进载荷，避免包体白白大一倍。
//
//go:embed assets/helper32.exe assets/helper64.exe
var helperAssets embed.FS

// HasHelper 报告这个 yd.exe 是否内置了内存执行助手。
func HasHelper() bool { return true }

// HelperFor 返回指定架构的内存执行助手。
func HelperFor(is64 bool) ([]byte, error) {
	name := "assets/helper32.exe"
	if is64 {
		name = "assets/helper64.exe"
	}
	return helperAssets.ReadFile(name)
}
