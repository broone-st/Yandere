package deliver

import (
	"encoding/binary"
	"fmt"
)

// 助手程序的加载分成两个文件，用构建标签切换：
//
//   helperasset_embed.go  （-tags withhelper）内嵌 helper32/64，支持 --memexec
//   helperasset_stub.go   （默认）           不带助手，yd.exe 小 3.1 MB
//
// 默认不带，是因为大多数交付根本不用 --memexec，白白背 3.1 MB 没有道理。

// Is64Bit 判断一个 PE 镜像是 64 位还是 32 位。
func Is64Bit(p []byte) (bool, error) {
	if len(p) < 0x40 || p[0] != 'M' || p[1] != 'Z' {
		return false, fmt.Errorf("不是 PE 文件")
	}
	pe := int(binary.LittleEndian.Uint32(p[0x3C:]))
	if pe+24 > len(p) || string(p[pe:pe+4]) != "PE\x00\x00" {
		return false, fmt.Errorf("PE 签名不对")
	}
	switch binary.LittleEndian.Uint16(p[pe+4:]) {
	case 0x8664:
		return true, nil
	case 0x014C:
		return false, nil
	default:
		return false, fmt.Errorf("不支持的架构 0x%04X", binary.LittleEndian.Uint16(p[pe+4:]))
	}
}
