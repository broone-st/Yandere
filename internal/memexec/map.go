// Package memexec 把一个 PE 镜像映射进当前进程并执行，全程不落盘。
//
// 为什么用「映射进自己」而不是「借别人的进程」：实测进程空壳（hollowing）
// 在恢复线程那一步就崩（0xC0000005），即使把入口改成死循环也一样，
// 说明问题出在线程启动的上下文，而不是被加载的程序。这条路坑太深。
// 改成在自己的进程里找块地、搬代码、补导入表、开线程跑，一次就通了。
//
// 代价：工具跑在助手进程里，任务管理器看到的是助手的名字；而且工具能看到的
// 「自己的路径」是助手的路径。对本项目的用途（保护一个独立小工具）够用。
package memexec

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	ntdll              = syscall.NewLazyDLL("ntdll.dll")
	procVirtualAlloc   = kernel32.NewProc("VirtualAlloc")
	procCreateThread   = kernel32.NewProc("CreateThread")
	procWaitForSingle  = kernel32.NewProc("WaitForSingleObject")
	procGetProcAddress = kernel32.NewProc("GetProcAddress")
	procExitProcess    = kernel32.NewProc("ExitProcess")
	procQueryInfo      = ntdll.NewProc("NtQueryInformationProcess")
)

const (
	memCommit     = 0x00001000
	memReserve    = 0x00002000
	pageExecuteRW = 0x40
)

// Image 描述一个待加载的 PE。
type Image struct {
	Data        []byte
	ImageBase   uint64
	EntryRVA    uint32
	SizeOfImage uint32
	SizeOfHdr   uint32
	SectionOff  int
	NumSections int
	ImportRVA   uint32
	RelocRVA    uint32
	RelocSize   uint32
	Is64        bool
}

// Parse 读取 PE 头。只支持 PE32 / PE32+，其它格式直接拒绝。
func Parse(p []byte) (*Image, error) {
	if len(p) < 0x40 || p[0] != 'M' || p[1] != 'Z' {
		return nil, fmt.Errorf("不是 PE 文件")
	}
	pe := int(binary.LittleEndian.Uint32(p[0x3C:]))
	if pe+24 > len(p) || string(p[pe:pe+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("PE 签名不对")
	}
	machine := binary.LittleEndian.Uint16(p[pe+4:])
	opt := pe + 24
	optSize := int(binary.LittleEndian.Uint16(p[pe+20:]))
	img := &Image{
		Data:        p,
		NumSections: int(binary.LittleEndian.Uint16(p[pe+6:])),
		SectionOff:  opt + optSize,
	}

	switch machine {
	case 0x014C: // x86
		img.Is64 = false
		img.EntryRVA = binary.LittleEndian.Uint32(p[opt+0x10:])
		img.ImageBase = uint64(binary.LittleEndian.Uint32(p[opt+0x1C:]))
		img.SizeOfImage = binary.LittleEndian.Uint32(p[opt+0x38:])
		img.SizeOfHdr = binary.LittleEndian.Uint32(p[opt+0x3C:])
		img.ImportRVA = binary.LittleEndian.Uint32(p[opt+0x68:])
		img.RelocRVA = binary.LittleEndian.Uint32(p[opt+0x88:])
		img.RelocSize = binary.LittleEndian.Uint32(p[opt+0x8C:])
	case 0x8664: // x64
		img.Is64 = true
		img.EntryRVA = binary.LittleEndian.Uint32(p[opt+0x10:])
		img.ImageBase = binary.LittleEndian.Uint64(p[opt+0x18:])
		img.SizeOfImage = binary.LittleEndian.Uint32(p[opt+0x38:])
		img.SizeOfHdr = binary.LittleEndian.Uint32(p[opt+0x3C:])
		// PE32+ 的数据目录从可选头 +0x70 开始：
		//   导入表（第 1 项）= 0x78，重定位表（第 5 项）= 0x98
		img.ImportRVA = binary.LittleEndian.Uint32(p[opt+0x78:])
		img.RelocRVA = binary.LittleEndian.Uint32(p[opt+0x98:])
		img.RelocSize = binary.LittleEndian.Uint32(p[opt+0x9C:])
	default:
		return nil, fmt.Errorf("不支持的架构 machine=0x%04X", machine)
	}
	return img, nil
}

// Run 把镜像映射进当前进程并执行，阻塞到它结束。
func Run(p []byte) error {
	img, err := Parse(p)
	if err != nil {
		return err
	}

	// 1. 在期望基址分配；被占就换地方并重定位。
	r, _, e := procVirtualAlloc.Call(uintptr(img.ImageBase), uintptr(img.SizeOfImage),
		memCommit|memReserve, pageExecuteRW)
	base := uint64(r)
	if r == 0 {
		r, _, e = procVirtualAlloc.Call(0, uintptr(img.SizeOfImage), memCommit|memReserve, pageExecuteRW)
		if r == 0 {
			return fmt.Errorf("分配内存失败: %v", e)
		}
		base = uint64(r)
		if err := reloc(img, base-img.ImageBase); err != nil {
			return fmt.Errorf("重定位失败: %w", err)
		}
	}
	img.ImageBase = base

	// 2. 拷贝头部与各节。
	dst := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(base))), img.SizeOfImage)
	copy(dst, p[:img.SizeOfHdr])
	for i := 0; i < img.NumSections; i++ {
		off := img.SectionOff + i*40
		va := binary.LittleEndian.Uint32(p[off+12:])
		rawSize := binary.LittleEndian.Uint32(p[off+16:])
		rawPtr := binary.LittleEndian.Uint32(p[off+20:])
		if rawSize == 0 || int(rawPtr+rawSize) > len(p) || int(va+rawSize) > len(dst) {
			continue
		}
		copy(dst[va:va+rawSize], p[rawPtr:rawPtr+rawSize])
	}

	// 3. 补导入表。
	if err := fixImports(dst, img); err != nil {
		return fmt.Errorf("解析导入表失败: %w", err)
	}

	// 4. 开线程从入口跑，主线程等它结束。
	entry := base + uint64(img.EntryRVA)
	var tid uint32
	h, _, e := procCreateThread.Call(0, 0, uintptr(entry), 0, 0, uintptr(unsafe.Pointer(&tid)))
	if h == 0 {
		return fmt.Errorf("创建线程失败: %v", e)
	}
	procWaitForSingle.Call(h, 0xFFFFFFFF)
	return nil
}

func reloc(img *Image, delta uint64) error {
	if delta == 0 || img.RelocRVA == 0 {
		return nil
	}
	p := img.Data
	off, ok := rvaToOff(img, img.RelocRVA)
	if !ok {
		return fmt.Errorf("重定位表定位失败")
	}
	end := off + int(img.RelocSize)
	if end > len(p) {
		end = len(p)
	}
	for off < end {
		if off+8 > len(p) {
			break
		}
		pageRVA := binary.LittleEndian.Uint32(p[off:])
		blockSize := binary.LittleEndian.Uint32(p[off+4:])
		if blockSize < 8 || off+int(blockSize) > len(p) {
			break
		}
		for i := 0; i < int(blockSize-8)/2; i++ {
			entry := binary.LittleEndian.Uint16(p[off+8+i*2:])
			typ := entry >> 12
			if typ == 0 {
				continue
			}
			// 32 位 HIGHLOW=3；64 位 DIR64=10
			if (!img.Is64 && typ != 3) || (img.Is64 && typ != 10) {
				return fmt.Errorf("不支持的重定位类型 %d", typ)
			}
			t, tok := rvaToOff(img, pageRVA+uint32(entry&0xFFF))
			if !tok {
				continue
			}
			if img.Is64 {
				if t+8 > len(p) {
					continue
				}
				cur := binary.LittleEndian.Uint64(p[t:])
				if cur != 0 {
					binary.LittleEndian.PutUint64(p[t:], cur+delta)
				}
			} else {
				if t+4 > len(p) {
					continue
				}
				cur := binary.LittleEndian.Uint32(p[t:])
				if cur != 0 {
					binary.LittleEndian.PutUint32(p[t:], cur+uint32(delta))
				}
			}
		}
		off += int(blockSize)
	}
	return nil
}

func rvaToOff(img *Image, rva uint32) (int, bool) {
	p := img.Data
	if rva < img.SizeOfHdr {
		return int(rva), true
	}
	for i := 0; i < img.NumSections; i++ {
		off := img.SectionOff + i*40
		va := binary.LittleEndian.Uint32(p[off+12:])
		vsize := binary.LittleEndian.Uint32(p[off+8:])
		rawPtr := binary.LittleEndian.Uint32(p[off+20:])
		if rva >= va && rva < va+vsize {
			return int(rawPtr + (rva - va)), true
		}
	}
	return 0, false
}

func fixImports(dst []byte, img *Image) error {
	if img.ImportRVA == 0 {
		return nil
	}
	p := img.Data
	descOff, ok := rvaToOff(img, img.ImportRVA)
	if !ok {
		return fmt.Errorf("导入表定位失败")
	}
	for i := 0; ; i++ {
		d := descOff + i*20
		if d+20 > len(p) {
			break
		}
		oft := binary.LittleEndian.Uint32(p[d:])
		nameRVA := binary.LittleEndian.Uint32(p[d+12:])
		ft := binary.LittleEndian.Uint32(p[d+16:])
		if nameRVA == 0 && ft == 0 {
			break
		}
		nameOff, ok := rvaToOff(img, nameRVA)
		if !ok {
			continue
		}
		dll := cstr(p, nameOff)
		h, err := syscall.LoadLibrary(dll)
		if err != nil {
			continue
		}
		thunkRVA := oft
		if thunkRVA == 0 {
			thunkRVA = ft
		}
		step := uint32(4)
		if img.Is64 {
			step = 8
		}
		for j := uint32(0); ; j++ {
			tOff, ok := rvaToOff(img, thunkRVA+j*step)
			if !ok {
				break
			}
			var thunk uint64
			if img.Is64 {
				if tOff+8 > len(p) {
					break
				}
				thunk = binary.LittleEndian.Uint64(p[tOff:])
			} else {
				if tOff+4 > len(p) {
					break
				}
				thunk = uint64(binary.LittleEndian.Uint32(p[tOff:]))
			}
			if thunk == 0 {
				break
			}

			var addr uintptr
			byOrdinal := img.Is64 && thunk&(1<<63) != 0 || !img.Is64 && thunk&0x80000000 != 0
			if byOrdinal {
				addr, _, _ = procGetProcAddress.Call(uintptr(h), uintptr(thunk&0xFFFF))
			} else {
				var nameRVAthunk uint32
				if img.Is64 {
					nameRVAthunk = uint32(thunk & 0x7FFFFFFF)
				} else {
					nameRVAthunk = uint32(thunk & 0x7FFFFFFF)
				}
				nOff, ok := rvaToOff(img, nameRVAthunk)
				if !ok || nOff+2 > len(p) {
					continue
				}
				fn := cstr(p, nOff+2)
				cn, _ := syscall.BytePtrFromString(fn)
				addr, _, _ = procGetProcAddress.Call(uintptr(h), uintptr(unsafe.Pointer(cn)))
			}
			if addr == 0 {
				continue
			}

			slot := ft + j*step
			if img.Is64 {
				if int(slot+8) > len(dst) {
					break
				}
				binary.LittleEndian.PutUint64(dst[slot:], uint64(addr))
			} else {
				if int(slot+4) > len(dst) {
					break
				}
				binary.LittleEndian.PutUint32(dst[slot:], uint32(addr))
			}
		}
	}
	return nil
}

func cstr(p []byte, off int) string {
	end := off
	for end < len(p) && p[end] != 0 {
		end++
	}
	return string(p[off:end])
}
