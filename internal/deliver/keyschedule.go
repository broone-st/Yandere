package deliver

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// 密钥恢复方案 v3
//
// REK 拆成 8 份 4 字节，每份都要经过一轮混算才能还原，混算用的置换表
// （mixTable）可以在打包时随机生成、编译进加载器（见 --perbuild）。
// 于是每一份交付包用的算法实例都不同，读源码推不出这一份的钥匙。
//
// v3 起，链条起点还绑定了清单原文的 sha256：清单里任何一个字节被改动，
// 还原出来的都是另一把钥匙，解密必然失败。
const (
	shareCount = 8
	shareSize  = 4
	rekSize    = shareCount * shareSize

	// ShareBlock 是清单后面那块分片的固定字节数。
	ShareBlock = rekSize
)

// mixTable 是混算用的置换表。
//
// 默认值是一个由固定字符串派生的表；`yd deliver --perbuild` 会生成一个
// 随机种子并用 init 覆盖它，让每份交付包的计算路径都不一样。
var mixTable = defaultMixTable()

func defaultMixTable() [256]byte {
	return tableFromSeed([]byte("yd-mix-default-v3"))
}

// tableFromSeed 把 32 字节种子展开成 256 字节置换表。
//
// perbuild 只把种子编进加载器，不写整张表：二进制里没有 256 字节的连续
// 数组可以扫，想拿表得先找到种子再按同样的方式展开。
func tableFromSeed(seed []byte) [256]byte {
	var t [256]byte
	h := sha256.Sum256(seed)
	for i := 0; i < 256; i++ {
		if i > 0 && i%32 == 0 {
			h = sha256.Sum256(h[:])
		}
		t[i] = h[i%32]
	}
	return t
}

// ChainBase 是混算链的起点，绑定到这份交付的身份（摘要 + 代次 + 清单）。
// 改了工具、改了加载器、换了代次、动了清单里任何一个字节，链条起点都会变，
// 还原出来的就是另一把钥匙。
func ChainBase(guardDigest, toolDigest string, seq uint64, specHash []byte) []byte {
	h := sha256.New()
	h.Write([]byte("yd-k3\n"))
	h.Write([]byte(guardDigest))
	h.Write([]byte("\n"))
	h.Write([]byte(toolDigest))
	h.Write([]byte("\n"))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	h.Write(b[:])
	h.Write([]byte("\n"))
	h.Write(specHash)
	return h.Sum(nil)
}

// TableFromSeed 把种子展开成置换表，供打包程序算出「即将编译进加载器的
// 那张表」，好让分片和加载器用的是同一张。
func TableFromSeed(seed []byte) [256]byte {
	return tableFromSeed(seed)
}

// mixAt 用当前生效的置换表混算一轮。
func mixAt(acc []byte, round int) []byte {
	return mixAtTable(&mixTable, acc, round)
}

// mixAtTable 用指定置换表混算。
//
// perbuild 时打包程序必须用「专属加载器里那张表」来算分片，
// 否则运行时的随机表和打包时的默认表对不上，解出来就是另一把钥匙。
func mixAtTable(table *[256]byte, acc []byte, round int) []byte {
	h := sha256.New()
	h.Write(acc)
	var r [4]byte
	binary.BigEndian.PutUint32(r[:], uint32(round))
	h.Write(r[:])
	h.Write(table[:])
	return h.Sum(nil)
}

// nextAcc 把这一段明文折进链条，下一轮依赖它的结果，顺序不能换。
func nextAcc(acc, piece []byte) []byte {
	h := sha256.New()
	h.Write(acc)
	h.Write(piece)
	return h.Sum(nil)
}

// Split 把 REK 拆成一块固定长度的分片（ShareBlock 字节），写入交付包；
// Recover 用同样的链条把它拼回来。两者必须严格对称。
func Split(rek, base []byte) ([]byte, error) {
	return SplitWithTable(rek, base, &mixTable)
}

// SplitWithTable 用指定置换表拆分 REK，供 perbuild 使用。
func SplitWithTable(rek, base []byte, table *[256]byte) ([]byte, error) {
	if len(rek) != rekSize {
		return nil, errors.New("内部错误：REK 长度不符")
	}
	acc := base
	out := make([]byte, 0, rekSize)
	for i := 0; i < shareCount; i++ {
		piece := rek[i*shareSize : (i+1)*shareSize]
		k := mixAtTable(table, acc, i)
		for j := 0; j < shareSize; j++ {
			out = append(out, piece[j]^k[j])
		}
		acc = nextAcc(acc, piece)
	}
	return out, nil
}

// Recover 从分片还原 REK。任何一个字节被改动、顺序被调换，结果都是错的。
func Recover(shares, base []byte) []byte {
	if len(shares) != rekSize {
		return nil
	}
	acc := base
	out := make([]byte, 0, rekSize)
	for i := 0; i < shareCount; i++ {
		k := mixAt(acc, i)
		piece := make([]byte, shareSize)
		for j := 0; j < shareSize; j++ {
			piece[j] = shares[i*shareSize+j] ^ k[j]
		}
		out = append(out, piece...)
		acc = nextAcc(acc, piece)
	}
	return out
}
