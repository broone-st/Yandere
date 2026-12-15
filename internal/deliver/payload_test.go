package deliver

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func testRek() []byte { return bytes.Repeat([]byte{0x5a}, rekSize) }

func TestSplitRecoverRoundTrip(t *testing.T) {
	rek := testRek()
	base := ChainBase("guard", "tool", 7, []byte("manifest"))
	shares, err := Split(rek, base)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	if len(shares) != ShareBlock {
		t.Fatalf("分片长度 = %d，应为 %d", len(shares), ShareBlock)
	}
	if got := Recover(shares, base); !bytes.Equal(got, rek) {
		t.Fatal("还原出来的 REK 与原始值不一致")
	}
}

func TestManifestIsPartOfKey(t *testing.T) {
	rek := testRek()
	baseA := ChainBase("guard", "tool", 1, []byte(`{"b":"owner"}`))
	baseB := ChainBase("guard", "tool", 1, []byte(`{"b":"attacker"}`))
	sharesA, _ := Split(rek, baseA)
	sharesB, _ := Split(rek, baseB)
	if bytes.Equal(sharesA, sharesB) {
		t.Fatal("清单不同，分片却一样")
	}
	if bytes.Equal(Recover(sharesA, baseB), rek) {
		t.Fatal("换了清单仍然还原出同一把钥匙")
	}
}

func TestSeqAndDigestStillBind(t *testing.T) {
	rek := testRek()
	h := SpecHash([]byte("manifest"))
	pairs := [][2][]byte{
		{ChainBase("guard", "tool", 1, h), ChainBase("guard", "tool", 2, h)},
		{ChainBase("guard", "tool", 1, h), ChainBase("guard", "other", 1, h)},
		{ChainBase("guard", "tool", 1, h), ChainBase("other", "tool", 1, h)},
	}
	for i, p := range pairs {
		s, _ := Split(rek, p[0])
		if bytes.Equal(Recover(s, p[1]), rek) {
			t.Fatalf("第 %d 组：换了输入仍然还原出同一把钥匙", i)
		}
	}
}

func TestTableFromSeed(t *testing.T) {
	a := TableFromSeed([]byte("seed-a"))
	b := TableFromSeed([]byte("seed-b"))
	if a == b {
		t.Fatal("不同种子生成了同一张表")
	}
	if a != TableFromSeed([]byte("seed-a")) {
		t.Fatal("同一种子两次展开结果不同")
	}
}

func TestBuildOpenRoundTrip(t *testing.T) {
	dir := t.TempDir()
	loader := filepath.Join(dir, "loader.exe")
	image := bytes.Repeat([]byte{0x4d, 0x5a}, 2048)
	if err := os.WriteFile(loader, image, 0o755); err != nil {
		t.Fatal(err)
	}

	spec := Spec{
		Ver:         FormatVersion,
		HBURL:       "https://example.com/hb.json",
		PubKey:      "cHVibGlj",
		Seq:         1,
		ToolDigest:  "tool-digest",
		GuardDigest: "guard-digest",
		ToolName:    "t.exe",
		HasParams:   true,
	}
	meta, err := MarshalSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	rek := testRek()
	shares, err := Split(rek, ChainBase(spec.GuardDigest, spec.ToolDigest, spec.Seq, SpecHash(meta)))
	if err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "pkg.exe")
	if err := Build(loader, out, spec, shares, []byte("TOOL"), []byte("PARAM"), nil); err != nil {
		t.Fatalf("Build: %v", err)
	}

	p, err := Open(out)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(p.Meta, meta) {
		t.Fatal("读出的清单与写进去的不一致")
	}
	if !bytes.Equal(p.Shares, shares) {
		t.Fatal("读出的分片与写进去的不一致")
	}
	if !bytes.Equal(p.ToolCT, []byte("TOOL")) || !bytes.Equal(p.ParamsCT, []byte("PARAM")) {
		t.Fatal("密文块读出错误")
	}
	if p.Spec.Ver != FormatVersion || p.Spec.HBURL != spec.HBURL {
		t.Fatal("清单字段解析错误")
	}

	// 端到端：只拿包里的东西重算 REK，必须和打包时一致。
	rek2 := Recover(p.Shares, ChainBase(p.Spec.GuardDigest, p.Spec.ToolDigest, p.Spec.Seq, SpecHash(p.Meta)))
	if !bytes.Equal(rek, rek2) {
		t.Fatal("从包里重算的 REK 与打包时不一致")
	}

	// 镜像本身必须逐字节保持原样，摘要才对得上。
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw[:len(image)], image) {
		t.Fatal("Build 改动了加载器镜像")
	}
	if int64(len(image)) != p.ImageLen {
		t.Fatalf("ImageLen = %d，应为 %d", p.ImageLen, len(image))
	}
}

func TestBuildRejectsBadShares(t *testing.T) {
	dir := t.TempDir()
	loader := filepath.Join(dir, "loader.exe")
	if err := os.WriteFile(loader, bytes.Repeat([]byte{1}, 128), 0o755); err != nil {
		t.Fatal(err)
	}
	spec := Spec{Ver: FormatVersion}
	out := filepath.Join(dir, "pkg.exe")
	if err := Build(loader, out, spec, []byte{1, 2, 3}, nil, nil, nil); err == nil {
		t.Fatal("分片长度不对时 Build 应该报错")
	}
}

// TestOpenRejectsOldFormat 确认 v2 的包会得到明确提示，而不是解出一堆垃圾。
func TestOpenRejectsOldFormat(t *testing.T) {
	image := bytes.Repeat([]byte{0x4d}, 512)
	meta := []byte(`{"a":"https://example.com/hb.json","b":"cHVibGlj","c":1,"d":"d","e":"e","g":"t.exe"}`)

	var buf []byte
	buf = append(buf, image...)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(meta)))
	buf = append(buf, meta...)
	buf = binary.LittleEndian.AppendUint32(buf, 1)
	buf = append(buf, 'X')
	buf = binary.LittleEndian.AppendUint32(buf, 0)
	buf = binary.LittleEndian.AppendUint64(buf, uint64(len(image)))
	buf = append(buf, bytes.Repeat([]byte{0}, 8)...)

	dir := t.TempDir()
	p := filepath.Join(dir, "old.exe")
	if err := os.WriteFile(p, buf, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("v2 格式应当被拒绝")
	}
}
