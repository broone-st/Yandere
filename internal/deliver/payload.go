// Package deliver builds and reads the self-contained delivery executable.
//
// A delivery executable is a normal yd binary with a payload appended after
// the PE image:
//
//	[ PE image ][ payload ][ uint64 payloadStart ][ 8-byte digest tag ]
//
// The PE image stays byte-identical, so the digest that the heartbeat pins is
// simply the sha256 of everything before payloadStart. At runtime the loader
// re-measures that range and compares it against the signed value.
//
// Payload layout (format v3):
//
//	u32 metaLen   meta (JSON, see Spec)
//	ShareBlock    REK 分片，固定 32 字节（见 keyschedule.go）
//	u32 toolLen   tool ciphertext
//	u32 paramLen  parameter ciphertext
//	[u32 helperLen helper ciphertext]   仅 MemExec 时存在
//
// 分片不放在 JSON 里，是为了让「清单原文」能在拆分之前就定稿：
// 钥匙的链条起点要用清单的 sha256，若分片还在清单里就成了循环依赖。
package deliver

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	// TrailerSize 是「镜像长度(8) + 摘要标签(8)」。
	//
	// 早先这里放的是固定的魔法字（8 字节标识），那是整个包最明显的指纹：
	// 任何人 strings 一下就知道文件结构。现在改成「镜像长度 + 该长度范围内的
	// 摘要前 8 字节」，既能定位载荷，又没有任何可搜索的固定串。
	TrailerSize = 16
	// maxMeta guards against a corrupted length field.
	maxMeta = 1 << 20

	// FormatVersion 是当前交付包的格式号。清单里写着它，加载器不认别的版本。
	FormatVersion = 3
)

// Spec is the plaintext manifest of a delivery package.
//
// 字段名故意用无意义的短名：这些键会原样出现在交付包里，
// 描述性的名字（recheckSec、memexec 之类）等于把功能写在脸上，
// 打包分析的人一眼就能猜出这是什么。
type Spec struct {
	Ver         int    `json:"v"`
	HBURL       string `json:"a"`
	PubKey      string `json:"b"`
	Seq         uint64 `json:"c"`
	ToolDigest  string `json:"d"`
	GuardDigest string `json:"e"`
	ToolName    string `json:"g"`
	ParamsName  string `json:"h"`
	HasParams   bool   `json:"i"`
	// RecheckSec is how often liveness is re-verified while the tool runs.
	// Zero disables the periodic check (liveness is then only checked once).
	RecheckSec int `json:"j,omitempty"`
	// MaxFails locks the delivery after this many consecutive failed re-checks.
	// One successful check resets the count. Zero disables the counter.
	MaxFails int `json:"k,omitempty"`
	// MemExec 为真时，工具不落地，由内置助手映射进内存执行。
	// 此时载荷里会多带一个助手程序。
	MemExec bool `json:"m,omitempty"`
}

// Payload 是一个交付包里被解出来的全部内容。
type Payload struct {
	Spec     *Spec
	Meta     []byte // 清单原文，钥匙链条要用它的 sha256
	Shares   []byte // REK 分片，固定 ShareBlock 字节
	ToolCT   []byte
	ParamsCT []byte
	HelperCT []byte
	ImageLen int64
}

// MarshalSpec 把清单结构序列化成包里存储的那串字节。
//
// 打包和读包必须走同一个函数：字段顺序固定，序列化结果逐字节一致，
// 清单摘要才对得上。
func MarshalSpec(spec Spec) ([]byte, error) {
	return json.Marshal(spec)
}

// SpecHash 返回清单原文的 sha256，它是钥匙链条的第四个输入。
func SpecHash(meta []byte) []byte {
	sum := sha256.Sum256(meta)
	return sum[:]
}

// Build appends a payload to a copy of loaderPath and writes outPath.
func Build(loaderPath, outPath string, spec Spec, shares, toolCT, paramsCT, helperCT []byte) error {
	if len(shares) != ShareBlock {
		return errors.New("内部错误：分片长度必须是 32 字节")
	}

	image, err := os.ReadFile(loaderPath)
	if err != nil {
		return err
	}

	meta, err := MarshalSpec(spec)
	if err != nil {
		return err
	}
	if len(meta) > maxMeta {
		return errors.New("交付清单过大")
	}

	imageStart := len(image)

	tag := sha256.Sum256(image)

	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(meta)))
	buf = append(buf, meta...)
	buf = append(buf, shares...)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(toolCT)))
	buf = append(buf, toolCT...)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(paramsCT)))
	buf = append(buf, paramsCT...)
	if spec.MemExec {
		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(helperCT)))
		buf = append(buf, helperCT...)
	}

	image = append(image, buf...)
	image = binary.LittleEndian.AppendUint64(image, uint64(imageStart))
	image = append(image, tag[:8]...)

	tmp := outPath + ".part"
	if err := os.WriteFile(tmp, image, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, outPath)
}

// FindSelf returns the path of the running executable.
func FindSelf() (string, error) {
	return os.Executable()
}

// ImageLen reports the size of the PE image of a delivery executable. It
// returns 0 when path has no payload trailer.
func ImageLen(path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if st.Size() < TrailerSize {
		return 0, nil
	}
	if _, err := f.Seek(st.Size()-TrailerSize, io.SeekStart); err != nil {
		return 0, err
	}
	trailer := make([]byte, TrailerSize)
	if _, err := io.ReadFull(f, trailer); err != nil {
		return 0, err
	}
	n := int64(binary.LittleEndian.Uint64(trailer[:8]))
	if n <= 0 || n >= st.Size()-TrailerSize {
		return 0, nil
	}
	return n, nil
}

// Open parses the payload of a delivery executable.
func Open(path string) (*Payload, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	start, err := ImageLen(path)
	if err != nil {
		return nil, err
	}
	if start <= 0 {
		return nil, errors.New("不是交付程序：没有载荷")
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil {
		return nil, errors.New("交付包损坏：头不完整")
	}

	metaLen := int(binary.LittleEndian.Uint32(head[:4]))
	if metaLen <= 0 || metaLen > maxMeta {
		return nil, errors.New("交付包损坏：清单长度非法")
	}
	meta := make([]byte, metaLen)
	if _, err := io.ReadFull(f, meta); err != nil {
		return nil, errors.New("交付包损坏：清单不完整")
	}

	var spec Spec
	if err := json.Unmarshal(meta, &spec); err != nil {
		return nil, fmt.Errorf("交付包损坏：清单无法解析: %w", err)
	}
	if spec.Ver != FormatVersion {
		if spec.Ver == 0 {
			return nil, errors.New("交付包是 v2 或更早的格式，本程序只支持 v3；请用当前版本重新打包")
		}
		return nil, fmt.Errorf("交付包格式为 v%d，本程序只支持 v%d；请用当前版本重新打包", spec.Ver, FormatVersion)
	}

	out := &Payload{Spec: &spec, Meta: meta, ImageLen: start}
	out.Shares = make([]byte, ShareBlock)
	if _, err := io.ReadFull(f, out.Shares); err != nil {
		return nil, errors.New("交付包损坏：分片不完整")
	}
	if out.ToolCT, err = readBlob(f); err != nil {
		return nil, err
	}
	if out.ParamsCT, err = readBlob(f); err != nil {
		return nil, err
	}
	if spec.MemExec {
		if out.HelperCT, err = readBlob(f); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// readBlob reads a u32-length prefixed byte string.
func readBlob(f *os.File) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(f, l[:]); err != nil {
		return nil, errors.New("交付包损坏：长度字段不完整")
	}
	n := int(binary.LittleEndian.Uint32(l[:]))
	if n < 0 || n > 1<<30 {
		return nil, errors.New("交付包损坏：数据块长度非法")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, errors.New("交付包损坏：数据块不完整")
	}
	return b, nil
}

// DigestRange returns the hex sha256 of the first n bytes of a file.
func DigestRange(path string, n int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.CopyN(h, f, n); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// DigestBytes returns the hex sha256 of a byte slice.
func DigestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum[:])
}
