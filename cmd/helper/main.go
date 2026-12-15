// 内存执行助手。
//
// 交付程序解密出工具后，把这个助手写到临时目录、通过管道把工具镜像喂给它，
// 它把镜像映射进自己的进程跑起来。全程工具不落地。
//
// 用法：helper.exe [参数文件]
//
//	工具镜像从标准输入读入
//	命令行参数原样留给被加载的工具（它读到的 argv[1] 就是参数文件路径）
package main

import (
	"io"
	"os"

	"core/internal/memexec"
)

func main() {
	img, err := io.ReadAll(os.Stdin)
	if err != nil || len(img) == 0 {
		os.Exit(2)
	}
	if err := memexec.Run(img); err != nil {
		os.Exit(3)
	}
}
