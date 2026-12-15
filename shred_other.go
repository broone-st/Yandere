//go:build !windows

package main

// destroy 在非 Windows 平台上只写墓碑，不做文件删除。
func destroy(self, id, reason string) {
	bury(id, "destroy:"+reason)
}

func scheduleDirRemoval(string) {}

func runCleaner(string) int { return 0 }
