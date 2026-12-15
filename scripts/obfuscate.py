#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""构建期去标识化：把源码里的中文提示串换成解码调用。

为什么在构建时做，而不是直接改源码：
  仓库要保持可读，别人（包括未来的你）看源码时才看得懂。
  只有发布用的二进制才需要抹掉这些痕迹。

原理：
  把含中文的字符串字面量替换成 dec("base64")，运行时再解回原文。
  这样二进制里搜不到「交付包损坏」这类可被搜索引擎命中的句子，
  而代码读起来几乎没变。

用法：
  python scripts/obfuscate.py <源码目录>
"""

import base64
import io
import os
import re
import sys

CJK = re.compile(r'[\u4e00-\u9fff]')

# 只处理这两种字面量
DOUBLE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
BACKTICK = re.compile(r'`([^`]*)`')

DEC_FUNC = '''package {pkg}

import "encoding/base64"

// dcd 还原构建期被编码的提示文本。
//
// 发布版本的二进制里不留明文句子，避免被打包分析的人一眼认出这是什么工具。
// 编码方式本身不保密（源码就是公开的），它挡的是「grep 一下就搜到」这种最低成本的路子。
func dcd(s string) string {{
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {{
		return ""
	}}
	for i := range raw {{
		raw[i] ^= byte(i*31 + 17)
	}}
	return string(raw)
}}
'''


def encode(text: str) -> str:
    raw = text.encode("utf-8")
    out = bytes(b ^ ((i * 31 + 17) & 0xFF) for i, b in enumerate(raw))
    return base64.b64encode(out).decode("ascii")


def transform_line(line: str) -> str:
    # 跳过注释行
    stripped = line.lstrip()
    if stripped.startswith("//"):
        return line

    def repl_double(m):
        body = m.group(1)
        if not CJK.search(body):
            return m.group(0)
        # 已经是 dec(...) 的不再重复处理
        return 'dcd("%s")' % encode(body)

    def repl_backtick(m):
        body = m.group(1)
        if not CJK.search(body):
            return m.group(0)
        return 'dcd("%s")' % encode(body)

    line = DOUBLE.sub(repl_double, line)
    line = BACKTICK.sub(repl_backtick, line)
    return line


def transform_text(src: str) -> str:
    """整段处理：先搞定跨行的反引号字符串，再逐行处理双引号字符串。"""

    def repl_backtick(m):
        body = m.group(1)
        if not CJK.search(body):
            return m.group(0)
        return 'dcd("%s")' % encode(body)

    # 反引号可以跨行，必须整段替换
    src = BACKTICK.sub(repl_backtick, src)
    return src


def process_file(path: str) -> str:
    with io.open(path, encoding="utf-8") as f:
        src = f.read()
    if "func dcd(s string) string" in src:
        return "skip"  # 这个文件里已经有 dec（重复运行）
    src = transform_text(src)
    out_lines = []
    changed = 0
    for line in src.split("\n"):
        new = transform_line(line)
        if new != line:
            changed += 1
        out_lines.append(new)
    if changed == 0:
        return "clean"
    with io.open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out_lines))
    return "ok"


def package_name(path: str) -> str:
    with io.open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("package "):
                return line.split()[1].strip()
    return "main"


def main():
    if len(sys.argv) < 2:
        print("用法: obfuscate.py <源码目录>")
        return 1
    root = os.path.abspath(sys.argv[1])
    if not os.path.isdir(root):
        print("目录不存在:", root)
        return 1

    dirs_needing_dec = set()
    stats = {"ok": 0, "clean": 0, "skip": 0}

    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if not name.endswith(".go"):
                continue
            if name == "obf.go":
                continue
            path = os.path.join(dirpath, name)
            res = process_file(path)
            stats[res] = stats.get(res, 0) + 1
            if res == "ok":
                dirs_needing_dec.add(dirpath)

    for d in sorted(dirs_needing_dec):
        # 找一个已有文件来判断包名
        pkg = "main"
        for name in os.listdir(d):
            if name.endswith(".go") and name != "obf.go":
                pkg = package_name(os.path.join(d, name))
                break
        with io.open(os.path.join(d, "obf.go"), "w", encoding="utf-8") as f:
            f.write(DEC_FUNC.format(pkg=pkg))

    print("已处理: %d 个文件改动，%d 个无需改动，%d 个跳过"
          % (stats.get("ok", 0), stats.get("clean", 0), stats.get("skip", 0)))
    print("注入 dec 的目录: %d 个" % len(dirs_needing_dec))
    return 0


if __name__ == "__main__":
    sys.exit(main())
