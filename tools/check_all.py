#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一条命令跑完所有校验：双副本一致 / 结构文档 / 回归数据集 / hide-* 往返。

为什么需要这个入口 —— `tests/roundtrip.py` 写出来之后一度**没有任何地方引用
它**：`tests/run.py` 只读 dataset.json，改了 hide-* 的人想不起来还有这一份，
于是它等价于一次性测试。而它恰恰是唯一覆盖「藏进去能不能取回来」的东西。
入口放这里，谁跑校验都会顺手覆盖到。

    python3 tools/check_all.py          # 全绿退出 0
    python3 tools/check_all.py -v       # 连每步的完整输出一起打出来

退出码约定：每个子脚本 `0 = 通过 / 1 = 失败 / 2 = 环境不支持`。`2` 只算跳过
（典型例子：没装 `~/.dsh/skills` 的机器上，双副本这一项无从校验），不算失败 ——
否则在服务器 / 别人的机器上跑，这一项会永远红着，红久了就没人看了。
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VERBOSE = "-v" in sys.argv or "--verbose" in sys.argv

# (脚本相对路径, 说明)
STEPS = [
    ("tools/check_sync.py", "双副本一致（脚本 + 词表 + 文档）"),
    ("tools/check_structure.py", "结构文档的行号与计数"),
    ("tests/run.py", "回归数据集"),
    ("tests/roundtrip.py", "hide-* 往返"),
]


def main():
    failed = []
    skipped = 0
    for rel, title in STEPS:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            print("❌ %-24s 文件不存在：%s" % (title, rel))
            failed.append(title)
            continue
        p = subprocess.run([sys.executable, path], cwd=ROOT,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = p.stdout.decode("utf-8", "replace")
        ok = p.returncode == 0
        # ★ 必须叫 is_skip 而不是 skipped：后者是外层计数器，同名会在第一轮
        #   就把它覆盖成 bool，于是「跳过 N」永远报 0（第一版就是这么错的）。
        is_skip = p.returncode == 2      # 约定：2 = 环境不支持，不是失败
        # 摘要取最后一行非空输出；要看细节加 -v，或者直接跑那一项
        tail = ""
        for line in reversed(out.strip().splitlines()):
            if line.strip():
                tail = line.strip()
                break
        if ok:
            print("✅ %-24s %s" % (title, tail))
            if VERBOSE:
                print(out.rstrip())
        elif is_skip:
            # 没装 skill 副本 / 缺外部命令这类，如实标跳过并说明原因
            skipped += 1
            print("⏭  %-24s 跳过（这个环境不支持）%s" % (title, tail))
        else:
            print("❌ %-24s %s" % (title, tail))
            failed.append(title)
            print(out.rstrip())          # 失败时无条件打印原因

    print()
    # 分三项报数。原来只打印「全部通过（4 项）」，其中混着跳过的项 ——
    # 前面虽然标了 ⏭，但总计一读像「4 项都验过了」，容易误判覆盖面。
    print("通过 %d / 跳过 %d / 失败 %d（共 %d 项）"
          % (len(STEPS) - len(failed) - skipped, skipped, len(failed), len(STEPS)))
    if failed:
        print("❌ %d 项失败：%s" % (len(failed), "、".join(failed)))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
