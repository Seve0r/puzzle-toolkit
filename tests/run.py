#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跑 tests/dataset.json 里的测试用例。

用法：
    python3 tests/run.py              # 全跑，失败详单
    python3 tests/run.py -v           # 每条都打
    python3 tests/run.py --tag error  # 只跑某个标签
    python3 tests/run.py --id codec-basic-001

约定（对应 docs/testdata-prompt.md）：
  · expect.stdout            去掉末尾换行后**逐字符相等**
  · expect.stdout_contains   所有子串都出现在 stdout
  · expect.stderr_contains   所有子串都出现在 stderr
  · expect.stderr_not_contains  这些子串都**不**出现在 stderr（防「乱加提示」）
  · expect.exit              退出码相等
  · expect.unknown           跳过（数据集里明确标了"没把握"的条目）
  · requires                 用例依赖的外部命令，本机缺了 → skip（如 ["zbarimg"]）

fixtures 会先写到临时目录，用例以该目录为 cwd 执行，所以 `-f hello.txt`
这种相对路径能生效；脚本本身用绝对路径调用，不受 cwd 影响。
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(ROOT)
DEFAULT_DS = os.path.join(ROOT, "dataset.json")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def check(case, tmp, verbose=False):
    """返回 (状态, 说明, 实际stdout, 实际stderr)。状态: pass/fail/skip。"""
    exp = case.get("expect") or {}
    if "unknown" in exp:
        return "skip", "数据集标注 unknown：%s" % exp["unknown"], "", ""
    if not exp:
        # 没有 expect 的用例只会「跑一遍看崩不崩」，什么都不比对 —— 等于空过，
        # 永远是绿的。这比没有这条用例更糟：它让人以为覆盖到了。
        # 原先只在 docs/testdata-prompt.md 里承诺过链式字段（run.py 并不支持），
        # 照那份文档写出来的用例就会落进这个坑。当前 dataset 272 条全都有
        # expect，所以这条保护不会误伤存量。
        return "fail", "用例没有 expect 字段：只会跑不比对，等于空过", "", ""

    # requires：用例依赖的外部命令（zbarimg / ffmpeg…）。缺了直接 skip 而不是
    # fail —— 「本机没装」不等于「功能坏了」。否则没装 zbar 的机器上整份基线
    # 永远挂着红项，基线就废了。
    missing = [x for x in (case.get("requires") or []) if not shutil.which(x)]
    if missing:
        return "skip", "缺外部依赖：%s" % "、".join(missing), "", ""

    script = os.path.join(PROJ, case["script"])
    if not os.path.exists(script):
        return "fail", "脚本不存在：%s" % script, "", ""

    cmd = [sys.executable, script] + list(case.get("args") or [])
    kwargs = {"cwd": tmp, "capture_output": True, "timeout": 180}
    if case.get("stdin") is not None:
        kwargs["input"] = case["stdin"]
        kwargs["text"] = True
    else:
        kwargs["stdin"] = subprocess.DEVNULL

    try:
        r = subprocess.run(cmd, **kwargs)
    except subprocess.TimeoutExpired:
        return "fail", "超时（180s）", "", ""

    out = r.stdout or ""
    err = r.stderr or ""
    if isinstance(out, bytes):
        out = out.decode("utf-8", "replace")
    if isinstance(err, bytes):
        err = err.decode("utf-8", "replace")

    problems = []
    if "exit" in exp and r.returncode != exp["exit"]:
        problems.append("exit=%d 期望 %d" % (r.returncode, exp["exit"]))
    if "stdout" in exp:
        if out.rstrip("\n") != exp["stdout"].rstrip("\n"):
            problems.append("stdout 不符")
    if "stdout_contains" in exp:
        for s in exp["stdout_contains"]:
            if s not in out:
                problems.append("stdout 缺 %r" % s)
    # 顺序断言：这些子串必须按给定顺序出现。用于验证「排序类」修复
    # （比如 brute 的候选排名），单靠 contains 是抓不到回退的。
    if "stdout_contains_order" in exp:
        pos = -1
        for s in exp["stdout_contains_order"]:
            i = out.find(s, pos + 1)
            if i < 0:
                problems.append("stdout 顺序断言缺 %r" % s)
                break
            pos = i
        else:
            pass
    if "stderr_contains" in exp:
        for s in exp["stderr_contains"]:
            if s not in err:
                problems.append("stderr 缺 %r" % s)
    # 「不该出现」的断言：用于验证「正常路径不误报提示」。只有 contains 的话，
    # 一律多加一句诊断也能全绿——那正是最该防的退化。
    if "stderr_not_contains" in exp:
        for s in exp["stderr_not_contains"]:
            if s in err:
                problems.append("stderr 不该有 %r" % s)
    if not problems and "stdout" not in exp and "stdout_contains" not in exp:
        # 没给任何 stdout 断言时只校验 exit —— 提醒一下，不算失败
        pass

    if problems:
        return "fail", "; ".join(problems), out, err
    return "pass", "", out, err


def main(argv):
    ds_path = DEFAULT_DS
    only_tag = None
    only_id = None
    verbose = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-v", "--verbose"):
            verbose = True
        elif a == "--tag":
            i += 1
            only_tag = argv[i]
        elif a == "--id":
            i += 1
            only_id = argv[i]
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            ds_path = a
        i += 1

    data = load(ds_path)
    cases = data.get("cases") or []
    if only_tag:
        cases = [c for c in cases if only_tag in (c.get("tags") or [])]
    if only_id:
        cases = [c for c in cases if c.get("id") == only_id]

    tmp = tempfile.mkdtemp(prefix="ptest-")
    try:
        for f in data.get("fixtures") or []:
            path = os.path.join(tmp, f["name"])
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "wb") as fp:
                fp.write(base64.b64decode(f["content_b64"]))

        stat = {"pass": 0, "fail": 0, "skip": 0}
        failures = []
        for c in cases:
            st, note, out, err = check(c, tmp, verbose)
            stat[st] += 1
            if st == "fail":
                failures.append((c, note, out, err))
            if verbose:
                mark = {"pass": "✅", "fail": "❌", "skip": "⏭"}[st]
                print("%s %-24s %s" % (mark, c.get("id"), note))

        total = sum(stat.values())
        print("\n" + "=" * 70)
        print("总计 %d 条：通过 %d / 失败 %d / 跳过 %d"
              % (total, stat["pass"], stat["fail"], stat["skip"]))
        if failures:
            print("\n" + "=" * 70)
            print("失败详单（%d 条）" % len(failures))
            for c, note, out, err in failures:
                print("\n▸ %s  [%s]" % (c.get("id"), c.get("script")))
                print("  命令: %s %s" % (c.get("script"), " ".join(c.get("args") or [])))
                print("  问题: %s" % note)
                print("  期望: %s" % json.dumps(c.get("expect"), ensure_ascii=False))
                print("  实际 stdout: %r" % (out.rstrip("\n")[:200]))
                if err.strip():
                    print("  实际 stderr: %r" % (err.strip()[:200]))
                if c.get("note"):
                    print("  用例说明: %s" % c["note"])
        return 0 if stat["fail"] == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
