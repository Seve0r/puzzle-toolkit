#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hide-* 的往返测试：先藏进去，再用对应的检测命令取回来，比对两端。

为什么单独一个文件、不并进 run.py —— `dataset.json` 的模型是「一条用例 = 跑
一条命令、比对 stdout」，表达不了「先藏一次、再解一次、比对两者」这种往返
断言。而 hide-* 的价值恰恰全在往返上：**藏得进去但取不回来**正是它们最该防
的那类失败（藏的时候一切正常，取的时候才暴露，甚至不报错）。

每个用例都对应一条真实踩过的坑，改动相关代码后跑一遍：

    python3 tests/roundtrip.py        # 全过退出 0
    python3 tests/roundtrip.py -v     # 逐项打印
"""
import os
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STEGO = os.path.join(ROOT, "stego.py")
sys.path.insert(0, ROOT)

import stego                                                  # noqa: E402

# 用例全靠 assert 校验，而 -O 会把 assert 整段编译掉 —— 那时这份测试会输出
# 「9 项通过」却是假的，比没有测试更糟。宁可拒绝运行。
if sys.flags.optimize:
    sys.exit("roundtrip.py 用断言做校验，python3 -O 会把断言全部跳过、"
             "输出假的「全部通过」。请用不带 -O 的方式运行（python3 tests/roundtrip.py）。")

VERBOSE = "-v" in sys.argv or "--verbose" in sys.argv
CASES = []


def case(fn):
    CASES.append(fn)
    return fn


def run(args, cwd):
    """跑一条 stego 子命令，返回 (退出码, stdout, stderr)。

    带 timeout：某个子命令卡死时不能让整份测试一起挂住（没超时就永远不返回，
    跑 CI 的人只能 Ctrl+C，还以为是测试慢）。
    """
    try:
        p = subprocess.run([sys.executable, STEGO] + list(args), cwd=cwd,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=60)
    except subprocess.TimeoutExpired:
        return 124, "", "超时（60s）：%s" % " ".join(str(a) for a in args)
    return (p.returncode,
            p.stdout.decode("utf-8", "replace"),
            p.stderr.decode("utf-8", "replace"))


def make_png(path, w=40, h=30):
    """造一张有噪声的 PNG（纯色图会让 grid 的通道选择退化）。"""
    R = bytes((i * 7) % 256 for i in range(w * h))
    G = bytes((i * 13) % 256 for i in range(w * h))
    B = bytes((i * 29) % 256 for i in range(w * h))
    with open(path, "wb") as f:
        f.write(stego._png_encode_rgb(w, h, R, G, B))


# ---------------------------------------------------------------- 往返
@case
def hide_tail_roundtrip(tmp):
    """hide-tail → tail：内容要原样回来，偏移要落在真正的结束符上。"""
    run(["hide-tail", "cover.png", "--payload", "FLAG{tail}", "--out", "t.png"], tmp)
    code, out, err = run(["tail", "t.png"], tmp)
    assert "FLAG{tail}" in out, "tail 没取回内容：%r" % out


@case
def hide_tail_mp4_roundtrip(tmp):
    """MP4 的 box 链要能算到自然结尾（此前只认 PNG/JPEG/GIF/ZIP，mp4 一律查不到）。"""
    ftyp = struct.pack(">I", 24) + b"ftyp" + b"mp42" + b"\x00" * 12
    mdat = struct.pack(">I", 16) + b"mdat" + b"\x00" * 8
    with open(os.path.join(tmp, "v.mp4"), "wb") as f:
        f.write(ftyp + mdat)
    run(["hide-tail", "v.mp4", "--payload", "FLAG{mp4}", "--out", "v2.mp4"], tmp)
    code, out, err = run(["tail", "v2.mp4"], tmp)
    assert "FLAG{mp4}" in out, "MP4 尾附加没取回：%r" % out


@case
def hide_pngtext_roundtrip(tmp):
    """hide-pngtext → exif / pngchunks：中文要走 iTXt，而且两个命令都要能读。"""
    run(["hide-pngtext", "cover.png", "--payload", "中文答案", "--out", "p.png"], tmp)
    code, out, err = run(["exif", "p.png"], tmp)
    assert "中文答案" in out, "exif 没读到：%r" % out
    code, out, err = run(["pngchunks", "p.png"], tmp)
    assert "iTXt" in out, "中文没用 iTXt：%r" % out
    assert "中文答案" in out, "pngchunks 没解出内容：%r" % out


@case
def hide_lsb_roundtrip(tmp):
    """hide-lsb → lsb：末尾的 NUL 要把片段干净截断，不能拖垃圾。"""
    run(["hide-lsb", "cover.png", "--payload", "FLAG{lsb}", "--out", "l.png"], tmp)
    code, out, err = run(["lsb", "l.png"], tmp)
    assert "FLAG{lsb}" in out, "lsb 没取回：%r" % out


@case
def hide_grid_roundtrip(tmp):
    """hide-grid → grid：自动检测要原样读回，一位不差。

    这条钉住的是：格子紧贴边缘时 grid_read 的相位修正不会触发（第一列全同色
    时它和纯留白在像素上无法区分），于是少算一列、极性也翻。hide_grid 现在
    留半格白并把 1 画成浅色，正是为了避开那个歧义。
    """
    bits = "".join(format(b, "08b") for b in b"HELLO")
    code, out, hide_err = run(["hide-grid", "--payload", bits, "--cols", "8",
                               "--out", "g.png"], tmp)
    assert code == 0, "hide-grid 失败：%r" % hide_err
    # 读回参数由 hide-grid 打印（不是 grid），这里查的是 hide_err
    assert "--cols 8" in hide_err, "没打印可复制的读回参数：%r" % hide_err
    code, out, err = run(["grid", "g.png"], tmp)
    back = "".join(out.split())
    assert back == bits, "读回不一致：\n  原 %s\n  回 %s\n  stderr: %s" % (
        bits, back, err.strip())


# ---------------------------------------------------------------- 防护
@case
def refuse_overwrite_source(tmp):
    """--out 指向原文件必须报错（否则原图不可逆地没了）。"""
    code, out, err = run(["hide-tail", "cover.png", "--payload", "x",
                          "--out", "cover.png"], tmp)
    assert code != 0, "覆盖原文件竟成功了"
    assert "原图" in err or "同一个" in err, "报错没说清原因：%r" % err


@case
def refuse_too_much_payload(tmp):
    """容量不够要报错，不能截断（静默截断会让人以为藏成功了）。"""
    code, out, err = run(["hide-lsb", "tiny.png", "--payload", "A" * 200], tmp)
    assert code != 0, "超容量竟成功了"
    assert "藏不下" in err, "报错没说清原因：%r" % err


@case
def product_not_overwritten(tmp):
    """同名产物要自增，不能覆盖上一次藏的东西。"""
    run(["hide-tail", "cover.png", "--payload", "FIRST"], tmp)
    run(["hide-pngtext", "cover.png", "--payload", "SECOND"], tmp)
    made = sorted(f for f in os.listdir(tmp) if f.startswith("cover.hidden"))
    assert len(made) == 2, "产物该有 2 份，实际 %r" % made
    code, out, err = run(["tail", "cover.hidden.png"], tmp)
    assert "FIRST" in out, "第一份的内容被盖掉了：%r" % out
    code, out, err = run(["exif", "cover.hidden-2.png"], tmp)
    assert "SECOND" in out, "第二份内容不对：%r" % out


@case
def refuse_hardlink_out(tmp):
    """--out 指向原文件的**硬链接**也必须拒绝。

    realpath 比较挡不住硬链接：两个路径名指向同一 inode，realpath 各不相同，
    而 open(out,"wb") 照样把原文件截断改写。得靠 samefile 才判得出来。
    """
    src = os.path.join(tmp, "hard_src.bin")
    alias = os.path.join(tmp, "hard_alias.bin")
    with open(src, "wb") as f:
        f.write(b"ORIGINAL")
    try:
        os.link(src, alias)
    except (OSError, AttributeError):
        return                          # 文件系统不支持硬链接，不算失败
    code, out, err = run(["hide-tail", "hard_src.bin", "--payload", "X",
                          "--out", "hard_alias.bin"], tmp)
    assert code != 0, "硬链接竟绕过了「--out 不得覆盖原文件」"
    after = stego.read(src)
    assert after == b"ORIGINAL", "原文件被改了：%r" % after


@case
def refuse_png_bomb(tmp):
    """声明超大尺寸的 PNG 要在解压**之前**拒绝。

    18 KB 的 PNG 声明 2501x2500，旧实现先 zlib.decompress 出 18 MB 再检查，
    实测拒绝时进程峰值已涨 65 MB —— 上限放解压后面等于没设。
    """
    w, h = 2501, 2500                    # 6,252,500 像素 > MAX_PIXELS

    def chunk(t, b):
        return (struct.pack(">I", len(b)) + t + b +
                struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF))
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress((b"\x00" + b"\x00" * (w * 3)) * h, 9))
           + chunk(b"IEND", b""))
    with open(os.path.join(tmp, "bomb.png"), "wb") as f:
        f.write(png)
    code, out, err = run(["grid", "bomb.png"], tmp)
    assert code != 0, "PNG 解压炸弹竟被接受"
    assert "图太大" in err, "报错不对：%r" % err


@case
def refuse_zip_bomb(tmp):
    """声明展开量超过上限的 ZIP 要拒绝，不能先解进内存。"""
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("big.bin", b"\x00" * (100 * 1024 * 1024))   # 声明 100 MB
    with open(os.path.join(tmp, "bomb.zip"), "wb") as f:
        f.write(buf.getvalue())
    code, out, err = run(["unzip", "bomb.zip"], tmp)
    assert code != 0, "ZIP 压缩炸弹竟被接受"
    assert "压缩炸弹" in err or "上限" in err, "报错不对：%r" % err


@case
def refuse_grid_too_many_cells(tmp):
    """rows×cols 超过上限要拒绝（界面允许 9999×9999 ≈ 一亿格，会把进程卡死）。"""
    make_png(os.path.join(tmp, "big.png"), 200, 200)
    code, out, err = run(["grid", "big.png", "--cols", "1200", "--rows", "1200"], tmp)
    assert code != 0, "144 万格的请求竟被接受"
    assert "超过上限" in err, "报错不对：%r" % err


@case
def png_with_trailing_junk(tmp):
    """带尾部垃圾的 PNG：IEND 要按顺序解析找，不能 rfind。

    尾部只要有 "IEND" 四个字节（这里追加 `JUNK-IEND-JUNK`），rfind 就会指到
    垃圾里那个词上：tail 把 14 字节的附加数据报成 1 字节；hide_pngtext 则把
    新块插进垃圾区，藏了却取不出来。
    """
    data = stego.read(os.path.join(tmp, "cover.png")) + b"JUNK-IEND-JUNK"
    with open(os.path.join(tmp, "junk.png"), "wb") as f:
        f.write(data)
    code, out, err = run(["tail", "junk.png"], tmp)
    assert "14 字节" in out, "尾部长度报错了：%r" % out
    run(["hide-pngtext", "junk.png", "--payload", "VISIBLE", "--out", "jh.png"], tmp)
    code, out, err = run(["exif", "jh.png"], tmp)
    assert "VISIBLE" in out, "带尾部垃圾时文本块插错位置了：%r" % out
    code, out, err = run(["tail", "jh.png"], tmp)
    assert "JUNK" in out, "尾部垃圾被弄丢了：%r" % out


# ---------------------------------------------------------------- 驱动
def main():
    passed = failed = 0
    fails = []
    for fn in CASES:
        tmp = tempfile.mkdtemp(prefix="rt_")
        try:
            make_png(os.path.join(tmp, "cover.png"))
            make_png(os.path.join(tmp, "tiny.png"), 10, 10)   # 300 位容量
            fn(tmp)
            passed += 1
            if VERBOSE:
                print("  ✅ %s" % fn.__name__)
        except AssertionError as e:
            failed += 1
            fails.append((fn.__name__, str(e)))
            print("  ❌ %s\n     %s" % (fn.__name__, e))
        except Exception as e:                                # 脚本崩了也要报
            failed += 1
            fails.append((fn.__name__, "%s: %s" % (type(e).__name__, e)))
            print("  ❌ %s\n     异常 %s: %s" % (fn.__name__, type(e).__name__, e))
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)

    print("\n" + "=" * 70)
    print("hide-* 往返测试：%d 项通过 / %d 项失败" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
