#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
文件隐写取证。

子命令：
  binwalk <file>              扫描内嵌文件特征（zip/png/jpg/gzip/pdf/rar/7z/sqlite/ELF）
  tail <file>                 检测文件尾附加数据（PNG IEND / JPEG EOI / GIF 结束符 /
                              ZIP EOCD / MP4 box 链之后的字节）
  strings <file> [-n 6]       可打印字符串，并标出可疑项（flag/URL/base64/长 hex）
  lsb <image>                 逐通道 LSB 提取，输出所有候选（含正序/倒序、RGB/RGBA）
  lsbscan <image>             同上但更彻底：1~3 位、6 种通道组合
  exif <image>                读元数据（EXIF / PNG 文本块 / 注释）
  pngchunks <png>             列出 PNG 每个块，标出可疑块
  zipinfo <zip>               不依赖 unzip：列条目、注释、伪加密标记
  unzip <zip> [--out DIR]     解压到目录（store/deflate，加密条目跳过，带路径越界防护）
  hexdump <file> [-l N]       十六进制查看
  qr <image>                  用 zbarimg 识别二维码/条形码（--all 放大 2x/4x 重试；
                              扫不出时会说清是分辨率不足、还是那张图压根不是真码）
                              扫不出会自动反色再试（白码黑底）；--no-invert 关掉，
                              --invert 直接按反色扫。PNG 走内置解码器，其它格式需 Pillow
  spec <audio> [--out a.png]  ffmpeg 生成频谱图（看隐藏的摩斯/文字）
  grid <image>                点阵图切成格子，输出 0/1 点阵（网格参数等分析走 stderr）
                              解码交给 codec：stego.py grid x.png | codec.py dec bin
                              （自动测格宽/相位/阈值；--cell/--off/--cols/--rows 可覆盖）
  meta <file>                 文件类型 + 尺寸 + 熵

写入方向（反着来：把数据藏进文件。默认输出「原名.hidden.扩展名」，绝不覆盖原文件）：
  hide-tail <file>            往文件尾追加数据（结束符之后，文件照样能正常打开）
  hide-pngtext <png>          插一个 PNG 文本块（Latin-1 用 tEXt，含中文自动转 iTXt）
  hide-lsb <image>            写进每个像素 RGB 的最低位（输出固定为 PNG）
  hide-grid                   把 0/1 位流画成点阵图（唯一不需要输入文件的）
  这四个通用的：--payload 「内容」 / --payload-file 文件 / --out 输出路径
  hide-pngtext 另有 --key（关键词，默认 Comment）；
  hide-grid 另有 --cols/--rows（网格尺寸）、--cell（每格像素，默认 10）
  藏完用上面 tail / exif / lsb / grid 就能原样读回来。

通用：
  -q, --quiet                 只输出结果

例：
  stego.py binwalk mystery.png
  stego.py tail photo.jpg
  stego.py lsbscan cover.png
  stego.py hide-tail cover.png --payload "答案在这里"
  stego.py hide-lsb cover.png --payload "答案在这里" --out out.png
  stego.py hide-grid --payload 0101100 --cols 5 --out grid.png
"""
import sys
import os
import re
import zlib
import struct
import subprocess
import math
import shutil
from collections import Counter
import tempfile

try:
    from PIL import Image
    HAVE_PIL = True
except Exception:
    HAVE_PIL = False

# ---------------------------------------------------------------- 魔数

MAGIC = [
    (b"PK\x03\x04", "zip/压缩包", 0),
    (b"PK\x05\x06", "zip 空档案", 0),
    (b"\x89PNG\r\n\x1a\n", "PNG", 0),
    (b"\xff\xd8\xff", "JPEG", 0),
    (b"GIF87a", "GIF", 0),
    (b"GIF89a", "GIF", 0),
    (b"BM", "BMP", 0),
    (b"RIFF", "RIFF (WAV/AVI/WebP)", 0),
    (b"OggS", "OGG", 0),
    (b"ID3", "MP3(ID3)", 0),
    (b"\xff\xfb", "MP3", 0),
    (b"fLaC", "FLAC", 0),
    (b"%PDF", "PDF", 0),
    (b"\x1f\x8b\x08", "gzip", 0),
    (b"BZh", "bzip2", 0),
    (b"\xfd7zXZ\x00", "xz", 0),
    (b"7z\xbc\xaf\x27\x1c", "7z", 0),
    (b"Rar!\x1a\x07", "RAR", 0),
    (b"SQLite format 3", "SQLite", 0),
    (b"\x7fELF", "ELF 可执行", 0),
    (b"\xd0\xcf\x11\xe0", "MS Office 旧格式", 0),
    (b"MZ", "PE/EXE", 0),
    (b"-----BEGIN", "PEM 密钥/证书", 0),
]


def read(path):
    with open(path, "rb") as f:
        return f.read()


def _magic_plausible(data, i, name):
    """2 字节魔数在任意二进制里平均每 64KB 就撞一次，光看魔数必然刷出一堆假阳性。

    BMP 的 "BM" 后面 4 字节是文件大小；PE 的 MZ 头 0x3C 处是 e_lfanew，
    应当指向 "PE\\0\\0"。用这两条把误报压下去。
    """
    if name == "BMP":
        if i + 6 > len(data):
            return False
        size = struct.unpack("<I", data[i + 2:i + 6])[0]
        return 14 <= size <= len(data) + 4096
    if name == "PE/EXE":
        if i + 0x40 > len(data):
            return False
        lfanew = struct.unpack("<I", data[i + 0x3C:i + 0x40])[0]
        if not (0 < lfanew < 4096):
            return False
        j = i + lfanew
        return j + 4 <= len(data) and data[j:j + 4] == b"PE\x00\x00"
    return True


def binwalk(data):
    hits = []
    for magic, name, _off in MAGIC:
        start = 0
        while True:
            i = data.find(magic, start)
            if i < 0:
                break
            if _magic_plausible(data, i, name):
                hits.append((i, name))
            start = i + 1
            if start > len(data):
                break
    hits.sort()
    # 同位置只留一个
    out, seen = [], set()
    for off, name in hits:
        if off in seen:
            continue
        seen.add(off)
        out.append((off, name))
    return out


def _gif_end(data):
    """解析 GIF 块结构，返回 trailer(0x3B) 之后的位置；解析失败返回 None。

    不能用 data.rfind(b"\\x3b")：0x3B 就是 ASCII 的 ';'，LZW 压缩数据里
    出现它的概率不低，rfind 很可能把某个 ';' 当成"文件末尾"，于是偏移全错。
    """
    if len(data) < 13 or data[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    flags = data[10]
    pos = 13
    if flags & 0x80:                      # 全局色表
        pos += 3 * (2 ** ((flags & 0x07) + 1))
    while pos < len(data):
        b = data[pos]
        if b == 0x3B:                     # 真正的 trailer
            return pos + 1
        if b == 0x21:                     # 扩展块：0x21 + label
            pos += 2
        elif b == 0x2C:                   # 图像描述符
            if pos + 10 > len(data):
                return None
            lflags = data[pos + 9]
            pos += 10
            if lflags & 0x80:             # 局部色表
                pos += 3 * (2 ** ((lflags & 0x07) + 1))
            pos += 1                      # LZW 最小码长
        else:
            return None
        while pos < len(data):            # 跳过子块串（长度 0 结束）
            n = data[pos]
            pos += 1 + n
            if n == 0:
                break
        else:
            return None
    return None


# ISO BMFF（MP4 / MOV / M4A）的常见首 box。拿它当门禁，而不是一律去解析
# box 链 —— 否则任何二进制都会被当成 MP4 硬解一遍，报一堆假偏移。
_ISO_LEAD = (b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"styp")


def _iso_end(data):
    """MP4/MOV 的结束位置：顺着 box 链一直走到头。

    结构：每个 box = 4 字节大端长度 + 4 字节类型 + (size-8) 字节数据。
      · size == 0  表示「一直到文件结尾」，那就不存在「之后还有东西」
      · size == 1  表示真长度在后面 8 字节（64 位），用于超过 4GB 的 mdat

    走到某个位置不再是合法 box（类型不是 4 个可打印字符 / 长度越界）就停，
    那个位置就是文件的自然结尾 —— 之后的全是附加数据。
    """
    n = len(data)
    pos = 0
    while pos + 8 <= n:
        size = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        if not all(32 <= c < 127 for c in typ):
            break                       # 类型字段不是 ASCII，说明已经不是 box
        if size == 0:
            return n
        if size == 1:
            if pos + 16 > n:
                break
            size = struct.unpack(">Q", data[pos + 8:pos + 16])[0]
            if size < 16:
                break
        elif size < 8:
            break
        if pos + size > n:
            break                       # 声明的长度超出文件，说明到这儿断了
        pos += size
    return pos


def _png_end(data):
    """PNG 真正的结束位置：顺序走块，遇到第一个 IEND 就停。返回结束偏移或 None。

    ★ 不能用 `rfind(b"IEND")`：尾部附加数据里只要碰巧出现 "IEND" 这四个字节
      （追加的文本 `JUNK-IEND-JUNK` 就够），rfind 会指到垃圾里那个词上，
      报出的「文件尾」落在垃圾中间，于是 15 字节的附加数据只报出 1 字节。
      同一处误用还会让 hide_pngtext 把新块插进垃圾区，藏了却取不出来。
      png_chunks() 用的就是这个顺序解析，这里只是把偏移也算出来。
    """
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos, n = 8, len(data)
    while pos + 8 <= n:
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        end = pos + 12 + length
        if ctype == b"IEND":
            return end if end <= n else None
        if end > n:
            return None                 # 长度越界，结构已经坏了
        pos = end
    return None


def tail_data(data):
    """找"文件正式结束符之后还有东西"的情况"""
    res = []
    # PNG
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        end = _png_end(data)            # 顺序解析，不能 rfind（见 _png_end 注释）
        if end is not None and end < len(data):
            res.append(("PNG IEND", end, data[end:]))
    # JPEG
    if data[:3] == b"\xff\xd8\xff":
        i = data.rfind(b"\xff\xd9")
        if i >= 0 and i + 2 < len(data):
            res.append(("JPEG EOI", i + 2, data[i + 2:]))
    # GIF
    end = _gif_end(data)
    if end is not None and end < len(data):
        res.append(("GIF trailer", end, data[end:]))
    # MP4 / MOV / M4A（ISO BMFF）：box 链走到头，剩下的就是附加数据。
    # 以前这里没有，于是「藏进 mp4 的文件尾内容」用 tail 一律查不到 ——
    # 藏进去了、检测说没有，看着像功能坏了。
    if len(data) >= 8 and data[4:8] in _ISO_LEAD:
        end = _iso_end(data)
        if 0 < end < len(data):
            res.append(("MP4 box 链", end, data[end:]))
    # ZIP（找最后一个 EOCD 之后）
    i = data.rfind(b"PK\x05\x06")
    if i >= 0 and i + 22 <= len(data):
        comment_len = struct.unpack("<H", data[i + 20:i + 22])[0]
        end = i + 22 + comment_len
        if end < len(data):
            res.append(("ZIP EOCD", end, data[end:]))
    return res


def tail_kind(data):
    """能算出「文件自然结尾」的格式名；算不出来返回 None。

    给 `hide-tail` 用：**藏得进去不代表取得回来**。`tail` 只认这几种格式的
    结束标记，其他格式（mkv / avi / wav / 纯文本）追加了也查不出来 —— 那时候
    必须藏之前就说一句，否则用户看到「藏成功了、检测说没有」，会以为功能坏了。
    """
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG"
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if _gif_end(data) is not None:
        return "GIF"
    if data.rfind(b"PK\x05\x06") >= 0:
        return "ZIP"
    if len(data) >= 8 and data[4:8] in _ISO_LEAD:
        return "MP4/MOV"
    return None


def strings(data, minlen=6):
    # 正则下界必须跟着 minlen 走：原来写死 {4,}，于是 -n 2 时 2~3 字符的串
    # 在正则阶段就被切掉了，参数看起来生效其实完全没用。
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % max(1, int(minlen)))
    return [(m.start(), m.group().decode("latin-1")) for m in pat.finditer(data)]


SUSPECT = [
    ("flag", re.compile(r"flag\{|ctf\{|key\{|FLAG")),
    ("URL", re.compile(r"https?://")),
    ("base64长串", re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")),
    ("长hex", re.compile(r"\b[0-9a-fA-F]{24,}\b")),
    ("路径", re.compile(r"[A-Za-z]:\\|/home/|/tmp/|\.\./")),
    ("密码字样", re.compile(r"(?i)pass(word|wd)?|secret|token|key\s*=")),
]


def mark_suspect(s):
    tags = []
    for name, pat in SUSPECT:
        if pat.search(s):
            tags.append(name)
    return tags


# ---------------------------------------------------------------- 图片

def open_img(path):
    if not HAVE_PIL:
        raise RuntimeError("需要 Pillow")
    im = Image.open(path)
    im.load()
    return im


CHANNELS = {
    "r": 0, "g": 1, "b": 2, "a": 3,
}


def bytes_to_bits(b, msb=True):
    bits = []
    for byte in b:
        rng = range(7, -1, -1) if msb else range(8)
        for i in rng:
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i + j]
        out.append(v)
    return bytes(out)


def lsb_extract(im, channels="rgb", bit=0, msb=True, limit=200000):
    """按像素顺序取指定通道的第 bit 位（bit=0 是最低位）"""
    if im.mode not in ("RGB", "RGBA"):
        im = im.convert("RGBA")
    raw = im.tobytes()
    nch = len(im.getbands())
    idxs = [CHANNELS[c] for c in channels if c in CHANNELS and CHANNELS[c] < nch]
    if not idxs:
        idxs = [0, 1, 2]
    bits = []
    for p in range(0, len(raw), nch):
        for ci in idxs:
            v = raw[p + ci]
            bits.append((v >> bit) & 1)
            if len(bits) >= limit:
                break
        if len(bits) >= limit:
            break
    return bits_to_bytes(bits)


def printable_ratio(b):
    if not b:
        return 0.0
    return sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13)) / len(b)


def longest_printable(b, minlen=8):
    """找出最长的一段连续可打印字节。

    不能用"整体可打印率"筛选：图像里藏 20 字节的 flag 时，
    后面几万个字节全是噪声，整体可打印率算出来不到 10%，真答案会被直接过滤掉。
    """
    best = b""
    cur = bytearray()
    for c in b:
        if 32 <= c < 127 or c in (9, 10, 13):
            cur.append(c)
        else:
            if len(cur) > len(best):
                best = bytes(cur)
            cur = bytearray()
    if len(cur) > len(best):
        best = bytes(cur)
    return best if len(best) >= minlen else b""


def utf8_head(b, minlen=4, limit=400):
    """取开头能按 UTF-8 完整解出来的那段（中文 payload 靠它显示）。

    `longest_printable` 只认 ASCII 32~126，而 UTF-8 的中文一个字节都不在里面，
    所以藏了「中文」两个字，那边只会报出中文前面那截 ASCII —— 看着像只藏了
    一半，其实数据是全的。这里单独按 UTF-8 再试一次。

    判据要求可打印占比 ≥ 0.9：随机像素位流里碰巧解出几个合法 UTF-8 多字节
    序列是常事，不卡占比的话每个候选都会多出一行乱码。
    """
    b = b.split(b"\x00", 1)[0][:limit]      # \x00 是 hide-lsb 补的结束符
    if not b:
        return ""
    for cut in range(len(b), 0, -1):
        try:
            t = b[:cut].decode("utf-8")
        except UnicodeDecodeError:
            continue
        good = sum(1 for c in t if c.isprintable())
        if good >= minlen and good / max(1, len(t)) >= 0.9:
            return t
    return ""


def lsb_scan(path, max_bit=3):
    im = open_img(path)
    results = []
    for channels in ("rgb", "rgba", "r", "g", "b"):
        for bit in range(max_bit):
            try:
                out = lsb_extract(im, channels, bit)
            except Exception:
                continue
            frag = longest_printable(out)
            if frag:
                results.append((len(frag), channels, bit, out, frag))
    results.sort(key=lambda x: -x[0])
    return results


def png_chunks(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("不是 PNG")
    pos = 8
    out = []
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8].decode("latin-1")
        body = data[pos + 8:pos + 8 + length]
        out.append((ctype, length, body))
        pos += 12 + length
        if ctype == "IEND":
            break
    return out


def png_text(chunks):
    texts = []
    for ctype, length, body in chunks:
        try:
            if ctype == "tEXt":
                k, _, v = body.partition(b"\x00")
                texts.append((k.decode("latin-1"), v.decode("latin-1", "replace")))
            elif ctype == "iTXt":
                parts = body.split(b"\x00", 5)
                if len(parts) >= 6:
                    texts.append((parts[0].decode("latin-1"), parts[-1].decode("utf-8", "replace")))
            elif ctype == "zTXt":
                k, _, rest = body.partition(b"\x00")
                try:
                    texts.append((k.decode("latin-1"), zlib.decompress(rest[1:]).decode("utf-8", "replace")))
                except Exception:
                    pass
        except Exception:
            continue
    return texts


def exif_info(path):
    info = {}
    im = open_img(path)
    info["format"] = im.format
    info["mode"] = im.mode
    info["size"] = im.size
    if im.info:
        for k, v in im.info.items():
            if isinstance(v, bytes):
                try:
                    v = v.decode("utf-8", "replace")
                except Exception:
                    v = repr(v[:80])
            s = str(v)
            info[k] = s[:500]
    try:
        ex = im.getexif()
        for tag, val in ex.items():
            info["exif:%s" % tag] = str(val)[:500]
    except Exception:
        pass
    if im.format == "PNG":
        try:
            ch = png_chunks(read(path))
            for k, v in png_text(ch):
                info["png:%s" % k] = v[:500]
        except Exception:
            pass
    return info


def qr_scan(path, allres=False, invert=None):
    """返回 (结果列表, 是否用了反色, 反色做不到的原因)。

    invert 三态：
      None  先扫原图，扫不到再自动反色试一次（默认）
      True  直接反色扫（使用者已确定是反色图，省一轮）
      False 不反色，只扫原图

    为什么要自动：反色二维码和「图太小」的现象完全一样——都是「没识别到」，
    但用户根本看不出图是反色的。指望他记得加参数不现实。
    反转是纯增量尝试：原图能识别时走不到这一步，不存在误判。
    """
    # 不能写死 /usr/bin/zbarimg：macOS 的 Homebrew 装在 /opt/homebrew/bin，
    # Windows 上是 zbarimg.exe，写死路径会误判成"没装"。
    zbar = shutil.which("zbarimg")
    if not zbar:
        raise RuntimeError("需要 zbarimg（apt install zbar-tools / brew install zbar）")

    def _try(p):
        got = []
        r = subprocess.run([zbar, "--raw", "-q", p], capture_output=True)
        if r.stdout.strip():
            got.extend(r.stdout.decode("utf-8", "replace").splitlines())
        if allres and HAVE_PIL:
            # 放大后再试一次，小二维码原图识别不出
            im = open_img(p).convert("L")
            w, h = im.size
            for scale in (2, 4):
                fd, tmp = tempfile.mkstemp(suffix=".png", prefix="_qr_%dx_" % scale)
                os.close(fd)
                try:
                    im.resize((w * scale, h * scale), Image.LANCZOS).save(tmp)
                    r = subprocess.run([zbar, "--raw", "-q", tmp], capture_output=True)
                    if r.stdout.strip():
                        got.extend(r.stdout.decode("utf-8", "replace").splitlines())
                finally:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
        return got

    def _try_inverted():
        tmp, why = inverted_copy(path)
        if not tmp:
            return [], why
        try:
            return _try(tmp), ""
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _uniq(seq):
        seen, out = set(), []
        for o in seq:
            if o not in seen:
                seen.add(o)
                out.append(o)
        return out

    if invert is True:
        got, why = _try_inverted()
        if got:
            return _uniq(got), True, why
        # 强制反转却没结果：退回原图再试，别让 --invert 反而漏掉正色图
        return _uniq(_try(path)), False, why

    got = _try(path)
    if got or invert is False:
        return _uniq(got), False, ""
    got, why = _try_inverted()
    return _uniq(got), bool(got), why


def qr_module_size(path):
    """估算二维码「每模块几像素」，用定位图案反推。返回 (k, 说明)，k=None 表示测不出。

    为什么需要：zbar 扫不出时，「图太小」和「图里压根不是二维码」在命令行里
    长得一模一样 —— 都是一句「没识别到」。使用者只能去试放大、二值化、锐化，
    白耗一轮。给个每模块像素数就能直接分流：≥2 说明分辨率不是瓶颈，别再折腾
    放大；<2 才值得回去换更清晰的源。

    判据：三个角上的定位图案是 7×7 模块，沿一条穿过它中心的横线，黑白游程
    严格是 1:1:3:1:1。取中间那段（3 模块）除以 3 即每模块像素数。

    ★ **一致性只能用来「信不信这个数」，不能用来判断真假**。真实二维码上三个
      定位图案宽度相同，正立时同一个值能占六成以上；但**歪着的真码同样会散**——
      水平扫描穿过被透视压缩的定位图案，逐行量出的宽度本来就不一样。实测一张
      倾斜的真码（教室场景手机侧拍，内容 http://www.evvh-yyq-m.top/）众数只有
      34%，和「画的示意码」特征完全重合。所以不一致时只报「量不出来」。
    """
    if not HAVE_PIL:
        return None, "需要 Pillow 才能量分辨率"
    try:
        im = open_img(path).convert("L")
    except Exception as e:
        return None, "读图失败：%s" % e
    w, h = im.size
    if w < 16 or h < 16:
        return None, "图只有 %dx%d，太小" % (w, h)

    # Otsu：图里只有码和底两种色调时最稳，不用"猜"一个固定阈值。
    data = list(im.getdata())
    hist = [0] * 256
    for v in data:
        hist[v] += 1
    total = len(data)
    sum_all = sum(i * hist[i] for i in range(256))
    sum_b = 0.0
    w_b = 0
    best = -1.0
    thr = 128
    for t in range(256):
        w_b += hist[t]
        if w_b == 0:
            continue
        w_f = total - w_b
        if w_f == 0:
            break
        sum_b += t * hist[t]
        m_b = sum_b / w_b
        m_f = (sum_all - sum_b) / w_f
        var = w_b * w_f * (m_b - m_f) ** 2
        if var > best:
            best = var
            thr = t

    px = im.load()
    ks = []
    for y in range(h):
        # 每行转成 0/1 游程。深色记 1 —— 定位图案是「黑 白 黑 白 黑」。
        # ★ 必须用 `<=` 而不是 `<`：纯黑白图（历史素材常见）上 Otsu 的最大
        #   方差在 t=0 就出现，之后所有 t 方差相同、`>` 不再更新，阈值停在 0。
        #   这时 `< 0` 恒假，整张图被当成全白，一个游程都找不出来 —— 实测表现
        #   是「真二维码也报没找到定位图案」。
        runs = []
        cur = 1 if px[0, y] <= thr else 0
        n = 1
        for x in range(1, w):
            v = 1 if px[x, y] <= thr else 0
            if v == cur:
                n += 1
            else:
                runs.append((cur, n))
                cur = v
                n = 1
        runs.append((cur, n))
        for i in range(len(runs) - 4):
            seg = runs[i:i + 5]
            if [s[0] for s in seg] != [1, 0, 1, 0, 1]:
                continue
            L = [s[1] for s in seg]
            unit = (L[0] + L[1] + L[4]) / 3.0      # 三个单模块段的均值
            if unit < 1.0:
                continue
            # 容差放宽到 50%/33%：斜着的码在屏幕上会有透视，比例本来就会偏。
            if (abs(L[0] / unit - 1) > 0.5 or abs(L[1] / unit - 1) > 0.5
                    or abs(L[2] / unit - 3) > 1.0
                    or abs(L[3] / unit - 1) > 0.5 or abs(L[4] / unit - 1) > 0.5):
                continue
            # 取两位小数当 key：游程是整数像素，真值只会落在少数几个点上，
            # 四舍五入后正好能用来数众数。
            ks.append(round(L[2] / 3.0, 2))

    if not ks:
        return None, "没找到定位图案（不是二维码，或歪得太厉害）"
    # 用**众数占比**决定这个 k 值可不可信：正立的真码同一宽度占六成以上
    # （实测 62~64%），量散了就说明形态不规整，不给结论。
    # 比极值分位稳 —— 后者会被像素量化的 ±1 波动误伤（真码 k=6 实测值
    # 4/6/8，极值法相对离散度 67%，把真码也拒了）。
    top, hits = Counter(ks).most_common(1)[0]
    if hits < len(ks) * 0.5:
        # 量出来的宽度不集中 → 拿不到可信的 k，就此打住。
        # ★ **绝不能**据此断言「这不是真二维码」：实测一张倾斜的**真**码
        #   （手机侧拍的教室场景，扫出来是 http://www.evvh-yyq-m.top/），
        #   水平扫描穿过被透视压缩的定位图案，逐行量出的宽度自然不同，
        #   众数只占 34% —— 和「画的假码」的特征完全重合。
        #   把真码判成假码会让人直接放弃一条真线索，比不给提示有害得多。
        return None, ("定位图案量出来不一致（%d 次测量里最常见 %.2f 像素只占 "
                      "%.0f%%），多半是拍歪了或有透视，判断不了分辨率"
                      % (len(ks), top, 100.0 * hits / len(ks)))
    return top, ""


# ---------------------------------------------------------------- ZIP

# 展开上限：单个条目 / 全部条目之和。16 KB 的压缩包能声明 16 MiB 全零，
# 不设限就等于把内存交给文件作者。
MAX_ZIP_ONE = 64 << 20
MAX_ZIP_TOTAL = 256 << 20


def zip_entries(data):
    """不依赖 unzip，自己解析中央目录"""
    entries = []
    i = 0
    while True:
        i = data.find(b"PK\x01\x02", i)
        if i < 0:
            break
        if i + 46 > len(data):
            break
        try:
            (ver, ver_needed, flags, method, mtime, mdate, crc, csize, usize,
             fnlen, extralen, commentlen, disk, iattr, eattr, offset) = struct.unpack(
                "<HHHHHHIIIHHHHHII", data[i + 4:i + 46])
        except Exception:
            break
        name = data[i + 46:i + 46 + fnlen].decode("utf-8", "replace")
        entries.append({
            "name": name,
            "flags": flags,
            "encrypted": bool(flags & 0x1),
            "strong_enc": bool(flags & 0x40),
            "method": method,
            "csize": csize,
            "usize": usize,
            "offset": offset,
        })
        i += 4
    return entries


def zip_comment(data):
    i = data.rfind(b"PK\x05\x06")
    if i < 0 or i + 22 > len(data):
        return None
    clen = struct.unpack("<H", data[i + 20:i + 22])[0]
    if clen == 0:
        return None
    return data[i + 22:i + 22 + clen]


def zip_fake_encrypt(entries, data):
    """伪加密：flag 说加密了，但实际数据没加密（可以用 0 长度 CRC 判断）"""
    out = []
    for e in entries:
        if not e["encrypted"]:
            continue
        off = e["offset"]
        if off + 30 > len(data) or data[off:off + 4] != b"PK\x03\x04":
            continue
        flags = struct.unpack("<H", data[off + 6:off + 8])[0]
        name_len = struct.unpack("<H", data[off + 26:off + 28])[0]
        extra_len = struct.unpack("<H", data[off + 28:off + 30])[0]
        payload = data[off + 30 + name_len + extra_len: off + 30 + name_len + extra_len + min(e["csize"], 32)]
        # 伪加密的典型特征：局部头的 flag 与中央目录不一致，或数据能直接看出明文
        out.append({"name": e["name"], "local_flags": flags,
                    "central_flags": e["flags"],
                    "inconsistent": flags != e["flags"]})
    return out


def zip_extract(data, entries):
    """用标准库解压。只支持 store/deflate；加密条目返回 None。

    原来有个 password 参数但完全没用到——标准库 zipfile 不支持解密，
    留着只会让人以为能解密码。

    ★ 两条上限：单个条目 64 MB、全部合计 256 MB。压缩炸弹可以做到 16 KB 的
      输入声明 16 MiB 全零（实测进程峰值 +32 MB），不设限就等于把内存交给
      文件作者。声明的 usize 先看一遍，实际读的时候再按分块累计 —— 声明可以
      撒谎，实际吐出多少才作数。
    """
    import io
    import zipfile

    declared = sum((e.get("usize") or 0) for e in entries)
    if declared > MAX_ZIP_TOTAL:
        raise ValueError(
            "ZIP 声明展开后共 %d 字节，超过上限 %d —— 疑似压缩炸弹"
            % (declared, MAX_ZIP_TOTAL))
    for e in entries:
        if (e.get("usize") or 0) > MAX_ZIP_ONE:
            raise ValueError(
                "条目 %s 声明 %d 字节，超过单文件上限 %d —— 疑似压缩炸弹"
                % (e["name"][:60], e["usize"], MAX_ZIP_ONE))

    buf = io.BytesIO(data)
    zf = zipfile.ZipFile(buf)
    res = {}
    total = 0
    chunk_size = 1 << 20
    for e in entries:
        try:
            fh = zf.open(e["name"])
        except Exception:
            res[e["name"]] = None       # 加密 / 损坏 / 不支持的算法
            continue
        parts = []
        got = 0
        oversize = False
        try:
            while True:
                b = fh.read(chunk_size)
                if not b:
                    break
                got += len(b)
                total += len(b)
                if got > MAX_ZIP_ONE or total > MAX_ZIP_TOTAL:
                    oversize = True
                    break
                parts.append(b)
        except Exception:
            res[e["name"]] = None
            continue
        finally:
            try:
                fh.close()
            except Exception:
                pass
        if oversize:
            # 实际比声明大：直接抛，不静默截断（截断会写出一份坏文件）
            raise ValueError(
                "条目 %s 实际展开超过上限（单文件 %d / 合计 %d 字节）"
                "—— 疑似压缩炸弹" % (e["name"][:60], MAX_ZIP_ONE, MAX_ZIP_TOTAL))
        res[e["name"]] = b"".join(parts)
    return res


# ---------------------------------------------------------------- 音频

def spectrum(path, out=None):
    # 不要写死 /tmp：Windows 上根本没有这个目录，会直接失败
    out = out or os.path.join(tempfile.gettempdir(), "spectrum.png")
    if not os.path.exists(path):
        raise RuntimeError("文件不存在：%s" % path)
    # 必须先 shutil.which 找 ffmpeg。直接 subprocess.run(["ffmpeg", ...]) 时，
    # 如果 ffmpeg 不在 PATH，Windows 抛的是 `[WinError 2] 系统找不到指定的文件`
    # —— 看起来像「输入文件不存在」，实际上是找不到 ffmpeg 这个可执行文件，
    # 极容易误导。qr_scan 那边早就是这么写的，这里漏了。
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError(
            "需要 ffmpeg，但 PATH 里找不到。\n"
            "  Windows：下载 ffmpeg 后把 ffmpeg.exe 所在目录加进系统 PATH，重开终端\n"
            "  macOS  ：brew install ffmpeg\n"
            "  Debian ：sudo apt install ffmpeg")
    cmd = [ffmpeg, "-y", "-v", "error", "-i", path,
           "-lavfi", "showspectrumpic=s=1600x900:legend=1:scale=log", out]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.decode("utf-8", "replace")[:400])
    return out


# ---------------------------------------------------------------- 点阵网格（grid）
#
# 把「一格一色」的点阵图切成格子，读出 bit 流，再拼成字节。
# 典型场景：ARG 里那种放大了是像素方块、每块代表 0/1 的图。
# 纯标准库：PNG 自己解（非隔行），其它格式才退回 Pillow。

_PNG_NCH = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}

# 资源上限（给「拒绝」用的，不是性能调优）：解压炸弹的输入可以只有十几 KB，
# 只有卡住上限才防得住 —— 把检查放在解压之后等于没设。
# ZIP 的两个上限在 ZIP 区，用的是同一套思路。
MAX_PIXELS = 6000000            # PNG 宽×高，约 2450²，够用且不至于吃光内存
MAX_DECOMPRESSED = 32 << 20     # PNG 按 IHDR 声明的解压字节上限（最坏 4 通道 ≈ 24 MB）
MAX_CELLS = 1000000             # grid 的格子总数；再往上采样循环会从慢变成卡死


def _png_canvas(data):
    """纯标准库解非隔行 PNG。返回 (w, h, [R, G, B, A])，平面都是 bytes(w*h)。"""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("不是 PNG")
    pos, n = 8, len(data)
    w = h = depth = ctype = interlace = None
    idat, plte = [], b""
    while pos + 8 <= n:
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + ln]
        pos += 12 + ln
        if typ == b"IHDR":
            w, h, depth, ctype, _c, _f, interlace = struct.unpack(">IIBBBBB", body)
        elif typ == b"PLTE":
            plte = body
        elif typ == b"IDAT":
            idat.append(body)
        elif typ == b"IEND":
            break
    if w is None:
        raise ValueError("PNG 缺 IHDR")
    if interlace:
        raise ValueError("隔行(interlace)PNG 解不了，先转成非隔行")
    nch = _PNG_NCH.get(ctype)
    if nch is None:
        raise ValueError("不支持的 PNG 颜色类型 %d" % ctype)
    bits_pp = nch * depth
    stride = (w * bits_pp + 7) // 8
    bpp = max(1, (bits_pp + 7) // 8)

    # ★ 尺寸校验必须在解压**之前**，用 IHDR 声明的值算。zlib.decompress 会一次
    #   性把整张图解出来：18 KB 的 PNG 声明 2501x2500 就是 18 MB，而原先的上限
    #   在 grid_read 里、等 canvas_of() 返回之后才检查 —— 那时内存已经付出去了。
    need = h * (1 + stride)             # 每行开头 1 字节 filter type
    if w * h > MAX_PIXELS:
        raise ValueError("图太大（%dx%d），先裁小一点" % (w, h))
    if need > MAX_DECOMPRESSED:
        raise ValueError(
            "按 IHDR 声明要解压 %d 字节（%dx%d），超过上限 %d"
            % (need, w, h, MAX_DECOMPRESSED))
    # 增量解压并限制输出：IHDR 可以撒谎（声明 1x1 却在 IDAT 里塞几十 MB），
    # 所以实际吐出多少也要卡住，不能只看声明。
    d = zlib.decompressobj()
    raw = d.decompress(b"".join(idat), need)
    if d.unconsumed_tail or len(raw) > need:
        raise ValueError("PNG 的 IDAT 解压后超过 IHDR 声明的尺寸")
    prev = bytes(stride)
    rows = []
    p = 0
    for _y in range(h):
        if p + 1 + stride > len(raw):
            raise ValueError("PNG 像素数据被截断")
        ft = raw[p]
        cur = bytearray(raw[p + 1:p + 1 + stride])
        p += 1 + stride
        if ft == 1:
            for i in range(bpp, stride):
                cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
        elif ft == 2:
            for i in range(stride):
                cur[i] = (cur[i] + prev[i]) & 0xFF
        elif ft == 3:
            for i in range(stride):
                a = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif ft == 4:
            for i in range(stride):
                a = cur[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                pa = abs(b - c)
                pb = abs(a - c)
                pc = abs(a + b - 2 * c)
                if pa <= pb and pa <= pc:
                    pr = a
                elif pb <= pc:
                    pr = b
                else:
                    pr = c
                cur[i] = (cur[i] + pr) & 0xFF
        elif ft != 0:
            raise ValueError("未知 PNG 滤波类型 %d" % ft)
        rows.append(cur)
        prev = cur

    R = bytearray(w * h)
    G = bytearray(w * h)
    B = bytearray(w * h)
    A = bytearray(b"\xff" * (w * h))
    for y in range(h):
        row = rows[y]
        idx = y * w
        if depth == 8:
            vals = row
        elif depth == 16:
            vals = row[0:2 * w * nch:2]
        else:
            per = 8 // depth
            maxv = (1 << depth) - 1
            vals = bytearray(w * nch)
            for i in range(w * nch):
                vals[i] = (row[i // per] >> (8 - depth * (i % per + 1))) & maxv
            if ctype in (0, 4):
                vals = bytearray(v * 255 // maxv for v in vals)
        if ctype == 2:
            R[idx:idx + w] = vals[0:3 * w:3]
            G[idx:idx + w] = vals[1:3 * w:3]
            B[idx:idx + w] = vals[2:3 * w:3]
        elif ctype == 6:
            R[idx:idx + w] = vals[0:4 * w:4]
            G[idx:idx + w] = vals[1:4 * w:4]
            B[idx:idx + w] = vals[2:4 * w:4]
            A[idx:idx + w] = vals[3:4 * w:4]
        elif ctype == 0:
            R[idx:idx + w] = vals[0:w]
            G[idx:idx + w] = vals[0:w]
            B[idx:idx + w] = vals[0:w]
        elif ctype == 4:
            R[idx:idx + w] = vals[0:2 * w:2]
            G[idx:idx + w] = vals[0:2 * w:2]
            B[idx:idx + w] = vals[0:2 * w:2]
            A[idx:idx + w] = vals[1:2 * w:2]
        elif ctype == 3:
            for x in range(w):
                k = vals[x] * 3
                if k + 2 < len(plte):
                    R[idx + x] = plte[k]
                    G[idx + x] = plte[k + 1]
                    B[idx + x] = plte[k + 2]
    return w, h, [bytes(R), bytes(G), bytes(B), bytes(A)]


def canvas_of(path):
    """返回 (w, h, [R, G, B, A])。PNG 走内置解码，其它格式退回 Pillow。"""
    data = read(path)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        try:
            return _png_canvas(data)
        except Exception:
            if not HAVE_PIL:
                raise
    if not HAVE_PIL:
        raise RuntimeError("这张图不是 PNG，且没装 Pillow")
    im = Image.open(path)
    im.load()
    im = im.convert("RGBA")
    w, h = im.size
    raw = im.tobytes()
    return w, h, [raw[0::4], raw[1::4], raw[2::4], raw[3::4]]


def _png_encode_rgb(w, h, R, G, B):
    """把三个平面打包成非隔行 8 位 RGB PNG（纯标准库）。

    给 qr 的反色重试用：zbarimg 只吃图片文件，不能直接喂内存里的像素。
    这里只要「zbar 能读懂」，所以统一输出 8 位 RGB、filter 全 0，
    不追求体积——二维码图通常很小，压缩比无所谓。
    """
    raw = bytearray()
    for y in range(h):
        raw.append(0)                      # filter type 0 = None
        i = y * w
        row = bytearray(w * 3)
        row[0::3] = R[i:i + w]
        row[1::3] = G[i:i + w]
        row[2::3] = B[i:i + w]
        raw += row

    def chunk(typ, body):
        return (struct.pack(">I", len(body)) + typ + body +
                struct.pack(">I", zlib.crc32(typ + body) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)   # 8bit, ctype 2 = RGB
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
            + chunk(b"IEND", b""))


# 反色查表：bytes.translate 走 C 实现，比逐字节生成快得多
_INV256 = bytes(255 - i for i in range(256))


def inverted_copy(path):
    """生成一张反色临时 PNG，返回 (路径, 说明)。做不到时 (None, 原因)。

    分级和 canvas_of 一致：PNG 走 _png_canvas（纯标准库，任何机器可用），
    其它格式（JPEG 等）靠 Pillow。两者都缺时把原因带回去——调用方要能说清
    「为什么反色这条路走不通」，而不是只丢一句「没识别到」，
    否则用户会以为是清晰度问题，跑去二值化/锐化上白耗时间。
    """
    try:
        w, h, planes = canvas_of(path)
    except Exception as e:
        return None, "%s: %s" % (type(e).__name__, e)
    R, G, B = planes[0], planes[1], planes[2]
    # 只翻 RGB，Alpha 原样保留：透明区反转后要不要变不透明，
    # 各解码器行为不一致，留原样最不容易出意外。
    data = _png_encode_rgb(w, h,
                           R.translate(_INV256),
                           G.translate(_INV256),
                           B.translate(_INV256))
    fd, tmp = tempfile.mkstemp(suffix=".png", prefix="_qr_inv_")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return tmp, ""


def _otsu_split(vals):
    """一维 Otsu。返回 (阈值, 类间方差)。方差大 = 两色分得开。

    两峰之间常常是空地，最佳阈值是一整段平台；取平台左端会把紧贴低峰的格子
    判反（实测：低峰拖到 56、阈值落在 55，那格就翻面了）。所以取平台中点。
    """
    hist = [0] * 256
    for v in vals:
        hist[0 if v < 0 else (255 if v > 255 else int(v))] += 1
    total = len(vals)
    if not total:
        return 128.0, 0.0
    sum_all = sum(i * c for i, c in enumerate(hist))
    w_b = 0
    sum_b = 0
    scores = [0.0] * 256
    for t in range(256):
        w_b += hist[t]
        sum_b += t * hist[t]
        w_f = total - w_b
        if w_b == 0 or w_f == 0:
            scores[t] = -1.0
            continue
        m_b = sum_b / w_b
        m_f = (sum_all - sum_b) / w_f
        scores[t] = w_b * w_f * (m_b - m_f) ** 2
    mx = max(scores)
    if mx <= 0:
        return 128.0, 0.0
    plat = [t for t, s in enumerate(scores) if s >= mx * (1 - 1e-6)]
    return float(sum(plat)) / len(plat), mx


def _fit_axis(prof, min_cell=3):
    """从「相邻像素差」曲线找格宽与相位。返回 (period, phase, score)。

    打分 = (边界强度/全图平均强度) x (强峰覆盖率)。两处都是血的教训：
    - 分母若用「内部平均」，遇到边缘锐利的图（内部差恒为 0）会除零爆炸，
      挑出格宽 4.1 这种假周期；用全图均值就稳定。
    - 只看强度比值会选到「格宽 117」：边界数一少，几个最陡的点就能把均值刷高。
      强峰只可能来自格线（相邻同色时格线没有峰，所以反过来不成立），
      拿覆盖率去卡，错误周期就露馅了。
    （再乘一个「边界捕获的能量占比」试过，反而让格宽 3 这种过密周期赢，
      因为边界越密捕获得越多——所以没有采用。）
    """
    n = len(prof)
    if n < 12:
        raise ValueError("图太小")
    total = float(sum(prof))
    if total <= 0:
        raise ValueError("这张图几乎没对比度")
    max_lag = max(min_cell + 3, n // 3)

    # 纯色块图里绝大多数相邻差是 0，75 分位数会退化成 0，这时用最大值兜底
    srt = sorted(prof)
    q = srt[int(len(srt) * 0.75)]
    if q <= 0:
        q = 0.1 * srt[-1]
    # 峰位置用连续坐标：prof[i] 描述的是 i 与 i+1 之间的那条边界，即 i+0.5
    peaks = [i + 0.5 for i in range(1, n - 1)
             if prof[i] >= q and prof[i] >= prof[i - 1] and prof[i] >= prof[i + 1]]
    if not peaks:
        peaks = [i + 0.5 for i in range(1, n - 1) if prof[i] >= q]
    if not peaks:
        raise ValueError("找不到格线峰")
    gmean = total / n

    def at(v):
        """在连续坐标 v 处线性插值取边界强度（整数取样会把相位锁死到 1px）。"""
        t = v - 0.5
        if t <= 0.0:
            return float(prof[0])
        if t >= n - 1:
            return float(prof[n - 1])
        i = int(t)
        f = t - i
        return prof[i] * (1.0 - f) + prof[i + 1] * f

    def evaluate(phase, period):
        edge = []
        k = 0
        while True:
            v = phase + k * period
            if v >= n:
                break
            if v >= 0:
                edge.append(v)
            k += 1
        m = len(edge)
        if m < 5 or m > n - 3:
            return -1.0
        s = 0.0
        for v in edge:
            s += at(v)
        j = 0
        hit = 0
        for pk in peaks:
            while j < m and edge[j] < pk - 1.5:
                j += 1
            if j < m and abs(edge[j] - pk) <= 1.5:
                hit += 1
        cov = hit / float(len(peaks))
        if cov <= 0:
            return -1.0
        return ((s / m) / gmean) * cov

    # 粗搜必须带小数：图像缩放过以后格宽是 10.66 这种，整数周期会一路漂移、
    # 得分被「格宽 32」这种侥幸对齐三个峰的错误周期反超，细化就再也回不去了。
    #
    # ★ 大周期的相位不再逐个扫。原先是 `phstep=1.0` 一路扫完 [0, p)，总扫描量
    #   是 Σp ≈ 8 万次/方向 —— 而**格线只可能落在 peaks 上**，所以正确相位必然
    #   等于某个 `pk mod p`。真周期时这些余数会聚成一个尖峰，假周期时散开，
    #   于是「按余数投票取前 4 个簇」就是现成的候选集，每个簇再取 ±1 像素邻点。
    #   200 周期的相位从 200 个降到 20 个，而结果不变（见基准 digest）。
    #   小周期（≤50）本来就只有几十个相位，继续全扫最稳，不掺这个逻辑。
    cand = []
    pstep = 0.25 if n <= 1500 else 0.5
    p = float(min_cell)
    while p <= max_lag:
        if p <= 50.0:
            phstep = 0.5 if p <= 20 else 1.0
            phases = []
            ph = 0.0
            while ph < p:
                phases.append(ph)
                ph += phstep
        else:
            votes = Counter(round(pk % p) for pk in peaks)
            phases = []
            for base, _cnt in votes.most_common(4):
                for d in (-1.0, -0.5, 0.0, 0.5, 1.0):
                    x = base + d
                    if 0.0 <= x < p:
                        phases.append(x)
        for ph in phases:
            sc = evaluate(ph, p)
            if sc > 0:
                cand.append((sc, p, ph))
        p += pstep
    if not cand:
        raise ValueError("没找到周期性网格")
    cand.sort(reverse=True)

    # 留几个互相隔开的候选各自细化，别把鸡蛋放在一个篮子里
    seeds = []
    for sc, p, ph in cand:
        if all(abs(p - q) >= 1.0 for _s, q, _pq in seeds):
            seeds.append((sc, p, ph))
        if len(seeds) >= 6:
            break

    best = (-1.0, None, 0.0)
    for sc, p, ph in seeds:
        st = 0.2
        for _ in range(10):
            improved = False
            for dp in (-2 * st, -st, 0.0, st, 2 * st):
                np_ = p + dp
                if np_ < min_cell:
                    continue
                for dph in (-2 * st, -st, 0.0, st, 2 * st):
                    rr = evaluate(ph + dph, np_)
                    if rr > sc:
                        sc, p, ph = rr, np_, ph + dph
                        improved = True
            if not improved:
                st /= 2.0
        if sc > best[0]:
            best = (sc, p, ph)
    sc, p, ph = best
    # 相位只规范到 [0, p)。要不要再减一个周期，得看图像边缘是留白还是格子内容，
    # 那是二维信息、一维的 prof 判断不了，交给 grid_read 用颜色方差定。
    return p, ph % p, sc


def _parse_pair(s, default=None):
    """解析 "12.9" / "12.9x12.5" / "6.25,12.5"。"""
    if s is None:
        return default
    for sep in ("x", "X", ",", " "):
        if sep in s:
            a, b = s.split(sep, 1)
            return (float(a), float(b))
    v = float(s)
    return (v, v)


def grid_read(path, channel=None, cols=None, rows=None, cell=None, off=None,
              threshold=None, invert=None, order="row"):
    """切格子 -> bit 流 -> 字节 -> 猜文本编码。返回 dict。"""
    w, h, planes = canvas_of(path)
    if w * h > 6000000:
        raise ValueError("图太大（%dx%d），先裁小一点" % (w, h))

    names = ["r", "g", "b"]
    if channel:
        ci = names.index(channel.lower())
        tglob, vglob = _otsu_split(planes[ci])
    else:
        ci, vglob, tglob = 0, -1.0, 128
        for i in range(3):
            t, v = _otsu_split(planes[i])
            if v > vglob:
                ci, vglob, tglob = i, v, t
    P = planes[ci]
    chan = names[ci]

    pw, ph_ = _parse_pair(cell, (None, None))
    ox, oy = _parse_pair(off, (None, None))

    note = []
    if pw is None or ox is None:
        colprof = [0.0] * (w - 1)
        for y in range(h):
            base = y * w
            for x in range(w - 1):
                d = P[base + x + 1] - P[base + x]
                colprof[x] += d if d > 0 else -d
        pw, ox, rx = _fit_axis(colprof)
        note.append("横向从 x=%.2f 起，格宽 %.2f（得分 %.2f）" % (ox, pw, rx))
    if ph_ is None or oy is None:
        rowprof = [0.0] * (h - 1)
        for y in range(h - 1):
            base, base2 = y * w, (y + 1) * w
            for x in range(w):
                d = P[base2 + x] - P[base + x]
                rowprof[y] += d if d > 0 else -d
        ph_, oy, ry = _fit_axis(rowprof)
        note.append("纵向从 y=%.2f 起，格高 %.2f（得分 %.2f）" % (oy, ph_, ry))

    # 相位接近整周期时，「起点 p-ε」和「起点 -ε」是同一个网格，但格数差一整格。
    # 光看相位分不出来：顶部留白 13px 的图，起点该是 12.5（留白不算格子）；
    # 而紧贴图边缘的完整网格，起点该是 -0.5（否则少一列）。
    # 区别只在于图边缘那一条到底是「均匀留白」还是「格子内容」，所以比颜色方差。
    def _var(x0, x1, y0, y1):
        s = 0
        s2 = 0
        c = 0
        for yy in range(y0, y1):
            base = yy * w
            for xx in range(x0, x1):
                v = P[base + xx]
                s += v
                s2 += v * v
                c += 1
        if not c:
            return 0.0
        m = s / float(c)
        return s2 / float(c) - m * m

    v_all = _var(0, w, 0, h)
    if v_all > 0:
        if ox > pw * 0.6 and _var(0, max(1, int(ox)), 0, h) > 0.4 * v_all:
            ox -= pw
        if oy > ph_ * 0.6 and _var(0, w, 0, max(1, int(oy))) > 0.4 * v_all:
            oy -= ph_

    # 末尾那格常常只剩大半个：留 15% 容差，别把整列/整行丢掉
    ncol = cols if cols else int((w - ox + pw * 0.15) // pw)
    nrow = rows if rows else int((h - oy + ph_ * 0.15) // ph_)
    if ncol < 1 or nrow < 1:
        raise ValueError("算出 %dx%d 格，检查 --cell / --off" % (ncol, nrow))
    # 格数上限。界面允许 rows/cols 各到 9999，乘积接近一亿格 —— 坐标超出图片后
    # 会反复采样边缘像素，实测 600x600 格（36 万）就要 1.2 秒，再往上只会卡死。
    if ncol * nrow > MAX_CELLS:
        raise ValueError(
            "要切 %d×%d = %d 格，超过上限 %d；这张图只有 %d×%d 像素，"
            "每格至少要几个像素才有意义"
            % (ncol, nrow, ncol * nrow, MAX_CELLS, w, h))

    vals = []
    for r in range(nrow):
        ay = oy + r * ph_
        for c in range(ncol):
            ax = ox + c * pw
            x0 = int(round(ax + pw * 0.25))
            x1 = int(round(ax + pw * 0.75))
            y0 = int(round(ay + ph_ * 0.25))
            y1 = int(round(ay + ph_ * 0.75))
            x0 = max(0, min(w - 1, x0))
            y0 = max(0, min(h - 1, y0))
            x1 = max(x0 + 1, min(w, x1))
            y1 = max(y0 + 1, min(h, y1))
            s = 0
            nn = 0
            for yy in range(y0, y1):
                base = yy * w
                for xx in range(x0, x1):
                    s += P[base + xx]
                    nn += 1
            vals.append(s / nn if nn else 0.0)

    if threshold is None:
        thr = _otsu_split(vals)[0]
    else:
        thr = float(threshold)
        ones = sum(1 for v in vals if v > thr)
        if ones == 0 or ones == len(vals):
            # 阈值把所有格子判成同一类 = 这个结果必然是废的（界面把「留空」
            # 发成 0 时就是这样），直接退回自动阈值并说明，别让用户对着
            # 一整片 ### 猜哪儿错了。
            auto = _otsu_split(vals)[0]
            note.append("给定阈值 %g 把 %d 个格子全判成一类，已改为自动阈值 %.0f"
                        % (threshold, len(vals), auto))
            thr = auto
    bright = [1 if v > thr else 0 for v in vals]

    def bits_of(rev):
        out = []
        if order == "col":
            seq = [bright[r * ncol + c] for c in range(ncol) for r in range(nrow)]
        else:
            seq = list(bright)
        for b in seq:
            out.append(1 - b if rev else b)
        return out

    def to_bytes(bits):
        bb = bytearray()
        for i in range(0, len(bits) - 7, 8):
            v = 0
            for j in range(8):
                v = (v << 1) | bits[i + j]
            bb.append(v)
        return bytes(bb)

    def guess(raw):
        raw = raw.rstrip(b"\x00")
        if len(raw) < 2:
            return None
        for enc in ("utf-8", "gb18030"):
            try:
                s = raw.decode(enc)
            except Exception:
                continue
            if all(ch.isprintable() or ch in "\n\r\t" for ch in s):
                return enc, s
        return None

    # 极性：点阵图里「浅色=1」很常见，肉眼完全看不出来，所以默认两个方向都试；
    # 但明确给了 --invert 就严格照它来，不偷偷翻回去。
    if invert is None:
        used = False
        raw = to_bytes(bits_of(False))
        dec = guess(raw)
        if dec is None:
            alt = to_bytes(bits_of(True))
            g = guess(alt)
            if g is not None:
                used, raw, dec = True, alt, g
    else:
        used = invert
        raw = to_bytes(bits_of(used))
        dec = guess(raw)

    bits = bits_of(used)
    return {
        "w": w, "h": h, "channel": chan, "note": note,
        "cell": (pw, ph_), "off": (ox, oy),
        "cols": ncol, "rows": nrow, "threshold": thr,
        "vals": vals, "invert": used, "order": order,
        "bits": bits, "raw": raw, "decode": dec, "nbits": len(bits),
    }


def print_grid(res, quiet=False):
    """stdout 只给 0/1 点阵，分析全部走 stderr。

    两条硬约束：
    - **行号绝对不能加**。`codec.py dec bin` 用 `re.sub(r"[^01]", "", s)` 取位，
      行号里的数字会被当成二进制位，整份数据从此错位。
    - 解码不在这里做。0/1 原样交给 codec（`codec.py dec bin` 或 `auto`），
      让「图 → 位流」和「位流 → 文本」各归各的，出问题也容易定位。
    """
    nc = res["cols"]
    lines = []
    for r in range(res["rows"]):
        lines.append("".join("1" if b else "0"
                             for b in res["bits"][r * nc:(r + 1) * nc]))
    if not quiet:
        w = sys.stderr.write
        w("图片 %dx%d，用 %s 通道\n" % (res["w"], res["h"], res["channel"].upper()))
        for line in res["note"]:
            w("  " + line + "\n")
        w("格子 %d 列 x %d 行，阈值 %.0f，极性：%s\n" % (
            res["cols"], res["rows"], res["threshold"],
            "深色=1" if res["invert"] else "浅色=1"))
        w("位流 %d 位（按%s读取），整段复制给 codec：`codec.py dec bin` 或 `auto`\n" % (
            res["nbits"], "列" if res["order"] == "col" else "行"))
        if res["nbits"] % 8:
            w("  注意：%d 位凑不满整字节，末尾 %d 位会被丢掉\n" % (
                res["nbits"], res["nbits"] % 8))
        if res["decode"]:
            w("  极性是试出来的：反向的话解不出可读文本。想看解码结果直接用 codec。\n")
        else:
            w("  两种极性都解不出可读文本；解不动就加 --invert 再试一次。\n")
    print("\n".join(lines))


# ---------------------------------------------------------------- 写入方向（hide-*）
#
# 上面十几个子命令都是「取证」：从文件里把藏的东西挖出来。
# 这一组是反方向：把数据藏进去，用来出题、自测、或者验证自己理解得对不对
# （"我以为藏在这儿，工具查出来了吗"）。
#
# ★ 三条硬约束，改这段之前先读一遍 —— 每一条都对应一类会骗到人的失败：
#
#   ① **绝不覆盖原文件**。出题时原图要反复用，覆盖了不可逆。默认输出
#      `原名.hidden.扩展名`；`--out` 指向原文件时**直接报错**，不是照写。
#   ② **LSB 输出永远是 PNG**。JPEG 走 DCT 有损压缩，写进最低位的数据一存
#      就被重新量化冲掉 —— 藏的时候看着好好的，取的时候全是垃圾。所以这里
#      允许读 JPEG，但把像素转存成新 PNG，并明确说一句。
#   ③ **容量不够要报错，不能截断**。静默截断会让人以为藏成功了，取的时候
#      拿回半截数据，比一开始就失败糟得多。


def _payload_of(text, file_path):
    """要藏的内容：`--payload`（文本）或 `--payload-file`（文件，二进制安全）。"""
    if file_path:
        return read(file_path)
    if text is None:
        raise ValueError("要给 --payload 「要藏的内容」 或 --payload-file 文件路径")
    if text == "":
        raise ValueError("--payload 是空的，没东西可藏")
    return text.encode("utf-8")


def _unique(dst):
    """产物已存在就退让成 `name-2.ext`，绝不静默覆盖上一次的成果。

    硬约束 ①「绝不覆盖」原先只挡了原文件，没挡上一次的产物：对同一张 cover
    连做两次不同的藏写，第二次会把第一次悄悄盖掉，第一次的内容永久消失。
    出题时连着试几种藏法恰恰是最常见的操作。
    """
    if not os.path.exists(dst):
        return dst
    stem, ext = os.path.splitext(dst)
    for i in range(2, 1000):
        alt = "%s-%d%s" % (stem, i, ext)
        if not os.path.exists(alt):
            return alt
    raise ValueError("同名产物已经堆了 1000 个：%s" % dst)


def _hide_dst(path, out, force_ext=None):
    """算输出路径。给了 --out 就用它，否则在原名后插 .hidden。

    force_ext 用于「输出格式和输入不同」的情况（hide-lsb 一律 PNG）。
    """
    if out:
        # realpath 比较挡得住 `./x.png` 与 `x.png`、符号链接、大小写不敏感的文件系统
        # —— 但**挡不住硬链接**：两个路径名指向同一个 inode，realpath 各不相同，
        # 而 open(out,"wb") 照样把原文件截断改写。所以目标已存在时再用 samefile
        # 判一次「是不是同一个文件」。
        same = os.path.realpath(out) == os.path.realpath(path)
        if not same and os.path.exists(out):
            try:
                same = os.path.samefile(path, out)
            except OSError:
                same = False
        if same:
            raise ValueError(
                "输出路径和原文件是同一个文件（硬链接也算）"
                "—— 会覆盖原图且不可逆，换一个 --out")
        d = os.path.dirname(os.path.abspath(out))
        if d:
            os.makedirs(d, exist_ok=True)
        return out              # 显式指定的路径是明确意图，允许覆盖
    d = os.path.dirname(os.path.abspath(path))
    stem, ext = os.path.splitext(os.path.basename(path))
    return _unique(os.path.join(d, stem + ".hidden" + (force_ext or ext)))


def _png_chunk_bytes(typ, body):
    """打包一个 PNG 块（长度 + 类型 + 数据 + CRC）。"""
    return (struct.pack(">I", len(body)) + typ + body +
            struct.pack(">I", zlib.crc32(typ + body) & 0xFFFFFFFF))


def hide_tail(path, payload, out=None):
    """往文件正式结束符之后追加数据。最原始、最不容易出岔子的一种藏法。

    追加在 PNG 的 IEND、JPEG 的 EOI、ZIP 的 EOCD 之后 —— 标准工具读到结束符
    就停，后面这些字节它们根本不看，所以文件照样能正常打开。
    """
    data = read(path)
    dst = _hide_dst(path, out)
    with open(dst, "wb") as f:
        f.write(data + payload)
    return dst, len(data), len(payload)


def hide_pngtext(path, text, out=None, key="Comment"):
    """插一个 PNG tEXt（纯 latin-1）或 iTXt（含中文）块。

    只收 PNG：tEXt/iTXt 是 PNG 专有的块，JPEG/GIF 没有这个位置。
    新块插在 IEND **之前**，其余字节原样搬运 —— 不重建文件，所以几十 MB 的
    IDAT 也不用重算 CRC，原图逐字节不变，只是中间多了个块。
    """
    data = read(path)
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("只能藏进 PNG —— tEXt/iTXt 是 PNG 专有的块，别的格式没有这个位置")
    if not text:
        raise ValueError("要藏的内容是空的")
    try:
        k = key.encode("latin-1")
    except UnicodeEncodeError:
        raise ValueError("关键词（--key）只能用 latin-1 字符；默认的 Comment 就够用")

    # tEXt 按规范只收 latin-1，写中文会直接编不出来 —— 退回 iTXt（UTF-8），
    # 否则用户一写中文就报错，而这个功能对中文内容恰恰最常用。
    try:
        body = k + b"\x00" + text.encode("latin-1")
        typ = b"tEXt"
    except UnicodeEncodeError:
        # iTXt 结构：keyword\0 压缩标志(1) 压缩方法(1) 语言标签\0 译名\0 正文
        body = k + b"\x00" + b"\x00\x00" + b"\x00" + b"\x00" + text.encode("utf-8")
        typ = b"iTXt"

    png_end = _png_end(data)
    if png_end is None:
        raise ValueError("这个 PNG 没有完整的 IEND 块，结构不完整")
    start = png_end - 12                # IEND 块 = 长度4 + 类型4 + CRC4
    dst = _hide_dst(path, out, ".png")
    with open(dst, "wb") as f:
        f.write(data[:start] + _png_chunk_bytes(typ, body) + data[start:])
    return dst, typ.decode("latin-1"), len(body)


def hide_lsb(path, payload, out=None):
    """把数据写进每个像素 R/G/B 的最低位。

    位序和 lsb_extract(channels="rgb") 完全一致：像素 0 的 R、G、B，然后
    像素 1 的 R、G、B…… 所以 `lsb` / `lsbscan` 能原样读回来。

    ★ 只支持 RGB 三通道，不做 rgba：_png_encode_rgb 输出的是 RGB，写进 alpha
      平面的位会在编码时被丢掉 —— 那等于"藏了但取不出来"，是最坏的一种骗人。
    """
    w, h, planes = canvas_of(path)
    R, G, B = bytearray(planes[0]), bytearray(planes[1]), bytearray(planes[2])

    # 末尾补一个 \x00：提取靠「最长连续可打印片段」，碰上 0 就断开，正好停在
    # 写入结束的位置。不补的话，位流后面接的是原图 LSB 噪声，万一碰巧连着几个
    # 可打印字节，取出来就会拖一串垃圾。
    data = payload + b"\x00"

    # 容量先算、再写。原先先把 payload 展开成 bits 列表（每个位一个 Python int），
    # 1 MB 的 payload 就是 800 万个对象、光列表本身几百 MB —— 而容量检查排在
    # 展开之后，等于先付出内存代价再报「藏不下」。现在流式写入，不建中间列表。
    need_bits = len(data) * 8
    cap = w * h * 3                     # 每像素 3 位（R/G/B 各 1 位）
    if need_bits > cap:
        raise ValueError(
            "藏不下：需要 %d 位，这张 %d×%d 的图只有 %d 位（%d×%d×3）。"
            "换大一点的图，或者先把内容压缩"
            % (need_bits, w, h, cap, w, h))

    planes_out = (R, G, B)
    px = ci = 0
    for byte in data:
        for k in range(7, -1, -1):      # 高位在前，和 bytes_to_bits 一致
            tgt = planes_out[ci]
            tgt[px] = (tgt[px] & 0xFE) | ((byte >> k) & 1)   # 只改最低位
            # 两个计数器递增代替 divmod(i, 3)：1 MB 的 payload 是 800 万次除法
            ci += 1
            if ci == 3:
                ci = 0
                px += 1

    dst = _hide_dst(path, out, ".png")
    with open(dst, "wb") as f:
        f.write(_png_encode_rgb(w, h, bytes(R), bytes(G), bytes(B)))
    return dst, need_bits, w * h


def hide_grid(bits_text, out=None, cols=None, rows=None, cell=10):
    """把 0/1 位流画成点阵图 —— `grid` 的反方向。

    输入就是 `stego.py grid` 标准输出的那串 0/1（换行/空格会被忽略），
    所以「读出来 → 改几个 → 画回去」是闭环的。
    """
    s = re.sub(r"\s+", "", bits_text or "")
    if not s:
        raise ValueError("要给一串 0/1（可以把 stego.py grid 读出来的那串直接粘过来）")
    bad = set(s) - set("01")
    if bad:
        raise ValueError(
            "只收 0/1，里面有 %r —— 文本要先转成位流：codec.py enc bin -t 「文本」"
            % "".join(sorted(bad))[:20])
    n = len(s)
    if cell < 2:
        raise ValueError("--cell 至少 2 像素，1 像素的格子边界分不清，网格检测会跑偏")

    if cols and rows:
        if cols * rows < n:
            raise ValueError("列×行 = %d 格，装不下 %d 位" % (cols * rows, n))
    elif cols:
        rows = -(-n // cols)            # 向上取整
    elif rows:
        cols = -(-n // rows)
    else:
        # 不给就取接近正方形 —— 太扁的图格宽自动检测容易挑错周期
        cols = int(math.ceil(math.sqrt(n)))
        rows = -(-n // cols)

    # 半格留白。不是为了好看，是为了让 grid_read 的相位修正不被触发：
    #   格子紧贴边缘时，_fit_axis 的量出的相位恰好等于「一格周期」，grid_read
    #   就得赌「这条边算留白还是算第一列」。它的判据是「边缘那条方差大不大」，
    #   而第一列全同色（'HELLO' 的 0,0,0,0,0 就是）时方差为 0 —— 跟纯留白
    #   在像素上完全一样，**任何算法都分不出来**，于是少算一列。
    #   留 0.5 格则让相位落进 [0, 0.6*cell)，那个分支直接不进来。
    #   （留满一格没用：相位又变回一个整周期，照样要赌。）
    margin = cell // 2
    W, H = cols * cell + 2 * margin, rows * cell + 2 * margin
    # 0 = 深色块，1 = 浅色块 —— 与 grid_read 的默认极性「浅色=1」一致。
    # 反过来（1=黑）虽然也能读，但必须记得加 --invert，而极性自动判定会被
    # 「取反后碰巧能按 gb18030 解成 'n闆6'」这种假象骗到错误方向。
    #
    # bytearray(n) 的零初始化正好就是深色底：不要先造一份 bytes 再复制三份，
    # 百万像素的图那样等于同时存在 4 份全图。
    R, G, B = bytearray(W * H), bytearray(W * H), bytearray(W * H)

    for y in range(rows):
        base = y * cols
        for x in range(cols):
            idx = base + x
            if idx >= n or s[idx] != "1":
                continue                # 0 保持深色底，只画浅色的 1
            for dy in range(cell):
                off = (y * cell + margin + dy) * W + x * cell + margin
                R[off:off + cell] = b"\xff" * cell
                G[off:off + cell] = b"\xff" * cell
                B[off:off + cell] = b"\xff" * cell

    dst = out if out else _unique("grid.hidden.png")
    d = os.path.dirname(os.path.abspath(dst))
    if d:
        os.makedirs(d, exist_ok=True)
    with open(dst, "wb") as f:
        f.write(_png_encode_rgb(W, H, bytes(R), bytes(G), bytes(B)))
    return dst, cols, rows, n, W, H, cell


# ---------------------------------------------------------------- 杂项

def entropy(b):
    if not b:
        return 0.0
    freq = {}
    for c in b:
        freq[c] = freq.get(c, 0) + 1
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in freq.values())


def meta(path):
    data = read(path)
    t = "未知"
    for magic, name, _ in MAGIC:
        if data.startswith(magic):
            t = name
            break
    info = {
        "file": path,
        "size": len(data),
        "type": t,
        "entropy": round(entropy(data[:200000]), 3),
    }
    if HAVE_PIL and t in ("PNG", "JPEG", "GIF", "BMP", "RIFF (WAV/AVI/WebP)"):
        try:
            im = open_img(path)
            info["image_size"] = list(im.size)
            info["mode"] = im.mode
        except Exception:
            pass
    return info


def hexdump(data, limit=512):
    out = []
    for i in range(0, min(len(data), limit), 16):
        chunk = data[i:i + 16]
        hexs = " ".join("%02x" % c for c in chunk)
        txt = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        out.append("%08x  %-47s  %s" % (i, hexs, txt))
    return "\n".join(out)


# ---------------------------------------------------------------- CLI

def _err(msg):
    """错误统一走 stderr：`> out.txt` 只该拿到结果，`2>/dev/null` 才拦得住。"""
    sys.stdout.flush()
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()


def _bad(msg):
    """参数不合法：报错并以用法错误的退出码（2）结束。

    `main()` 里那些 `opt()` 是闭包，没法直接 return 到调用方；直接 `int()`
    不接异常又会甩一屏 Python traceback。
    """
    _err(msg)
    raise SystemExit(2)


def main():
    argv = sys.argv[1:]
    quiet = "-q" in argv or "--quiet" in argv
    argv = [a for a in argv if a not in ("-q", "--quiet")]
    use_all = "--all" in argv
    argv = [a for a in argv if a != "--all"]

    def opt(name, cast=str, default=None):
        nonlocal argv
        if name in argv:
            i = argv.index(name)
            if i + 1 >= len(argv):
                _bad("%s 后面要跟一个值" % name)
            try:
                v = cast(argv[i + 1])
            except (TypeError, ValueError):
                _bad("%s 的值不合法：%r" % (name, argv[i + 1]))
            argv = argv[:i] + argv[i + 2:]   # 同时吃掉选项名和它的值
            return v
        return default

    minlen = opt("-n", int, 6)
    out = opt("--out", str, None)

    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0

    cmd = argv[0]
    # `stego qr --help` 以前会把 --help 当文件名往下传（qr 分支原样交给
    # zbarimg，打出来的其实是 zbarimg 的帮助）。子命令后跟 -h/--help 一律当
    # 「看帮助」——和 classic.py 子命令级帮助保持一致。
    if len(argv) > 1 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    # hide-grid 是唯一不吃输入文件的子命令（输入是位流），不能拿「缺文件」拦它
    if len(argv) < 2 and cmd not in ("help", "hide-grid"):
        _err("缺少文件参数")
        return 2
    path = argv[1] if len(argv) > 1 else None

    try:
        if cmd == "binwalk":
            data = read(path)
            hits = binwalk(data)
            if quiet:
                for off, name in hits:
                    print("%d %s" % (off, name))
                return 0
            # 带字节数的标题是统计、不是结果，走 stderr（界面放底部提示条）
            sys.stderr.write("特征扫描（%d 字节）\n" % len(data))
            if not hits:
                print("没有识别到内嵌文件特征")
                return 0
            for off, name in hits:
                print("  0x%08x  %s" % (off, name))
            return 0

        if cmd == "tail":
            data = read(path)
            res = tail_data(data)
            if not res:
                print("没有检测到文件尾附加数据")
                return 0
            for name, end, extra in res:
                print("%s 结束于 0x%x，之后还有 %d 字节：" % (name, end, len(extra)))
                print(hexdump(extra, 256))
                subs = binwalk(extra)
                if subs:
                    print("  附加数据里发现：")
                    for off, nm in subs:
                        print("    0x%x %s" % (off, nm))
            return 0

        if cmd == "strings":
            data = read(path)
            rows = strings(data, minlen)
            n_hit = 0
            for off, s in rows:
                tags = mark_suspect(s)
                if tags:
                    n_hit += 1
                if quiet:
                    if tags:
                        print(s)
                else:
                    mark = ("  <== " + ",".join(tags)) if tags else ""
                    print("0x%06x  %s%s" % (off, s[:160], mark))
            if not quiet:
                print("\n共 %d 条字符串，其中 %d 条可疑" % (len(rows), n_hit))
            return 0

        if cmd in ("lsb", "lsbscan"):
            rows = lsb_scan(path, max_bit=3 if cmd == "lsbscan" else 2)
            if not rows:
                print("没有找到可读的 LSB 数据（试了 rgb/rgba/r/g/b × 最低 2~3 位）")
                return 0
            for flen, ch, bit, data, frag in rows[:8]:
                print("通道=%-4s bit=%d  最长可读片段=%d 字节" % (ch, bit, flen))
                print("  %r" % frag[:200])
                # 中文 payload：frag 断在第一个非 ASCII 字节上，看着像只藏了
                # 一半。utf8_head 能把整段（含中文）解出来，此时才多打一行；
                # 纯 ASCII 时两者等长，不打印，原有输出一个字节都不变。
                u = utf8_head(data)
                if u and len(u.encode("utf-8")) > len(frag):
                    print("  UTF-8: %r" % u)
                subs = binwalk(data)
                if subs:
                    print("  内嵌: %s" % ", ".join(nm for _, nm in subs[:5]))
                if not quiet and flen < 40:
                    print("  （整个流开头 80 字节：%r）" % data[:80])
            return 0

        if cmd == "exif":
            info = exif_info(path)
            for k, v in info.items():
                print("  %-18s %s" % (k, v))
            return 0

        if cmd == "pngchunks":
            data = read(path)
            ch = png_chunks(data)
            known = {"IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "pHYs",
                     "sRGB", "tEXt", "zTXt", "iTXt", "bKGD", "cHRM", "iCCP",
                     "sBIT", "hIST", "sPLT", "tIME", "eXIf", "acTL", "fcTL", "fdAT"}
            for ctype, length, body in ch:
                flag = "" if ctype in known else "   <== 非标准块"
                extra = ""
                if ctype in ("tEXt", "iTXt", "zTXt"):
                    # 文本块直接解出来给人看。以前一律 repr(body)，于是中文全变成
                    # \xe4\xb8\xba... —— 前面还带着 iTXt 块头的 5 个 \0（关键词结束 /
                    # 压缩标志 / 压缩方法 / 语言标签结束 / 译名结束），根本没法读，
                    # 用户只能再拿去 codec 页手工解一遍。
                    got = png_text([(ctype, length, body)])
                    if got:
                        k, v = got[0]
                        extra = "  %s = %s" % (k, v[:100])
                    else:
                        # 解不出来（块损坏 / 编码不规范）才退回原始字节：
                        # 一律返回文本的话，真碰上坏块连字节都看不到了
                        extra = "  " + repr(body[:120])
                print("  %-6s %6d%s%s" % (ctype, length, flag, extra))
            return 0

        if cmd == "zipinfo":
            data = read(path)
            ents = zip_entries(data)
            sys.stderr.write("条目 %d 个\n" % len(ents))
            for e in ents:
                enc = "  加密" if e["encrypted"] else ""
                print("  %-40s %8d → %8d  method=%d%s"
                      % (e["name"][:40], e["csize"], e["usize"], e["method"], enc))
            c = zip_comment(data)
            if c:
                print("\nZIP 注释: %r" % c[:500])
            fake = zip_fake_encrypt(ents, data)
            if fake:
                print("\n加密条目：")
                for f in fake:
                    print("  %s  local_flags=0x%04x central_flags=0x%04x  %s"
                          % (f["name"], f["local_flags"], f["central_flags"],
                             "标志不一致（疑似伪加密）" if f["inconsistent"] else ""))
            return 0

        if cmd == "unzip":
            data = read(path)
            ents = zip_entries(data)
            res = zip_extract(data, ents)
            dest = out or "./unzipped"
            os.makedirs(dest, exist_ok=True)
            dest_abs = os.path.realpath(dest)
            for name, content in res.items():
                if content is None:
                    print("  跳过（加密或无法解压）：%s" % name)
                    continue
                # 防 zip-slip：只 replace("..") 挡不住 Windows 的 C:\foo
                # （os.path.join 遇到绝对路径会直接丢掉前面的 dest）。
                safe = name.replace("..", "_").lstrip("/\\")
                safe = re.sub(r"^[A-Za-z]:", "_", safe)
                fp = os.path.realpath(os.path.join(dest_abs, safe))
                if fp != dest_abs and not fp.startswith(dest_abs + os.sep):
                    print("  跳过（路径越界）：%s" % name)
                    continue
                os.makedirs(os.path.dirname(fp) or dest_abs, exist_ok=True)
                with open(fp, "wb") as f:
                    f.write(content)
                print("  %s (%d 字节)" % (fp, len(content)))
            return 0

        if cmd == "qr":
            # 原来是 qr_scan(path, use_all or True)：use_all 是布尔，
            # False or True 恒等于 True，--all 形同虚设，而且每次都白跑两轮放大识别。
            force_inv = "--invert" in argv
            no_inv = "--no-invert" in argv
            inv = False if no_inv else (True if force_inv else None)
            outs, used_inv, inv_why = qr_scan(path, use_all, inv)
            if not outs:
                if no_inv:
                    print("没识别到二维码/条形码")
                elif inv_why:
                    print("没识别到二维码/条形码（反色重试没做成：%s）" % inv_why)
                else:
                    print("没识别到二维码/条形码（正色、反色都试过了）")
                # 扫不出时再说一句「为什么」——否则用户只能去试放大/二值化/
                # 锐化，而实测这几样 zbar 自己就能扛（JPEG q=10、对比度压到
                # 110~150、模糊 r=1.8 都仍能识别），真正卡人的只有分辨率。
                # 诊断走 stderr：stdout 只留「结果」和那句结论，重定向时干净。
                if not quiet:
                    k, why = qr_module_size(path)
                    if k is not None and k < 2.0:
                        sys.stdout.flush()
                        sys.stderr.write(
                            "  每模块只有 %.1f 像素（低于 2）—— 分辨率不足，"
                            "换更清晰的源，放大和锐化救不回来\n" % k)
                        sys.stderr.flush()
                    elif k is None and why:
                        sys.stdout.flush()
                        sys.stderr.write("  %s\n" % why)
                        sys.stderr.flush()
                return 0
            if used_inv and not quiet:
                # 「是反色才认出」这件事必须说出来：否则用户以为图本来就是正的，
                # 下次再遇到扫不出时，又分不清是反色还是分辨率不够。
                sys.stdout.flush()
                sys.stderr.write("  原图是反色的（白码黑底），已反转后识别\n")
                sys.stderr.flush()
            for o in outs:
                print(o)
            return 0

        if cmd == "spec":
            p = spectrum(path, out)
            print(p)
            return 0

        if cmd == "grid":
            res = grid_read(
                path,
                channel=opt("--channel", str, None),
                cols=opt("--cols", int, None),
                rows=opt("--rows", int, None),
                cell=opt("--cell", str, None),
                off=opt("--off", str, None),
                threshold=opt("--threshold", int, None),
                invert=True if "--invert" in argv else None,
                order=opt("--order", str, "row"),
            )
            print_grid(res, quiet=quiet)
            return 0

        if cmd.startswith("hide-"):
            # 四个写入命令共用「内容从哪来、写到哪去」的处理
            if cmd == "hide-grid":
                # 唯一不需要输入文件的写入命令：输入是一串位流，不是图片
                dst, ncol, nrow, nbits, W, H, cell = hide_grid(
                    opt("--payload", str, None),
                    out=out,
                    cols=opt("--cols", int, None),
                    rows=opt("--rows", int, None),
                    cell=opt("--cell", int, 10),
                )
                print(dst)
                if not quiet:
                    sys.stderr.write("已写出 %d×%d 格（%d 位，图 %d×%d 像素）\n"
                                     % (ncol, nrow, nbits, W, H))
                    # 自动检测在规整合成图上仍有歧义（见 hide_grid 里的注释），
                    # 所以把能 100% 取回的参数直接打出来，10 行换「永远取得回来」。
                    m = cell // 2
                    # 用相对路径而不是 basename：--out out/g.png 时 basename 只剩
                    # g.png，用户在别的目录照抄就找不到文件。
                    sys.stderr.write(
                        "  读回：stego.py grid %s --cols %d --rows %d --cell %d --off %d,%d\n"
                        % (os.path.relpath(dst), ncol, nrow, cell, m, m))
                    if cell < 3:
                        # _fit_axis 的最小格宽是 3，所以 cell=2 的图自动检测必然
                        # 报「图太小」—— 不是画错了，是检测下限，必须用上面那行。
                        sys.stderr.write(
                            "  ⚠ cell=2 时 grid 的自动检测用不上（最小格宽 3），"
                            "只能照上面那行参数读回\n")
                return 0

            payload = _payload_of(opt("--payload", str, None),
                                  opt("--payload-file", str, None))

            if cmd == "hide-tail":
                dst, n0, n1 = hide_tail(path, payload, out)
                print(dst)
                if not quiet:
                    sys.stderr.write("原文件 %d 字节 + 追加 %d 字节\n" % (n0, n1))
                    if tail_kind(read(path)) is None:
                        sys.stderr.write(
                            "  ⚠ 这个格式的「文件自然结尾」算不出来，`tail` 查不回来。\n"
                            "    取的时候按字节数手工切末尾 %d 字节；"
                            "想要能查回来，换成 PNG / JPEG / GIF / ZIP / MP4\n" % n1)
                return 0

            if cmd == "hide-pngtext":
                try:
                    text = payload.decode("utf-8")
                except UnicodeDecodeError:
                    raise ValueError(
                        "hide-pngtext 只收文本；二进制内容用 hide-tail（PNG 块里也能塞，但不必）")
                dst, typ, nb = hide_pngtext(path, text, out,
                                           opt("--key", str, "Comment"))
                print(dst)
                if not quiet:
                    sys.stderr.write("已插入 %s 块（正文 %d 字节）\n" % (typ, nb))
                return 0

            if cmd == "hide-lsb":
                dst, nbits, _npix = hide_lsb(path, payload, out)
                print(dst)
                if not quiet:
                    sys.stderr.write("写入 %d 位，占 %d 个像素的 RGB 最低位\n"
                                     % (nbits, -(-nbits // 3)))
                    if read(path)[:8] != b"\x89PNG\r\n\x1a\n":
                        sys.stderr.write(
                            "  原图不是 PNG，像素已转存为新 PNG —— "
                            "JPEG 有损压缩会冲掉最低位，不能原地保存\n")
                    # 二进制 payload 能写进去，但取不回来：`lsb` 是启发式扫描
                    # （找最长可打印片段，遇 NUL 截断），不是精确读取接口。
                    # 「藏的时候成功、取的时候半截」正是这个模块最怕的失败，
                    # 所以必须在这里就说，而不是等用户去 tail/lsb 时才发现。
                    if any(b < 32 and b not in (9, 10, 13) for b in payload):
                        sys.stderr.write(
                            "  ⚠ 内容含控制字符 / NUL：`lsb` 的提取是启发式的"
                            "（找最长可打印片段），取回来会被截断。\n"
                            "    要藏任意二进制请用 hide-tail —— 那才是精确往返的通路\n")
                return 0

            _err("未知子命令：%s" % cmd)
            return 2

        if cmd == "meta":
            info = meta(path)
            for k, v in info.items():
                print("  %-12s %s" % (k, v))
            return 0

        if cmd == "hexdump":
            data = read(path)
            print(hexdump(data, opt("-l", int, 1024)))
            return 0

        _err("未知子命令：%s" % cmd)
        print(__doc__)
        return 2

    except Exception as e:
        _err("出错：%s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
