---
name: stego-toolkit
description: Use when a file (image/audio/zip/document) may hide data — 图片隐写、LSB、png 块、exif、文件尾附加数据、binwalk、zip 伪加密、压缩包注释、音频频谱、摩斯隐写、二维码、CTF misc、ARG 素材取证。Scans magic numbers, dumps trailing data after IEND/EOI, extracts LSB across channels, parses PNG chunks and ZIP structures without external tools, and renders audio spectrograms.
---

# 文件隐写取证

```bash
S=~/.dsh/skills/stego-toolkit/scripts/stego.py
python3 $S <子命令> <文件>
```

| 子命令 | 用途 |
|---|---|
| `binwalk` | 扫描内嵌文件魔数（zip/png/jpg/gzip/pdf/rar/7z/sqlite/ELF/PEM） |
| `tail` | **查文件正式结束符之后还有没有东西**（最常见的一类隐写）；支持 PNG / JPEG / GIF / ZIP / **MP4** |
| `strings` | 抽可打印串，自动标可疑（flag/URL/base64/长 hex/密码字样） |
| `lsb` / `lsbscan` | LSB 提取，rgb/rgba/r/g/b × 最低 2~3 位全扫 |
| `exif` | 元数据 + PNG 文本块（tEXt/zTXt/iTXt） |
| `pngchunks` | 逐个 PNG 块，标出非标准块；文本块直接解成 `Comment = 内容`（中文可读，坏块才退回字节） |
| `zipinfo` | 不依赖 unzip：条目、注释、**伪加密**标志 |
| `unzip` | 用标准库解压（支持 store/deflate） |
| `qr` | zbarimg 识别二维码，**自动放大 2×/4× + 自动反色再试**，扫不出时还会说清原因（分辨率不足 / 大概不是真码） |
| `spec` | ffmpeg 生成频谱图（看藏在音频里的字/摩斯） |
| `grid` | 点阵图切成格子读 bit 流，自动测格宽/相位/阈值，自动拼字节猜编码 |
| `meta` | 类型、大小、熵（熵 >7.9 说明加密或压缩过） |
| `hexdump` | 十六进制 + ASCII 对照 |
| `hide-tail` | **反向**：往结束符后追加数据（出题 / 自测用） |
| `hide-pngtext` | **反向**：插 PNG 文本块（含中文自动转 iTXt） |
| `hide-lsb` | **反向**：写进像素 RGB 最低位，输出固定为 PNG |
| `hide-grid` | **反向**：0/1 位流画成点阵图（唯一不需要输入文件） |

## 七个坑

**① LSB 绝对不能用"整体可打印率"筛选。**
图里藏 20 字节 flag 时，后面几万个字节全是图像噪声，整体可打印率不到 10%，
真正的答案会被直接过滤掉（这个 bug 实测漏掉过 `FLAG{...}`）。
正确做法：找**最长连续可打印片段**，长度 ≥ 8 字节就报。

**② 先查 `tail` 再查 LSB。**
按出现频率排序：文件尾附加数据 > EXIF/文本块 > LSB > 频谱。`tail` 一秒出结果，
而且证据最硬（`PNG IEND` 后面还有 132 字节，直接 hexdump 给你看）。

**③ ZIP 伪加密看"两个 flag 是否一致"。**
伪加密的手法是：中央目录标了"加密"，但局部文件头没标。
`zipinfo` 会并排列出 `local_flags` / `central_flags`，不一致就是伪加密，
把局部头那个 flag 字节改回 0 就能直接解压。

**④ 二维码识别不出，多半是「每模块几个像素」不够，不是「图太小」。**

`zbarimg` 的限制不在图像边长，而在**每个模块占几个像素**。同一张 version 1
二维码（21 数据模块 + 两侧静区 = 29 模块）缩到不同尺寸实测：

| 每模块 | 边长 | 识别 |
|---|---|---|
| 4 像素 | 116px | ✅ |
| 2 像素 | 58px | ✅ |
| 1.5 像素 | 44px | ✅ |
| 1.25 像素 | 36px | ❌ |

所以「100×100 以下就不行」这个说法是错的 —— 44×44 照样能认，反过来
200×200 只要模块够小也一样认不出。`qr` 扫不出时会量出每模块像素数并直说；
真要换就换**更清晰的源**，放大和锐化救不回来：实测同一张码在 JPEG q=10、
对比度压到 110~150、高斯模糊 r=1.8 的情况下都仍能识别，**只有分辨率是真限制**。

**⑤ 反色二维码的失败样子和小二维码一模一样。**
白码黑底（深色背景截图、谜题故意反相、图片走过负片效果）时，zbar 的二值化假设
整个颠倒——本该是深色模块的地方现在是亮的，定位图案找不到，**放大到 4× 也没用**，
这不是清晰度问题。
`qr` 扫不出时会自动反转再试一次，识别成功时打一行「原图是反色的」提示；
`--no-invert` 关掉这条自动重试，`--invert` 则直接按反色扫。

反转要解码像素，走 `canvas_of()` 的分级：PNG 用内置解码器（纯标准库，任何机器都能用），
JPEG 等其它格式依赖 Pillow。两者都缺时会说明原因，不是只丢一句「没识别到」。

**⑤′ 量不出每模块像素数时，只报「量不出来」，不下结论。**

这是 ④ 的兜底：定位图案量出来的宽度不一致时（真实码里同一个值该占六成以上），
说明这张图形态不规整，`qr` 只会说一句「多半是拍歪了或有透视，判断不了分辨率」，
**不会**断言「这不是真的二维码」。

为什么不下这个断言 —— 实测教训：一张**倾斜的真码**（教室场景里手机侧拍，
内容是 `http://www.evvh-yyq-m.top/`），水平扫描穿过被透视压缩的定位图案，
逐行量出的模块宽从 2.3 散到 7，众数只占 **34%**，和「美术画的示意码」的特征
完全重合。当时据此判定「这不是真编码」，是**误报**：那条线索是真的。

把真码判成假码，会让人直接放弃一条真线索，比不给提示有害得多。所以这里宁可
少说一句。反过来，美术画的示意二维码一样会落进「量不出来」——这个方向的错误
是无害的。

> 判断一张图是不是「画的二维码」，靠人眼看三个定位图案的比例更快，工具不下
> 这个结论。

**⑥ 频谱图是音频隐写的主力。**
`spec` 出图后**自己看**——文字、摩斯、坐标轴上的点都要人眼判断，
没有任何算法能替你认。对 ARG 尤其如此（参见 `bilibili-forensics` 里的频谱分析流程）。

**⑦ `hide-tail` 什么格式都收，但 `tail` 只认得五种。**
追加字节不需要理解格式，所以**写入永远成功**；但检测要求能算出「文件的自然
结尾」，而 `tail` 只支持 PNG / JPEG / GIF / ZIP / MP4。往 `.mkv` / `.wav` /
纯文本里藏，`tail` 一定报「没有检测到」—— 那不是没藏进去，是查不出来。

`hide-tail` 会在这种格式上提前警告并给出字节数，照着手工切就行：

```bash
ls -l 原文件 藏过的文件        # 差多少字节，尾部那段就是多少
tail -c 33 藏过的文件          # 直接看那一段
```

判据：**先比文件大小，再决定是不是工具的问题**。大小没变才是真没藏进去。

## 点阵网格（grid）

**什么时候用**：一张小图放大后是「像素方块」，每块一格、每格一色，像是用格子
拼出来的。这类图的信息就是格子本身，`lsb` / `binwalk` 全都不管用，以前只能
靠人一个个数格子。

```bash
python3 $S grid puzzle.png
```

**输出只做一件事：图 → 0/1**。`stdout` 是纯 0/1 点阵（一行一排，不带行号），
网格参数/格宽/得分/阈值这些分析全部走 `stderr`，界面上自动分到「结果框」和
底部提示条两处。

解码不在这里做，交给 codec —— 职责分开，出问题也好定位：

```bash
python3 $S grid puzzle.png | python3 codec.py dec bin -f /dev/stdin
python3 $S grid puzzle.png | python3 codec.py auto    -f /dev/stdin
```

（`codec.py dec bin` 把换行、空格、逗号这些当分隔符忽略，所以**整块点阵直接
粘过去**就行。反过来，行号必须去掉：行号里的 `1`/`0` 会被当成二进制位，`2`-`9`
现在会直接报「含二进制以外的字符」——不会再静默错位。）

**它自己做的事**

1. **选通道**。对 R/G/B 三个通道各跑一次 Otsu，取「类间方差最大」的那个——
   青色底配深蓝块时红通道几乎没差别，绿通道差 200+，选错就全白干。
2. **测格宽和相位**。先算「相邻列的整列差」`prof[x] = Σ_y |G[x+1,y]-G[x,y]|`：
   格子内部是纯色，格线处才有峰。再用两个因子打分——
   `边界平均强度 / 全图平均强度` × `强峰覆盖率`，粗搜 0.25px 步长，再对前 6 个
   候选各自亚像素细化。
3. **取样**。每格取中心 50% 区域的平均色（避开模糊的格线），Otsu 定阈值二值化。
4. **定极性**。`0` 和 `1` 分别对应深色还是浅色，肉眼完全看不出来，所以内部两种
   都试一遍、取能解出可读文本的那个（**只用来定极性，不输出解码结果**）。
   两种都解不出就按默认，并在 `stderr` 提示可以加 `--invert`。
**为什么是这个判据（三个都要，缺一个就翻车）**

- 分母用**全图平均**而不是「内部平均」：边缘锐利的图内部差恒为 0，拿它做分母
  会除零爆炸，挑出格宽 4.1 这种假周期。
- 乘**覆盖率**：边界数一少，几个最陡的点就能把均值刷高（实测选出过「格宽 117」，
  整张图只切 3 格）。强峰只可能来自格线——相邻同色时格线没有峰，反过来不成立——
  靠这条不对称性卡住。
- 粗搜**必须带小数**：缩放过以后格宽是 10.66 这种，整数周期会一路漂移、得分被
  「格宽 32」这种侥幸对齐三个峰的错误周期反超，细化就再也回不去。

**覆盖与已知局限**

| 选项 | 用途 |
|---|---|
| `--cols N` / `--rows N` | 直接指定格数，绕过自动检测 |
| `--cell 12.9x12.9` | 指定格宽/格高 |
| `--off 6.5,12.5` | 指定第一格起点的 x,y |
| `--channel r\|g\|b` | 强制通道 |
| `--threshold N` | 强制二值化阈值 |
| `--invert` | 强制「深色=1」，不再试另一种极性 |
| `--order col` | 按列读位流 |

- **图边缘是留白还是格子内容，靠颜色方差猜**（留白那条方差小）。留白宽度恰好
  接近一格时会判错，用 `--cols`/`--rows` 手动钉住。
- 显式给的 `--threshold` 如果把所有格子判成同一类，会**自动退回 Otsu** 并说明；
  否则输出一整片 `###`，完全看不出哪儿错了。
- 位流不是 8 的倍数时，末尾几位会被丢掉（会提示）。
- 选项缺值或类型不对（`-n abc`、`--out` 后面没东西）会以**退出码 2** 报错并
  说明哪个选项出了问题，不再甩一屏 Python traceback。`opt()` 在 `main()` 的
  `try` **之前**执行，所以这条必须由 `opt()` 自己兜——闭包里没法 return 到调用方。
- 图上如果**另外叠了线**（比如别人截图时画的红色网格）会被当成格线，结果全乱。
  要原始图。
- 输入 PNG 走**内置解码器**（不装 Pillow 也能用），但只支持非隔行；JPEG/WebP/GIF
  要装 Pillow。

**实测**：一张 32×11 格的点阵图，格宽自动测出 12.94px，读 352 位，
`grid | codec dec bin` 一步出结果，0.2 秒内。格宽/相位不用手调，
图边留白被误数成一格时才需要 `--cols` / `--rows` 钉住。

## 写入方向（hide-*）

上面所有命令都是**取证**：把文件里藏的东西挖出来。这四个是反方向 —— 把数据
藏进去，用来出题、自测，或者验证「我以为藏在这儿，工具查得出来吗」。

```bash
python3 $S hide-tail    cover.png --payload "答案在这里"
python3 $S hide-pngtext cover.png --payload "提示：看第三行"
python3 $S hide-lsb     cover.png --payload "FLAG{...}"
python3 $S hide-grid    --payload 0101100111 --cols 5
```

| 命令 | 藏进哪儿 | 立刻用这个验证 |
|---|---|---|
| `hide-tail` | 文件结束符之后（PNG IEND / JPEG EOI / ZIP EOCD） | `tail` |
| `hide-pngtext` | PNG 的 tEXt / iTXt 块（插在 IEND 之前） | `exif`、`pngchunks` |
| `hide-lsb` | 每个像素 R/G/B 的最低位 | `lsb`、`lsbscan` |
| `hide-grid` | 画成一张点阵图（不读输入文件） | `grid` |

通用参数：`--payload 内容`（文本）、`--payload-file 文件`（任意字节，含二进制）、
`--out 路径`（留空 = `原名.hidden.扩展名`）。

### 三条硬约束

**① 绝不覆盖原文件。** 默认在原名后插 `.hidden`；`--out` 指向原文件时**直接
报错**，不是照写。比对走 `realpath`，所以 `./x.png` 与 `x.png`、符号链接都挡得住
—— 这类「看起来不是同一个路径」的写法正是最容易出事的地方。

**② `hide-lsb` 的输出固定是 PNG。** JPEG 走 DCT 有损压缩，写进最低位的数据一
保存就被重新量化冲掉：藏的时候看着好好的，取的时候全是垃圾。所以允许读 JPEG，
但把像素转存成新 PNG，并明确提示一句。**别把 output 再另存成 JPEG。**

**③ 容量不够直接报错，不截断。**

```
藏不下：需要 64008 位，这张 200×100 的图只有 60000 位（200×100×3）。
换大一点的图，或者先把内容压缩
```

静默截断会让人以为藏成功了、取的时候拿回半截数据，比一开始就失败糟得多。

### 各自的能力边界

- `hide-tail` 什么格式都收（追加字节不需要理解格式）。代价是**最好查**：
  `tail` 一秒就出来。
- `hide-pngtext` 只收 PNG —— tEXt/iTXt 是 PNG 专有的块。内容全是 latin-1 时写
  `tEXt`，含中文自动转 `iTXt`（UTF-8）。`--key` 改关键词，默认 `Comment`。
- `hide-lsb` 只用 RGB 三通道，**不做 rgba**：`_png_encode_rgb` 输出的是 RGB，
  写进 alpha 平面的位会在编码时被丢掉，那等于「藏了但取不出来」。容量 =
  宽 × 高 × 3 位。
- `hide-grid` 只收 0/1。要藏文本就先转位流：`codec.py enc bin -t 「文本」`。

### 藏完怎么取

```bash
python3 $S tail   cover.hidden.png      # 结束符之后那串字节
python3 $S exif   cover.hidden.png      # Comment / iTXt 那一行
python3 $S lsb    cover.hidden.png      # 通道=rgb bit=0
python3 $S grid   grid.png | python3 codec.py dec bin -f /dev/stdin
```

`lsb` 对中文 payload 会多打一行 `UTF-8:`。它原本只按 ASCII 找最长可打印片段，
而中文一个字节都不在 32~126 里，于是只报出中文前面那截（`LSB_SECRET_` 而不是
`LSB_SECRET_中文`）—— 看着像只藏了一半。纯 ASCII 时两者等长，不多打，输出和
以前一模一样。

### 一个容易忽略的性质

`hide-tail` 虽然最好查，对 **ZIP** 却有个特别之处：追加在 EOCD 之后，
`unzip` 和资源管理器照样能正常打开（它们读到 EOCD 就停），而 `tail` 能看见
那段数据。要造「看起来完全正常、但多了点东西」的文件，这条最好用。

## 环境依赖

| 功能 | 依赖 | 本机 |
|---|---|---|
| LSB / exif / pngchunks | Pillow | ✅ |
| grid（PNG 输入） | **无**（内置 PNG 解码器） | ✅ |
| grid（JPEG/WebP/GIF 输入） | Pillow | ✅ |
| qr | `zbarimg`（zbar-tools） | ✅ |
| spec | `ffmpeg` | ✅ |
| binwalk / zipinfo / zip 解压 | **无**（纯标准库实现） | ✅ |

本机**没有** `binwalk`、`zsteg`、`steghide`、`exiftool`、`john`，
所以这些能力都自己实现了，别指望命令行工具。

## 典型流程

```bash
python3 $S meta     suspicious.png     # 类型/熵
python3 $S tail     suspicious.png     # 尾附加
python3 $S strings  suspicious.png     # 可疑串
python3 $S exif     suspicious.png     # 元数据/文本块
python3 $S binwalk  suspicious.png     # 内嵌文件
python3 $S lsb      suspicious.png     # 像素位
python3 $S pngchunks suspicious.png    # 非标准块
```

自己藏一个（写完立刻用对面那个命令验一遍，能读出来才算真藏进去了）：

```bash
python3 $S hide-lsb cover.png --payload "FLAG{this_is_it}"
python3 $S lsb      cover.hidden.png
```
