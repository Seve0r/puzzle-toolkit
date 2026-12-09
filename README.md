# puzzle-toolkit

解谜时用的离线工具箱。

## 两种用法

**命令行**（下面所有文档讲的方式），以及**图形界面**：

```bash
python3 ui.py            # 起本地服务并自动打开浏览器
```

Windows 上直接双击 `启动界面.bat`。
手机想用就 `python3 ui.py --host 0.0.0.0`，同一个局域网内访问
`http://<这台机器的IP>:8765/?token=启动时打印的口令` —— 监听非本机地址会
**自动生成口令并打印在终端**。想让口令固定下来（重启不变），用
`python3 ui.py --host 0.0.0.0 --token 你设的口令`，地址就是
`http://<IP>:8765/?token=你设的口令`。浏览器会记住，之后直接开地址就行。

**手机（窄屏）会自动换成竖排布局**：选项卡横向滚动、输入与结果上下堆叠。
参数多的功能（掩码爆破 7 项、点阵 6 项）参数带**默认收起**，点工具栏的
「⚙ 参数 (N)」展开，展开状态会记住。桌面上没有这个按钮，布局也一个像素不变。

界面五个选项卡，就是五个脚本的完整封装：

| 选项卡 | 输入 | 能做什么 |
|---|---|---|
| 编码 | 文本 | 37 种编码的解码/编码、自动识别、识别格式、全试一遍 |
| 古典密码 | 文本 | 凯撒 / 维吉尼亚 / 仿射 / 培根 / 栅栏 / 列置换 / Playfair / ADFGX / 键盘 / T9 等 16 个 |
| 哈希 | 文本 | 识别、字典爆破、**按格式穷举**、XOR、AES、RC4、RSA、JWT |
| 隐写取证 | **文件** | binwalk / LSB / strings / exif / 二维码 / 频谱图 等 17 个，其中 4 个是**反方向**的「藏」（`hide-*`） |
| 进制 | 文本 | 输入一个数，**2..36 共 35 行全部列出**，每行独立可复制；边打边转 |

界面和命令行**用的是同一份代码** —— 它只是 `import` 后调用，所以修了脚本的 bug，
界面会自动跟着变，不存在两边不同步。

三个使用上的注意：

- **`ui.py` 和 `ui_params.py` 必须一起更新**。后者是选项卡与参数表，只换前者会
  导致下拉框空白、按钮点了没反应（新版会明确提示是哪个文件旧了）。
- **隐写取证必须选文件**，输入框会被禁用 —— 那些命令要的是原始字节，
  把 PNG / MP3 当文本读会直接损坏数据。唯一的例外是 `hide-grid`：它的输入是
  一串 0/1 位流，不用选文件，内容填在参数区。
- **产物会直接显示在结果区**并带「⬇ 保存」链接：频谱图、`hide-*` 藏好的新文件
  都不用再去临时目录里翻。图片可以点击放大，非图片（比如追加了数据的 zip）
  只有下载链接，因为它没法当图显示。

## 快速开始

```bash
git clone https://github.com/Seve0r/puzzle-toolkit.git
cd puzzle-toolkit
python3 codec.py auto 'S1VWRVIgTEFOR1VBR0U='
```

## 安装

### Linux / macOS

clone 到任意位置，下面假设 `~/tools/puzzle-toolkit`（换成你自己习惯的路径也行）：

```bash
git clone https://github.com/Seve0r/puzzle-toolkit.git ~/tools/puzzle-toolkit
```

然后用 alias 把它们变成命令。**两步都要先确认，直接用抄来的会失效**：

**① 你用的是哪个 shell？**

```bash
echo $SHELL
```

| 输出 | 改这个文件 |
|---|---|
| `/bin/bash` | `~/.bashrc` |
| `/bin/zsh` | `~/.zshrc`（macOS 默认、很多 Linux 也是） |

**② 仓库实际 clone 在哪？** 下面这个 `D` 必须是你自己的真实路径——
写错的话 alias 会指向一个不存在的文件，命令报 `No such file or directory`：

```bash
D=~/tools/puzzle-toolkit      # ← 改成你实际 clone 的位置
alias codec="python3 $D/codec.py"
alias classic="python3 $D/classic.py"
alias hc="python3 $D/hashcrypto.py"
alias stego="python3 $D/stego.py"
```

验证一下 `D` 对不对：

```bash
ls $D/codec.py     # 能列出来才对
```

改完 `source ~/.zshrc`（或 `~/.bashrc`），或者重开终端生效。

### Windows

仓库是公开的，克隆不需要任何认证。PowerShell：

```powershell
git clone https://github.com/Seve0r/puzzle-toolkit.git "$HOME\tools\puzzle-toolkit"
```

没装 Git 也行：网页上点 **Code → Download ZIP**，解压到 `%USERPROFILE%\tools\puzzle-toolkit`。
**注意别漏掉 `data/words.txt`**，少了它单表替换破解会降级。

只有想往回 push 时才需要认证：`ssh-keygen -t ed25519` 生成密钥，把 `id_ed25519.pub`
的内容贴到 https://github.com/settings/keys ；或者用 GitHub Desktop 登录。

在脚本所在目录为每个脚本建一个 `.cmd`，例如 `codec.cmd`：

```bat
@echo off
py "%~dp0codec.py" %*
```

然后把该目录加入用户环境变量 `Path`，**重新打开终端**。
若 `py` 命令不存在，把上面的 `py` 换成 `python`。

建议先执行一次，避免中文输出报 GBK 错：

```powershell
setx PYTHONUTF8 1
```

### 不装也行

任何系统上这样都能直接跑，不需要配 PATH：

```bash
python3 ~/tools/puzzle-toolkit/codec.py auto 'S1VWRVIgTEFOR1VBR0U='
```

```powershell
py "$HOME\tools\puzzle-toolkit\codec.py" auto 'S1VWRVIgTEFOR1VBR0U='
```

## 怎么喂数据

**优先用 `-f` 从文件读，不要把密文直接塞进命令行。**

```bash
python3 codec.py auto -f cipher.txt
python3 codec.py dec bin -f bits.txt
python3 codec.py enc hex -f picture.png
```

四种情况下 `-f` 是唯一靠谱的方式：

- **多行密文**：cmd 会把粘贴内容里的换行当成命令分隔符，直接执行下一行
- **超长密文**：cmd 单条命令上限约 8191 字符，超出会被**静默截断**
- **含特殊字符**：`$`、`&`、`"` 在 PowerShell 里会被解释掉
- **二进制文件**：只有 `-f` 能拿到原始字节，否则会被 UTF-8 替换成 U+FFFD

生成文件最快的办法：记事本粘贴 → 另存为 → 编码选 **UTF-8**。

三条容易踩的用错：

1. **多行二进制要整段喂**。按行切会切断字符的字节边界，每行都解出半个字。
2. **混合编码不能自动分段**。一份文件里有 base64 + hex + 二进制时，`auto` 只套用一种解码器，得先手工切分、每次喂一段。
3. **二进制文件（图片 / 音频 / 压缩包）用 `stego.py`**，`codec.py` 面向文本。

**输出约定：结果走 `stdout`，错误和诊断走 `stderr`。** 五个脚本一致。

```bash
python3 codec.py dec hex -f cipher.txt > result.txt   # 文件里只有结果
python3 codec.py dec hex bad 2>/dev/null              # 真能静默，不会漏一行
r=$(python3 codec.py dec b64 "$s")                    # 失败时 r 是空的，不是错误文本
```

失败一律带非零退出码（`1` 数据错 / `2` 用法错），`&&`、`set -e`、`if` 都拦得住。
诊断类提示（用了哪对编码、得分、分段还原了几段）也在 `stderr`，加 `-q` 可关。

## 先跑哪个

手上有东西但不确定是什么，先查这张表：

| 看到什么 | 跑什么 |
|---|---|
| Base64 长相（`A-Za-z0-9+/=`） | `codec auto` |
| 纯 `0` 和 `1` | `codec dec bin` |
| `%XX` / `&#x..` / `\u..` | `codec auto` |
| 大量 `0000` 的 8 位分组 | `codec auto`（UTF-32） |
| 点划序列 | `codec auto`（摩斯） |
| 像英语但读不通 | `classic auto` |
| 中文正常但读不通（`缂栫爜娴嬭瘯`） | `codec dec mojibake`，解完还乱就加 `--deep` |
| 一堆生僻汉字但不像中文（`偙偙偼僥僗`） | `codec dec mojibake`（日文按 Shift_JIS 存、被当 GBK 读了） |
| 一份文件里混着几种编码 | 先手工切分，每次喂一段 |
| 一个数要换进制（`ff` ↔ `255`、十进制大数 ↔ hex） | `num.py` |
| 32/40/64 位 hex | `hc identify` → `hc crack`（字典）或 `hc mask`（纯数字/已知格式） |
| 图片 / 音频 / 压缩包 | `stego binwalk` |
| 疑似图片藏东西 | `stego lsbscan` |
| 音频 | `stego spec` |

两点补充：二进制串要整段一起喂，别按行切；`stego lsbscan` 比 `lsb` 更彻底。

每个脚本 `-h` 看完整参数，`docs/` 下有各脚本的详细说明。

## 全部命令

### codec.py —— 编码识别与解码

| 命令 | 说明 |
|---|---|
| `codec auto <文本>` | 自动识别编码并递归剥皮（默认 3 层） |
| `codec brute <文本>` | 每种编码都试一遍，列出所有可读结果 |
| `codec dec <编码名> <文本>` | 用指定编码解码 |
| `codec enc <编码名> <文本>` | 用指定编码编码 |
| `codec list` | 列出全部支持的编码名 |
| `codec dec mojibake <文本>` | 还原乱码（`缂栫爜` → `编码`）。UTF-8 被当 GBK 读、中日韩编码互相误读都认 |
| `codec dec mojibake --deep [N]` | 多层乱码反复还原，直到正常文字占比 ≥ N%（默认 50） |
| `codec dec mojibake --best <文本>` | 数据本身残缺时强制输出最佳猜测，缺失处标 `?`，并给出损失率 |
| `codec dec mojibake --from A --to B` | 显式指定乱码的编码对，不猜（如 `--from gbk --to shift_jis`） |
| `codec enc mojibake <文本> --from A --to B` | **反向：制造乱码**——原文按 B 编成字节、再按 A 解。反向验证的硬判据就是「能不能把结果造回去」 |
| `codec grid <文本>` | 切矩阵枚举读法（行优先/列优先/蛇形/反转），可加 `--rows` `--cols` `--width` |
| `codec convert <数据> -r R [-e E]` | **自己指定「字符编码 + 进制」**。`-r/--radix` 取 2/8/10/16/36，`-e/--encoding` 取 auto/utf-8/gbk/gb18030/big5/shift_jis/ascii/latin-1。`auto` 只表示「工具替你挑了一个能解的」，**不代表这批字节只有这一种读法** |
| `codec enc convert <文本> -r R [-e E]` | **反向**：文本按 `-e` 编码成字节、再转成进制串（`-e` 默认 utf-8）。和 `enc hex` 的区别是字符编码可指定：同一句中文换 GBK 就是另一串字节 |
| `codec blocks <文本>` | 定长块按进制转字节，如 `blocks -w 2 -r 36`（两位 base36 = 一字节） |

`base36` 和 `block36` 不是一回事：前者把**整串**当一个 base36 大整数，
后者每**两位**转一个字节。`6F4M576D…` 这种「像 hex 但掺了 M/K/O/W」的用
`block36`（→ `离开的钥匙`）。`auto` 都能自动认。

支持的编码（base16/32/58/62/64/85/91、hex、二进制、URL、HTML 实体、Unicode 转义、
摩斯、和文摩斯、盲文、gzip/zlib/bz2、UTF-16/32、GBK、punycode、mojibake…）去重后
共 **37 个编码概念**，其中 **35 个是双向的**（`enc` 能编回去）；
只有 `braillebits`（8 点位串多视图）是单向的。
`mojibake` 和 `convert` 的反向也要额外参数（编码对 / 字符编码），所以不进
`codec list` 的统计，而是单独写成 `enc mojibake --from A --to B` /
`enc convert -r R -e E`。
`utf16` / `utf32` / `uu` / `gzip` 的编码结果不是可读文本，用 latin-1 承载，
接着套一层 `enc b64` 或 `enc hex` 就能复制走。
完整列表用 `codec list`。

**这四种「进制编码」怎么选**（按输入形态，不按进制名）：

| 输入长这样 | 选 | 切法 |
|---|---|---|
| `65 32 87 72` | `dec` | 每个数 = 一个字节，必须有空格分隔 |
| `11100111 10100110` | `bin` | 8 位 = 一字节，空白可有可无 |
| `4132 4157` / `41324157` | `hex` | 2 位 = 一字节，空白可有可无 |
| `101 40 127` | `oct` | 每个数 = 一个字节，要分隔 |

**别和 `num.py` 混**：`255 → ff` 是**一个数**换写法，用 `num.py`；
`72 101 108 108 111 → Hello` 是**一列数**变字节，用 `codec dec dec`。
判据：结果是文本用 codec，结果还是个数用 num.py。

位宽不对是**报错**，不是补零（`dec hex 61626` → 「位数是奇数」；`dec bin 0100000`
→ 「不是 8 的倍数」）。补零等于替你猜一个字节，猜错还会静默改掉数值。
`dec bin` 也不会删末尾的 `\x00`——NUL 是数据。

### classic.py —— 古典密码

| 命令 | 说明 |
|---|---|
| `classic auto <文本>` | 全部手法跑一遍，按英文契合度排序 |
| `classic caesar [--key N] <文本>` | 凯撒；不给 key 就 26 种全爆破 |
| `classic vigenere --key K <文本>` | 维吉尼亚，`--enc` 加密 |
| `classic vigcrack <文本>` | 维吉尼亚无密钥破解（IC 定长 + 逐列频率） |
| `classic affine [--a N --b N] <文本>` | 仿射；不给参数就 312 种全爆破 |
| `classic sub <文本>` | 单表替换爬山法破解（需 ≥300 字母才可靠） |
| `classic bacon [--old] <文本>` | 培根密码，也吃大小写隐写 |
| `classic railfence [--rails N] <文本>` | 栅栏；不给栏数就全爆破 |
| `classic columnar [--key K] <文本>` | 列置换；不给 key 就按长度爆破 |
| `classic atbash <文本>` | Atbash（反字母表） |
| `classic a1z26 <文本>` | A1Z26（1–26 ↔ a–z），`--enc` 反向 |
| `classic polybius <文本>` | 波利比奥斯方阵（I/J 合并），`--enc` 反向 |
| `classic playfair --key K <文本>` | 普莱菲尔方阵，`--enc` 加密，`--clean` 去掉填充 x |
| `classic adfgx --key K [--trans K] <文本>` | ADFGX 方阵 |
| `classic keyboard [--layout qwerty\|dvorak\|azerty] <文本>` | 键盘错位还原 |
| `classic t9 <文本>` | 手机九宫格；解码列候选，`--enc` 出数字串 |
| `classic pigpen [--variant V] <文本>` | 猪圈密码（共济会符号）；符号与字母双向，`--variant` 选 9 种变体 |

上表里除了 `auto` / `vigcrack` / `sub`（本身就是破解器），其余 **13 个都可逆**，
加 `--enc` 就是加密方向。加密 `caesar` / `affine` 要显式给参数。

`pigpen` 比较特别：它是**双向同一入口**，不需要 `--enc`。输入是符号就解成字母、
是字母就编成符号（界面里也是实时自动判方向）。图形在终端里用近似字符表示
（井字组借制表符、X 组借三角），带点符号加中点后缀 —— 猪圈符号本身没有
Unicode 编码，这串字符只是能看能粘的替代品：

```bash
classic.py pigpen --enc "HELLO WORLD"     # ⊓ □ └· └· ⊏·  ▽· ⊏· ┌· └· ⊐
classic.py pigpen "⊓ □ └· └· ⊏·  ▽· ⊏· ┌· └· ⊐"    # HELLO WORLD
```

变体是**同一套 26 个图形按不同顺序填进 A–Z**，`--variant` 可选
`original` / `rot-cross` / `grid-cross` / `dotted` / `cross` / `sandi` /
`sandi-rot` / `agrippa` / `labuse`。后两种不是 26 个字母全用（agrippa 缺
J K Q U，labuse 缺 W X Y Z），碰不到的图形解出来是 `?`。

### hashcrypto.py —— 哈希与现代密码

| 命令 | 说明 |
|---|---|
| `hc identify <哈希>` | 猜测哈希类型（长度 / 字符集 / 前缀） |
| `hc hash <算法> <文本>` | 计算哈希（也可 `hc hash <文本> --algo md5`） |
| `hc crack <哈希> [--algo A] [--wordlist F] [--rules]` | 字典爆破，不给 algo 就自动识别 |
| `hc mask <哈希> --len 8 --charset digits` | **按格式穷举**（掩码爆破），多进程；`--mask "?d?d?d?d"` 写法同 hashcat |
| `hc xor <数据> [--key HEX \| --key-str TEXT]` | 单字节全试 / 指定 key 异或 / 多字节自动 |
| `hc repeat-xor <文件>` | 检测重复密钥 XOR 并还原密钥 |
| `hc aes --key HEX [--iv HEX] [--mode cbc\|ecb\|ctr\|gcm] <数据>` | AES 解密，`--enc` 加密 |
| `hc rc4 --key TEXT <数据>` | RC4 |
| `hc rsa --n N --e E [--c C] [--d D]` | RSA 解密与常见攻击 |
| `hc jwt <token> [--crack]` | 解析 JWT；按 `alg` 爆破 HS256/384/512 密钥 |
| `hc list` | 列出识别的哈希类型 |

### stego.py —— 文件隐写取证

| 命令 | 说明 |
|---|---|
| `stego binwalk <文件>` | 扫描内嵌文件特征 |
| `stego tail <文件>` | 检测文件尾附加数据（PNG IEND / JPEG EOI / GIF trailer / ZIP EOCD / **MP4 box 链**之后） |
| `stego strings <文件> [-n 6]` | 可打印字符串，标出可疑项（flag / URL / base64 / 长 hex） |
| `stego lsb <图片>` | 逐通道 LSB 提取 |
| `stego lsbscan <图片>` | 更彻底：1~3 位、6 种通道组合 |
| `stego exif <图片>` | 读元数据（EXIF / PNG 文本块 / 注释） |
| `stego pngchunks <png>` | 列出 PNG 每个块，标出可疑块；文本块直接解成 `Comment = 内容`（中文可读） |
| `stego zipinfo <zip>` | 不依赖 unzip：列条目、注释、伪加密标记 |
| `stego unzip <zip> [--out 目录]` | 解压到目录（只支持 store/deflate，加密条目跳过，带路径越界防护） |
| `stego hexdump <文件> [-l N]` | 十六进制查看 |
| `stego qr <图片> [--all] [--no-invert]` | 识别二维码/条形码，`--all` 放大 2×/4× 重试；**扫不出自动反色再试**，还扫不出会说明原因（每模块像素数不足 / 大概不是真码） |
| `stego spec <音频> [--out 图.png]` | 生成频谱图（看隐藏的摩斯/文字） |
| `stego grid <图片>` | 点阵图切成格子，自动测格宽/相位/阈值，输出 **0/1 点阵**（分析走 stderr），解码交给 `codec dec bin` |
| `stego meta <文件>` | 文件类型 + 尺寸 + 熵 |
| `stego hide-tail <文件> --payload 文本` | **藏**：往结束符后追加数据；`--payload-file` 可藏二进制 |
| `stego hide-pngtext <png> --payload 文本` | **藏**：插 PNG 文本块（含中文自动用 iTXt），`--key` 改关键词 |
| `stego hide-lsb <图片> --payload 文本` | **藏**：写进像素 RGB 最低位，输出固定为 PNG |
| `stego hide-grid --payload 0101 --cols 5` | **藏**：0/1 位流画成点阵图（唯一不需要输入文件的） |

`--payload 内容` / `--out 输出路径` 四个都通用。但 **`--payload-file 文件` 不是四个都通用**，
能取回什么取决于配套的检测命令：

| 命令 | `--payload-file` | 藏完能取回什么 |
|---|---|---|
| `hide-tail` | ✅ 任意字节 | **任意二进制**（`tail` 原样切出尾部那段） |
| `hide-pngtext` | ⚠ 仅 UTF-8 文本 | 文本（塞二进制会明确失败） |
| `hide-lsb` | ✅ 能写入 | **只有文本** —— `lsb` 是启发式扫描，遇 NUL 截断、只出可打印片段 |
| `hide-grid` | ❌ 不支持 | 只收 0/1 位流的文本（`--payload`），不认文件 |

**默认输出 `原名.hidden.扩展名`，绝不覆盖原文件**；`--out` 指向原文件（含**硬链接**）
会直接报错。默认名已存在时自动退让成 `原名.hidden-2.png`，不会盖掉上一次藏的产物。

`hide-grid` 不需要输入文件，默认输出 `grid.hidden.png`，并且会把能 100% 取回的
参数直接打进提示条（`--cols N --rows M --cell C --off x,y`）—— 点阵图自动检测在
「第一列恰好全同色」时与纯留白无法区分，照抄这行最稳。

### num.py —— 进制转换

| 命令 | 说明 |
|---|---|
| `num.py <数>` | 列出 `dec` / `hex` / `bin` / `oct` 四种形式 |
| `num.py <数> --to 16` | 转成指定进制（2..36） |
| `num.py ff --from 16` | 指定输入进制；不给就按 `0x`/`0b`/`0o` 前缀或字面猜 |
| `num.py <数> --pad 8` | 补零到 8 位（点阵位流 / 定长字段往返**必须**） |
| `num.py <数> --upper` | 大写字母：`FF` |
| `num.py <数> --prefix` | 带前缀：`0xff` |
| `num.py -f nums.txt --to 16` | 批量，每行一个数（也可直接管道喂） |

**数值视角，不做字节流编解码**——这条线要分清：

| 你想要的 | 用哪个 |
|---|---|
| 一个数换种写法（`ff` ↔ `255`） | `num.py` |
| 字节序列 ↔ 文本（`48656c6c6f` ↔ `Hello`） | `codec dec hex` |

`codec` 里的 hex/bin/dec 是「字节流编解码」，它做不到 `255 → ff`。
大整数直接吃（Python 的 int 没有位宽上限），`--from`/`--to` 支持 2..36
（36 = `0-9` + `a-z`，符号用完为止；再往上属于编码，用 codec）。

### 通用选项

| 选项 | 适用 | 说明 |
|---|---|---|
| `-f, --file <路径>` | codec / classic / hc | 从文件读输入，二进制安全。多行/超长/带特殊字符时**必须用这个**。`stego` 的文件直接作位置参数，不需要 `-f` |
| `-q, --quiet` | 全部 | 只输出结果，不要解释 |
| `--depth N` | `codec auto` | 递归剥皮层数，默认 3 |
| `--best` | `codec dec mojibake` | 数据本身残缺时，强制输出最佳猜测，缺失处标 `?` |
| `--from A --to B` | `codec dec mojibake` | 显式指定乱码的编码对（源 → 目标），跳过猜测 |
| `--katakana` | `codec dec wabun` | 输出片假名（默认平假名） |
| `--enc` | `classic` / `hc` | 编码方向（默认解码） |
| `-h, --help` | 全部 | 看完整参数 |

### ui.py —— 图形界面

浏览器版的界面，封装了上面五个脚本。不是命令，是个服务：

| 命令 / 选项 | 说明 |
|---|---|
| `python3 ui.py` | 起服务并自动打开浏览器（默认 `http://127.0.0.1:8765/`） |
| `--port N` | 换端口 |
| `--host 0.0.0.0` | 允许局域网/公网访问。**没给 `--token` 会自动生成随机口令并打印** |
| `--no-browser` | 不自动开浏览器（远程/调试用） |
| `--token 口令` | 启用访问口令，**固定**（重启不变）。地址加 `?token=口令` |
| `--token`（不带值） | 同上，但每次启动**随机生成**并打印到终端 |

口令走 `X-Token` 头或 `?token=` 查询串，校验用 `hmac.compare_digest`。
页面会把它存进 `localStorage`，所以只需第一次带，之后直接开地址。

**监听非本机地址时口令是强制的**：`0.0.0.0`、`::`、局域网 IP 都算在内，
没给 `--token` 就自动生成一个随机口令打印出来。只有监听 `127.0.0.1`
（默认）才是无口令的本机自用模式。

单次请求体上限 64 MB、socket 超时 30 秒。传文件时界面会把整个文件转成
base64 塞进请求（体积涨 4/3），所以**界面上限约 48 MB 的文件**，再大就用
命令行——命令行没有这个限制。超时是「停滞超时」而不是总时长：持续在传就
不会断，卡住 30 秒不动才断。

依赖 `ui_params.py`（选项卡与参数表），两个文件必须一起更新。
各选项卡的功能与前面命令行那张表一一对应，只是把参数变成了输入框。

## 数据完整性

解出来带替换字符 `�`（U+FFFD），说明**原始数据本身缺字节**，不是脚本的问题。

- 干净解出 → 结果可信
- 带 `�` → 回头找更原始的来源（原帖、原始文件、更早的截图）

这条对任何编码都成立：base64 被截断、hex 是奇数长度、mojibake 缺字节，都会表现成 `�`。

`dec mojibake` 会把损失率算出来：0% 才认定还原成功，超过 2% 直接报错，而不是猜一个最像的硬输出。
例外是中日韩编码互相误读那一类——它本来就不该有损失，判据换成「结果是否显著更像正常文字」，
命中时会打一行 `[跨编码]` 告诉你用了哪对编码。

**输入本身带 `�` 时**（复制/转存时就丢了字节，不是解码产生的）走**分段还原**：
按 `�` 切开分别解，能救的救回来、救不了的留标记。缺几个字节不至于全丢，
`--best` 还会把缺失处显示成 `?` 更好读。

## 关于词表

`classic.py` 的单表替换破解、`hashcrypto.py` 的字典爆破需要英语词表。按顺序找第一个可用的：

1. 环境变量 `PUZZLE_WORDLIST` 指定的文件
2. 仓库内 `data/words.txt`（约 1500 个常用词，随仓库分发）
3. 系统词典 `/usr/share/dict/words` 等（Linux / macOS）

Windows 上不存在 `/usr/share/dict`，会直接用 `data/words.txt`，功能正常。
如果一份词表都找不到，程序会在 stderr 明确提示"评分已退化为 bigram"，
不会静默降级。

想要更强的爆破能力，指向更大的字典即可：

```bash
export PUZZLE_WORDLIST=/path/to/rockyou.txt
```

Debian / Ubuntu 默认不装系统词典，需要的话：

```bash
sudo apt install wamerican
```

## 更新

```bash
git pull
```

或者网页上点 **Code → Download ZIP** 覆盖解压。**注意 ZIP 里 `data/words.txt` 要一起换**——
只更新 `.py` 会导致词表缺失，单表替换破解的准确率会下降（程序会提示降级）。

仓库是公开的，也可以单独下某个文件，不用克隆：

```bash
curl -O https://raw.githubusercontent.com/Seve0r/puzzle-toolkit/main/codec.py
```

> 国内直连 `raw.githubusercontent.com` 经常超时（curl 返回 000，不是 404）。
> 挂代理即可：`curl -x http://127.0.0.1:7897 -O https://raw.githubusercontent.com/...`

## 目录结构

```
puzzle-toolkit/
  codec.py        编码识别与解码
  classic.py      古典密码
  hashcrypto.py   哈希与现代密码
  stego.py        文件隐写
  num.py          进制转换（数值视角）
  data/words.txt  内置英语词表（约 1500 常用词）
  docs/
    codec.md      ← codec.py 的详细说明（使用者视角：怎么用）
    classic.md    ← classic.py
    hashcrypto.md ← hashcrypto.py
    stego.md      ← stego.py
    num.md        ← num.py
    structure.md  ← 各脚本的代码结构图（维护者视角：改哪一段）
    testdata-prompt.md ← 让 AI 生成测试数据集的提示词
  tools/
    check_all.py       ← **一条命令跑完所有校验**（双副本 / 结构图 / 回归 / 往返）
    check_structure.py ← 校验结构图与代码是否一致（默认只读，`--fix` 可回写）
    check_sync.py      ← 校验仓库版与 skill 版两份副本是否一致（只读）
    bench.py           ← 性能基准（计时 + 结果摘要比对）
    bench_baseline.json ← 基线，绑着测它的机器（CPU/核数/OS/Python 都记了）
  CHANGELOG.md    更新日志
```

**`tools/check_all.py`**：改完代码跑这个就够了 —— 它依次跑双副本、结构图、
回归数据集、`hide-*` 往返四项，任一项红就立刻停下并打印完整原因。

```bash
python3 tools/check_all.py      # 全绿退出 0
python3 tools/check_all.py -v   # 连每步的完整输出一起打出来
```

（`tests/roundtrip.py` 就挂在它下面。那四个 `hide-*` 命令的价值全在往返，
`tests/run.py` 的「一条用例 = 跑一条命令」模型表达不了，所以单独一份。）

**`tools/check_structure.py`**：结构图里全是硬编码行号，改一行代码就可能集体漂。
这个脚本按 `ast` 重算一遍再和文档比对：

```bash
python3 tools/check_structure.py        # 一致 → 退出码 0；有漂移 → 1 并列出差异
python3 tools/check_structure.py -v     # 逐项列出对比
python3 tools/check_structure.py --fix  # 按实测值改回去，改完自动复查
```

它查四类：脚本总表（行数 / 顶层对象 / 分区 / 最长函数）、各章节分区表的行范围、
正文里「N 行 / M 个顶层对象」那几句、以及散落在正文中的 `函数名（L数字）`。

默认只读。加 `--fix` 才会写文档——数字全部由 `ast` 算出来，不靠人眼对齐；
这套偏移手算已经漏过三次（codec 的 main、ui 的 8 处行号、classic 整张分区表）。

**`tools/check_sync.py`**：如果你把本仓库同时装成了 dsh skill（`~/.dsh/skills/`），
两边是**各存一份副本**。分叉的后果很隐蔽——在 dsh 里跑和在终端里跑结果不同，
而文档缺了完全没动静。这个脚本比对那 11 对文件（5 个脚本 + 词表 + 5 个文档）：

```bash
python3 tools/check_sync.py           # 11 对逐个比对
python3 tools/check_sync.py -v        # 逐项列出
```

分叉时会说清各多少行、哪边独有几行。**「skill 独有」那项要当心**：同步靠 `cp`
覆盖，skill 里有而仓库没有的内容会被静默删掉，所以它单独列为警告。

**`tools/bench.py`**：性能基准。和 `tests/run.py` 分工——后者断言「行为对不对」，
前者度量「跑得快不快」，**同时校验结果没变**（优化前后摘要必须一致，否则「变快」
很可能是拿正确性换的）。

```bash
python3 tools/bench.py                     # 跑一遍全部（约 30 秒）
python3 tools/bench.py --list              # 列出基准项
python3 tools/bench.py --quick             # 缩小规模，改代码时自查用
python3 tools/bench.py --save base.json    # 存基线
python3 tools/bench.py --compare base.json # 跟基线比
```

它按五条原则保证数字可信：固定随机种子（每次工作量一致）、重复取中位数、
记录结果摘要、**报噪音水平**，以及**记住是哪台机器测的**。每项有自己的波动
范围——1.7 秒的任务散布约 2%，0.4 毫秒的任务能差 16%——阈值以内的差异会标成
「无显著差异」，不算改善。

`--save` 会把 CPU 型号、逻辑核数、OS、Python 版本一起写进基线的 `machine`
字段。`--compare` 发现当前机器和基线不是同一台时，**只校验结果摘要、不判
快慢**，并把哪几项不同列出来——因为「换了台慢机器」和「代码退化了」在纯耗时
表格里长得一模一样。摘要本身是机器无关的，所以那部分照常校验。

仓库里那份 `tools/bench_baseline.json` 是在 AMD Ryzen 9 8940HX（32 逻辑核，
Linux）上测的。在这台机器之外想拿耗时下结论，先重新 `--save`。


## 依赖

Python 3.8+。

五个脚本里有四个是**纯标准库**（`codec` / `classic` / `hashcrypto` / `num`），
`stego` 除 `qr` / `spec` 外也是纯标准库（PNG 内置解码器，不装 Pillow 也能读）。

两个功能依赖外部命令，缺了不影响其余部分：

- `stego.py qr` 需要 `zbarimg`
- `stego.py spec` 需要 `ffmpeg`
