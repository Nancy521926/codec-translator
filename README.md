# 常用编码转译工具 · Codec Translator

An offline Windows desktop tool for everyday encoding/decoding: Base64, URL, Hex, Unicode, HTML entities, JSON escapes, JWT header/payload decoding, MD5/SHA hashes with a local weak-password lookup, AES-128/192/256 encrypt/decrypt with a user-supplied key, index-table string deobfuscation, text encoding detection and file-type-aware saving. Single-file Python + tkinter, no network, no telemetry.

一个离线的 Windows 桌面小工具：粘贴文本或选择文件，做常见编码 / 解码，也可以自填密钥做 AES 加解密、按索引表还原被插入干扰字符的混淆串；结果可直接回显、复制，或按智能扩展名保存成文件。

- 获取：`git clone https://github.com/Nancy521926/codec-translator.git`，放在任意目录都能跑
- 运行环境：Windows + Python 3（只依赖标准库，不需要安装任何第三方包；如果本机装了 pycryptodome 或 cryptography，AES 会自动用它们加速，没装就用内置的纯 Python 实现）
- 不联网，不上传任何内容

## 怎么启动

双击 **`start-无弹窗版.pyw`**（无黑框，直接出界面）。

也可以双击 `start.bat`（效果相同，批处理窗口会闪一下）。

如果打不开或想看报错，双击 **`start-debug.bat`**，它会在命令行窗口里运行并保留错误信息。

> `编码转译工具.py` 是主源码；直接双击它会带一个控制台窗口，日常用 `start-无弹窗版.pyw` 或 `start.bat`。

## 输入方式

界面左侧有两个页签：

1. **粘贴文本** —— 直接粘贴，结果在右侧文本区直接回显。
2. **选择文件** —— 选一个任意文件，显示大小、类型、文本编码和预览；执行时读取完整文件。二进制文件也能做 Base64 / Hex 编码和哈希。

## 支持的转译

| 分组 | 操作 |
|------|------|
| 智能 | 智能识别（自动解码）：自动判断 Data URI / Unicode / URL / HTML / Hex / Base64；认出一整串无分隔的 32/40/64/128 位十六进制、且解出来不像文本或文件头时，判定为 MD5 / SHA-1 / SHA-256 / SHA-512 摘要，直接说明「不可解码」而不是吐一个 `.bin` |
| Base64 | 编码（可带 Data URI 前缀）、解码（支持 URL-safe、去 PEM 头尾、补全 `=`） |
| JWT | 按 `header.payload.signature` 拆段，解出头部与负载 JSON（自动补填充），标注 `exp` 是否过期；智能识别遇到 JWT 自动命中 |
| URL | 编码、解码（支持 `%XX`、`%uXXXX` 和表单模式 `+` ↔ 空格） |
| Hex | 编码、解码（支持空格、换行、逗号、`0x`、`\x`） |
| Unicode | 转义为 `\uXXXX`（emoji 自动用代理对）、还原 `\uXXXX` / `\UXXXXXXXX` / `\xXX` |
| HTML | 实体编码、实体解码（含 `&#...;` 数字实体） |
| JSON | 字符串转义、反转义（自动去掉首尾引号） |
| 哈希 | MD5、SHA-1、SHA-256、SHA-512（文本按 UTF-8，文件按原始字节）；**哈希反查**：粘一串摘要，用本地字典还原常见弱口令原文 |
| AES 加解密 | 自己填密钥做 AES-128 / 192 / 256 加密或解密：模式 CBC / ECB / CFB / OFB / CTR；CBC / ECB 用 PKCS7 填充，CFB / OFB / CTR 不填充；加密输出 Base64 或 Hex；解密自动识别 Hex / Base64 / Data URI；支持文本和文件 |
| 去索引混淆 | 粘混淆串 + 索引表（`[[24,"v"],[16,"6"]]` 或 `[24,16,12,0]`），按下标从原串删掉插入的干扰字符还原原串；索引表留空时可从整段 JS 调用里自动提取 |
| 文本编码 | 识别文件是 UTF-8 / UTF-16 / GBK / GB18030 / Big5；也可把粘贴文本转成 GBK 字节保存 |

## AES 加解密怎么用

选「AES 加密（自填密钥）」或「AES 解密（自填密钥）」时，工具栏会多出一行：**AES 密钥**、**IV**、**模式**、**输出**。

- **密钥**：16 / 24 / 32 字节分别对应 AES-128 / AES-192 / AES-256；直接写文本（按 UTF-8 算字节）或写 `hex:` 前缀后面跟十六进制（例如 `hex:00112233445566778899aabbccddeeff`）。
- **IV**：16 字节，写法和密钥一样；留空按 16 字节全 0 处理；ECB 模式不用 IV（输入框会自动禁用）。
- **模式**：默认 CBC。CBC / ECB 会自动做 PKCS7 填充与去填充；CFB / OFB / CTR 是流模式，不加也不去填充。
- **输出**（仅加密）：Base64（默认）或 Hex。
- **解密**：粘贴 Hex 或 Base64 密文都行，Data URI 前缀和 PEM 头尾会自动忽略；也可以切到「选择文件」直接解二进制密文。密钥 / IV / 模式不对时会提示去填充失败。

## 去索引混淆怎么用

有些前端会把字符串打散：在原文里插几个干扰字符，再把「插进去的下标 + 那个字符」作为索引表放在调用旁边，形如 `_0xabc("aGVs7bG8gd29ykbGQ=", [[13,"k"],[4,"7"]])`。选「去索引混淆还原（按索引删字符）」：

- 输入区粘混淆串 `aGVs7bG8gd29ykbGQ=`
- 工具栏「索引表」填 `[[13,"k"],[4,"7"]]`（也可以只写 `[13,4]`、`13,4`、`13 4` 这些纯下标形式），执行 → 得到 `aGVsbG8gd29ybGQ=`；再点「结果 → 输入」，用「智能识别 / Base64 解码」继续得到 `hello world`
- 索引表留空时，可以把整段 JS 调用（含混淆串和 `[[下标,"字符"], ...]`）直接粘进输入区，会自动拆出混淆串和索引表
- 索引表里的字符会和原串下标处逐个比对，对不上会报错提示（常见原因：拿错串、下标从 1 开始、索引表属于另一处调用）

## 结果与保存

- **文本结果**：直接显示在右侧，可「复制结果」「保存为文件」「结果 → 输入」继续二次转译。
- **二进制结果**：文本区显示格式说明和十六进制预览，点「保存为文件」写出原始字节。
- **哈希摘要**：整串十六进制如果长度正好是 16 / 20 / 32 / 64 字节、又没有空格或 `0x` 前缀、解出来也不像文本或已知文件头，会判定成摘要并提示算法名。真要那几字节原始数据，手动选「Hex 解码」。
- **哈希反查**：判定成摘要后自动跑本地字典，命中就直接告诉你原文（例如 `E10ADC…883E` → `123456`，`8C97677E…DAACA` → `1qaz2WSX`）。字典 = 约 260 个常见弱口令（含国内弱口令）+ SecLists `10k-most-common`（MIT）Top10000 词表（lzma 压缩内嵌）；每个词试 原样 / 首字母大写 / 全大写 并拼 33 种数字/符号后缀，底座词和 5 字母以内的短词还做 ASCII 字母大小写全排列（如 `1qaz2wsx` → `1qaz2WSX`），最后补 6 位以内的纯数字（含前导零）。全程离线，命中常见词通常 0.1 秒内，最慢一枪（全扫完没命中）约 4～5 秒。查不到不代表没原文，只说明不在这个范围里。
- **智能扩展名**：保存时按文件头识别真实类型，自动给出建议文件名和扩展名：
  - 图片：png / jpg / gif / webp / bmp / ico / tif / heic / avif
  - 文档：pdf / docx / xlsx / pptx / doc
  - 压缩包：zip / rar / 7z / gz / bz2 / xz
  - 程序与数据：exe / elf / apk / jar / class / wasm / sqlite / der
  - 音视频：mp3 / flac / ogg / wav / mp4 / mov / m4a / mkv
  - 文本：txt / json / xml / html
- 例如：把 `photo.png` 做 Base64 编码，建议保存为 `photo.base64.txt`；把以 `.base64` 结尾的文件解码，识别出 PNG 就建议 `photo.png`。
- 保存对话框里可以改文件名、换目录、改扩展名。

## 快捷键

- `Ctrl + Enter`：执行转译
- `Ctrl + S`：保存结果

## 文件结构

```
codec-translator\
  编码转译工具.py    主程序（单文件，全部逻辑都在里面）
  start-无弹窗版.pyw 无黑框启动器（双击这个）
  start.bat          备用启动（pyw，批处理会闪一下）
  start-debug.bat    排错启动（保留控制台和报错）
  LICENSE            MIT
  .gitignore         忽略缓存和日志
  .gitattributes     固定 .bat 为 CRLF、.py/.pyw 为 LF
  README.md          本说明
```

源码就是 `编码转译工具.py`；`start-无弹窗版.pyw` 只是无黑框启动器。

## 常见问题

**双击 bat 没反应 / 提示找不到 Python**
安装 Python 3（安装时勾选 “Add Python to PATH”），确认命令行里能运行 `py -3 --version`。

**界面模糊或太大**
程序会按系统 DPI 自动缩放；如仍不合适，可在 Windows「显示设置 → 缩放」里调整。

**保存时扩展名不对**
二进制结果以文件头识别为准；极少数自定义格式会显示为 `.bin`，保存时手动改扩展名即可。

**大文件**
文本区最多预览 128 KB、显示结果最多 20 万字符；执行和保存都使用完整内容，不受预览限制。哈希和 Base64 对几十 MB 的文件也能正常工作，只是需要稍等。
