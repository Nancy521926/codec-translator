# -*- coding: utf-8 -*-
"""
常用编码转译工具
================
离线运行的 Windows 桌面小工具：
  · 输入：粘贴文本 / 选择文件
  · 转译：Base64、URL、Hex、Unicode、HTML 实体、JSON 转义、哈希、AES 加解密、索引去混淆、文本编码识别
  · 输出：文本直接回显；二进制自动识别类型，按对应扩展名智能保存

只依赖 Python 3 标准库（tkinter）。不联网。
（装了 pycryptodome / cryptography 时 AES 会自动用它们加速，没装就用内置实现。）
"""

import base64
import binascii
import hashlib
import html as html_lib
import io
import json
import lzma
import os
import re
import struct
import sys
import time
import traceback
import zipfile
from urllib.parse import quote, quote_plus, unquote_to_bytes

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_TITLE = '常用编码转译'
APP_VER = '1.0'
DISPLAY_LIMIT = 200_000
PREVIEW_LIMIT = 128 * 1024
DETECT_LIMIT = 64 * 1024

BG = '#eef2f8'
CARD = '#ffffff'
INK = '#17213a'
INK2 = '#5a6784'
INK3 = '#8c97ad'
LINE = '#dbe3f0'
BRAND = '#2158d8'
BRAND_DARK = '#173f9e'
GREEN = '#0f8a52'
RED = '#c0392b'
AMBER = '#a56a00'

FONT = ('Microsoft YaHei UI', 10)
FONT_SM = ('Microsoft YaHei UI', 9)
FONT_BOLD = ('Microsoft YaHei UI', 10, 'bold')
MONO = ('Consolas', 10)
MONO_SM = ('Consolas', 9)

UI_SCALE = 1.0


def px(n):
    return max(1, int(round(n * UI_SCALE)))


class ToolError(Exception):
    pass


class Source:
    def __init__(self, kind='text', text='', raw=b'', filename='', path='',
                 encoding='UTF-8', is_binary=False):
        self.kind = kind
        self.text = text
        self.raw = raw
        self.filename = filename
        self.path = path
        self.encoding = encoding
        self.is_binary = is_binary

    @property
    def display_name(self):
        return self.filename or '粘贴文本'


class Result:
    def __init__(self, text=None, data=None, ext='txt', kind='文本', note='', suffix=''):
        self.text = text
        self.data = data
        self.ext = ext
        self.kind = kind
        self.note = note
        self.suffix = suffix

    @property
    def binary(self):
        return self.data is not None


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------

def human_size(n):
    if n < 1024:
        return '%d B' % n
    v = float(n)
    for unit in ('KB', 'MB', 'GB', 'TB'):
        v /= 1024.0
        if v < 1024 or unit == 'TB':
            if v < 100:
                return '%.1f %s' % (v, unit)
            return '%.0f %s' % (v, unit)
    return '%d B' % n


def text_score(s):
    """粗略判断一串字符是不是正常文本（0~1）。"""
    if not s:
        return 1.0
    n = min(len(s), 20000)
    bad = 0
    for ch in s[:n]:
        o = ord(ch)
        if o < 32 and ch not in '\r\n\t\f':
            bad += 1
        elif 0xE000 <= o <= 0xF8FF:
            bad += 1
        elif 0xFFF0 <= o <= 0xFFFF:
            bad += 1
    return 1.0 - (bad / float(n))


def decode_head(raw):
    """解码文件开头；允许结尾是半个多字节字符。"""
    for trim in range(4):
        part = raw[:len(raw) - trim] if trim else raw
        if not part:
            continue
        try:
            return detect_encoding(part)
        except ToolError:
            continue
    raise ToolError('无法识别为文本')


def detect_encoding(raw):
    if not raw:
        raise ToolError('文件是空的')
    if raw.startswith(b'\xef\xbb\xbf'):
        try:
            return raw[3:].decode('utf-8'), 'UTF-8 (BOM)'
        except UnicodeDecodeError:
            raise ToolError('UTF-8 BOM 之后不是合法的 UTF-8 内容')
    if raw.startswith(b'\xff\xfe') or raw.startswith(b'\xfe\xff'):
        try:
            return raw.decode('utf-16'), 'UTF-16'
        except UnicodeDecodeError:
            raise ToolError('UTF-16 解码失败')

    nul = raw.count(b'\x00')
    if nul > max(4, len(raw) // 200):
        raise ToolError('文件含大量空字节，看起来是二进制文件')

    for enc, label in (('utf-8', 'UTF-8'), ('gb18030', 'GB18030/GBK'), ('big5', 'Big5')):
        try:
            s = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if text_score(s) >= 0.98:
            return s, label
    raise ToolError('无法识别为 UTF-8 / GBK / Big5 文本')


def looks_binary(raw):
    if not raw:
        return False
    if raw.startswith((b'\xef\xbb\xbf', b'\xff\xfe', b'\xfe\xff')):
        return False
    chunk = raw[:DETECT_LIMIT]
    for trim in range(4):
        part = chunk[:len(chunk) - trim] if trim else chunk
        if not part:
            continue
        try:
            detect_encoding(part)
            return False
        except ToolError:
            continue
    return True


def try_decode_utf8(data):
    if not data:
        return None
    if b'\x00' in data[:8192]:
        return None
    try:
        s = data.decode('utf-8')
    except UnicodeDecodeError:
        return None
    if text_score(s) < 0.98:
        return None
    return s


def safe_text(s):
    try:
        s.encode('utf-8')
        return s
    except UnicodeEncodeError:
        return s.encode('utf-8', 'replace').decode('utf-8')


def hex_preview(data, limit=512):
    data = data[:limit]
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexs = ' '.join('%02X' % b for b in chunk)
        chars = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append('%08X  %-47s  %s' % (off, hexs, chars))
    return '\n'.join(lines)


MIME_BY_EXT = {
    'png': 'image/png',
    'jpg': 'image/jpeg',
    'gif': 'image/gif',
    'webp': 'image/webp',
    'bmp': 'image/bmp',
    'ico': 'image/x-icon',
    'tif': 'image/tiff',
    'pdf': 'application/pdf',
    'zip': 'application/zip',
    'docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'mp3': 'audio/mpeg',
    'mp4': 'video/mp4',
    'wav': 'audio/wav',
    'json': 'application/json',
}


def zip_office_ext(data):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = set(z.namelist())
    except Exception:
        return None
    if 'word/document.xml' in names:
        return 'docx'
    if 'xl/workbook.xml' in names:
        return 'xlsx'
    if 'ppt/presentation.xml' in names:
        return 'pptx'
    if 'AndroidManifest.xml' in names:
        return 'apk'
    if 'META-INF/MANIFEST.MF' in names:
        return 'jar'
    return None


def sniff_bytes(d):
    """按文件头识别常见格式，返回 (扩展名, 中文说明)。"""
    n = len(d)
    if n == 0:
        return 'bin', '空数据'
    if d.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'png', 'PNG 图片'
    if d.startswith(b'\xff\xd8\xff'):
        return 'jpg', 'JPEG 图片'
    if d.startswith((b'GIF87a', b'GIF89a')):
        return 'gif', 'GIF 图片'
    if d.startswith(b'RIFF') and d[8:12] == b'WEBP':
        return 'webp', 'WebP 图片'
    if d.startswith(b'%PDF-'):
        return 'pdf', 'PDF 文档'
    if d.startswith(b'PK\x03\x04') or d.startswith(b'PK\x05\x06'):
        office = zip_office_ext(d)
        if office == 'docx':
            return 'docx', 'Word 文档 (docx)'
        if office == 'xlsx':
            return 'xlsx', 'Excel 工作簿 (xlsx)'
        if office == 'pptx':
            return 'pptx', 'PowerPoint 演示文稿 (pptx)'
        if office == 'apk':
            return 'apk', 'Android 安装包 (apk)'
        if office == 'jar':
            return 'jar', 'Java 包 (jar)'
        return 'zip', 'ZIP 压缩包'
    if d.startswith(b'Rar!\x1a\x07'):
        return 'rar', 'RAR 压缩包'
    if d.startswith(b'7z\xbc\xaf\x27\x1c'):
        return '7z', '7-Zip 压缩包'
    if d.startswith(b'\x1f\x8b'):
        return 'gz', 'GZip 压缩包'
    if d.startswith(b'BZh'):
        return 'bz2', 'BZip2 压缩包'
    if d.startswith(b'\xfd7zXZ\x00'):
        return 'xz', 'XZ 压缩包'
    if d.startswith(b'MZ'):
        return 'exe', 'Windows 可执行文件'
    if d.startswith(b'\x7fELF'):
        return 'elf', 'Linux 可执行文件'
    if d.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'):
        return 'doc', '旧版 Office 文档'
    if d.startswith(b'SQLite format 3\x00'):
        return 'sqlite', 'SQLite 数据库'
    if d.startswith(b'\xca\xfe\xba\xbe'):
        return 'class', 'Java Class'
    if d.startswith(b'\x00asm'):
        return 'wasm', 'WebAssembly'
    if d.startswith(b'ID3') or d[:2] in (b'\xff\xfb', b'\xff\xf3', b'\xff\xf2'):
        return 'mp3', 'MP3 音频'
    if d.startswith(b'fLaC'):
        return 'flac', 'FLAC 音频'
    if d.startswith(b'OggS'):
        return 'ogg', 'Ogg 音频'
    if d.startswith(b'RIFF') and d[8:12] == b'WAVE':
        return 'wav', 'WAV 音频'
    if d.startswith(b'RIFF') and d[8:12] == b'AVI ':
        return 'avi', 'AVI 视频'
    if n >= 12 and d[4:8] == b'ftyp':
        brand = d[8:12]
        if brand == b'avif':
            return 'avif', 'AVIF 图片'
        if brand in (b'heic', b'heix', b'mif1'):
            return 'heic', 'HEIC 图片'
        if brand in (b'M4A ', b'M4B '):
            return 'm4a', 'M4A 音频'
        if brand == b'qt  ':
            return 'mov', 'QuickTime 视频'
        return 'mp4', 'MP4 视频'
    if d.startswith(b'\x1aE\xdf\xa3'):
        return 'mkv', 'MKV/WebM 视频'
    if d.startswith(b'BM'):
        return 'bmp', 'BMP 图片'
    if d.startswith(b'\x00\x00\x01\x00'):
        return 'ico', 'ICO 图标'
    if d.startswith((b'II*\x00', b'MM\x00*')):
        return 'tif', 'TIFF 图片'
    if d.startswith(b'0\x82') or d.startswith(b'0\x81'):
        return 'der', 'DER / ASN.1 数据'

    if b'\x00' not in d[:4096]:
        try:
            t = d[:65536].decode('utf-8')
            if text_score(t) >= 0.95:
                return 'txt', 'UTF-8 文本'
        except UnicodeDecodeError:
            pass
    return 'bin', '未知二进制'


def smart_text_ext(text):
    s = text.lstrip('﻿ \t\r\n')
    if not s:
        return 'txt'
    if s[0] in '{[' and len(text) <= 5_000_000:
        try:
            json.loads(text)
            return 'json'
        except Exception:
            pass
    low = s[:200].lower()
    if low.startswith('<?xml'):
        return 'xml'
    if low.startswith('<!doctype html') or low.startswith('<html'):
        return 'html'
    return 'txt'


def bytes_result(data, kind_hint='解码结果'):
    if not data:
        raise ToolError('解码结果为空')
    t = try_decode_utf8(data)
    if t is not None:
        return Result(text=t, ext=smart_text_ext(t), kind='文本（自动识别）')
    ext, label = sniff_bytes(data)
    if label == '未知二进制':
        label = kind_hint
    return Result(data=data, ext=ext, kind=label, note=hex_preview(data, 64))


def unicode_escape(s):
    out = []
    for ch in s:
        o = ord(ch)
        if o < 0x80:
            out.append(ch)
        elif o <= 0xFFFF:
            out.append('\\u%04x' % o)
        else:
            o2 = o - 0x10000
            out.append('\\u%04x\\u%04x' % (0xD800 + (o2 >> 10), 0xDC00 + (o2 & 0x3FF)))
    return ''.join(out)


def unicode_unescape(s):
    s = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r'\\U([0-9a-fA-F]{8})', lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), s)
    try:
        s = s.encode('utf-16-le', 'surrogatepass').decode('utf-16-le')
    except Exception:
        pass
    s = s.replace('\\n', '\n').replace('\\r', '\r').replace('\\t', '\t')
    s = s.replace('\\/', '/').replace('\\\\', '\\')
    return safe_text(s)


def is_meaningful(data):
    if not data:
        return False
    if try_decode_utf8(data) is not None:
        return True
    ext, _ = sniff_bytes(data)
    return ext not in ('bin', 'txt')


# ---------------------------------------------------------------------------
# 转译操作
# ---------------------------------------------------------------------------

def op_b64_encode(src, opts):
    data = src.raw if src.kind == 'file' else src.text.encode('utf-8')
    text = base64.b64encode(data).decode('ascii')
    if opts.get('data_uri'):
        if try_decode_utf8(data) is not None:
            mime = 'text/plain;charset=utf-8'
        else:
            ext, _ = sniff_bytes(data)
            mime = MIME_BY_EXT.get(ext, 'application/octet-stream')
        text = 'data:%s;base64,%s' % (mime, text)
    return Result(text=text, ext='txt', kind='Base64 文本', suffix='.base64')


def op_b64_decode(src, opts):
    t = src.text.strip()
    t = re.sub(r'-----BEGIN [^-]+-----|-----END [^-]+-----', '', t)
    m = re.match(r'^data:([^;,]*)((?:;[^,]*)*),(.*)$', t, re.S | re.I)
    if m and 'base64' in (m.group(2) or '').lower():
        t = m.group(3)
    t = t.strip().strip('"\'')
    t = re.sub(r'\s+', '', t)
    t = t.replace('-', '+').replace('_', '/')
    if not t:
        raise ToolError('没有可解码的 Base64 内容')
    if len(t) % 4 == 1:
        raise ToolError('Base64 长度不合法，内容可能被截断')
    t += '=' * (-len(t) % 4)
    try:
        data = base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError) as e:
        raise ToolError('Base64 解码失败：%s' % e)
    return bytes_result(data, 'Base64 解码结果')


def _b64url(seg):
    s = seg.replace('-', '+').replace('_', '/')
    return base64.b64decode(s + '=' * (-len(s) % 4), validate=True)


def op_jwt_dec(src, opts):
    t = src.text.strip().strip('"\'')
    t = re.sub(r'\s+', '', t)
    parts = t.split('.')
    if len(parts) != 3 or any(not p for p in parts):
        raise ToolError('不是 JWT：应为「header.payload.signature」三段点分结构')
    try:
        header = json.loads(_b64url(parts[0]).decode('utf-8'))
    except Exception:
        raise ToolError('JWT 头部不是有效的 Base64URL JSON')
    try:
        payload = json.loads(_b64url(parts[1]).decode('utf-8'))
    except Exception:
        raise ToolError('JWT 负载不是有效的 Base64URL JSON')
    lines = [
        'JWT 头部：', json.dumps(header, ensure_ascii=False, indent=2),
        '', 'JWT 负载：', json.dumps(payload, ensure_ascii=False, indent=2),
    ]
    exp = payload.get('exp')
    if isinstance(exp, (int, float)):
        exp = int(exp)
        stamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(exp))
        state = '已过期' if exp < time.time() else '未过期'
        lines += ['', 'exp = %s（本地时间；%s）' % (stamp, state)]
    lines += ['', '签名段（原样保留，不参与解码）：' + parts[2]]
    return Result(text='\n'.join(lines), ext='txt', kind='JWT 解码结果')


def op_url_encode(src, opts):
    if opts.get('form_url'):
        text = quote_plus(src.text, safe='')
        return Result(text=text, ext='txt', kind='URL 表单编码', suffix='.url')
    text = quote(src.text, safe='')
    return Result(text=text, ext='txt', kind='URL 编码文本', suffix='.url')


def op_url_decode(src, opts):
    t = src.text
    if opts.get('form_url'):
        t = t.replace('+', ' ')
    if re.search(r'%u[0-9a-fA-F]{4}', t):
        t = re.sub(r'%u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), t)
    try:
        data = unquote_to_bytes(t)
    except Exception as e:
        raise ToolError('URL 解码失败：%s' % e)
    return bytes_result(data, 'URL 解码结果')


def op_hex_encode(src, opts):
    data = src.raw if src.kind == 'file' else src.text.encode('utf-8')
    return Result(text=binascii.hexlify(data).decode('ascii'),
                  ext='txt', kind='Hex 文本', suffix='.hex')


def op_hex_decode(src, opts):
    t = src.text.strip()
    t = re.sub(r'\\x', '', t)
    t = re.sub(r'0[xX]', '', t)
    t = re.sub(r'[\s,;:|]+', '', t)
    if not t:
        raise ToolError('没有可解码的十六进制内容')
    if re.search(r'[^0-9a-fA-F]', t):
        raise ToolError('含有非十六进制字符，请检查输入')
    if len(t) % 2:
        raise ToolError('十六进制字符数为奇数，无法按字节解码')
    try:
        data = bytes.fromhex(t)
    except ValueError as e:
        raise ToolError('Hex 解码失败：%s' % e)
    return bytes_result(data, 'Hex 解码结果')


def op_unicode_encode(src, opts):
    return Result(text=unicode_escape(src.text), ext='txt',
                  kind='Unicode 转义文本', suffix='.unicode')


def op_unicode_decode(src, opts):
    return Result(text=unicode_unescape(src.text), ext='txt',
                  kind='文本（Unicode 还原）')


def op_html_encode(src, opts):
    return Result(text=html_lib.escape(src.text, quote=True), ext='html',
                  kind='HTML 实体文本', suffix='.html')


def op_html_decode(src, opts):
    return Result(text=html_lib.unescape(src.text), ext='txt',
                  kind='文本（HTML 实体还原）')


def op_json_escape(src, opts):
    text = json.dumps(src.text, ensure_ascii=False)[1:-1]
    return Result(text=text, ext='txt', kind='JSON 转义文本', suffix='.json')


def op_json_unescape(src, opts):
    t = src.text.strip()
    try:
        if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
            out = json.loads(t)
        else:
            out = json.loads('"' + t + '"')
        if not isinstance(out, str):
            out = json.dumps(out, ensure_ascii=False)
    except Exception:
        out = unicode_unescape(t)
    return Result(text=safe_text(out), ext='txt', kind='文本（JSON 反转义）')


def op_hash(src, algo):
    data = src.raw if src.kind == 'file' else src.text.encode('utf-8')
    digest = hashlib.new(algo, data).hexdigest()
    return Result(text=digest, ext='txt', kind=algo.upper() + ' 摘要', suffix='.' + algo)


def op_decode_text_file(src, opts):
    if src.kind != 'file':
        raise ToolError('这个操作需要选择文件；粘贴文本本身就是 Unicode 文本')
    text, label = detect_encoding(src.raw)
    return Result(text=text, ext=smart_text_ext(text),
                  kind='文本（%s → UTF-8）' % label, suffix='.utf8')


def op_encode_gbk(src, opts):
    if src.kind != 'text':
        raise ToolError('这个操作针对粘贴文本，请切换到「粘贴文本」页')
    try:
        data = src.text.encode('gb18030')
    except UnicodeEncodeError as e:
        raise ToolError('有字符无法用 GBK/GB18030 表示：%s' % e)
    return Result(data=data, ext='txt', kind='GBK/GB18030 编码字节',
                  note=hex_preview(data), suffix='.gbk')


# 哈希摘要的字节长度 → 算法名；智能识别命中后直接说明「不可解码」，不再吐 .bin
HASH_BY_LEN = {16: 'MD5', 20: 'SHA-1', 32: 'SHA-256', 64: 'SHA-512'}


def detect_hash(h, t):
    """h 是去掉 0x 前缀的纯 hex，t 是原始输入。像摘要就返回算法名，否则空串。

    只有「整串不带空格/换行/0x、长度对得上、解出来也不像文本或已知文件头」
    才算摘要；带分隔符的更像 hex dump，交给正常 Hex 解码。
    """
    if len(h) != len(t) or len(h) % 2:
        return ''
    name = HASH_BY_LEN.get(len(h) // 2)
    if not name:
        return ''
    try:
        data = bytes.fromhex(h)
    except ValueError:
        return ''
    if is_meaningful(data):
        return ''
    return name


# 常见弱口令底座。运行时再拼数字/符号后缀与大小写变体，不必把哈希写死进文件。
COMMON_PASSWORDS = """
123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon
123123 baseball abc123 football monkey letmein shadow master 666666 qwertyuiop
123321 mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777 121212
000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter
buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie
robert thomas hockey ranger daniel starwars klaster 112233 george computer
michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom 777777
pass maggie 159753 aaaaaa ginger princess joshua cheese amanda summer love
ashley nicole chelsea biteme matthew access yankees 987654321 dallas austin
thunder taylor matrix william corvette hello martin heather secret merlin
diamond 1234qwer gfhjkm hammer silver 222222 88888888 anthony justin test
bailey q1w2e3r4t5 patrick internet scooter orange 11111 golfer cookie richard
samantha bigdog guitar jackson whatever mickey chicken sparky snoopy maverick
phoenix camaro sexy peanut morgan welcome falcon cowboy ferrari samsung andrea
smokey steelers joseph mercedes dakota arsenal eagles melissa boomer spider
nascar monster tigers yellow admin root toor passw0rd password1 p@ssw0rd
1q2w3e4r 1qazxsw2 qwerty123 qwerty1 password123 admin123 root123 test123
abc12345 iloveyou1 princess1 sunshine1 football1 baseball1 superman1 starwars1
abcdef abcdefg abcdefgh abcd1234 1qaz@wsx qweasdzxc zaq12wsx 12344321
1234554321 11223344 5201314 woaini woaini1314 520520 1314520 7758521 31415926
123456a a123456 a123456789 1a2b3c qazwsxedc asdfghjkl zxcvbnm123 9876543210
102030 123654 456789 789456 159357 147258 258258 369369 741852963 963852741
987654 qwe123asd asd123qwe 123qweasd zxc123asd 1qaz2wsx3edc chocolate jasmine
chicken barbie flower lovely babygirl angel hello123 welcome1 welcome123
master123 shadow123 monkey123 dragon123 service support backup temp default
guest user administrator operator letmein123 changeme changeme123 123abc
abc1234 1111111 0000000 qwertyui qwerty12 asdf1234 zxcv1234 1q2w3e
password12 admin888 adminadmin rootroot testtest 123456789a abcabc abcd1234
"""

# SecLists 10k-most-common（danielmiessler/SecLists · MIT）公开弱口令 Top 10000，
# lzma+base64 压缩内嵌，运行时解压成词表，全程离线。
_PW10K_B64 = (
    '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'
)

_pw10k = None


def _pw10k_words():
    global _pw10k
    if _pw10k is None:
        try:
            blob = lzma.decompress(base64.b64decode(_PW10K_B64))
            _pw10k = tuple(dict.fromkeys(blob.decode('utf-8', 'ignore').split()))
        except Exception:
            _pw10k = ()
    return _pw10k


def _case_forms(w, max_letters):
    """ASCII 字母大小写全排列；字母超过 max_letters 个时只给 原样 / 首字母大写 / 全大写。"""
    idx = [i for i, c in enumerate(w) if ('a' <= c <= 'z') or ('A' <= c <= 'Z')]
    if not idx:
        return (w,)
    if len(idx) > max_letters:
        return tuple(dict.fromkeys((w, w.capitalize(), w.upper())))
    chars = list(w)
    out = []
    seen = set()
    n = len(idx)
    for mask in range(1 << n):
        for k in range(n):
            i = idx[k]
            c = chars[i]
            chars[i] = c.upper() if (mask >> k) & 1 else c.lower()
        s = ''.join(chars)
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


_CRACK_CACHE = {}


def _crack_candidates():
    """常见弱口令字典：人工底座词 + SecLists Top10000，拼后缀与大小写变体，去重后产出。"""
    seen = set()

    def push(c):
        if c in seen:
            return False
        seen.add(c)
        return True

    # 人工底座词（含国内常见弱口令）：原样 / 首字母大写 / 全大写 × 常见后缀
    curated = COMMON_PASSWORDS.split()
    suffixes = ('', '1', '12', '123', '1234', '12345', '123456', '1234567', '12345678',
                '!', '@', '#', '!!', '1!', '123!', '@123', '!@#', '00', '000', '01',
                '520', '1314', '666', '888',
                '2018', '2019', '2020', '2021', '2022', '2023', '2024', '2025', '2026')
    for w in curated:
        for form in (w, w.capitalize(), w.upper()):
            for s in suffixes:
                c = form + s
                if push(c):
                    yield c
    # 底座词的混合大小写全排列（如 1qaz2wsx → 1qaz2WSX）
    for w in curated:
        for form in _case_forms(w, 10):
            if push(form):
                yield form
    # SecLists Top10000：原样 / 首字母大写 / 全大写 × 精简后缀
    words10k = _pw10k_words()
    for w in words10k:
        for form in (w, w.capitalize(), w.upper()):
            for s in ('1', '123', '1234', '!', '@', '2024'):
                c = form + s
                if push(c):
                    yield c
    # 短词的混合大小写（≤5 个字母才展开，控制反查规模）
    for w in words10k:
        for form in _case_forms(w, 5):
            if push(form):
                yield form


def crack_hash(target_hex, algo, max_digits=6):
    """本地反查：常见弱口令字典 + 位数以内的纯数字。命中返回原文，否则 None。"""
    key = (algo, target_hex, max_digits)
    if key in _CRACK_CACHE:
        return _CRACK_CACHE[key]
    target = target_hex.lower()
    try:
        func = getattr(hashlib, algo.lower().replace('-', ''))
    except AttributeError:
        return None

    def hit(s):
        return func(s.encode('utf-8')).hexdigest() == target

    found = None
    for cand in _crack_candidates():
        if hit(cand):
            found = cand
            break
    if found is None:
        limit = 10 ** max_digits
        for i in range(limit):
            s = str(i)
            if hit(s):
                found = s
                break
            padded = s.zfill(max_digits)
            if padded != s and hit(padded):
                found = padded
                break
    _CRACK_CACHE[key] = found
    return found


def hash_result(h, name):
    plain = crack_hash(h, name)
    if plain is not None:
        text = (
            '%s 摘要 · %d 字节 · 本地反查命中\n'
            '%s\n\n'
            '原文是：%s\n\n'
            '哈希是单向的，没法像 Base64 那样直接还原；这条是从本地字典'
            '（常见弱口令 + SecLists Top10000 + 大小写/后缀变体 + 6 位以内数字）'
            '里算出来对上的，全程离线。\n'
            '要拿这 %d 字节原始数据：手动选「Hex 解码」。'
            % (name, len(h) // 2, h.upper(), plain, len(h) // 2)
        )
        return Result(text=text, ext='txt', kind='%s · 已还原原文' % name)

    text = (
        '%s 摘要 · %d 字节\n'
        '%s\n\n'
        '本地字典（常见弱口令 + SecLists Top10000 + 大小写/后缀变体 + 6 位以内数字）没查到原文。\n'
        '哈希是单向的，没法直接还原——查不到只说明原文不在这范围内，'
        '不代表它没有原文。\n\n'
        '想验证猜到原文：切到「%s 摘要」模式输入它，'
        '算出来一致就说明是它。\n'
        '要拿这 %d 字节原始数据：手动选「Hex 解码」。'
        % (name, len(h) // 2, h.upper(), name, len(h) // 2)
    )
    return Result(text=text, ext='txt', kind='%s 摘要（未反查到）' % name)


def op_hash_crack(src, opts):
    if src.kind != 'text':
        raise ToolError('这个操作针对粘贴的哈希值，请切换到「粘贴文本」页')
    t = re.sub(r'\s+', '', src.text.strip()).lower()
    t = re.sub(r'^0x', '', t)
    if not t or not re.fullmatch(r'[0-9a-f]+', t):
        raise ToolError('请粘贴一串十六进制哈希值')
    name = HASH_BY_LEN.get(len(t) // 2)
    if not name:
        raise ToolError('长度 %d 位对不上已知摘要（MD5 32 位 / SHA-1 40 位 / '
                        'SHA-256 64 位 / SHA-512 128 位）' % len(t))
    return hash_result(t, name)


def op_smart(src, opts):
    t = src.text.strip()
    if not t:
        raise ToolError('内容为空')

    if re.match(r'^data:[^,]*,', t, re.I):
        try:
            return op_b64_decode(src, opts)
        except ToolError:
            pass

    if re.search(r'\\u[0-9a-fA-F]{4}', t):
        out = unicode_unescape(t)
        if out != t:
            return Result(text=out, ext='txt', kind='文本（Unicode 还原）')

    if len(re.findall(r'%[0-9a-fA-F]{2}', t)) >= 2 or re.search(r'%u[0-9a-fA-F]{4}', t):
        try:
            return op_url_decode(src, opts)
        except ToolError:
            pass

    if re.search(r'&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);', t):
        out = html_lib.unescape(t)
        if out != t:
            return Result(text=out, ext='txt', kind='文本（HTML 实体还原）')

    compact = re.sub(r'\s+', '', t)
    h = re.sub(r'(?:0[xX])', '', compact)
    if len(h) >= 8 and len(h) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', h):
        name = detect_hash(h, t)
        if name:
            return hash_result(h, name)
        try:
            data = bytes.fromhex(h)
            if is_meaningful(data) or len(h) >= 16:
                return bytes_result(data, 'Hex 解码结果')
        except Exception:
            pass

    b = compact.strip('"\'')
    if re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', b):
        try:
            return op_jwt_dec(src, opts)
        except ToolError:
            pass
    b = b.replace('-', '+').replace('_', '/')
    if len(b) >= 8 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', b):
        try:
            data = base64.b64decode(b + '=' * (-len(b) % 4), validate=True)
            if is_meaningful(data):
                return bytes_result(data, 'Base64 解码结果')
        except Exception:
            pass

    raise ToolError('未能自动识别编码类型，请手动选择具体操作')


# ---------------------------------------------------------------------------
# AES 加解密（自填密钥）
#   分组原语优先走 pycryptodome / cryptography，都没有就用下面的纯 Python
#   T-table 实现，所以依旧只依赖标准库。
# ---------------------------------------------------------------------------

_AES_SBOX = bytes.fromhex(
    '637c777bf26b6fc53001672bfed7ab76'
    'ca82c97dfa5947f0add4a2af9ca472c0'
    'b7fd9326363ff7cc34a5e5f171d83115'
    '04c723c31896059a071280e2eb27b275'
    '09832c1a1b6e5aa0523bd6b329e32f84'
    '53d100ed20fcb15b6acbbe394a4c58cf'
    'd0efaafb434d338545f9027f503c9fa8'
    '51a3408f929d38f5bcb6da2110fff3d2'
    'cd0c13ec5f974417c4a77e3d645d1973'
    '60814fdc222a908846eeb814de5e0bdb'
    'e0323a0a4906245cc2d3ac629195e479'
    'e7c8376d8dd54ea96c56f4ea657aae08'
    'ba78252e1ca6b4c6e8dd741f4bbd8b8a'
    '703eb5664803f60e613557b986c11d9e'
    'e1f8981169d98e949b1e87e9ce5528df'
    '8ca1890dbfe6426841992d0fb054bb16')


def _aes_xtime(x):
    x <<= 1
    if x & 0x100:
        x ^= 0x11b
    return x & 0xff


def _aes_inv_sbox(sbox):
    inv = bytearray(256)
    for i, v in enumerate(sbox):
        inv[v] = i
    return bytes(inv)


_AES_INV_SBOX = _aes_inv_sbox(_AES_SBOX)


def _aes_ror32(v, n):
    return ((v >> n) | (v << (32 - n))) & 0xffffffff


def _aes_build_tables():
    te0 = [0] * 256
    td0 = [0] * 256
    for i in range(256):
        s = _AES_SBOX[i]
        s2 = _aes_xtime(s)
        s3 = s2 ^ s
        te0[i] = (s2 << 24) | (s << 16) | (s << 8) | s3
        u = _AES_INV_SBOX[i]
        u2 = _aes_xtime(u)
        u4 = _aes_xtime(u2)
        u8 = _aes_xtime(u4)
        u9 = u8 ^ u
        u11 = u8 ^ u2 ^ u
        u13 = u8 ^ u4 ^ u
        u14 = u8 ^ u4 ^ u2
        td0[i] = (u14 << 24) | (u9 << 16) | (u13 << 8) | u11
    te1 = [_aes_ror32(v, 8) for v in te0]
    te2 = [_aes_ror32(v, 16) for v in te0]
    te3 = [_aes_ror32(v, 24) for v in te0]
    td1 = [_aes_ror32(v, 8) for v in td0]
    td2 = [_aes_ror32(v, 16) for v in td0]
    td3 = [_aes_ror32(v, 24) for v in td0]
    return te0, te1, te2, te3, td0, td1, td2, td3


_TE0, _TE1, _TE2, _TE3, _TD0, _TD1, _TD2, _TD3 = _aes_build_tables()


def _aes_gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi:
            a ^= 0x1b
        b >>= 1
    return p


def _aes_build_mix_tables():
    # 纯乘法表（不打 S 盒）：只用来给轮密钥做 InvMixColumns
    m0 = [0] * 256
    for i in range(256):
        m0[i] = ((_aes_gmul(i, 14) << 24) | (_aes_gmul(i, 9) << 16) |
                 (_aes_gmul(i, 13) << 8) | _aes_gmul(i, 11))
    m1 = [_aes_ror32(v, 8) for v in m0]
    m2 = [_aes_ror32(v, 16) for v in m0]
    m3 = [_aes_ror32(v, 24) for v in m0]
    return m0, m1, m2, m3


_MIX0, _MIX1, _MIX2, _MIX3 = _aes_build_mix_tables()


def _aes_expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [0] * (4 * (nr + 1))
    for i in range(nk):
        w[i] = ((key[4 * i] << 24) | (key[4 * i + 1] << 16) |
                (key[4 * i + 2] << 8) | key[4 * i + 3])
    rcon = 1
    sbox = _AES_SBOX
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = ((sbox[(t >> 16) & 0xff] << 24) | (sbox[(t >> 8) & 0xff] << 16) |
                 (sbox[t & 0xff] << 8) | sbox[t >> 24]) ^ (rcon << 24)
            rcon = _aes_xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = ((sbox[t >> 24] << 24) | (sbox[(t >> 16) & 0xff] << 16) |
                 (sbox[(t >> 8) & 0xff] << 8) | sbox[t & 0xff])
        w[i] = w[i - nk] ^ t
    return w, nr


def _aes_decrypt_schedule(w, nr):
    dw = [0] * (4 * (nr + 1))
    for r in range(nr + 1):
        src = 4 * (nr - r)
        for j in range(4):
            dw[4 * r + j] = w[src + j]
    m0, m1, m2, m3 = _MIX0, _MIX1, _MIX2, _MIX3
    for r in range(1, nr):
        base = 4 * r
        for j in range(4):
            t = dw[base + j]
            dw[base + j] = (m0[t >> 24] ^ m1[(t >> 16) & 0xff] ^
                            m2[(t >> 8) & 0xff] ^ m3[t & 0xff])
    return dw


def _aes_encrypt_block(w, nr, block):
    te0, te1, te2, te3 = _TE0, _TE1, _TE2, _TE3
    s0, s1, s2, s3 = struct.unpack('>4I', block)
    s0 ^= w[0]; s1 ^= w[1]; s2 ^= w[2]; s3 ^= w[3]
    for r in range(1, nr):
        b = 4 * r
        t0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 0xff] ^ te2[(s2 >> 8) & 0xff] ^ te3[s3 & 0xff] ^ w[b]
        t1 = te0[s1 >> 24] ^ te1[(s2 >> 16) & 0xff] ^ te2[(s3 >> 8) & 0xff] ^ te3[s0 & 0xff] ^ w[b + 1]
        t2 = te0[s2 >> 24] ^ te1[(s3 >> 16) & 0xff] ^ te2[(s0 >> 8) & 0xff] ^ te3[s1 & 0xff] ^ w[b + 2]
        t3 = te0[s3 >> 24] ^ te1[(s0 >> 16) & 0xff] ^ te2[(s1 >> 8) & 0xff] ^ te3[s2 & 0xff] ^ w[b + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3
    b = 4 * nr
    sb = _AES_SBOX
    o0 = ((sb[s0 >> 24] << 24) | (sb[(s1 >> 16) & 0xff] << 16) | (sb[(s2 >> 8) & 0xff] << 8) | sb[s3 & 0xff]) ^ w[b]
    o1 = ((sb[s1 >> 24] << 24) | (sb[(s2 >> 16) & 0xff] << 16) | (sb[(s3 >> 8) & 0xff] << 8) | sb[s0 & 0xff]) ^ w[b + 1]
    o2 = ((sb[s2 >> 24] << 24) | (sb[(s3 >> 16) & 0xff] << 16) | (sb[(s0 >> 8) & 0xff] << 8) | sb[s1 & 0xff]) ^ w[b + 2]
    o3 = ((sb[s3 >> 24] << 24) | (sb[(s0 >> 16) & 0xff] << 16) | (sb[(s1 >> 8) & 0xff] << 8) | sb[s2 & 0xff]) ^ w[b + 3]
    return struct.pack('>4I', o0, o1, o2, o3)


def _aes_decrypt_block(dw, nr, block):
    td0, td1, td2, td3 = _TD0, _TD1, _TD2, _TD3
    s0, s1, s2, s3 = struct.unpack('>4I', block)
    s0 ^= dw[0]; s1 ^= dw[1]; s2 ^= dw[2]; s3 ^= dw[3]
    for r in range(1, nr):
        b = 4 * r
        t0 = td0[s0 >> 24] ^ td1[(s3 >> 16) & 0xff] ^ td2[(s2 >> 8) & 0xff] ^ td3[s1 & 0xff] ^ dw[b]
        t1 = td0[s1 >> 24] ^ td1[(s0 >> 16) & 0xff] ^ td2[(s3 >> 8) & 0xff] ^ td3[s2 & 0xff] ^ dw[b + 1]
        t2 = td0[s2 >> 24] ^ td1[(s1 >> 16) & 0xff] ^ td2[(s0 >> 8) & 0xff] ^ td3[s3 & 0xff] ^ dw[b + 2]
        t3 = td0[s3 >> 24] ^ td1[(s2 >> 16) & 0xff] ^ td2[(s1 >> 8) & 0xff] ^ td3[s0 & 0xff] ^ dw[b + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3
    b = 4 * nr
    isb = _AES_INV_SBOX
    o0 = ((isb[s0 >> 24] << 24) | (isb[(s3 >> 16) & 0xff] << 16) | (isb[(s2 >> 8) & 0xff] << 8) | isb[s1 & 0xff]) ^ dw[b]
    o1 = ((isb[s1 >> 24] << 24) | (isb[(s0 >> 16) & 0xff] << 16) | (isb[(s3 >> 8) & 0xff] << 8) | isb[s2 & 0xff]) ^ dw[b + 1]
    o2 = ((isb[s2 >> 24] << 24) | (isb[(s1 >> 16) & 0xff] << 16) | (isb[(s0 >> 8) & 0xff] << 8) | isb[s3 & 0xff]) ^ dw[b + 2]
    o3 = ((isb[s3 >> 24] << 24) | (isb[(s2 >> 16) & 0xff] << 16) | (isb[(s1 >> 8) & 0xff] << 8) | isb[s0 & 0xff]) ^ dw[b + 3]
    return struct.pack('>4I', o0, o1, o2, o3)


_AES_BACKEND = ''


def _aes_backend():
    """选 AES 分组后台：优先 pycryptodome / cryptography，都没有就用内置纯 Python 实现。"""
    global _AES_BACKEND
    if _AES_BACKEND:
        return _AES_BACKEND
    name = 'pure'
    try:
        from Crypto.Cipher import AES as _c  # noqa: F401
        name = 'pycryptodome'
    except Exception:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher as _c  # noqa: F401
            name = 'cryptography'
        except Exception:
            pass
    _AES_BACKEND = name
    return name


class _AesCipher:
    """单密钥 AES 的 ECB 单块加解密；三种后台同一套接口。"""

    def __init__(self, key):
        self.key = key
        self._mode = _aes_backend()
        self._impl = None

    def _ensure(self):
        if self._impl is not None:
            return
        if self._mode == 'pycryptodome':
            from Crypto.Cipher import AES
            self._impl = AES.new(self.key, AES.MODE_ECB)
        elif self._mode == 'cryptography':
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            c = Cipher(algorithms.AES(self.key), modes.ECB())
            self._impl = (c.encryptor(), c.decryptor())
        else:
            w, nr = _aes_expand_key(self.key)
            self._impl = (w, nr, _aes_decrypt_schedule(w, nr))

    def encrypt_block(self, block):
        self._ensure()
        if self._mode == 'pycryptodome':
            return self._impl.encrypt(block)
        if self._mode == 'cryptography':
            return self._impl[0].update(block)
        w, nr, _dw = self._impl
        return _aes_encrypt_block(w, nr, block)

    def decrypt_block(self, block):
        self._ensure()
        if self._mode == 'pycryptodome':
            return self._impl.decrypt(block)
        if self._mode == 'cryptography':
            return self._impl[1].update(block)
        _w, nr, dw = self._impl
        return _aes_decrypt_block(dw, nr, block)


def _aes_xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _aes_pkcs7_pad(data):
    pad = 16 - (len(data) % 16)
    return data + bytes([pad]) * pad


def _aes_pkcs7_unpad(data):
    if not data:
        raise ToolError('解密结果为空')
    p = data[-1]
    if p < 1 or p > 16 or data[-p:] != bytes([p]) * p:
        raise ToolError('PKCS7 去填充失败：密钥 / IV / 模式对不上，或密文不是 PKCS7 填充'
                        '（不是 PKCS7 的可以改试 CFB / OFB / CTR，它们不填充）')
    return data[:-p]


def _aes_ecb_encrypt(cipher, data):
    return b''.join(cipher.encrypt_block(data[i:i + 16])
                    for i in range(0, len(data), 16))


def _aes_ecb_decrypt(cipher, data):
    return b''.join(cipher.decrypt_block(data[i:i + 16])
                    for i in range(0, len(data), 16))


def _aes_cbc_encrypt(cipher, data, iv):
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        prev = cipher.encrypt_block(_aes_xor(data[i:i + 16], prev))
        out += prev
    return bytes(out)


def _aes_cbc_decrypt(cipher, data, iv):
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out += _aes_xor(cipher.decrypt_block(blk), prev)
        prev = blk
    return bytes(out)


def _aes_cfb_encrypt(cipher, data, iv):
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        c = _aes_xor(data[i:i + 16], cipher.encrypt_block(prev))
        out += c
        prev = c.ljust(16, b'\x00')
    return bytes(out)


def _aes_cfb_decrypt(cipher, data, iv):
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        out += _aes_xor(chunk, cipher.encrypt_block(prev))
        prev = chunk.ljust(16, b'\x00')
    return bytes(out)


def _aes_ofb_crypt(cipher, data, iv):
    out = bytearray()
    state = iv
    for i in range(0, len(data), 16):
        state = cipher.encrypt_block(state)
        out += _aes_xor(data[i:i + 16], state)
    return bytes(out)


def _aes_ctr_crypt(cipher, data, iv):
    out = bytearray()
    ctr = int.from_bytes(iv, 'big')
    for i in range(0, len(data), 16):
        ks = cipher.encrypt_block(ctr.to_bytes(16, 'big'))
        ctr = (ctr + 1) & ((1 << 128) - 1)
        out += _aes_xor(data[i:i + 16], ks)
    return bytes(out)


_AES_MODES = ('CBC', 'ECB', 'CFB', 'OFB', 'CTR')


def _aes_parse_arg(text):
    """把工具栏填的密钥 / IV 转成字节：默认按 UTF-8 文本，hex: 前缀按十六进制。"""
    t = (text or '').strip()
    if not t:
        return None
    m = re.match(r'^hex\s*:\s*(.*)$', t, re.I | re.S)
    if m:
        h = re.sub(r'[\s,;:|]+', '', m.group(1))
        if not h or len(h) % 2 or re.search(r'[^0-9a-fA-F]', h):
            raise ToolError('hex: 后面必须是偶数位十六进制（空格会自动去掉）')
        return bytes.fromhex(h)
    return t.encode('utf-8')


def _aes_key_bytes(opts):
    raw = _aes_parse_arg(opts.get('aes_key'))
    if raw is None:
        raise ToolError('请先在工具栏「AES 密钥」里填密钥'
                        '（16 / 24 / 32 字节，对应 AES-128 / 192 / 256）')
    if len(raw) not in (16, 24, 32):
        raise ToolError('AES 密钥长度须为 16 / 24 / 32 字节（AES-128/192/256），'
                        '当前 %d 字节；写成 16 个字符，或加 hex: 前缀写 32 / 48 / 64 位十六进制'
                        % len(raw))
    return raw


def _aes_iv_bytes(opts, mode):
    if mode == 'ECB':
        return None
    raw = _aes_parse_arg(opts.get('aes_iv'))
    if raw is None:
        return b'\x00' * 16
    if len(raw) != 16:
        raise ToolError('该模式的 IV 须为 16 字节，当前 %d 字节；留空按 16 字节全 0 处理'
                        % len(raw))
    return raw


def _aes_mode(opts):
    m = (opts.get('aes_mode') or 'CBC').strip().upper()
    return m if m in _AES_MODES else 'CBC'


def op_aes_encrypt(src, opts):
    key = _aes_key_bytes(opts)
    mode = _aes_mode(opts)
    iv = _aes_iv_bytes(opts, mode)
    data = src.raw if src.kind == 'file' else src.text.encode('utf-8')
    if not data:
        raise ToolError('没有可加密的内容')
    cipher = _AesCipher(key)
    if mode == 'ECB':
        out = _aes_ecb_encrypt(cipher, _aes_pkcs7_pad(data))
    elif mode == 'CBC':
        out = _aes_cbc_encrypt(cipher, _aes_pkcs7_pad(data), iv)
    elif mode == 'CFB':
        out = _aes_cfb_encrypt(cipher, data, iv)
    elif mode == 'OFB':
        out = _aes_ofb_crypt(cipher, data, iv)
    else:
        out = _aes_ctr_crypt(cipher, data, iv)
    if opts.get('aes_out') == 'Hex':
        text = out.hex()
        enc_label = 'Hex'
    else:
        text = base64.b64encode(out).decode('ascii')
        enc_label = 'Base64'
    return Result(text=text, ext='txt',
                  kind='AES-%d-%s 密文（%s）' % (len(key) * 8, mode, enc_label))


def _aes_ciphertext_candidates(src):
    """把输入解成候选密文字节：文件取原始字节；文本 Hex / Base64 自动识别，都像就都试。"""
    if src.kind == 'file':
        if not src.raw:
            raise ToolError('文件是空的')
        return [(src.raw, '文件')]
    t = src.text.strip()
    if not t:
        raise ToolError('请粘贴 Hex 或 Base64 密文')
    m = re.match(r'^data:[^,]*;base64,(.*)$', t, re.S | re.I)
    if m:
        t = m.group(1).strip()
    t = re.sub(r'-----BEGIN [^-]+-----|-----END [^-]+-----', '', t).strip()

    out = []
    seen = set()

    def add(data, label):
        if data and data not in seen:
            seen.add(data)
            out.append((data, label))

    hx = re.sub(r'\\x', '', t)
    hx = re.sub(r'0[xX]', '', hx)
    hx = re.sub(r'[\s,;:|]+', '', hx)
    if hx and len(hx) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', hx):
        try:
            add(bytes.fromhex(hx), 'Hex')
        except ValueError:
            pass

    b = re.sub(r'\s+', '', t).strip('"\'')
    b = b.replace('-', '+').replace('_', '/')
    if b and len(b) % 4 != 1 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', b):
        try:
            add(base64.b64decode(b + '=' * (-len(b) % 4), validate=True), 'Base64')
        except (binascii.Error, ValueError):
            pass

    if not out:
        raise ToolError('认不出密文格式：请粘贴 Hex 或 Base64 字符串，或切到「选择文件」')
    return out


def _aes_plain_result(plain, kind):
    if not plain:
        return Result(text='', ext='txt', kind=kind + ' · 明文为空')
    t = try_decode_utf8(plain)
    if t is not None:
        return Result(text=t, ext=smart_text_ext(t), kind=kind + ' · UTF-8 文本')
    try:
        text, enc = detect_encoding(plain)
    except ToolError:
        ext, label = sniff_bytes(plain)
        if label == '未知二进制':
            label = '二进制明文'
        return Result(data=plain, ext=ext, kind=kind + ' · ' + label,
                      note=hex_preview(plain, 64))
    return Result(text=text, ext=smart_text_ext(text), kind='%s · %s 文本' % (kind, enc))


def op_aes_decrypt(src, opts):
    key = _aes_key_bytes(opts)
    mode = _aes_mode(opts)
    iv = _aes_iv_bytes(opts, mode)
    kind = 'AES-%d-%s 解密' % (len(key) * 8, mode)
    err = ''
    for data, src_label in _aes_ciphertext_candidates(src):
        if mode in ('ECB', 'CBC'):
            if not data or len(data) % 16:
                err = ('%s 密文按 %d 字节读出来不是 16 的整数倍，%s 模式要求密文长度是 16 的倍数'
                       % (src_label, len(data), mode))
                continue
            cipher = _AesCipher(key)
            if mode == 'ECB':
                plain = _aes_ecb_decrypt(cipher, data)
            else:
                plain = _aes_cbc_decrypt(cipher, data, iv)
            try:
                plain = _aes_pkcs7_unpad(plain)
            except ToolError as e:
                err = str(e)
                continue
        else:
            cipher = _AesCipher(key)
            if mode == 'CFB':
                plain = _aes_cfb_decrypt(cipher, data, iv)
            elif mode == 'OFB':
                plain = _aes_ofb_crypt(cipher, data, iv)
            else:
                plain = _aes_ctr_crypt(cipher, data, iv)
        return _aes_plain_result(plain, kind)
    raise ToolError(err or '没有可解密的密文')


# ---------------------------------------------------------------------------
# 去索引混淆还原：混淆串 + 索引表 [[下标, 该位字符], ...] → 按下标删字符
# ---------------------------------------------------------------------------

_DEINDEX_PAIR_RE = r'[\[(]\s*(\d+)\s*,\s*(["\'])(.*?)\2\s*[\])]'


def _deindex_parse_spec(spec):
    """解析索引表 → [(下标, 期望字符或 None), ...]。
    支持 [[24,"v"],[16,"6"]] / {24:"v"} / [24,16,12,0] / 24,16,12,0 / 24 16 12 0。"""
    s = (spec or '').strip()
    if not s:
        raise ToolError('请先在工具栏「索引表」里填索引，例如 [[24,"v"],[16,"6"]] 或 [24,16,12,0]')
    pairs = re.findall(_DEINDEX_PAIR_RE, s, re.S)
    if pairs:
        return [(int(idx), ch) for idx, _q, ch in pairs]
    pairs = re.findall(r'(\d+)\s*:\s*(["\'])(.*?)\2', s, re.S)
    if pairs:
        return [(int(idx), ch) for idx, _q, ch in pairs]
    nums = re.findall(r'\d+', s)
    if not nums:
        raise ToolError('索引表里没解析出下标：可以填 [[24,"v"],[16,"6"]]、[24,16,12,0] 或 24,16,12,0')
    return [(int(x), None) for x in nums]


def _deindex_extract_call(text):
    """从整段 JS 调用（如 _0xabc("MNTA...", [[24,"v"],[16,"6"]])）里拆出（混淆串, 索引表）；
    拆不出返回 (None, None)。"""
    pairs = re.findall(_DEINDEX_PAIR_RE, text, re.S)
    if not pairs:
        return None, None
    rest = re.sub(_DEINDEX_PAIR_RE, ' ', text, flags=re.S)
    lits = []
    for q in ('"', "'"):
        for m in re.finditer(r'%s((?:\\.|[^%s\\])*)%s' % (q, q, q), rest):
            lits.append(m.group(1))
    if not lits:
        return None, None
    target = max(lits, key=len).strip()
    spec = ','.join('[%d,%s]' % (int(i), json.dumps(ch)) for i, _q, ch in pairs)
    return target, spec


def op_deindex(src, opts):
    text = (src.text or '').strip()
    spec = (opts.get('deindex') or '').strip()
    if len(text) >= 2 and text[0] in ('"', "'") and text[-1] == text[0]:
        text = text[1:-1]
    if not text:
        raise ToolError('请先在输入区粘贴混淆串')
    if not spec:
        auto_text, auto_spec = _deindex_extract_call(text)
        if auto_text:
            text, spec = auto_text, auto_spec
    if not spec:
        raise ToolError('请先在工具栏「索引表」里填索引，例如 [[24,"v"],[16,"6"]] 或 [24,16,12,0]'
                        '（把整段 JS 调用粘到输入区、索引表留空可自动提取）')
    entries = _deindex_parse_spec(spec)
    n = len(text)
    drop = set()
    for idx, ch in entries:
        if idx < 0 or idx >= n:
            raise ToolError('索引 %d 超出混淆串长度 %d' % (idx, n))
        if ch is None:
            drop.add(idx)
            continue
        if not ch:
            raise ToolError('索引表里下标 %d 对应的字符是空的' % idx)
        got = text[idx:idx + len(ch)]
        if got != ch:
            raise ToolError('索引表对不上：下标 %d 处原串是 %r，表里写的是 %r。'
                            '确认混淆串和索引表来自同一处、下标是从 0 开始的。'
                            % (idx, got, ch))
        drop.update(range(idx, idx + len(ch)))
    out = ''.join(c for i, c in enumerate(text) if i not in drop)
    if not out:
        raise ToolError('按下标删完字符后是空串，检查索引表是不是填反了')
    return Result(text=out, ext='txt', kind='去索引混淆还原')


TEXT_OPS = {
    'url_enc', 'url_dec', 'uni_enc', 'uni_dec',
    'html_enc', 'html_dec', 'json_enc', 'json_dec', 'smart', 'jwt_dec',
    'deindex',
}


def run_op(op, src, opts):
    if src.kind == 'file' and src.is_binary and op in TEXT_OPS:
        raise ToolError('这个操作只适用于文本，但所选文件看起来是二进制。'
                        '请改用 Base64 / Hex / 哈希，或选择文本文件。')

    if op == 'b64_enc':
        return op_b64_encode(src, opts)
    if op == 'b64_dec':
        return op_b64_decode(src, opts)
    if op == 'jwt_dec':
        return op_jwt_dec(src, opts)
    if op == 'url_enc':
        return op_url_encode(src, opts)
    if op == 'url_dec':
        return op_url_decode(src, opts)
    if op == 'hex_enc':
        return op_hex_encode(src, opts)
    if op == 'hex_dec':
        return op_hex_decode(src, opts)
    if op == 'uni_enc':
        return op_unicode_encode(src, opts)
    if op == 'uni_dec':
        return op_unicode_decode(src, opts)
    if op == 'html_enc':
        return op_html_encode(src, opts)
    if op == 'html_dec':
        return op_html_decode(src, opts)
    if op == 'json_enc':
        return op_json_escape(src, opts)
    if op == 'json_dec':
        return op_json_unescape(src, opts)
    if op in ('md5', 'sha1', 'sha256', 'sha512'):
        return op_hash(src, op)
    if op == 'hash_crack':
        return op_hash_crack(src, opts)
    if op == 'gbk_dec':
        return op_decode_text_file(src, opts)
    if op == 'gbk_enc':
        return op_encode_gbk(src, opts)
    if op == 'aes_enc':
        return op_aes_encrypt(src, opts)
    if op == 'aes_dec':
        return op_aes_decrypt(src, opts)
    if op == 'deindex':
        return op_deindex(src, opts)
    if op == 'smart':
        return op_smart(src, opts)
    raise ToolError('未知操作：%s' % op)


OP_ITEMS = [
    ('smart', '智能识别（自动解码）',
     '自动识别 Data URI / Unicode / URL / HTML / Hex / Base64 并解码，识别不了会提示手动选择。'),
    ('b64_enc', 'Base64 编码',
     '文本按 UTF-8、文件按原始字节编码；可勾选生成 Data URI 前缀。'),
    ('b64_dec', 'Base64 解码',
     '支持标准 / URL-safe Base64、data:...;base64, 前缀、PEM 头尾和缺失填充。'),
    ('jwt_dec', 'JWT 解码',
     '解出 JWT 的头部与负载 JSON（Base64URL，自动补填充）；签名段原样保留，并标注 exp 是否过期。'),
    ('url_enc', 'URL 编码',
     '把文本编码成 %XX 形式；勾选表单模式时空格变成 +。'),
    ('url_dec', 'URL 解码',
     '还原 %XX 与 %uXXXX；勾选表单模式时 + 还原成空格。'),
    ('hex_enc', 'Hex 编码',
     '文本按 UTF-8、文件按原始字节转成十六进制文本。'),
    ('hex_dec', 'Hex 解码',
     '支持空格、换行、逗号、0x 前缀和 \\x 前缀。'),
    ('uni_enc', 'Unicode 转义',
     '非 ASCII 字符转成 \\uXXXX，emoji 自动使用代理对。'),
    ('uni_dec', 'Unicode 还原',
     '还原 \\uXXXX / \\UXXXXXXXX / \\xXX 以及常见转义。'),
    ('html_enc', 'HTML 实体编码',
     '转义 & < > " \' 五个字符。'),
    ('html_dec', 'HTML 实体解码',
     '还原 &amp; &lt; &#x...; 等 HTML 实体。'),
    ('json_enc', 'JSON 字符串转义',
     '按 JSON 字符串规则转义引号、反斜杠和控制字符。'),
    ('json_dec', 'JSON 字符串反转义',
     '还原 JSON 字符串里的转义，自动去掉首尾引号。'),
    ('md5', 'MD5 摘要',
     '文本按 UTF-8、文件按原始字节计算 MD5。'),
    ('sha1', 'SHA-1 摘要',
     '文本按 UTF-8、文件按原始字节计算 SHA-1。'),
    ('sha256', 'SHA-256 摘要',
     '文本按 UTF-8、文件按原始字节计算 SHA-256。'),
    ('sha512', 'SHA-512 摘要',
     '文本按 UTF-8、文件按原始字节计算 SHA-512。'),
    ('hash_crack', '哈希反查（常见弱口令）',
     '粘一串 MD5 / SHA-1 / SHA-256 / SHA-512 哈希，用本地字典（常见弱口令 + SecLists Top10000 + 大小写/后缀变体 + 6 位以内数字）还原原文，全程离线。'),
    ('gbk_dec', '文本编码识别（文件）',
     '识别文件的 UTF-8 / GBK / Big5 / UTF-16 编码，输出为 UTF-8 文本。'),
    ('gbk_enc', '文本 → GBK 字节',
     '把粘贴的文本编码成 GBK/GB18030 字节，适合生成旧系统可读文件。'),
    ('aes_enc', 'AES 加密（自填密钥）',
     '先在上方工具栏填「AES 密钥」：16 / 24 / 32 字节对应 AES-128 / 192 / 256，'
     'hex: 前缀可写十六进制；「IV」留空按 16 字节全 0。默认 CBC + PKCS7，'
     '输出 Base64（可改 Hex）；CFB / OFB / CTR 不填充。'),
    ('aes_dec', 'AES 解密（自填密钥）',
     '在上方工具栏填同一把「AES 密钥」、IV 和模式，粘 Hex 或 Base64 密文（或选文件）→ 还原明文；'
     'ECB / CBC 按 PKCS7 去填充，CFB / OFB / CTR 不填充。'),
    ('deindex', '去索引混淆还原（按索引删字符）',
     '输入区粘混淆串，工具栏「索引表」填 [[24,"v"],[16,"6"]]（下标, 该位字符）或 [24,16,12,0]；'
     '按下标从原串里删掉这些字符（字符对不上会报错帮你核对）。'
     '索引表留空时，可把整段 JS 调用粘到输入区自动提取串和索引表。'
     '还原后把结果放回输入区，再用「智能识别 / Base64 解码 / AES 解密」继续。'),
]


# ---------------------------------------------------------------------------
# 界面
# ---------------------------------------------------------------------------

def enable_dpi_awareness():
    if sys.platform != 'win32':
        return 96
    try:
        from ctypes import windll
        try:
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                windll.user32.SetProcessDPIAware()
            except Exception:
                pass
        try:
            return int(windll.user32.GetDpiForSystem())
        except Exception:
            return 96
    except Exception:
        return 96


def setup_style(root):
    style = ttk.Style(root)
    try:
        style.theme_use('clam')
    except tk.TclError:
        pass

    style.configure('.', background=BG, foreground=INK, font=FONT)
    style.configure('TFrame', background=BG)
    style.configure('TLabel', background=BG, foreground=INK)
    style.configure('TButton', font=FONT, padding=(px(14), px(7)),
                    background='#f4f7fc', foreground=INK,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE,
                    relief='flat', focusthickness=0)
    style.map('TButton',
              background=[('active', '#e6edfa'), ('pressed', '#dce6f8')])
    style.configure('Accent.TButton', font=('Microsoft YaHei UI', 10, 'bold'),
                    padding=(px(20), px(8)), background=BRAND,
                    foreground='#ffffff', bordercolor=BRAND,
                    lightcolor=BRAND, darkcolor=BRAND)
    style.map('Accent.TButton',
              background=[('active', BRAND_DARK), ('disabled', '#a6b9e4')],
              foreground=[('disabled', '#f2f5fb')])
    style.configure('Soft.TButton', background='#eaf1ff', foreground=BRAND,
                    padding=(px(12), px(6)), bordercolor='#c9d9f8',
                    lightcolor='#c9d9f8', darkcolor='#c9d9f8')
    style.map('Soft.TButton', background=[('active', '#dbe6ff')])
    style.configure('TNotebook', background=CARD, borderwidth=0,
                    tabmargins=(0, 0, 0, 0))
    style.configure('TNotebook.Tab', font=FONT, padding=(px(18), px(7)),
                    background='#e7edf8', foreground=INK2, borderwidth=0)
    style.map('TNotebook.Tab',
              background=[('selected', CARD)],
              foreground=[('selected', BRAND)])
    style.configure('TCombobox', padding=(px(8), px(4)),
                    fieldbackground='#fbfcff', background='#f4f7fc',
                    foreground=INK, arrowcolor=INK2,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE)
    style.map('TCombobox',
              fieldbackground=[('readonly', '#fbfcff')],
              selectbackground=[('readonly', '#fbfcff')],
              selectforeground=[('readonly', INK)])
    style.configure('TCheckbutton', background=CARD, foreground=INK2, font=FONT_SM)
    style.map('TCheckbutton', background=[('active', CARD)])
    root.option_add('*TCombobox*Listbox.font', FONT)
    root.option_add('*TCombobox*Listbox.background', CARD)
    root.option_add('*TCombobox*Listbox.foreground', INK)


class App:
    def __init__(self, root):
        self.root = root
        self.last_result = None
        self.last_source = None
        self.last_saved = ''
        self.file_path = ''
        self.file_size = 0
        self.data_uri_var = tk.BooleanVar(value=False)
        self.form_url_var = tk.BooleanVar(value=False)
        self.aes_key_var = tk.StringVar(value='')
        self.aes_iv_var = tk.StringVar(value='')
        self.aes_mode_var = tk.StringVar(value='CBC')
        self.aes_out_var = tk.StringVar(value='Base64')
        self.deindex_var = tk.StringVar(value='')
        self._build()
        self._bind()
        self.root.report_callback_exception = self._report_callback_exception
        self.root.after(120, self.input_text.focus_set)

    # ------------------------------------------------------------------ UI
    def _build(self):
        self.root.title('%s · v%s' % (APP_TITLE, APP_VER))
        self.root.configure(bg=BG)
        setup_style(self.root)

        header = tk.Frame(self.root, bg=BRAND, height=px(78))
        header.pack(fill='x', side='top')
        header.pack_propagate(False)
        head_left = tk.Frame(header, bg=BRAND)
        head_left.pack(side='left', padx=px(22), pady=px(12))
        tk.Label(head_left, text='常用编码转译', bg=BRAND, fg='#ffffff',
                 font=('Microsoft YaHei UI', 17, 'bold')).pack(anchor='w')
        tk.Label(head_left, text='文件 / 文本  ·  编码 / 解码  ·  自动识别文件类型并保存',
                 bg=BRAND, fg='#c6d6ff', font=FONT_SM).pack(anchor='w', pady=(px(2), 0))
        tk.Label(header, text='离线运行\n不联网', bg=BRAND, fg='#d7e3ff',
                 font=FONT_SM, justify='right').pack(side='right', padx=px(22))
        tk.Frame(self.root, bg=BRAND_DARK, height=px(3)).pack(fill='x', side='top')

        self.status_bar = tk.Frame(self.root, bg='#e2e9f5', height=px(28))
        self.status_bar.pack(fill='x', side='bottom')
        self.status_bar.pack_propagate(False)
        self.status_label = tk.Label(self.status_bar, text='就绪：粘贴文本或选择文件，然后点「执行转译」。',
                                     bg='#e2e9f5', fg=INK2, font=FONT_SM, anchor='w')
        self.status_label.pack(side='left', fill='x', expand=True, padx=px(16))
        tk.Label(self.status_bar, text='Ctrl+Enter 执行 · Ctrl+S 保存',
                 bg='#e2e9f5', fg=INK3, font=FONT_SM).pack(side='right', padx=px(16))

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill='both', expand=True, padx=px(16), pady=px(12))
        body.rowconfigure(1, weight=1)
        body.columnconfigure(0, weight=1)

        self._build_toolbar(body)
        self._build_panes(body)
        self._on_op_change()

    def _build_toolbar(self, parent):
        bar = tk.Frame(parent, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        bar.grid(row=0, column=0, sticky='ew', pady=(0, px(10)))
        inner = tk.Frame(bar, bg=CARD)
        inner.pack(fill='x', padx=px(14), pady=px(10))
        inner.columnconfigure(5, weight=1)

        tk.Label(inner, text='转译方式', bg=CARD, fg=INK, font=FONT).grid(
            row=0, column=0, sticky='w', padx=(0, px(10)))
        self.op_cb = ttk.Combobox(inner, values=[x[1] for x in OP_ITEMS],
                                  state='readonly', font=FONT, width=30)
        self.op_cb.current(0)
        self.op_cb.grid(row=0, column=1, sticky='w')
        self.op_cb.bind('<<ComboboxSelected>>', self._on_op_change)

        self.run_btn = ttk.Button(inner, text='执行转译', style='Accent.TButton',
                                  command=self.execute)
        self.run_btn.grid(row=0, column=2, padx=px(10))
        ttk.Button(inner, text='清空输入', command=self.clear_input).grid(
            row=0, column=3, padx=(0, px(6)))

        self.cb_uri = ttk.Checkbutton(inner, text='Base64 带 Data URI 前缀',
                                      variable=self.data_uri_var)
        self.cb_uri.grid(row=0, column=6, padx=(px(10), 0))
        self.cb_form = ttk.Checkbutton(inner, text='URL 表单模式（+ ↔ 空格）',
                                       variable=self.form_url_var)
        self.cb_form.grid(row=0, column=7, padx=(px(8), 0))

        self.aes_bar = tk.Frame(inner, bg=CARD)
        self.aes_bar.grid(row=1, column=0, columnspan=8, sticky='w', pady=(px(8), 0))
        tk.Label(self.aes_bar, text='AES 密钥', bg=CARD, fg=INK, font=FONT_SM).pack(
            side='left')
        self.aes_key_entry = tk.Entry(self.aes_bar, textvariable=self.aes_key_var,
                                      font=MONO_SM, width=30, bg='#fbfcff', fg=INK,
                                      insertbackground=BRAND, relief='flat',
                                      highlightthickness=1, highlightbackground=LINE,
                                      highlightcolor=BRAND)
        self.aes_key_entry.pack(side='left', padx=(px(6), px(14)), ipady=px(2))
        tk.Label(self.aes_bar, text='IV', bg=CARD, fg=INK, font=FONT_SM).pack(side='left')
        self.aes_iv_entry = tk.Entry(self.aes_bar, textvariable=self.aes_iv_var,
                                     font=MONO_SM, width=18, bg='#fbfcff', fg=INK,
                                     insertbackground=BRAND, relief='flat',
                                     highlightthickness=1, highlightbackground=LINE,
                                     highlightcolor=BRAND)
        self.aes_iv_entry.pack(side='left', padx=(px(6), px(14)), ipady=px(2))
        tk.Label(self.aes_bar, text='模式', bg=CARD, fg=INK, font=FONT_SM).pack(side='left')
        self.aes_mode_cb = ttk.Combobox(self.aes_bar, values=list(_AES_MODES),
                                        textvariable=self.aes_mode_var, state='readonly',
                                        font=FONT_SM, width=6)
        self.aes_mode_cb.pack(side='left', padx=(px(6), px(14)))
        self.aes_mode_cb.bind('<<ComboboxSelected>>', self._on_aes_mode_change)
        tk.Label(self.aes_bar, text='输出', bg=CARD, fg=INK, font=FONT_SM).pack(side='left')
        self.aes_out_cb = ttk.Combobox(self.aes_bar, values=['Base64', 'Hex'],
                                       textvariable=self.aes_out_var, state='readonly',
                                       font=FONT_SM, width=7)
        self.aes_out_cb.pack(side='left', padx=(px(6), 0))
        self.aes_out_cb.bind('<<ComboboxSelected>>', self._on_aes_mode_change)

        self.deindex_bar = tk.Frame(inner, bg=CARD)
        self.deindex_bar.grid(row=1, column=0, columnspan=8, sticky='w', pady=(px(8), 0))
        tk.Label(self.deindex_bar, text='索引表', bg=CARD, fg=INK, font=FONT_SM).pack(
            side='left')
        self.deindex_entry = tk.Entry(self.deindex_bar, textvariable=self.deindex_var,
                                      font=MONO_SM, width=56, bg='#fbfcff', fg=INK,
                                      insertbackground=BRAND, relief='flat',
                                      highlightthickness=1, highlightbackground=LINE,
                                      highlightcolor=BRAND)
        self.deindex_entry.pack(side='left', padx=(px(6), px(8)), ipady=px(2))
        tk.Label(self.deindex_bar, text='例 [[24,"v"],[16,"6"]] 或 24,16,12,0；留空则从输入区整段 JS 自动提取',
                 bg=CARD, fg=INK3, font=FONT_SM).pack(side='left')

        self.hint_label = tk.Label(inner, text='', bg=CARD, fg=INK2, font=FONT_SM,
                                   anchor='w', justify='left', wraplength=px(760))
        self.hint_label.grid(row=2, column=1, columnspan=7, sticky='w',
                             pady=(px(6), 0))

    def _build_panes(self, parent):
        paned = ttk.Panedwindow(parent, orient='horizontal')
        paned.grid(row=1, column=0, sticky='nsew')
        self.paned = paned

        left_wrap = tk.Frame(paned, bg=LINE)
        paned.add(left_wrap, weight=1)
        left = tk.Frame(left_wrap, bg=CARD)
        left.pack(fill='both', expand=True, padx=1, pady=1)
        lp = tk.Frame(left, bg=CARD)
        lp.pack(fill='both', expand=True, padx=px(14), pady=px(12))
        lp.columnconfigure(0, weight=1)
        lp.rowconfigure(1, weight=1)

        head = tk.Frame(lp, bg=CARD)
        head.grid(row=0, column=0, sticky='ew')
        tk.Label(head, text='输入', bg=CARD, fg=INK, font=FONT_BOLD).pack(side='left')
        tk.Label(head, text='文本直接粘贴 · 文件按原始字节读取',
                 bg=CARD, fg=INK3, font=FONT_SM).pack(side='right')

        self.nb = ttk.Notebook(lp)
        self.nb.grid(row=1, column=0, sticky='nsew', pady=(px(8), 0))
        self._build_text_tab()
        self._build_file_tab()

        tk.Label(lp, text='提示：大文件只预览开头，执行转译时会读取完整文件。',
                 bg=CARD, fg=INK3, font=FONT_SM, anchor='w').grid(
            row=2, column=0, sticky='w', pady=(px(6), 0))

        right_wrap = tk.Frame(paned, bg=LINE)
        paned.add(right_wrap, weight=1)
        right = tk.Frame(right_wrap, bg=CARD)
        right.pack(fill='both', expand=True, padx=1, pady=1)
        rp = tk.Frame(right, bg=CARD)
        rp.pack(fill='both', expand=True, padx=px(14), pady=px(12))
        rp.columnconfigure(0, weight=1)
        rp.rowconfigure(2, weight=1)

        rhead = tk.Frame(rp, bg=CARD)
        rhead.grid(row=0, column=0, sticky='ew')
        tk.Label(rhead, text='转译结果', bg=CARD, fg=INK, font=FONT_BOLD).pack(side='left')
        self.meta = tk.Label(rhead, text='等待转译', bg=CARD, fg=INK3, font=FONT_SM)
        self.meta.pack(side='right')

        tk.Frame(rp, bg=LINE, height=1).grid(row=1, column=0, sticky='ew', pady=(px(8), 0))

        self.out = tk.Text(rp, wrap='word', font=MONO, bg='#fbfcff', fg=INK,
                           relief='flat', highlightthickness=1, highlightbackground=LINE,
                           highlightcolor=BRAND, padx=px(10), pady=px(8),
                           state='disabled')
        self.out.grid(row=2, column=0, sticky='nsew', pady=(px(8), 0))
        scroll = ttk.Scrollbar(rp, orient='vertical', command=self.out.yview)
        scroll.grid(row=2, column=1, sticky='ns', pady=(px(8), 0))
        self.out.configure(yscrollcommand=scroll.set)

        btnrow = tk.Frame(rp, bg=CARD)
        btnrow.grid(row=3, column=0, sticky='ew', pady=(px(10), 0))
        self.copy_btn = ttk.Button(btnrow, text='复制结果', state='disabled',
                                   command=self.copy_result)
        self.copy_btn.pack(side='left')
        self.save_btn = ttk.Button(btnrow, text='保存为文件', style='Accent.TButton',
                                   state='disabled', command=self.save_result)
        self.save_btn.pack(side='left', padx=(px(8), 0))
        self.to_input_btn = ttk.Button(btnrow, text='结果 → 输入', state='disabled',
                                       command=self.result_to_input)
        self.to_input_btn.pack(side='left', padx=(px(8), 0))
        self.open_dir_btn = ttk.Button(btnrow, text='打开目录', state='disabled',
                                       command=self.open_saved_dir)
        self.open_dir_btn.pack(side='right')

        tk.Label(rp, text='保存时按文件头自动识别扩展名：PNG / JPG / PDF / ZIP / Office / 音视频等；文本可存为 txt、json、xml、html。',
                 bg=CARD, fg=INK3, font=FONT_SM, anchor='w', justify='left',
                 wraplength=px(480)).grid(row=4, column=0, sticky='ew', pady=(px(8), 0))

        self.root.after(80, self._set_initial_sash)

    def _build_text_tab(self):
        self.text_tab = tk.Frame(self.nb, bg=CARD)
        self.nb.add(self.text_tab, text='粘贴文本')
        self.text_tab.columnconfigure(0, weight=1)
        self.text_tab.rowconfigure(0, weight=1)

        self.input_text = tk.Text(self.text_tab, wrap='word', undo=True, font=MONO,
                                  bg='#fbfcff', fg=INK, insertbackground=BRAND,
                                  relief='flat', highlightthickness=1,
                                  highlightbackground=LINE, highlightcolor=BRAND,
                                  padx=px(10), pady=px(8))
        self.input_text.grid(row=0, column=0, sticky='nsew', pady=(px(8), 0))
        scroll = ttk.Scrollbar(self.text_tab, orient='vertical',
                               command=self.input_text.yview)
        scroll.grid(row=0, column=1, sticky='ns', pady=(px(8), 0))
        self.input_text.configure(yscrollcommand=scroll.set)

    def _build_file_tab(self):
        self.file_tab = tk.Frame(self.nb, bg=CARD)
        self.nb.add(self.file_tab, text='选择文件')
        self.file_tab.columnconfigure(0, weight=1)
        self.file_tab.rowconfigure(2, weight=1)

        row = tk.Frame(self.file_tab, bg=CARD)
        row.grid(row=0, column=0, sticky='ew', pady=(px(8), 0))
        ttk.Button(row, text='选择文件…', style='Soft.TButton',
                   command=self.choose_file).pack(side='left')
        ttk.Button(row, text='重新载入', command=self.reload_file).pack(
            side='left', padx=(px(8), 0))

        self.file_info = tk.Label(self.file_tab, text='尚未选择文件',
                                  bg=CARD, fg=INK2, font=FONT_SM, anchor='w',
                                  justify='left', wraplength=px(460))
        self.file_info.grid(row=1, column=0, sticky='ew', pady=(px(8), px(6)))

        self.preview = tk.Text(self.file_tab, wrap='char', font=MONO_SM,
                               bg='#fbfcff', fg=INK2, relief='flat',
                               highlightthickness=1, highlightbackground=LINE,
                               padx=px(9), pady=px(7), state='disabled')
        self.preview.grid(row=2, column=0, sticky='nsew')
        scroll = ttk.Scrollbar(self.file_tab, orient='vertical',
                               command=self.preview.yview)
        scroll.grid(row=2, column=1, sticky='ns')
        self.preview.configure(yscrollcommand=scroll.set)

        tk.Label(self.file_tab, text='二进制文件同样可以：Base64 / Hex 编码、哈希、Base64 / Hex 解码。',
                 bg=CARD, fg=INK3, font=FONT_SM, anchor='w').grid(
            row=3, column=0, sticky='w', pady=(px(6), 0))

        self.file_tab.bind('<Configure>', self._on_file_tab_resize)

    def _set_initial_sash(self):
        try:
            width = self.paned.winfo_width()
            if width > px(700):
                self.paned.sashpos(0, width // 2)
        except Exception:
            pass

    def _on_file_tab_resize(self, event):
        try:
            self.file_info.configure(wraplength=max(px(260), event.width - px(40)))
        except Exception:
            pass

    def _bind(self):
        self.root.bind('<Control-Return>', self._key_run)
        self.input_text.bind('<Control-Return>', self._key_run)
        self.root.bind('<Control-s>', self._key_save)
        self.root.bind('<Control-S>', self._key_save)

    def _key_run(self, event=None):
        self.execute()
        return 'break'

    def _key_save(self, event=None):
        self.save_result()
        return 'break'

    # --------------------------------------------------------------- 状态
    def set_status(self, text, kind='info'):
        colors = {'info': INK2, 'ok': GREEN, 'err': RED, 'warn': AMBER}
        if len(text) > 190:
            text = text[:187] + '...'
        self.status_label.configure(text=text, fg=colors.get(kind, INK2))

    def _report_callback_exception(self, exc, val, tb):
        text = ''.join(traceback.format_exception(exc, val, tb))
        traceback.print_exc()
        try:
            messagebox.showerror('程序错误', text[-2500:], parent=self.root)
        except Exception:
            pass

    def current_op(self):
        idx = self.op_cb.current()
        if idx < 0:
            return OP_ITEMS[0][0]
        return OP_ITEMS[idx][0]

    def _on_op_change(self, event=None):
        op = self.current_op()
        self.cb_uri.configure(state='normal' if op == 'b64_enc' else 'disabled')
        self.cb_form.configure(state='normal' if op in ('url_enc', 'url_dec') else 'disabled')
        if op in ('aes_enc', 'aes_dec'):
            self.aes_bar.grid()
        else:
            self.aes_bar.grid_remove()
        if op == 'deindex':
            self.deindex_bar.grid()
        else:
            self.deindex_bar.grid_remove()
        self._on_aes_mode_change()
        for key, _label, hint in OP_ITEMS:
            if key == op:
                self.hint_label.configure(text=hint)
                break

    def _on_aes_mode_change(self, event=None):
        op = self.current_op()
        mode = (self.aes_mode_var.get() or 'CBC').strip().upper()
        self.aes_iv_entry.configure(
            state='disabled' if (op in ('aes_enc', 'aes_dec') and mode == 'ECB') else 'normal')
        self.aes_out_cb.configure(state='disabled' if op == 'aes_dec' else 'readonly')

    # --------------------------------------------------------------- 输入
    def choose_file(self):
        path = filedialog.askopenfilename(title='选择要转译的文件',
                                          filetypes=[('所有文件', '*.*')])
        if path:
            self.load_file(path)

    def reload_file(self):
        if self.file_path:
            self.load_file(self.file_path)
        else:
            self.set_status('还没有选择文件', 'warn')

    def load_file(self, path):
        try:
            size = os.path.getsize(path)
            self.file_path = path
            self.file_size = size
            with open(path, 'rb') as f:
                head = f.read(PREVIEW_LIMIT)

            ext, label = sniff_bytes(head)
            text_info = ''
            self.preview.configure(state='normal')
            self.preview.delete('1.0', 'end')
            try:
                preview_text, enc = decode_head(head)
                text_info = '  ·  文本编码 %s' % enc
                self.preview.insert('1.0', preview_text)
                if size > len(head):
                    self.preview.insert('end', '\n\n… 预览仅显示前 %s，执行时读取完整文件。'
                                        % human_size(len(head)))
            except ToolError:
                self.preview.insert('1.0', '%s\n\n%s' % (label, hex_preview(head, 1024)))
                if size > len(head):
                    self.preview.insert('end', '\n\n… 预览仅显示前 %s。' % human_size(len(head)))
            self.preview.configure(state='disabled')

            shown = path if len(path) <= 110 else path[:48] + '…' + path[-58:]
            self.file_info.configure(
                text='%s\n大小：%s  ·  类型：%s%s' % (shown, human_size(size), label, text_info))
            if self.nb.index(self.nb.select()) != 1:
                self.nb.select(1)
            self.set_status('已载入 %s（%s）' % (os.path.basename(path), human_size(size)), 'ok')
        except Exception as e:
            self.set_status('读取文件失败：%s' % e, 'err')
            messagebox.showerror('读取文件失败', '%s\n\n%s' % (path, e), parent=self.root)

    def build_source(self):
        if self.nb.index(self.nb.select()) == 0:
            text = self.input_text.get('1.0', 'end-1c')
            if not text.strip():
                raise ToolError('请先在「粘贴文本」里输入要转译的内容')
            return Source(kind='text', text=text, raw=text.encode('utf-8'),
                          filename='', path='', encoding='UTF-8', is_binary=False)

        if not self.file_path:
            raise ToolError('请先在「选择文件」页选择一个文件')
        try:
            size = os.path.getsize(self.file_path)
        except OSError as e:
            raise ToolError('无法读取文件：%s' % e)
        if size == 0:
            raise ToolError('文件是空的')
        try:
            with open(self.file_path, 'rb') as f:
                raw = f.read()
        except OSError as e:
            raise ToolError('无法读取文件：%s' % e)

        binary = looks_binary(raw)
        if binary:
            text, enc = raw.decode('latin-1'), '二进制'
        else:
            try:
                text, enc = detect_encoding(raw)
            except ToolError:
                text, enc, binary = raw.decode('latin-1'), 'Latin-1', True

        return Source(kind='file', text=text, raw=raw,
                      filename=os.path.basename(self.file_path),
                      path=self.file_path, encoding=enc, is_binary=binary)

    def clear_input(self):
        if self.nb.index(self.nb.select()) == 0:
            self.input_text.delete('1.0', 'end')
            self.set_status('已清空文本框', 'info')
        else:
            self.file_path = ''
            self.file_size = 0
            self.file_info.configure(text='尚未选择文件')
            self.preview.configure(state='normal')
            self.preview.delete('1.0', 'end')
            self.preview.configure(state='disabled')
            self.set_status('已清除文件选择', 'info')

    # --------------------------------------------------------------- 执行
    def execute(self):
        op = self.current_op()
        opts = {
            'data_uri': self.data_uri_var.get(),
            'form_url': self.form_url_var.get(),
            'aes_key': self.aes_key_var.get(),
            'aes_iv': self.aes_iv_var.get(),
            'aes_mode': self.aes_mode_var.get(),
            'aes_out': self.aes_out_var.get(),
            'deindex': self.deindex_var.get(),
        }
        self.run_btn.configure(state='disabled')
        self.root.configure(cursor='watch')
        self.set_status('正在转译…', 'info')
        self.root.update_idletasks()
        t0 = time.perf_counter()
        try:
            src = self.build_source()
            res = run_op(op, src, opts)
            self.last_source = src
            self.last_result = res
            self.last_saved = ''
            self.open_dir_btn.configure(state='disabled')
            self.show_result(res)
            elapsed = time.perf_counter() - t0
            if res.binary:
                tail = '%s · %s' % (res.kind, human_size(len(res.data)))
            else:
                tail = '%s · %s 字符' % (res.kind, format(len(res.text), ','))
            self.set_status('完成（%.2f 秒）：%s' % (elapsed, tail), 'ok')
        except ToolError as e:
            self.set_status(str(e), 'err')
        except Exception as e:
            traceback.print_exc()
            self.set_status('发生错误：%s' % e, 'err')
            messagebox.showerror('转译失败', '%s\n\n%s' % (e, traceback.format_exc(limit=4)),
                                 parent=self.root)
        finally:
            self.run_btn.configure(state='normal')
            self.root.configure(cursor='')

    def show_result(self, res):
        self.out.configure(state='normal')
        self.out.delete('1.0', 'end')

        if res.binary:
            header = '二进制输出 · %s · %s\n建议保存为 .%s\n\n' % (
                res.kind, human_size(len(res.data)), res.ext)
            body = res.note or hex_preview(res.data, 64)
            self.out.insert('1.0', header + body)
            self.out.insert('end', '\n\n二进制内容不在文本区展示，请点「保存为文件」。')
            self.copy_btn.configure(state='disabled')
            self.to_input_btn.configure(state='disabled')
            self.meta.configure(text='%s · %s · .%s' % (
                res.kind, human_size(len(res.data)), res.ext), fg=INK2)
        else:
            text = res.text
            if len(text) > DISPLAY_LIMIT:
                self.out.insert('1.0', text[:DISPLAY_LIMIT])
                self.out.insert('end', '\n\n… 仅显示前 %d 字符，保存文件包含完整内容。'
                                % DISPLAY_LIMIT)
            else:
                self.out.insert('1.0', text)
            self.copy_btn.configure(state='normal')
            self.to_input_btn.configure(state='normal')
            self.meta.configure(text='%s · %s 字符 · .%s' % (
                res.kind, format(len(text), ','), res.ext), fg=INK2)

        self.out.configure(state='disabled')
        self.out.see('1.0')
        self.save_btn.configure(state='normal')

    # --------------------------------------------------------------- 输出
    def copy_result(self):
        res = self.last_result
        if not res or res.binary:
            self.set_status('当前结果不是文本，无法复制', 'warn')
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(res.text)
        self.root.update_idletasks()
        self.set_status('已复制 %s 字符到剪贴板' % format(len(res.text), ','), 'ok')

    def result_to_input(self):
        res = self.last_result
        if not res or res.binary:
            self.set_status('当前结果不是文本，不能放回输入区', 'warn')
            return
        self.input_text.delete('1.0', 'end')
        self.input_text.insert('1.0', res.text)
        self.nb.select(0)
        self.input_text.focus_set()
        self.set_status('已把结果放回输入区，可继续二次转译', 'info')

    def save_result(self):
        res = self.last_result
        if not res:
            self.set_status('还没有可保存的结果，请先执行转译', 'warn')
            return

        name = self.default_filename()
        initdir = default_output_dir()
        if self.last_source and self.last_source.path:
            d = os.path.dirname(self.last_source.path)
            if d and os.path.isdir(d):
                initdir = d

        ext = (res.ext or 'txt').lstrip('.')
        types = [('%s 文件' % ext.upper(), '*.' + ext)]
        if ext != 'txt':
            types.append(('文本文件 (*.txt)', '*.txt'))
        types.append(('所有文件', '*.*'))

        path = filedialog.asksaveasfilename(
            title='保存转译结果', initialdir=initdir, initialfile=name,
            defaultextension='.' + ext, filetypes=types, parent=self.root)
        if not path:
            return

        try:
            if res.binary:
                with open(path, 'wb') as f:
                    f.write(res.data)
                detail = human_size(len(res.data))
            else:
                with open(path, 'w', encoding='utf-8', newline='') as f:
                    f.write(res.text)
                detail = '%s 字符' % format(len(res.text), ',')
        except Exception as e:
            messagebox.showerror('保存失败', '%s\n\n%s' % (path, e), parent=self.root)
            self.set_status('保存失败：%s' % e, 'err')
            return

        self.last_saved = path
        self.open_dir_btn.configure(state='normal')
        self.set_status('已保存：%s（%s）' % (path, detail), 'ok')

    def default_filename(self):
        res = self.last_result
        src = self.last_source
        if res is None:
            return '转译结果.txt'

        stem = '转译结果'
        if src and src.filename:
            stem = os.path.splitext(src.filename)[0] or src.filename
            low = stem.lower()
            for suf in ('.base64', '.b64', '.hex', '.url', '.unicode', '.json'):
                if low.endswith(suf):
                    stem = stem[:-len(suf)]
                    break

        def with_ext(base, ext):
            if base.lower().endswith('.' + ext.lower()):
                return base
            return base + '.' + ext

        op = self.current_op()

        if res.binary:
            if op == 'gbk_enc':
                return 'GBK编码结果.txt'
            if src and src.kind == 'file' and res.ext != 'bin':
                return with_ext(stem, res.ext)
            return '解码结果.' + res.ext

        if src and src.kind == 'file':
            if res.suffix:
                return with_ext(stem, res.suffix.lstrip('.') + '.txt')
            if op.endswith('_dec') or op in ('smart', 'gbk_dec'):
                if res.ext in ('json', 'xml', 'html'):
                    return with_ext(stem, res.ext)
                return stem + '.解码.txt'
            return stem + '.txt'

        if op in ('md5', 'sha1', 'sha256', 'sha512'):
            return op.upper() + '_结果.txt'

        names = {
            'b64_enc': 'Base64编码结果',
            'b64_dec': 'Base64解码结果',
            'url_enc': 'URL编码结果',
            'url_dec': 'URL解码结果',
            'hex_enc': 'Hex编码结果',
            'hex_dec': 'Hex解码结果',
            'uni_enc': 'Unicode转义结果',
            'uni_dec': 'Unicode还原结果',
            'html_enc': 'HTML实体编码结果',
            'html_dec': 'HTML实体还原结果',
            'json_enc': 'JSON转义结果',
            'json_dec': 'JSON反转义结果',
            'smart': '智能解码结果',
            'gbk_dec': '文本编码转换结果',
            'gbk_enc': 'GBK编码结果',
            'aes_enc': 'AES加密结果',
            'aes_dec': 'AES解密结果',
            'deindex': '去索引还原结果',
        }
        out_ext = res.ext if res.ext in ('json', 'xml', 'html') else 'txt'
        return names.get(op, '转译结果') + '.' + out_ext

    def open_saved_dir(self):
        if not self.last_saved:
            return
        folder = os.path.dirname(self.last_saved)
        try:
            if sys.platform.startswith('win'):
                os.startfile(folder)
            else:
                self.set_status('当前系统不支持自动打开目录：%s' % folder, 'warn')
        except Exception as e:
            self.set_status('无法打开目录：%s' % e, 'err')


def default_output_dir():
    candidates = [
        os.path.join(os.path.expanduser('~'), 'Desktop'),
        'D:\\桌面',
    ]
    for d in candidates:
        if os.path.isdir(d):
            return d
    return os.path.expanduser('~')


def main():
    global UI_SCALE
    dpi = enable_dpi_awareness()
    UI_SCALE = max(1.0, dpi / 96.0)

    root = tk.Tk()
    try:
        root.tk.call('tk', 'scaling', dpi / 72.0)
    except tk.TclError:
        pass

    sw = root.winfo_screenwidth()
    sh = root.winfo_screenheight()
    w = min(px(1160), sw - px(40))
    h = min(px(720), sh - px(90))
    x = max(0, (sw - w) // 2)
    y = max(0, (sh - h) // 2 - px(10))
    root.geometry('%dx%d+%d+%d' % (w, h, x, y))
    root.minsize(min(px(940), sw - px(40)), min(px(600), sh - px(120)))

    App(root)
    root.mainloop()


if __name__ == '__main__':
    try:
        main()
    except Exception:
        try:
            here = os.path.dirname(os.path.abspath(__file__))
            with open(os.path.join(here, '启动错误.log'), 'w', encoding='utf-8') as f:
                f.write(traceback.format_exc())
        except Exception:
            pass
        try:
            messagebox.showerror('启动失败', traceback.format_exc())
        except Exception:
            pass
