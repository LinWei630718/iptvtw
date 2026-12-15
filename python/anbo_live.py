# -*- coding: utf-8 -*-
"""
安博直播（UBLive）独立 PY 爬虫 —— 从 tgdrama 1.1.98 分离
============================================================
单独导入壳子即可运行，不依赖 tgdrama / TG / 代理内核。
开启安博太卡时用这个：只在打开本爬虫时才登录拉频道。

参数全部内置在本文件里，不读任何其它爬虫的配置。
改参数：打开本爬虫 → 分类最后「⚙️ 设置」→ 点要改的参数，
弹输入框/选择框（照 tgdrama 设置交互），保存后写到自己的
配置文件 /sdcard/TVBox/anbo_live.json，下次打开生效。
机器码/参数集/线路/品牌/型号等都能改，也能一键恢复全部默认。
ext 仍可填 JSON 作初始值（如 {"mac": "..."} 或直接一串机器码），
但设置里保存过的值优先于 ext。

播放说明：真实 m3u8 与 ts 分片都要带 Authorization，壳子播放器不会带，
所以本爬虫自带一个轻量本机中转（127.0.0.1 随机端口，播放时才启动），
playerContent 返回中转地址，中转负责补头拉流。与 tgdrama 内安博的
差别：tgdrama 用它自己的后端中转，这里中转在本文件内、按需启动。
"""
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urljoin, urlparse, parse_qs

try:
    from base.spider import Spider as _BaseSpider
except Exception:
    class _BaseSpider(object):
        def getProxyUrl(self, params=None):
            return ""

_ANBO_EXT_PROXY = ""

# 📺 安博直播（UBLive / com.ubdata.hdtv）——原生接口直连
#
# 从 APK 里还原出来的东西：
#   · 机器码 = device_info 头里的 mac，服务端白名单只认它（chip_id /
#     serial / 型号都只是陪衬）。默认用内置那台，ext 里可改成自己的机器码。
#   · device_info 头：设备信息 JSON → AES/CBC（key 见 ANBO_DEVICE_KEY）
#     → 再塞两段随机串 → {"iv":..,"sign":..}
#   · 请求体 / Authorization：AES/ECB/PKCS5 + Base64，盐 ANBO_SIGN_SALT
#   · 接口：auth/login_n、live/channel?g=0、live/url
#   · 取流：m3u8 和 ts 分片都要带 Authorization，播放器不会带，所以
#     由本爬虫自带的轻量本机中转补头（见文件尾部）
# 全部纯 Python 实现，不依赖第三方库。
# ============================================================
import ssl as _anbo_ssl
import uuid as _anbo_uuid

ANBO_DEFAULT_MAC = "00274578CDB3"
ANBO_DEFAULT_CHIP_ID = "3c7421d00146464c00003c0000000000"
ANBO_DEFAULT_BRAND = "google"
ANBO_DEFAULT_MODEL = "S900"
# v63 默认2：本机 UBOX 真机参数（用户 build.prop + 照片里的本机 MAC）。
# 默认1=上面这套内置；默认2=这套。没填的字段按所选集回落。
ANBO_DEFAULT2_MAC = "002754FC6F32"
ANBO_DEFAULT2_BRAND = "Unblocktech"
ANBO_DEFAULT2_MODEL = "X9"
# v65/v66 回看默认 MAC：一批实测能登录回看（直播）的机器码。2026-12-10 真登录
# 测过 30 个、28 个能登；原机 002754FC6F32 和 002754FC6F36、002754FC6F92
# 登不上（设备异常/403）。28 个全写进来，表单里“回看默认MAC”按钮点一下换下一个。
ANBO_REPLAY_MACS = (
    "002754FC6F02", "002754FC6F12", "002754FC6F22", "002754FC6F30",
    "002754FC6F31", "002754FC6F33", "002754FC6F34", "002754FC6F35",
    "002754FC6F37", "002754FC6F38", "002754FC6F39", "002754FC6F3A",
    "002754FC6F3B", "002754FC6F3C", "002754FC6F3D", "002754FC6F3E",
    "002754FC6F3F", "002754FC6F42", "002754FC6F52", "002754FC6F62",
    "002754FC6F72", "002754FC6F82", "002754FC6FA2", "002754FC6FB2",
    "002754FC6FC2", "002754FC6FD2", "002754FC6FE2", "002754FC6FF2",
)
ANBO_DEVICE_KEY = b"W@ms7+2HZ34<iZz>"
ANBO_SIGN_SALT = "*&^%google$#"
ANBO_FLAVOR = "UpLive"
ANBO_VERSION_NAME = "3.5.7"
ANBO_APPLICATION_ID = "com.ubdata.hdtv"
ANBO_HOSTS = ("fyq.xunnes.com", "loq.dwupapklink.com", "msg.ying-tencent.com",
              "msg.ying-jd.com", "text.ying-jd.com")
ANBO_UA = "okhttp/4.9.0"

# 设备档案：App 的 device_info 头里带的字段全都能改，不止机器码。
# (配置键, 显示名, 内置默认)；默认值是空串的字段表示「留空 = 按其它字段自动算」。
ANBO_PROFILE_FIELDS = (
    ("anbo_mac", "机器码 mac", ANBO_DEFAULT_MAC),
    ("anbo_chip_id", "chip_id", ANBO_DEFAULT_CHIP_ID),
    ("anbo_brand", "品牌 brand", ANBO_DEFAULT_BRAND),
    ("anbo_model", "型号 model", ANBO_DEFAULT_MODEL),
    ("anbo_serial", "serial（留空=自动算）", ""),
    ("anbo_chip_id2", "chip_id2（留空=自动算）", ""),
    ("anbo_ubcode", "ubcode", "00000000"),
    ("anbo_device_v_date", "device_v_date", "20230111"),
    ("anbo_device_flag", "device_flag", "0"),
    ("anbo_cpu_api", "cpu_api", "armeabi-v7a"),
    ("anbo_cpu_api2", "cpu_api2", "armeabi"),
    ("anbo_app_laguage", "app_laguage（数字）", "0"),
    ("anbo_sun_xi_info", "sun_xi_info", "[]"),
    ("anbo_flavor", "FLAVOR 头", ANBO_FLAVOR),
    ("anbo_version_name", "VERSION_NAME 头", ANBO_VERSION_NAME),
    ("anbo_application_id", "APPLICATION_ID 头", ANBO_APPLICATION_ID),
    ("anbo_user_agent", "User-Agent", ANBO_UA),
    ("anbo_host", "接口线路域名（留空=自动选）", ""),
)
ANBO_PROFILE_SHORT = tuple(_k[len("anbo_"):] for _k, _l, _d in ANBO_PROFILE_FIELDS)
ANBO_PROFILE_DEFAULTS = dict((_k[len("anbo_"):], _d) for _k, _l, _d in ANBO_PROFILE_FIELDS)
ANBO_PROFILE_LABELS = dict((_k, _l) for _k, _l, _d in ANBO_PROFILE_FIELDS)

_ANBO_POOL = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_ANBO_IDX = {}
for _i, _c in enumerate("0123456789"):
    _ANBO_IDX[_c] = 10 + _i
for _i, _c in enumerate("abcdefghij"):
    _ANBO_IDX[_c] = 10 + _i
for _i, _c in enumerate("klmnopqrstuvwxyz"):
    _ANBO_IDX[_c] = 20 + _i
for _i, _c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
    _ANBO_IDX[_c] = 36 + _i
_ANBO_IDX["+"] = 62
_ANBO_IDX["/"] = 63


# ---------------- 纯 Python AES-128（CBC / ECB） ----------------
def _anbo_build_tables():
    def xtime(a):
        return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = xtime(a)
            b >>= 1
        return r & 0xFF

    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = (q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^
             ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))) & 0xFF
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


_ANBO_SBOX, _ANBO_INV_SBOX = _anbo_build_tables()
_ANBO_SHIFT = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
_ANBO_INV_SHIFT = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]
_ANBO_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _anbo_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF
        b >>= 1
    return r & 0xFF


def _anbo_expand(key):
    if len(key) != 16:
        raise ValueError("仅支持 AES-128")
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_ANBO_SBOX[b] for b in t]
            t[0] ^= _ANBO_RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def _anbo_add(state, rk):
    return [s ^ k for s, k in zip(state, rk)]


def _anbo_mix(s):
    t = s[0] ^ s[1] ^ s[2] ^ s[3]
    return [s[0] ^ t ^ _anbo_mul(s[0] ^ s[1], 2),
            s[1] ^ t ^ _anbo_mul(s[1] ^ s[2], 2),
            s[2] ^ t ^ _anbo_mul(s[2] ^ s[3], 2),
            s[3] ^ t ^ _anbo_mul(s[3] ^ s[0], 2)]


def _anbo_inv_mix(s):
    return [_anbo_mul(s[0], 14) ^ _anbo_mul(s[1], 11) ^ _anbo_mul(s[2], 13) ^ _anbo_mul(s[3], 9),
            _anbo_mul(s[0], 9) ^ _anbo_mul(s[1], 14) ^ _anbo_mul(s[2], 11) ^ _anbo_mul(s[3], 13),
            _anbo_mul(s[0], 13) ^ _anbo_mul(s[1], 9) ^ _anbo_mul(s[2], 14) ^ _anbo_mul(s[3], 11),
            _anbo_mul(s[0], 11) ^ _anbo_mul(s[1], 13) ^ _anbo_mul(s[2], 9) ^ _anbo_mul(s[3], 14)]


def _anbo_enc_block(block, rks):
    s = _anbo_add(list(block), rks[0])
    for r in range(1, 10):
        s = [_ANBO_SBOX[b] for b in s]
        s = [s[_ANBO_SHIFT[i]] for i in range(16)]
        s = sum((_anbo_mix(s[4 * i:4 * i + 4]) for i in range(4)), [])
        s = _anbo_add(s, rks[r])
    s = [_ANBO_SBOX[b] for b in s]
    s = [s[_ANBO_SHIFT[i]] for i in range(16)]
    return bytes(_anbo_add(s, rks[10]))


def _anbo_dec_block(block, rks):
    s = _anbo_add(list(block), rks[10])
    for r in range(9, 0, -1):
        s = [s[_ANBO_INV_SHIFT[i]] for i in range(16)]
        s = [_ANBO_INV_SBOX[b] for b in s]
        s = _anbo_add(s, rks[r])
        s = sum((_anbo_inv_mix(s[4 * i:4 * i + 4]) for i in range(4)), [])
    s = [s[_ANBO_INV_SHIFT[i]] for i in range(16)]
    s = [_ANBO_INV_SBOX[b] for b in s]
    return bytes(_anbo_add(s, rks[0]))


def _anbo_ecb_enc(data, key):
    rks = _anbo_expand(key)
    return b"".join(_anbo_enc_block(data[i:i + 16], rks) for i in range(0, len(data), 16))


def _anbo_ecb_dec(data, key):
    rks = _anbo_expand(key)
    return b"".join(_anbo_dec_block(data[i:i + 16], rks) for i in range(0, len(data), 16))


def _anbo_cbc_enc(data, key, iv):
    rks = _anbo_expand(key)
    out = b""
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = _anbo_enc_block(blk, rks)
        out += prev
    return out


def _anbo_cbc_dec(data, key, iv):
    rks = _anbo_expand(key)
    out = b""
    prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = _anbo_dec_block(blk, rks)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return out


# ---------------- 头部封装（对齐 APK） ----------------
def _anbo_pad16(b):
    p = 16 - len(b) % 16
    return b + bytes([p]) * p


def _anbo_unpad16(b):
    return b[:-b[-1]] if b and 0 < b[-1] <= 16 else b


def _anbo_md5(text):
    return hashlib.md5(str(text).encode("utf-8")).hexdigest()


def _anbo_rand(n):
    return "".join(secrets.choice(_ANBO_POOL) for _ in range(max(0, int(n))))


def _anbo_live_key(salt=ANBO_SIGN_SALT):
    sb = salt.encode("utf-8")
    key = bytearray(16)
    n = min(len(sb), 16)
    key[:n] = sb[:n]
    i = 16
    while i < len(sb):
        for j in range(16):
            if i >= len(sb):
                break
            key[j] ^= sb[i]
            i += 1
    return bytes(key)


def _anbo_live_encrypt(plain):
    return base64.b64encode(
        _anbo_ecb_enc(_anbo_pad16(str(plain).encode("utf-8")), _anbo_live_key())).decode()


def _anbo_live_decrypt(b64text):
    if not b64text:
        return ""
    return _anbo_unpad16(
        _anbo_ecb_dec(base64.b64decode(b64text), _anbo_live_key())).decode("utf-8", "replace")


def _anbo_insert_junk(s, idx, iv):
    try:
        n = int(iv[idx]) or 10
    except (ValueError, IndexError):
        n = 10
    return s[:n] + _anbo_rand(n) + s[n:]


def _anbo_strip_junk(s, idx, iv):
    try:
        n = int(iv[idx]) or 10
    except (ValueError, IndexError):
        n = 10
    return s[:n] + s[n * 2:]


def _anbo_encrypt_device_info(plain):
    """设备信息 JSON → AES/CBC + 两段随机串 → {"iv":..,"sign":..}"""
    iv = _anbo_rand(16)
    sign = base64.b64encode(_anbo_cbc_enc(
        _anbo_pad16(str(plain).encode("utf-8")), ANBO_DEVICE_KEY,
        iv.encode("utf-8"))).decode()
    sign = _anbo_insert_junk(sign, 5, iv)
    sign = _anbo_insert_junk(sign, 12, iv)
    n = _ANBO_IDX.get(sign[-6], 10)
    return json.dumps({"iv": iv, "sign": _anbo_rand(n) + sign},
                      separators=(",", ":"), ensure_ascii=False)


def _anbo_defaults_for(set_no):
    """默认参数集：1=内置（google/S900/00274578CDB3），2=本机 UBOX
    （Unblocktech/X9/002754FC6F32）。其它字段两套一样。"""
    base = {key[len("anbo_"):]: default
            for key, _label, default in ANBO_PROFILE_FIELDS}
    if str(set_no or "1").strip() == "2":
        base.update({"mac": ANBO_DEFAULT2_MAC,
                     "brand": ANBO_DEFAULT2_BRAND,
                     "model": ANBO_DEFAULT2_MODEL})
    return base


def _anbo_preset_mac(src=None):
    """默认参数集对应的 MAC：默认1=内置 00274578CDB3，默认2=本机 UBOX 002754FC6F32。
    读 anbo_default_set（或短键 default_set），默认 1。v69：点播没填
    机器码时也按所选集回落（用户填过的优先）。"""
    src = src if isinstance(src, dict) else {}
    _set_no = str(src.get("anbo_default_set",
                          src.get("default_set", "1")) or "1").strip() or "1"
    return ANBO_DEFAULT2_MAC if _set_no == "2" else ANBO_DEFAULT_MAC


def _anbo_profile(src=None):
    """把设置里的 anbo_* 键整理成一份设备档案（缺省 = 所选默认集）。

    src 可以是配置文件（键名 anbo_xxx），也可以是一份短键档案（键名 xxx，
    内部调用走这条）。留空的字段回落到所选默认集（anbo_default_set：
    1=内置，2=本机 UBOX）；serial / chip_id2 留空表示「按 mac / brand /
    model / chip_id 自动算」。
    """
    src = src if isinstance(src, dict) else {}
    # v63：默认参数集从配置里读（短键叫 default_set），默认 1。
    _set_no = str(src.get("anbo_default_set",
                          src.get("default_set", "1")) or "1").strip() or "1"
    _defs = _anbo_defaults_for(_set_no)
    prof = {}
    for key, _label, default in ANBO_PROFILE_FIELDS:
        short = key[len("anbo_"):]
        raw = src.get(key, src.get(short))
        val = "" if raw is None else str(raw).strip()
        prof[short] = val or _defs.get(short, default)
    prof["_explicit_mac"] = _anbo_norm_mac(src.get("mac") or src.get("anbo_mac")) not in ("", ANBO_DEFAULT_MAC, ANBO_DEFAULT2_MAC)
    prof["mac"] = _anbo_norm_mac(prof.get("mac")) or _defs.get("mac", ANBO_DEFAULT_MAC)
    prof["default_set"] = _set_no
    return prof


def _anbo_profile_custom(src=None):
    """哪些字段和所选默认集不一样，返回短键列表（分类名 / 设置页显示用）。"""
    prof = _anbo_profile(src)
    _defs = _anbo_defaults_for(prof.get("default_set", "1"))
    out = []
    for key, _label, default in ANBO_PROFILE_FIELDS:
        short = key[len("anbo_"):]
        if str(prof.get(short) or "") != str(_defs.get(short, default) or ""):
            out.append(short)
    return out


def _anbo_device_info(jwt="", profile=None):
    p = profile if isinstance(profile, dict) else _anbo_profile(profile)
    mac = _anbo_norm_mac(p.get("mac")) or ANBO_DEFAULT_MAC
    chip_id = str(p.get("chip_id") or "").strip() or ANBO_DEFAULT_CHIP_ID
    brand = str(p.get("brand") or "").strip() or ANBO_DEFAULT_BRAND
    model = str(p.get("model") or "").strip() or ANBO_DEFAULT_MODEL
    chip_id2 = str(p.get("chip_id2") or "").strip() or _anbo_md5(_anbo_md5(_anbo_md5(
        "LIVE@" + _anbo_md5(chip_id) + "@usLOFJ88#9901")))
    serial = str(p.get("serial") or "").strip() or _anbo_md5(_anbo_md5(
        brand + _anbo_md5(mac) + model + _anbo_md5("Gooooogle") + "201306@202106>") + "Ub")
    try:
        laguage = int(str(p.get("app_laguage") or "0").strip() or 0)
    except (TypeError, ValueError):
        laguage = 0
    return {
        "app_laguage": laguage,
        "token": jwt,
        "ubcode": str(p.get("ubcode") or "").strip() or "00000000",
        "device_v_date": str(p.get("device_v_date") or "").strip() or "20230111",
        "device_flag": str(p.get("device_flag") or "").strip() or "0",
        "mac": mac,
        "brand": brand,
        "model": model,
        "model2": model,
        "cpu_api": str(p.get("cpu_api") or "").strip() or "armeabi-v7a",
        "cpu_api2": str(p.get("cpu_api2") or "").strip() or "armeabi",
        "serial": serial,
        "chip_id": chip_id,
        "chip_id2": chip_id2,
        "sun_xi_info": str(p.get("sun_xi_info") or "").strip() or "[]",
        "time": int(time.time()),
    }


def _anbo_headers(jwt="", profile=None):
    p = profile if isinstance(profile, dict) else _anbo_profile(profile)
    info = _anbo_device_info(jwt, p)
    return {
        "device_info": _anbo_encrypt_device_info(
            json.dumps(info, separators=(",", ":"), ensure_ascii=False)),
        "Authorization": _anbo_live_encrypt(jwt) if jwt else "",
        "FLAVOR": str(p.get("flavor") or "").strip() or ANBO_FLAVOR,
        "VERSION_NAME": str(p.get("version_name") or "").strip() or ANBO_VERSION_NAME,
        "APPLICATION_ID": str(p.get("application_id") or "").strip() or ANBO_APPLICATION_ID,
        "Trace_Id": str(_anbo_uuid.uuid4()),
        "IP_API_ENABLE": "1",
        "User-Agent": str(p.get("user_agent") or "").strip() or ANBO_UA,
        "Accept": "*/*",
    }


def _anbo_norm_mac(raw):
    """机器码规范化：去掉分隔符、转大写十六进制。

    APK 里 mac 是纯十六进制串（如 00274578CDB3）；用户填 AA:BB:CC:DD:EE:FF
    这种 UTF8/MAC 写法也认，统一去掉冒号横杠。
    """
    text = str(raw or "").strip()
    if not text:
        return ""
    clean = re.sub(r"[^0-9A-Fa-f]", "", text).upper()
    return clean


def _mac_random_last2(mac, fallback_mac=""):
    """MAC 只动后两位其中一位：随机挑倒数第 1 或第 2 位，换成一个不同的
    随机十六进制字符，其余位不动。输入为空/不合法就用 fallback，再不行
    用内置默认 MAC。回看（直播）登录不上时，点一下换个尾巴再试。"""
    import random
    base = _anbo_norm_mac(mac) or _anbo_norm_mac(fallback_mac)
    if len(base) < 2:
        base = ANBO_DEFAULT_MAC
    idx = random.choice((len(base) - 2, len(base) - 1))
    cur = base[idx]
    choices = [c for c in "0123456789ABCDEF" if c != cur]
    return base[:idx] + random.choice(choices) + base[idx + 1:]


def _replay_mac_next(cur=""):
    """回看默认 MAC：按 ANBO_REPLAY_MACS 轮换。当前输入是表里第 N 个就
    给第 N+1 个（到头回第一个）；不在表里/空着就给第一个。"""
    macs = [m for m in ANBO_REPLAY_MACS
            if _anbo_norm_mac(m) and len(_anbo_norm_mac(m)) == 12]
    if not macs:
        return _anbo_norm_mac(cur) or ANBO_DEFAULT_MAC
    cur = _anbo_norm_mac(cur)
    if cur in macs:
        return macs[(macs.index(cur) + 1) % len(macs)]
    return macs[0]


_ANBO_SSL = _anbo_ssl._create_unverified_context()


_ANBO_PROXY_CHECK = {"ts": 0.0, "url": ""}


def _anbo_http_proxy_url():
    """代理跟随：ext 里填了 proxy 就用它；没填则探 127.0.0.1:11808
    （mihomo/sing-box mixed 口），通就走它，不通直连。结果缓存 5 秒。"""
    if _ANBO_EXT_PROXY:
        return "" if _ANBO_EXT_PROXY.lower() in ("none", "off", "direct") else _ANBO_EXT_PROXY
    now = time.time()
    if now - _ANBO_PROXY_CHECK["ts"] < 5.0:
        return _ANBO_PROXY_CHECK["url"]
    url = ""
    try:
        import socket as _socket
        with _socket.create_connection(("127.0.0.1", 11808), timeout=0.3):
            url = "http://127.0.0.1:%d" % 11808
    except Exception:
        url = ""
    _ANBO_PROXY_CHECK["ts"] = now
    _ANBO_PROXY_CHECK["url"] = url
    return url


def _anbo_urlopen(req, timeout=20, context=None):
    """安博请求的 urlopen：有代理（ext 指定或 11808 在监听）就走代理，否则直连。
    带 ProxyHandler 的 opener 也要挂上调用方给的 SSL context（安博证书
    不校验），否则 HTTPS 会走默认校验。"""
    pu = _anbo_http_proxy_url()
    if pu:
        handlers = [urllib.request.ProxyHandler({"http": pu, "https": pu})]
        if context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=context))
        opener = urllib.request.build_opener(*handlers)
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout, context=context)


class AnboClient:
    """安博直播接口客户端：登录 → 分组/频道 → 取流 → 带鉴权拉流。"""

    def __init__(self, profile=None, host=""):
        # profile 可以是设置 dict（anbo_*）、短键档案，或者老写法传进来的 mac 字符串
        if isinstance(profile, str):
            profile = {"mac": profile}
        self.profile = _anbo_profile(profile)
        self.mac = self.profile["mac"]
        self.chip_id = self.profile["chip_id"]
        self.brand = self.profile["brand"]
        self.model = self.profile["model"]
        self.host = str(host or self.profile.get("host") or "").strip().rstrip("/")
        self.jwt = ""
        self.exp = 0.0
        self.lock = threading.RLock()

    # ---------- 底层 ----------
    def _open(self, url, headers=None, data=None, method="GET", timeout=20):
        """发一个请求：跟随代理（见 _anbo_http_proxy_url），证书不校验。"""
        req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        with _anbo_urlopen(req, timeout=timeout, context=_ANBO_SSL) as resp:
            return resp.status, resp.read()

    def _hosts(self):
        order = ([self.host] if self.host else []) + [h for h in ANBO_HOSTS if h != self.host]
        return [h for h in order if h]

    # ---------- 登录 ----------
    def login(self):
        body = _anbo_live_encrypt("{}").encode("utf-8")
        macs = []
        for m in [self.profile.get("mac")] + list(ANBO_REPLAY_MACS):
            m = _anbo_norm_mac(m)
            if m and m not in macs:
                macs.append(m)
        # 用户 ext/已保存参数明确指定 mac 时只用它；默认 mac 被拒（403）
        # 自动换回看实测 MAC 池并行竞速，先成功者胜。
        explicit = bool(self.profile.get("_explicit_mac"))
        if explicit:
            macs = macs[:1]
        results = {}
        lock = threading.Lock()
        def attempt(mac, host):
            prof = dict(self.profile); prof["mac"] = mac
            try:
                hdrs = _anbo_headers("", prof)
                hdrs["Content-Type"] = "application/json; charset=utf-8"
                st, raw = self._open("https://%s/auth/login_n" % host, hdrs, body, "POST", 8)
                data = json.loads(_anbo_live_decrypt(raw.decode("utf-8", "replace")))
                if str(data.get("return_code")) == "99" and data.get("token"):
                    with lock:
                        results.setdefault("ok", (mac, host, data))
                else:
                    with lock:
                        results.setdefault("err", "%s %s" % (data.get("return_code"), data.get("return_txt") or ""))
            except Exception as exc:
                with lock:
                    results.setdefault("err", "%s: %s" % (type(exc).__name__, exc))
        # 第一轮只试当前 mac 全部线路；失败再并行试 MAC 池（每 mac 一条线路轮换）
        threads = [threading.Thread(target=attempt, args=(macs[0], h), daemon=True) for h in self._hosts()]
        for t in threads: t.start()
        for t in threads: t.join(9)
        if "ok" not in results and len(macs) > 1:
            hosts = self._hosts()
            threads = [threading.Thread(target=attempt, args=(m, hosts[i % len(hosts)]), daemon=True)
                       for i, m in enumerate(macs[1:])]
            for t in threads: t.start()
            for t in threads: t.join(9)
        if "ok" not in results:
            raise RuntimeError("安博登录失败：%s" % (results.get("err") or "所有线路都不通"))
        mac, host, data = results["ok"]
        self.profile["mac"] = mac
        self.mac = mac
        self.host = host
        self.jwt = str(data.get("token") or "")
        self.exp = time.time() + 1800
        return data

    def ensure_token(self, force=False):
        with self.lock:
            if force or not self.jwt or time.time() > self.exp - 90:
                self.login()
            return self.jwt

    # ---------- 频道 ----------
    def channels(self, g=0):
        with self.lock:
            token = self.ensure_token()
            for attempt in (0, 1):
                st, raw = self._open(
                    "%slive/channel?g=%s" % (self._base(), g),
                    _anbo_headers(token, self.profile),
                    timeout=12)
                data = json.loads(_anbo_live_decrypt(raw.decode("utf-8", "replace")))
                if str(data.get("return_code")) == "05" and attempt == 0:
                    token = self.ensure_token(force=True)
                    continue
                return data

    def _base(self):
        return "https://%s/" % (self.host or ANBO_HOSTS[0])

    # ---------- 取流 ----------
    def play(self, cid):
        # v78：回看已删，re 参数去掉（原来是回看用的，实测无效；直播只发 re=0）。
        with self.lock:
            token = self.ensure_token()
            body = _anbo_live_encrypt(json.dumps(
                {"id": str(cid), "re": 0},
                separators=(",", ":"))).encode("utf-8")
            hdrs = _anbo_headers(token, self.profile)
            hdrs["Content-Type"] = "application/json; charset=utf-8"
            st, raw = self._open("%slive/url" % self._base(), hdrs, body, "POST", 12)
            if not raw:
                return {"return_code": "-1", "return_txt": "空响应"}
            data = json.loads(_anbo_live_decrypt(raw.decode("utf-8", "replace")))
            if str(data.get("return_code")) == "05":
                token = self.ensure_token(force=True)
                hdrs = _anbo_headers(token, self.profile)
                hdrs["Content-Type"] = "application/json; charset=utf-8"
                st, raw = self._open("%slive/url" % self._base(), hdrs, body, "POST", 12)
                data = json.loads(_anbo_live_decrypt(raw.decode("utf-8", "replace")))
            return data

    # ---------- 拉流（m3u8 / 分片都要 Authorization） ----------
    def fetch(self, url, timeout=25):
        token = self.ensure_token()
        hdrs = {
            "Authorization": _anbo_live_encrypt(token),
            "User-Agent": str(self.profile.get("user_agent") or "").strip() or ANBO_UA,
            "FLAVOR": str(self.profile.get("flavor") or "").strip() or ANBO_FLAVOR,
            "VERSION_NAME": str(self.profile.get("version_name") or "").strip() or ANBO_VERSION_NAME,
            "APPLICATION_ID": str(self.profile.get("application_id") or "").strip() or ANBO_APPLICATION_ID,
            "Trace_Id": str(_anbo_uuid.uuid4()),
            "Accept": "*/*",
        }
        st, raw = self._open(url, hdrs, timeout=timeout)
        return raw

    # ---------- 状态 ----------
    def status(self):
        groups = (self.channels() or {}).get("return_live") or []
        total = 0
        for g in groups:
            if isinstance(g, dict):
                total += len([x for x in (g.get("channel") or [])
                              if isinstance(x, dict) and x.get("id")])
        return {"host": self.host, "mac": self.mac,
                "profile": dict(self.profile),
                "custom": _anbo_profile_custom(self.profile),
                "groups": len(groups), "channels": total}


_ANBO_CLIENTS = {}
_ANBO_CLIENTS_LOCK = threading.RLock()


def anbo_client(profile=None, host=""):
    """按设备档案缓存客户端：同一份档案只登录一次，改任何一项自动换客户端。"""
    prof = _anbo_profile(profile)
    sig = "|".join(str(prof.get(k, "")) for k in ANBO_PROFILE_SHORT) + "|" + str(host or "")
    key = hashlib.md5(sig.encode("utf-8")).hexdigest()
    with _ANBO_CLIENTS_LOCK:
        client = _ANBO_CLIENTS.get(key)
        if client is None:
            client = AnboClient(prof, host)
            _ANBO_CLIENTS[key] = client
        return client


def anbo_reset_clients():
    """机器码改过：旧 token / 旧域名全部作废，下次重新登录。"""
    with _ANBO_CLIENTS_LOCK:
        _ANBO_CLIENTS.clear()


# ============================================================================


# ============================================================
# 爬虫层（FongMi PY 标准接口）
# ============================================================
def _b64e(obj):
    return base64.urlsafe_b64encode(
        json.dumps(obj, ensure_ascii=False).encode("utf-8")).decode("ascii").rstrip("=")


def _b64d(text):
    try:
        s = str(text or "")
        s += "=" * (-len(s) % 4)
        return json.loads(base64.urlsafe_b64decode(s.encode("ascii")).decode("utf-8"))
    except Exception:
        return {}



# ============================================================
# 设置：参数内置（见文件头 ANBO_* 常量），改动存自己的配置文件
# /sdcard/TVBox/anbo_live.json，下次打开生效。不读其它爬虫的配置。
# ============================================================
def _saved_config_candidates(filename="anbo_live.json"):
    paths = []
    env = os.environ.get("ANBO_LIVE_CONFIG", "").strip()
    if env:
        paths.append(env)
    paths.append("/sdcard/TVBox/" + filename)
    try:
        here = os.path.dirname(os.path.abspath(globals().get("__file__") or "."))
    except Exception:
        here = "."
    paths.append(os.path.join(here, filename))
    return paths


def _read_saved_config(filename="anbo_live.json"):
    """读自己保存的设置（没有就空 dict）。"""
    for path in _saved_config_candidates(filename):
        try:
            with open(path, "r", encoding="utf-8") as fp:
                data = json.load(fp)
            if isinstance(data, dict):
                return data
        except Exception:
            continue
    return {}


def _write_saved_config(data, filename="anbo_live.json"):
    """写自己的配置文件，返回实际写入路径；全失败返回空串。"""
    for path in _saved_config_candidates(filename):
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "w", encoding="utf-8") as fp:
                json.dump(data, fp, ensure_ascii=False, indent=2)
            return path
        except Exception:
            continue
    return ""


def _load_ext_config(extend, filename):
    """内置默认 ← ext 初始值 ← 设置里保存的值（保存的优先）。"""
    cfg = {}
    if isinstance(extend, dict):
        cfg.update(extend)
    elif extend:
        text = str(extend).strip()
        if text.startswith("{"):
            try:
                data = json.loads(text)
                if isinstance(data, dict):
                    cfg.update(data)
            except Exception:
                pass
        elif text:
            cfg["mac"] = text
    cfg.update(_read_saved_config(filename))
    return cfg


# ---------- 原生输入/选择弹窗（照 tgdrama 设置交互，紧凑版） ----------
_UI_KEEPALIVE = []
_UI_CLS = {}


def _ui_keep(obj):
    _UI_KEEPALIVE.append(obj)
    if len(_UI_KEEPALIVE) > 64:
        del _UI_KEEPALIVE[:32]
    return obj


def _activity():
    """反射取当前未 paused 的 Activity；失败返回 None（桌面/桩测）。"""
    try:
        from java import jclass
        AT = jclass("java.lang.Class").forName("android.app.ActivityThread")
        cur = AT.getMethod("currentActivityThread").invoke(None)
        f = AT.getDeclaredField("mActivities")
        f.setAccessible(True)
        vals = f.get(cur)
        try:
            recs = vals.values().toArray()
        except Exception:
            recs = vals.getClass().getMethod("toArray").invoke(vals.values())
        for r in recs:
            rc = r.getClass()
            pf = rc.getDeclaredField("paused")
            pf.setAccessible(True)
            if not pf.getBoolean(r):
                af = rc.getDeclaredField("activity")
                af.setAccessible(True)
                return af.get(r)
    except Exception:
        pass
    return None


def _ui_proxy(kind):
    """dynamic_proxy 类只建一次并缓存（tgdrama 教训：现建会崩壳子）。"""
    if kind in _UI_CLS:
        return _UI_CLS[kind]
    from java import dynamic_proxy, jclass
    if kind == "runnable":
        from java.lang import Runnable

        class _Cls(dynamic_proxy(Runnable)):
            def __init__(self, f):
                super().__init__()
                self.f = f

            def run(self):
                try:
                    self.f()
                except Exception:
                    pass
    else:  # dialog click
        DialogInterface = jclass("android.content.DialogInterface")

        class _Cls(dynamic_proxy(DialogInterface.OnClickListener)):
            def __init__(self, f):
                super().__init__()
                self.f = f

            def onClick(self, dialog, which):
                try:
                    self.f(which)
                except Exception:
                    pass
    _UI_CLS[kind] = _Cls
    return _Cls


def _show_input_dialog(title, value, tip, on_ok):
    """弹输入框，确定回调 on_ok(text)。弹不出返回 False。"""
    act = _activity()
    if not act:
        return False
    try:
        from java import jclass
        AlertDialog = jclass("android.app.AlertDialog")
        EditText = jclass("android.widget.EditText")
        Click = _ui_proxy("click")
        Runnable = _ui_proxy("runnable")

        def show():
            et = EditText(act)
            et.setText(str(value or ""))
            et.setHint(str(tip or ""))
            et.setSingleLine(True)
            try:
                et.setSelection(len(str(value or "")))
            except Exception:
                pass

            def _ok(_which):
                try:
                    on_ok(str(et.getText().toString()))
                except Exception:
                    pass

            dlg = (AlertDialog.Builder(act)
                   .setTitle(str(title))
                   .setView(et)
                   .setPositiveButton("保存", _ui_keep(Click(_ok)))
                   .setNegativeButton("取消", _ui_keep(Click(lambda _w: None)))
                   .create())
            dlg.show()
            try:
                et.requestFocus()
            except Exception:
                pass

        act.runOnUiThread(_ui_keep(Runnable(show)))
        return True
    except Exception:
        return False


def _show_choice_dialog(title, labels, current, on_pick):
    """弹单选框，点一项回调 on_pick(index)。弹不出返回 False。"""
    act = _activity()
    if not act:
        return False
    try:
        from java import jclass
        AlertDialog = jclass("android.app.AlertDialog")
        Click = _ui_proxy("click")
        Runnable = _ui_proxy("runnable")

        def show():
            def _pick(which):
                try:
                    on_pick(int(which))
                except Exception:
                    pass

            dlg = (AlertDialog.Builder(act)
                   .setTitle(str(title))
                   .setSingleChoiceItems([str(x) for x in labels],
                                         int(current or 0),
                                         _ui_keep(Click(_pick)))
                   .setNegativeButton("取消", _ui_keep(Click(lambda _w: None)))
                   .create())
            dlg.show()

        act.runOnUiThread(_ui_keep(Runnable(show)))
        return True
    except Exception:
        return False


def _page(items, pg=1, limit=100, total=None):
    total = len(items) if total is None else int(total)
    limit = max(int(limit or 100), 1)
    return {"list": items, "page": int(pg or 1),
            "pagecount": max((total + limit - 1) // limit, 1),
            "limit": limit, "total": total}


class _RelayHandler(BaseHTTPRequestHandler):
    """轻量中转：/ch/<id>.m3u8 取流改写分片，/seg?u= 带鉴权拉分片。"""
    spider = None

    def log_message(self, *args):
        pass

    def _send(self, body, ctype, code=200):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass

    def do_GET(self):
        sp = _RelayHandler.spider
        path = urlparse(self.path).path
        try:
            client = sp._client()
            if path.startswith("/ch/") and path.endswith(".m3u8"):
                cid = unquote(path[len("/ch/"):-len(".m3u8")])
                data = client.play(cid)
                url = str(data.get("return_uri") or "")
                if str(data.get("return_code")) != "99" or not url.startswith("http"):
                    return self._send(("安博取流失败：%s %s" % (
                        data.get("return_code"), data.get("return_txt") or "")).encode(),
                        "text/plain; charset=utf-8", 502)
                raw = client.fetch(url)
                base = url.rsplit("/", 1)[0] + "/"
                host = sp._relay_base()
                out = []
                for line in raw.decode("utf-8", "replace").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    if line.startswith("#"):
                        if 'URI="' in line:
                            def _sub(m, _base=base, _host=host):
                                t = m.group(1)
                                if not t.startswith("http"):
                                    t = urljoin(_base, t)
                                return 'URI="%s/seg?u=%s"' % (_host, quote(t, safe=""))
                            line = re.sub(r'URI="([^"]+)"', _sub, line)
                        out.append(line)
                        continue
                    target = line if line.startswith("http") else urljoin(base, line)
                    out.append("%s/seg?u=%s" % (host, quote(target, safe="")))
                return self._send(("\n".join(out) + "\n").encode(),
                                  "application/vnd.apple.mpegurl")
            if path.startswith("/seg"):
                target = str((parse_qs(urlparse(self.path).query).get("u") or [""])[0])
                if not target.startswith("http"):
                    return self._send("缺少地址".encode(), "text/plain; charset=utf-8", 400)
                raw = client.fetch(target, timeout=30)
                ctype = "video/mp2t"
                if ".m3u8" in target:
                    ctype = "application/vnd.apple.mpegurl"
                elif ".mp4" in target:
                    ctype = "video/mp4"
                elif ".aac" in target:
                    ctype = "audio/aac"
                return self._send(raw, ctype)
            return self._send(b"not found", "text/plain", 404)
        except Exception as exc:
            return self._send(("安博直播中转失败：%s" % exc).encode(),
                              "text/plain; charset=utf-8", 502)


class Spider(_BaseSpider):
    def getName(self):
        return "安博直播"

    def init(self, extend=""):
        global _ANBO_EXT_PROXY
        self._extend = extend
        self.cfg = _load_ext_config(extend, "anbo_live.json")
        _ANBO_EXT_PROXY = str(self.cfg.get("proxy") or "").strip()
        self._channels_cache = None
        self._channels_ts = 0.0
        self._relay = None
        self._relay_port = 0
        try:
            self._relay_fixed_port = int(self.cfg.get("relay_port") or 0)
        except Exception:
            self._relay_fixed_port = 0

    # ---------- 内部 ----------
    def _client(self):
        return anbo_client(_anbo_profile(self.cfg))

    def _channels(self):
        if self._channels_cache is not None and time.time() - self._channels_ts < 600:
            return self._channels_cache
        data = self._client().channels()
        self._channels_cache = data
        self._channels_ts = time.time()
        return data

    def _groups(self):
        out = []
        for g in (self._channels().get("return_live") or []):
            if not isinstance(g, dict):
                continue
            chans = [c for c in (g.get("channel") or [])
                     if isinstance(c, dict) and c.get("id")]
            if chans:
                out.append((g, chans))
        return out

    def _chan_vod(self, ch, gname):
        name = str(ch.get("title") or "").strip() or "未命名频道"
        return {"vod_id": "anbo:" + _b64e({"id": ch.get("id"), "n": name,
                                           "g": gname, "logo": ch.get("logo") or ""}),
                "vod_name": name, "vod_pic": ch.get("logo") or "",
                "vod_remarks": gname, "style": {"type": "grid", "ratio": 1}}

    def _err(self, exc):
        mac = _anbo_profile(self.cfg).get("mac") or ANBO_DEFAULT_MAC
        return _page([{"vod_id": "err", "vod_name": "📺 安博直播连不上",
                       "vod_pic": "", "vod_remarks": "机器码 %s" % mac,
                       "vod_content": "连不上安博接口：%s。机器码不对会被服务端拒"
                                      "（设备异常），去「⚙️ 设置」分类里改机器码/参数集/线路。" % exc}], 1, 1, 1)

    def _relay_base(self):
        if self._relay is None:
            _RelayHandler.spider = self
            srv = ThreadingHTTPServer(("127.0.0.1", self._relay_fixed_port),
                                      _RelayHandler)
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self._relay = srv
            self._relay_port = srv.server_address[1]
        return "http://127.0.0.1:%d" % self._relay_port

    # ---------- ⚙️ 设置（参数内置，改动存 anbo_live.json） ----------
    # (键, 显示名, 类型) 类型 text=输入框 choice=选择框
    _SETTING_FIELDS = (
        ("mac", "机器码 mac", "text"),
        ("default_set", "默认参数集", "choice"),
        ("host", "接口线路", "choice"),
        ("brand", "品牌 brand", "text"),
        ("model", "型号 model", "text"),
        ("chip_id", "chip_id", "text"),
        ("proxy", "代理（空=自动探11808，none=直连）", "text"),
        ("serial", "serial（空=自动算）", "text"),
        ("chip_id2", "chip_id2（空=自动算）", "text"),
        ("ubcode", "ubcode", "text"),
        ("flavor", "FLAVOR 头", "text"),
        ("version_name", "VERSION_NAME 头", "text"),
        ("application_id", "APPLICATION_ID 头", "text"),
        ("user_agent", "User-Agent", "text"),
    )

    def _setting_value(self, key):
        if key == "proxy":
            return str(self.cfg.get("proxy") or "")
        prof = _anbo_profile(self.cfg)
        return str(prof.get(key) or "")

    def _setting_choices(self, key):
        """choice 字段的 (值, 显示名) 列表。"""
        if key == "default_set":
            return [("1", "默认1 内置 google/S900/%s" % ANBO_DEFAULT_MAC),
                    ("2", "默认2 本机 UBOX Unblocktech/X9/%s" % ANBO_DEFAULT2_MAC)]
        if key == "host":
            return [("", "自动选线路")] + [(h, h) for h in ANBO_HOSTS]
        return []

    @staticmethod
    def _setting_card(key, name, remarks):
        """设置动作卡：点击走 action 派发只弹窗，不进详情播放页。
        两套契约同时给（照 tgdrama action_vod）：action 裸字符串给
        OK影视，vod_id JSON + vod_tag=action 给 ys/默影视。"""
        act = "anbo_set:" + key
        return {"vod_id": json.dumps({"action": act}, ensure_ascii=False,
                                     separators=(",", ":")),
                "vod_name": name, "vod_pic": "", "vod_remarks": remarks,
                "action": act, "vod_tag": "action",
                "style": {"type": "rect", "ratio": 1.33}}

    def _settings_items(self):
        items = []
        for key, label, _kind in self._SETTING_FIELDS:
            val = self._setting_value(key)
            if key == "default_set":
                val = dict(self._setting_choices(key)).get(val, val)
            elif key == "host" and not val:
                val = "自动选线路"
            elif not val:
                val = "（空）"
            items.append(self._setting_card(key, "⚙️ " + label, val))
        items.append(self._setting_card("__reset__", "↩️ 恢复全部默认",
                                        "清掉保存的设置，回到内置参数"))
        return items

    def _save_setting(self, key, value):
        """保存一项设置到自己的配置文件并立即生效。返回说明文字。"""
        global _ANBO_EXT_PROXY
        saved = _read_saved_config("anbo_live.json")
        value = "" if value is None else str(value).strip()
        if key == "mac":
            value = _anbo_norm_mac(value)
        if key == "default_set":
            value = "2" if value == "2" else "1"
            # 切参数集时，把跟旧集走的 mac/brand/model 清掉（自定义的不动）
            for k, vals in (("mac", (ANBO_DEFAULT_MAC, ANBO_DEFAULT2_MAC)),
                            ("brand", (ANBO_DEFAULT_BRAND, ANBO_DEFAULT2_BRAND)),
                            ("model", (ANBO_DEFAULT_MODEL, ANBO_DEFAULT2_MODEL))):
                if _anbo_norm_mac(saved.get(k)) in vals or str(saved.get(k) or "") in vals:
                    saved.pop(k, None)
                    saved.pop("anbo_" + k, None)
        if value:
            saved[key] = value
        else:
            saved.pop(key, None)
            saved.pop("anbo_" + key, None)
        path = _write_saved_config(saved, "anbo_live.json")
        self.cfg = _load_ext_config(getattr(self, "_extend", ""), "anbo_live.json")
        _ANBO_EXT_PROXY = str(self.cfg.get("proxy") or "").strip()
        self._channels_cache = None
        self._channels_ts = 0.0
        anbo_reset_clients()
        if not path:
            return "保存失败：配置文件写不进去"
        return "已保存到 %s，下次打开生效" % path

    def _reset_settings(self):
        global _ANBO_EXT_PROXY
        path = _write_saved_config({}, "anbo_live.json")
        self.cfg = _load_ext_config(getattr(self, "_extend", ""), "anbo_live.json")
        _ANBO_EXT_PROXY = str(self.cfg.get("proxy") or "").strip()
        self._channels_cache = None
        self._channels_ts = 0.0
        anbo_reset_clients()
        return "已恢复全部默认（内置参数）" if path else "恢复失败：配置文件写不进去"

    def _setting_popup(self, key):
        """点设置卡：只弹输入/选择框保存，不进详情播放页。"""
        labels = dict((k, l) for k, l, _t in self._SETTING_FIELDS)
        kinds = dict((k, t) for k, _l, t in self._SETTING_FIELDS)
        if key == "__reset__":
            _show_choice_dialog("恢复全部默认？", ["确认恢复", "取消"], 1,
                                lambda i: self._reset_settings() if i == 0 else None)
        elif kinds.get(key) == "choice":
            choices = self._setting_choices(key)
            cur = self._setting_value(key)
            idx = [v for v, _l in choices].index(cur) if cur in [v for v, _l in choices] else 0
            _show_choice_dialog(labels.get(key, key), [l for _v, l in choices], idx,
                                lambda i, _k=key, _c=choices:
                                self._save_setting(_k, _c[i][0]))
        elif key == "mac":
            cur = self._setting_value(key)
            opts = ["✏️ 输入机器码",
                    "🔁 回看默认MAC（换下一个已验证）",
                    "🎲 改尾巴（随机换一位）",
                    "↩️ 恢复内置默认"]

            def _pick(i, _cur=cur):
                if i == 0:
                    _show_input_dialog("机器码 mac", _cur,
                                       "留空=恢复内置默认",
                                       lambda text: self._save_setting("mac", text))
                elif i == 1:
                    self._save_setting("mac", _replay_mac_next(_cur))
                elif i == 2:
                    self._save_setting("mac", _mac_random_last2(_cur))
                elif i == 3:
                    self._save_setting("mac", "")

            _show_choice_dialog("机器码 mac（当前 %s）" % (cur or "空"),
                                opts, 0, _pick)
        else:
            cur = self._setting_value(key)
            _show_input_dialog(labels.get(key, key), cur,
                               "留空=恢复内置默认",
                               lambda text, _k=key: self._save_setting(_k, text))
        return {}

    # ---------- 标准接口 ----------
    def homeContent(self, filter):
        try:
            groups = self._groups()
        except Exception as exc:
            return {"class": [{"type_id": "all", "type_name": "📺 安博直播"},
                              {"type_id": "settings", "type_name": "⚙️ 设置"}],
                    "list": self._err(exc)["list"]}
        classes = [{"type_id": "group:" + _b64e({"gid": g.get("id"),
                                                 "g": g.get("name") or ""}),
                    "type_name": "📺 %s" % (g.get("name") or "未命名分组")}
                   for g, _ in groups]
        first = []
        if groups:
            g, chans = groups[0]
            first = [self._chan_vod(c, str(g.get("name") or "")) for c in chans[:100]]
        classes.append({"type_id": "settings", "type_name": "⚙️ 设置"})
        return {"class": classes, "list": first}

    def homeVideoContent(self):
        return {"list": self.homeContent(False).get("list") or []}

    def categoryContent(self, tid, pg, filter, extend):
        if str(tid) == "settings":
            items = self._settings_items()
            return _page(items, 1, max(len(items), 1), len(items))
        try:
            groups = self._groups()
        except Exception as exc:
            return self._err(exc)
        payload = _b64d(str(tid)[len("group:"):]) if str(tid).startswith("group:") else {}
        items = []
        for g, chans in groups:
            if payload and str(g.get("id")) != str(payload.get("gid")):
                continue
            gname = str(g.get("name") or "")
            items.extend(self._chan_vod(c, gname) for c in chans)
            if payload:
                break
        try:
            pg = max(int(pg or 1), 1)
        except Exception:
            pg = 1
        limit = 100
        return _page(items[(pg - 1) * limit:pg * limit], pg, limit, len(items))

    def detailContent(self, ids):
        raw_id = str((ids or [""])[0] or "")
        if raw_id.startswith("set:") or raw_id.startswith("anbo_set:"):
            # 旧缓存卡/不支持动作卡的壳子误进详情：只弹窗，不给播放页
            self._setting_popup(raw_id.split(":", 1)[1])
            return {"list": []}
        payload = _b64d(raw_id[len("anbo:"):]) if raw_id.startswith("anbo:") else {}
        if not payload.get("id"):
            return {"list": [{"vod_id": raw_id, "vod_name": "安博直播详情失败",
                              "vod_pic": "", "vod_remarks": "",
                              "vod_content": "频道信息解不出来"}]}
        name = str(payload.get("n") or "安博直播")
        episodes = []
        try:
            cur, rest = None, []
            for g, chans in self._groups():
                if str(g.get("name") or "") != str(payload.get("g") or ""):
                    continue
                for ch in chans:
                    vod = self._chan_vod(ch, str(g.get("name") or ""))
                    ep = "%s$%s" % (vod["vod_name"], vod["vod_id"])
                    if cur is None and str(ch.get("id")) == str(payload.get("id")):
                        cur = ep
                    else:
                        rest.append(ep)
            episodes = ([cur] + rest) if cur else rest
        except Exception:
            episodes = []
        if not episodes:
            episodes = ["播放$%s" % raw_id]
        return {"list": [{"vod_id": raw_id, "vod_name": name,
                          "vod_pic": payload.get("logo") or "",
                          "vod_remarks": str(payload.get("g") or ""),
                          "vod_year": "", "vod_area": "", "vod_actor": "",
                          "vod_director": "", "vod_content": "安博直播",
                          "vod_play_from": "📺 安博直播",
                          "vod_play_url": "#".join(episodes),
                          "vod_total": len(episodes)}]}

    def playerContent(self, flag, id, vipFlags):
        raw_id = str(id or "")
        payload = _b64d(raw_id[len("anbo:"):]) if raw_id.startswith("anbo:") else {}
        if not payload.get("id"):
            return {"parse": 0, "url": "", "msg": "安博直播播放失败：频道信息解不出来"}
        try:
            url = "%s/ch/%s.m3u8" % (self._relay_base(),
                                     quote(str(payload.get("id")), safe=""))
            return {"parse": 0, "url": url, "header": {}}
        except Exception as exc:
            return {"parse": 0, "url": "", "msg": "安博直播中转启动失败：%s" % exc}

    def searchContent(self, key, quick, pg="1"):
        key = str(key or "").strip()
        if not key:
            return _page([], 1, 100, 0)
        try:
            items = []
            for g, chans in self._groups():
                gname = str(g.get("name") or "")
                for ch in chans:
                    if key.lower() in str(ch.get("title") or "").lower():
                        items.append(self._chan_vod(ch, gname))
            return _page(items, 1, max(len(items), 1), len(items))
        except Exception as exc:
            return self._err(exc)

    def action(self, action_str):
        """动作卡派发：设置卡点击只弹窗，不进详情。认裸字符串
        anbo_set:<键>，也认壳子回传的 vod_id JSON（action/actionId）。"""
        act = str(action_str or "")
        if act.startswith("{"):
            try:
                payload = json.loads(act)
            except Exception:
                payload = {}
            if isinstance(payload, dict):
                act = str(payload.get("action") or payload.get("actionId") or "")
        if act.startswith("anbo_set:"):
            return self._setting_popup(act[len("anbo_set:"):])
        if act.startswith("set:"):
            return self._setting_popup(act[len("set:"):])
        return {}

    def actionContent(self, action):
        return self.action(action)

    def localProxy(self, param):
        """壳子本机代理回调（部分壳子走这条）：param 带 cid 或 u。"""
        param = param if isinstance(param, dict) else {}
        try:
            client = self._client()
            if param.get("u"):
                raw = client.fetch(str(param["u"]), timeout=30)
                ctype = "application/vnd.apple.mpegurl" if ".m3u8" in str(param["u"]) else "video/mp2t"
                return [200, ctype, raw]
            if param.get("cid"):
                data = client.play(param["cid"])
                url = str(data.get("return_uri") or "")
                if str(data.get("return_code")) != "99" or not url.startswith("http"):
                    return [502, "text/plain", "安博取流失败"]
                raw = client.fetch(url)
                return [200, "application/vnd.apple.mpegurl", raw]
        except Exception as exc:
            return [502, "text/plain", str(exc)]
        return [404, "text/plain", ""]
