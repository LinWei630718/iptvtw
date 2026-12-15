# -*- coding: utf-8 -*-
"""
安博点播（安博影视 / UVOD）独立 PY 爬虫 —— 从 tgdrama 1.1.98 分离
==================================================================
单独导入壳子即可运行，不依赖 tgdrama / TG / 代理内核。
开启安博太卡时用这个：只在打开本爬虫时才登录拉分类。
取流返回带签名 m3u8 直连播放，不需要中转。

参数全部内置在本文件里，不读任何其它爬虫的配置。
改参数：打开本爬虫 → 分类最后「⚙️ 设置」→ 设置项列表里点要改的
参数（每项显示当前值），只弹输入框/选择框、不进详情播放页，保存后
写到自己的配置文件 /sdcard/TVBox/anbo_vod.json 并立即生效。
机器码/默认参数集/清晰度/线路/host/ua/token/代理都能改，也能一键
恢复全部默认。
ext 仍可填 JSON 作初始值（如 {"mac": "00:27:45:78:CD:B3"}、
{"default_set": "2"}、{"quality": 3}，或直接一串机器码），
但设置里保存过的值优先于 ext。

与 tgdrama 内安博的差别：机器码不再跟直播共用设置（本文件单独填，
不填用与 tgdrama 默认1 相同的机器码）；无预取/静默缓存，
分类与列表现拉现回，分页 30 条/页。
"""
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import ssl as _ssl
import string
import threading
import time
import urllib.parse
import urllib.request
import uuid

try:
    from base.spider import Spider as _BaseSpider
except Exception:
    class _BaseSpider(object):
        def getProxyUrl(self, params=None):
            return ""

_EXT_PROXY = ""
_PROXY_CHECK = {"ts": 0.0, "url": ""}


def _http_proxy_url():
    """代理跟随：ext 指定优先；没填探 127.0.0.1:11808（mihomo/sing-box
    mixed 口），通就走它，不通直连。结果缓存 5 秒。"""
    if _EXT_PROXY:
        return "" if _EXT_PROXY.lower() in ("none", "off", "direct") else _EXT_PROXY
    now = time.time()
    if now - _PROXY_CHECK["ts"] < 5.0:
        return _PROXY_CHECK["url"]
    url = ""
    try:
        import socket as _socket
        with _socket.create_connection(("127.0.0.1", 11808), timeout=0.3):
            url = "http://127.0.0.1:11808"
    except Exception:
        url = ""
    _PROXY_CHECK["ts"] = now
    _PROXY_CHECK["url"] = url
    return url


def _ext_urlopen(req, timeout=20, context=None):
    pu = _http_proxy_url()
    if pu:
        handlers = [urllib.request.ProxyHandler({"http": pu, "https": pu})]
        if context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=context))
        return urllib.request.build_opener(*handlers).open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout, context=context)


# 默认机器码（与 tgdrama 默认1 相同；default_set=2 用本机 UBOX 那台）
_VOD_DEFAULT_MAC = "00274578CDB3"
_VOD_DEFAULT2_MAC = "002754FC6F32"


def _vod_fallback_mac(src=None):
    src = src if isinstance(src, dict) else {}
    mac = re.sub(r"[^0-9A-Fa-f]", "", str(src.get("anbo_mac") or "")).upper()
    if len(mac) == 12:
        return ":".join(mac[i:i + 2] for i in range(0, 12, 2))
    raw = _VOD_DEFAULT2_MAC if str(src.get("default_set") or "1").strip() == "2" else _VOD_DEFAULT_MAC
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2))

_POOL = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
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


_SBOX, _ANBO_INV_SBOX = _anbo_build_tables()
_SHIFT = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
_INV_SHIFT = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _aes_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF
        b >>= 1
    return r & 0xFF



def _aes_add(state, rk):
    return [s ^ k for s, k in zip(state, rk)]


def _aes_mix(s):
    t = s[0] ^ s[1] ^ s[2] ^ s[3]
    return [s[0] ^ t ^ _aes_mul(s[0] ^ s[1], 2),
            s[1] ^ t ^ _aes_mul(s[1] ^ s[2], 2),
            s[2] ^ t ^ _aes_mul(s[2] ^ s[3], 2),
            s[3] ^ t ^ _aes_mul(s[3] ^ s[0], 2)]


def _aes_inv_mix(s):
    return [_aes_mul(s[0], 14) ^ _aes_mul(s[1], 11) ^ _aes_mul(s[2], 13) ^ _aes_mul(s[3], 9),
            _aes_mul(s[0], 9) ^ _aes_mul(s[1], 14) ^ _aes_mul(s[2], 11) ^ _aes_mul(s[3], 13),
            _aes_mul(s[0], 13) ^ _aes_mul(s[1], 9) ^ _aes_mul(s[2], 14) ^ _aes_mul(s[3], 11),
            _aes_mul(s[0], 11) ^ _aes_mul(s[1], 13) ^ _aes_mul(s[2], 9) ^ _aes_mul(s[3], 14)]



def _pad16(b):
    p = 16 - len(b) % 16
    return b + bytes([p]) * p


def _unpad16(b):
    return b[:-b[-1]] if b and 0 < b[-1] <= 16 else b




# 🎬 安博点播（安博影视 / UP影视 · com.ubdata.uvod · TV 版 2.5.9）
# ----------------------------------------------------------------------------
# 协议（从 TV 版包里还原）：
#   · 请求体：AES-128-CBC(key=随机 16 字符, iv=abcdefghijklmnop) + "." +
#             RSA(PKCS1v15, 服务端公钥) 加密同一个 key，两段 base64 拼起来
#   · 响应体：同格式返回，用内置客户端私钥解出 key，再 AES-CBC 解密
#   · 头：X-TOKEN=token、X-TIMESTAMP=毫秒、X-SIGNATURE=md5("token-query-ts")，
#         query = 参数按键名排序后 urlencode 再整体转小写
#   · 登录：POST /passport/signin {"mac":"AA:BB:CC:DD:EE:FF"}
#           —— TV 版就是「机器码验证」：服务端只校验 mac 的格式（12 位十六进制
#           带冒号），不传或格式不对回 {"error":200,"message":"mac错误"}；
#           通过就发 token（有效期给到很久），带着它 /video/* 才不出 21。
#   · 内容：/video/category 分类、/video/list 列表（也当搜索，带 keyword）、
#           /video/info 详情（含 video_fragment_list 分集）、
#           /video/source 取流（video_id + video_fragment_id + quality）
#   取流返回带签名的 m3u8，直连可拉，不需要额外 header；quality 4=最高 3=720。

import binascii as binascii
import secrets as secrets
import threading as threading

UVOD_HOSTS = [
    "https://secbm.ebay-s9.shop",
    "https://vbmv2.gframwzip7690.com",
    "https://vbmv2.filmcdnapp.com",
    "https://fvtwo.iubcdn.me",
]
UVOD_WEB_API = "https://api.ub1818.com"        # 网页版接口（登录全不通时兜底）
UVOD_CONFIG_URL = "http://cc.ubdata.info/cc/vodconfig/vod_url_config.json"
UVOD_IV = b"abcdefghijklmnop"
UVOD_UA = "okhttp/4.9.0"
UVOD_PAGE_SIZE = 30
_UVOD_NIC_NAMES = ("wlan0", "eth0", "wlan1", "p2p0", "ap0", "en0", "rmnet0", "rmnet1")

# 客户端密钥对（网页版前端里自带，用来跟服务端换会话密钥）
UVOD_RSA_N = int(
    "9e0505a8b563a9b2e3e7dcf000f9b72633c6037c43b33f3ee16ffbc8b55e37bc"
    "1255d8570cef61dd72fdc371c205b8457d2d0f2f726b9eb6577df1e92c8daf6f"
    "4353a5f2b4e78e94e931b7781de75ebd2b8885689d25d30038928313702018571"
    "0bd078fb3cd2e5d8d898532e4467d880a60d1fdf6f7d8ec166374063af2dcb9", 16)
UVOD_RSA_E = 0x10001
UVOD_RSA_D = int(
    "75adbbc7263e70545ed17f81e4d813030a2f7eccfe05f125bcf18e8aac36dc3e"
    "dd50bcea2721e6b9ea36fd642c5fe2192ddd6e9fa1107083cea8668d85b6865c"
    "a4227eac5a94336ff0c95e02bb394bd3eacd352abb6e06bb77b51595de2141838"
    "27df48c89fc85e6b085347d69cbfe03becc26a62e6a9637fe74f2d29715e5d9", 16)
UVOD_RSA_LEN = (UVOD_RSA_N.bit_length() + 7) // 8

_UVOD_SSL = _ssl._create_unverified_context()


def _uvod_norm_mac(raw):
    """统一成 AA:BB:CC:DD:EE:FF；不合法返回空串。"""
    s = re.sub(r"[^0-9A-Fa-f]", "", str(raw or ""))
    if len(s) != 12:
        return ""
    s = s.upper()
    return ":".join(s[i:i + 2] for i in range(0, 12, 2))


def _uvod_hardware_mac():
    """本机网卡上的真 mac（安卓上 /sys/class/net/wlan0/address），取不到回空串。"""
    for nic in _UVOD_NIC_NAMES:
        try:
            with open("/sys/class/net/%s/address" % nic, "r") as fp:
                mac = _uvod_norm_mac(fp.read().strip())
            if mac and mac != "00:00:00:00:00:00":
                return mac
        except Exception:
            pass
    return ""


def _uvod_random_mac():
    """取不到硬件 mac 时生成一个本地管理地址，落盘后一直用同一个。"""
    body = binascii.hexlify(secrets.token_bytes(5)).decode().upper()
    return "02:" + ":".join(body[i:i + 2] for i in range(0, 10, 2))


def _uvod_device_mac():
    """本机机器码：网卡 address → uuid.getnode() → 兜底常量。"""
    return (_uvod_hardware_mac()
            or _uvod_norm_mac("%012X" % uuid.getnode())
            or "02:00:00:00:00:01")


def _uvod_rsa_encrypt(raw):
    """RSA/PKCS1v15 加密（只加密 16 字节的会话 key）。"""
    raw = bytes(raw)
    pad_len = UVOD_RSA_LEN - len(raw) - 3
    if pad_len < 8:
        raise ValueError("RSA 明文太长")
    pad = bytearray()
    while len(pad) < pad_len:
        for byte in secrets.token_bytes(pad_len - len(pad)):
            if byte:
                pad.append(byte)
            if len(pad) >= pad_len:
                break
    block = b"\x00\x02" + bytes(pad) + b"\x00" + raw
    return pow(int.from_bytes(block, "big"), UVOD_RSA_E, UVOD_RSA_N).to_bytes(UVOD_RSA_LEN, "big")


def _uvod_rsa_decrypt(ct):
    """RSA 解密响应里的会话 key（客户端私钥，包里带的）。"""
    m = pow(int.from_bytes(ct, "big"), UVOD_RSA_D, UVOD_RSA_N).to_bytes(UVOD_RSA_LEN, "big")
    idx = m.find(b"\x00", 2)
    if idx < 0:
        raise ValueError("响应填充不对")
    return m[idx + 1:]


# ---- AES-128/192/256（服务端回包用的是 32 字节 key = AES-256，安博直播那套只收 128） ----
def _uvod_expand(key):
    if len(key) not in (16, 24, 32):
        raise ValueError("AES 密钥长度必须 16/24/32 字节")
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[i * 4:i * 4 + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def _uvod_enc_block(block, rks):
    nr = len(rks) - 1
    s = _aes_add(list(block), rks[0])
    for r in range(1, nr):
        s = [_SBOX[b] for b in s]
        s = [s[_SHIFT[i]] for i in range(16)]
        s = sum((_aes_mix(s[4 * i:4 * i + 4]) for i in range(4)), [])
        s = _aes_add(s, rks[r])
    s = [_SBOX[b] for b in s]
    s = [s[_SHIFT[i]] for i in range(16)]
    return bytes(_aes_add(s, rks[nr]))


def _uvod_dec_block(block, rks):
    nr = len(rks) - 1
    s = _aes_add(list(block), rks[nr])
    for r in range(nr - 1, 0, -1):
        s = [s[_INV_SHIFT[i]] for i in range(16)]
        s = [_ANBO_INV_SBOX[b] for b in s]
        s = _aes_add(s, rks[r])
        s = sum((_aes_inv_mix(s[4 * i:4 * i + 4]) for i in range(4)), [])
    s = [s[_INV_SHIFT[i]] for i in range(16)]
    s = [_ANBO_INV_SBOX[b] for b in s]
    return bytes(_aes_add(s, rks[0]))


def _uvod_cbc_enc(data, key, iv):
    rks = _uvod_expand(key)
    out = bytearray()
    prev = bytes(iv)
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = _uvod_enc_block(blk, rks)
        out += prev
    return bytes(out)


def _uvod_cbc_dec(data, key, iv):
    rks = _uvod_expand(key)
    out = bytearray()
    prev = bytes(iv)
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        plain = _uvod_dec_block(blk, rks)
        out += bytes(a ^ b for a, b in zip(plain, prev))
        prev = blk
    return bytes(out)


def _uvod_rand_key(n=16):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n)).encode("utf-8")


def _uvod_encrypt_body(obj):
    key = _uvod_rand_key(16)
    data = _pad16(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    aes = base64.b64encode(_uvod_cbc_enc(data, key, UVOD_IV)).decode()
    rsa = base64.b64encode(_uvod_rsa_encrypt(key)).decode()
    return ("%s.%s" % (aes, rsa)).encode("utf-8")


def _uvod_decrypt_body(text):
    text = (text or "").strip()
    if "." not in text:
        raise ValueError("响应不是加密体：%s" % text[:80])
    aes, rsa = text.split(".", 1)
    key = _uvod_rsa_decrypt(base64.b64decode(rsa))
    raw = _unpad16(_uvod_cbc_dec(base64.b64decode(aes), key, UVOD_IV))
    return raw.decode("utf-8", "replace")


def _uvod_query(params):
    items = sorted((k, v) for k, v in (params or {}).items()
                   if v not in (0, "0", "", False, None))
    return urllib.parse.urlencode(items).lower()


def _uvod_sign(token, params, ts):
    return hashlib.md5(
        ("%s-%s-%s" % (token, _uvod_query(params), ts)).encode("utf-8")).hexdigest()


_UVOD_HOST_CACHE = {"ts": 0.0, "hosts": []}


def remote_hosts(timeout=8):
    """官方配置接口给的最新线路（取不到就用内置列表），缓存 10 分钟。"""
    now = time.time()
    if _UVOD_HOST_CACHE["hosts"] and now - _UVOD_HOST_CACHE["ts"] < 600:
        return list(_UVOD_HOST_CACHE["hosts"])
    try:
        req = urllib.request.Request(UVOD_CONFIG_URL, headers={"User-Agent": UVOD_UA})
        with _ext_urlopen(req, timeout=timeout, context=_UVOD_SSL) as resp:
            cfg = json.loads(resp.read().decode("utf-8", "replace"))
        urls = [str(u).rstrip("/") for u in (cfg.get("api_urls") or [])
                if str(u).startswith("http")]
        if urls:
            _UVOD_HOST_CACHE["hosts"] = urls
            _UVOD_HOST_CACHE["ts"] = now
            return list(urls)
    except Exception:
        pass
    return list(UVOD_HOSTS)


class UvodClient:
    """安博点播接口客户端：机器码登录 → 分类/列表/详情 → 取流。

    · 域名自动切换：一条线路不通就换下一条（内置四条 + 配置接口下发）
    · token 掉了（error 21）自动重登一次再重试
    · 全部线路都登不上 → 退回网页接口游客模式，内容照样能取
    """

    def __init__(self, profile=None, host=""):
        prof = dict(profile or {})
        self.profile = prof
        self.mac = _uvod_norm_mac(prof.get("mac")) or _uvod_device_mac()
        self.ua = str(prof.get("ua") or "").strip() or UVOD_UA
        self.manual_token = str(prof.get("token") or "").strip()
        try:
            self.quality = int(prof.get("quality") or 4)
        except (TypeError, ValueError):
            self.quality = 4
        if self.quality not in (3, 4):
            self.quality = 4
        fixed = str(host or prof.get("host") or "").strip()
        if fixed:
            if not fixed.startswith("http"):
                fixed = "https://" + fixed
            self.hosts = [fixed.rstrip("/")]
        else:
            self.hosts = remote_hosts()
        self.base = self.hosts[0]
        self.token = self.manual_token
        self.guest = False
        self._cats = None

    # ---- 底层 ----
    def _post(self, base, path, params, token, timeout=20):
        ts = str(int(time.time() * 1000))
        body = _uvod_encrypt_body(params)
        req = urllib.request.Request(
            base + path, data=body, method="POST",
            headers={
                "Content-Type": "application/json",
                "X-TOKEN": token,
                "X-TIMESTAMP": ts,
                "X-SIGNATURE": _uvod_sign(token, params, ts),
                "User-Agent": self.ua,
                "Accept": "*/*",
            })
        with _ext_urlopen(req, timeout=timeout, context=_UVOD_SSL) as resp:
            raw = resp.read().decode("utf-8", "replace")
        return json.loads(_uvod_decrypt_body(raw))

    # ---- 机器码登录 ----
    def login(self, timeout=8):
        # v72：邀请码暂时不做，登录只发机器码（实测只发 mac 就能登上，
        # guest=False）。邀请码疑似给手机移动版登录用，下一版再测。
        payload = {"mac": self.mac}
        last = None
        for host in self.hosts:
            try:
                data = self._post(host, "/passport/signin", payload, "", timeout)
            except Exception as exc:
                last = exc
                continue
            tok = ((data.get("data") or {}).get("token") or {}).get("token")
            if str(data.get("error")) in ("0", "None") and tok:
                self.base, self.token, self.guest = host, tok, False
                return tok
            last = RuntimeError("%s %s" % (data.get("error"), data.get("message") or ""))
        self.base, self.token, self.guest = UVOD_WEB_API, "", True
        if last:
            raise RuntimeError(str(last)[:160])
        return ""

    def call(self, path, params=None, timeout=8):
        params = dict(params or {})
        if not self.token and not self.guest:
            try:
                self.login()
            except Exception:
                pass
        last = None
        for attempt in range(2):
            try:
                data = self._post(self.base, path, params, self.token, timeout)
            except Exception as exc:
                last = exc
                if self.guest:
                    break
                nxt = [h for h in self.hosts if h != self.base]
                if not nxt:
                    break
                self.base, self.token = nxt[0], ""
                try:
                    self.login()
                except Exception:
                    pass
                continue
            err = str(data.get("error"))
            if err in ("0", "None"):
                return data.get("data") or {}
            msg = ("%s %s" % (data.get("error"), data.get("message") or "")).strip()
            if err == "21" and attempt == 0:
                self.token = ""
                try:
                    self.login()
                except Exception:
                    pass
                continue
            raise RuntimeError(msg)
        raise last or RuntimeError("请求失败")

    # ---- 业务 ----
    def categories(self):
        if self._cats is not None:
            return self._cats
        data = self.call("/video/category", {})
        items = [c for c in (data.get("category_list") or []) if isinstance(c, dict)]
        tops = [c for c in items if int(c.get("pid") or 0) == 0 and c.get("name")]
        subs = {}
        for c in items:
            pid = int(c.get("pid") or 0)
            if pid:
                subs.setdefault(pid, []).append(c)
        self._cats = (tops, subs)
        return self._cats

    def videos(self, page=1, parent_id=None, category_id=None, keyword=None, order=""):
        params = {"page": int(page or 1), "page_size": UVOD_PAGE_SIZE}
        if keyword:
            params["keyword"] = str(keyword)
        elif category_id:
            params["category_id"] = int(category_id) if str(category_id).isdigit() else category_id
        elif parent_id:
            params["parent_category_id"] = int(parent_id) if str(parent_id).isdigit() else parent_id
        if order:
            params["order"] = order
        return self.call("/video/list", params)

    def info(self, vid):
        return self.call("/video/info", {"id": int(vid) if str(vid).isdigit() else vid})

    def source(self, vid, fid, quality=None):
        params = {"video_id": int(vid) if str(vid).isdigit() else vid,
                  "video_fragment_id": int(fid) if str(fid).isdigit() else fid}
        q = quality or self.quality
        if q in (3, 4):
            params["quality"] = q
        data = self.call("/video/source", params)
        src = data.get("video_soruce") or data.get("video_source") or {}
        return {"url": src.get("url") or "", "quality": src.get("quality"),
                "qualities": data.get("qualities") or []}

    def status(self):
        tops, _subs = self.categories()
        return {"mode": "guest" if self.guest else "mac", "host": self.base,
                "mac": self.mac, "categories": len(tops), "token": self.token}


_UVOD_CLIENTS = {}
_UVOD_CLIENTS_LOCK = threading.RLock()


UVOD_PROFILE_FIELDS = (
    ("uvod_mac", "机器码 mac", ""),
    ("uvod_host", "线路域名", ""),
    ("uvod_ua", "User-Agent", ""),
    ("uvod_token", "token（手动指定）", ""),
    ("uvod_quality", "清晰度（4=最高 3=720）", ""),
)
UVOD_PROFILE_LABELS = dict((_k, _l) for _k, _l, _d in UVOD_PROFILE_FIELDS)
UVOD_PROFILE_DEFAULTS = dict((_k[len("uvod_"):], _d) for _k, _l, _d in UVOD_PROFILE_FIELDS)


def _uvod_profile(src=None):
    """设置里的 uvod_* 键 → 一份点播档案（留空=内置默认/自动）。"""
    prof = {}
    src = src or {}
    for key, _label, default in UVOD_PROFILE_FIELDS:
        short = key[len("uvod_"):]
        raw = src.get(key, None) if hasattr(src, "get") else None
        if raw is None and isinstance(src, dict):
            raw = src.get(short)
        raw = default if raw is None else str(raw).strip()
        prof[short] = raw
    auto = ""
    if isinstance(src, dict):
        auto = _uvod_norm_mac(src.get("uvod_mac_auto"))
    # v71：合并——一台设备一个机器码。没填点播机器码，先用 ext 里的 anbo_mac/default_set 对应 MAC，再是旧的
    # 自动码/本机网卡；用户填过的点播机器码优先（以前存过的还认）。
    # 直播的 MAC 是纯十六进制串，这里转成点播要的冒号写法。
    prof["mac"] = (_uvod_norm_mac(prof.get("mac"))
                   or _vod_fallback_mac(src)
                   or auto or _uvod_device_mac())
    host = str(prof.get("host") or "").strip()
    if host:
        host = host.replace("https://", "").replace("http://", "").strip().strip("/")
    prof["host"] = host
    return prof


def _uvod_profile_custom(src=None):
    """哪些项是用户自己改过的（留空的不算）。"""
    prof = _uvod_profile(src)
    custom = []
    for key, _label, _default in UVOD_PROFILE_FIELDS:
        short = key[len("uvod_"):]
        if str((src or {}).get(key) or "").strip():
            custom.append(short)
    if str(prof.get("mac")) and not str((src or {}).get("uvod_mac") or "").strip():
        pass
    return custom


def uvod_client(profile=None, host=""):
    prof = _uvod_profile(profile)
    sig = "|".join("%s=%s" % (k, prof.get(k, "")) for k in
                   ("mac", "invite", "host", "ua", "token", "quality")) + "|" + str(host or "")
    key = binascii.hexlify(hashlib.md5(sig.encode("utf-8")).digest()).decode()
    with _UVOD_CLIENTS_LOCK:
        client = _UVOD_CLIENTS.get(key)
        if client is None:
            client = UvodClient(prof, host)
            _UVOD_CLIENTS[key] = client
        return client


def uvod_reset_clients():
    """参数改过：旧 token / 旧线路全部作废，下次重新登录。"""
    with _UVOD_CLIENTS_LOCK:
        _UVOD_CLIENTS.clear()


# ============================================================================
# ----------------------------------------------------------------------------


# ============================================================
# 爬虫层（FongMi PY 标准接口）
# ============================================================

# ============================================================
# 设置：参数内置，改动存自己的配置文件 /sdcard/TVBox/anbo_vod.json，
# 保存后立即生效。不读其它爬虫的配置。（照 anbo_live.py 样式）
# ============================================================
def _saved_config_candidates(filename="anbo_vod.json"):
    paths = []
    env = os.environ.get("ANBO_VOD_CONFIG", "").strip()
    if env:
        paths.append(env)
    paths.append("/sdcard/TVBox/" + filename)
    try:
        here = os.path.dirname(os.path.abspath(globals().get("__file__") or "."))
    except Exception:
        here = "."
    paths.append(os.path.join(here, filename))
    return paths


def _read_saved_config(filename="anbo_vod.json"):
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


def _write_saved_config(data, filename="anbo_vod.json"):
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


def _page(items, pg=1, limit=30, total=None):
    total = len(items) if total is None else int(total)
    limit = max(int(limit or 30), 1)
    return {"list": items, "page": int(pg or 1),
            "pagecount": max((total + limit - 1) // limit, 1),
            "limit": limit, "total": total}


class Spider(_BaseSpider):
    def getName(self):
        return "安博点播"

    def init(self, extend=""):
        global _EXT_PROXY
        self._extend = extend
        self.cfg = _load_ext_config(extend, "anbo_vod.json")
        _EXT_PROXY = str(self.cfg.get("proxy") or "").strip()

    def _client(self):
        return uvod_client(_uvod_profile(self.cfg))

    def _vod(self, v):
        v = v if isinstance(v, dict) else {}
        pic = str(v.get("pic") or "")
        if pic.startswith("//"):
            pic = "https:" + pic
        return {"vod_id": "uvod:%s" % (v.get("id") or ""),
                "vod_name": str(v.get("title") or v.get("title_tr") or ""),
                "vod_pic": pic,
                "vod_remarks": str(v.get("state") or v.get("remark") or ""),
                "vod_year": str(v.get("year") or ""),
                "vod_area": str(v.get("region") or ""),
                "vod_actor": str(v.get("starring") or ""),
                "vod_director": str(v.get("director") or ""),
                "vod_content": str(v.get("description") or "").strip(),
                "type_name": str(v.get("category_name") or ""),
                "style": {"type": "grid", "ratio": 0.75}}

    def _err(self, exc):
        return _page([{"vod_id": "err", "vod_name": "🎬 安博点播连不上",
                       "vod_pic": "", "vod_remarks": "",
                       "vod_content": "连不上：%s。去「⚙️ 设置」分类里改机器码/线路。" % str(exc)[:150]}],
                     1, 1, 1)

    def _videos_page(self, pg, parent_id=None, category_id=None, keyword=None):
        data = self._client().videos(page=pg, parent_id=parent_id,
                                     category_id=category_id, keyword=keyword)
        vids = [v for v in (data.get("video_list") or []) if isinstance(v, dict)]
        try:
            total = int(data.get("video_total") or 0)
        except Exception:
            total = 0
        return _page([self._vod(v) for v in vids], pg, UVOD_PAGE_SIZE, total)

    # ---------- ⚙️ 设置（参数内置，改动存 anbo_vod.json） ----------
    # (键, 显示名, 类型) 类型 text=输入框 choice=选择框
    _SETTING_FIELDS = (
        ("mac", "机器码 mac", "text"),
        ("default_set", "默认参数集", "choice"),
        ("quality", "清晰度", "choice"),
        ("host", "接口线路 host", "choice"),
        ("ua", "User-Agent", "text"),
        ("token", "token（手动指定）", "text"),
        ("proxy", "代理（空=自动探11808，none=直连）", "text"),
    )

    def _setting_value(self, key):
        if key == "proxy":
            return str(self.cfg.get("proxy") or "")
        if key == "default_set":
            return "2" if str(self.cfg.get("default_set") or "1").strip() == "2" else "1"
        prof = _uvod_profile(self.cfg)
        if key == "quality":
            return str(prof.get("quality") or "4")
        if key == "ua":
            return str(prof.get("ua") or "") or UVOD_UA
        return str(prof.get(key) or "")

    def _setting_choices(self, key):
        """choice 字段的 (值, 显示名) 列表。"""
        if key == "default_set":
            return [("1", "默认1 内置机器码 %s" % _vod_fallback_mac({})),
                    ("2", "默认2 本机 UBOX 机器码 %s" % _vod_fallback_mac({"default_set": "2"}))]
        if key == "quality":
            return [("4", "4 最高"), ("3", "3 720")]
        if key == "host":
            return [("", "自动选线路")] + [(h, h) for h in UVOD_HOSTS]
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
        """设置项列表：每项备注显示当前值（照直播版列表样式）。"""
        items = []
        for key, label, _kind in self._SETTING_FIELDS:
            val = self._setting_value(key)
            if key in ("default_set", "quality"):
                val = dict(self._setting_choices(key)).get(val, val)
            elif key == "host" and not val:
                val = "自动选线路"
            elif key == "token" and val:
                val = "已设置（不显示）"
            elif not val:
                val = "（空）"
            items.append(self._setting_card(key, "⚙️ " + label, val))
        items.append(self._setting_card("__reset__", "↩️ 恢复全部默认",
                                        "清掉保存的设置，回到内置参数"))
        return items

    def _apply_saved(self):
        global _EXT_PROXY
        self.cfg = _load_ext_config(getattr(self, "_extend", ""), "anbo_vod.json")
        _EXT_PROXY = str(self.cfg.get("proxy") or "").strip()
        _UVOD_HOST_CACHE["hosts"] = []
        _UVOD_HOST_CACHE["ts"] = 0.0
        uvod_reset_clients()

    def _save_setting(self, key, value):
        """保存一项设置到自己的配置文件并立即生效。返回说明文字。"""
        saved = _read_saved_config("anbo_vod.json")
        value = "" if value is None else str(value).strip()
        if key == "mac":
            value = _uvod_norm_mac(value)
        if key == "default_set":
            value = "2" if value == "2" else "1"
            # 切参数集时，把跟旧集走的 mac 清掉（自定义的不动）
            defaults = (_uvod_norm_mac(_VOD_DEFAULT_MAC),
                        _uvod_norm_mac(_VOD_DEFAULT2_MAC))
            if _uvod_norm_mac(saved.get("mac") or saved.get("uvod_mac")
                               or saved.get("anbo_mac")) in defaults:
                for k in ("mac", "uvod_mac", "anbo_mac"):
                    saved.pop(k, None)
        if key == "quality":
            value = "3" if value == "3" else "4"
        if value:
            saved[key] = value
        else:
            saved.pop(key, None)
        # 同义旧键一并清，免得压过新保存的值
        for k in ("uvod_" + key, "anbo_" + key):
            saved.pop(k, None)
        path = _write_saved_config(saved, "anbo_vod.json")
        self._apply_saved()
        if not path:
            return "保存失败：配置文件写不进去"
        return "已保存到 %s，立即生效" % path

    def _reset_settings(self):
        path = _write_saved_config({}, "anbo_vod.json")
        self._apply_saved()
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
            vals = [v for v, _l in choices]
            # host 存的是域名（profile 去掉了 https://），按域名对位
            idx = 0
            for i, v in enumerate(vals):
                if v == cur or v.replace("https://", "").strip("/") == cur:
                    idx = i
                    break
            _show_choice_dialog(labels.get(key, key), [l for _v, l in choices], idx,
                                lambda i, _k=key, _c=choices:
                                self._save_setting(_k, _c[i][0]))
        elif key == "mac":
            cur = self._setting_value(key)
            opts = ["✏️ 输入机器码",
                    "1️⃣ 用默认1机器码",
                    "2️⃣ 用默认2机器码（本机 UBOX）",
                    "↩️ 恢复内置默认"]

            def _pick(i, _cur=cur):
                if i == 0:
                    _show_input_dialog("机器码 mac", _cur,
                                       "留空=恢复内置默认",
                                       lambda text: self._save_setting("mac", text))
                elif i == 1:
                    self._save_setting("mac", _vod_fallback_mac({}))
                elif i == 2:
                    self._save_setting("mac", _vod_fallback_mac({"default_set": "2"}))
                elif i == 3:
                    self._save_setting("mac", "")

            _show_choice_dialog("机器码 mac（当前 %s）" % (cur or "空"),
                                opts, 0, _pick)
        else:
            cur = self._setting_value(key)
            if key == "ua" and cur == UVOD_UA:
                cur = ""
            _show_input_dialog(labels.get(key, key), cur,
                               "留空=恢复内置默认",
                               lambda text, _k=key: self._save_setting(_k, text))
        return {}

    # ---------- 标准接口 ----------
    def homeContent(self, filter):
        try:
            tops, subs = self._client().categories()
        except Exception as exc:
            return {"class": [{"type_id": "all", "type_name": "🎬 安博点播"},
                              {"type_id": "settings", "type_name": "⚙️ 设置"}],
                    "list": self._err(exc)["list"]}
        classes, filters = [], {}
        for c in tops:
            cid = c.get("id")
            if cid in (None, ""):
                continue
            tid = "cat:%s" % cid
            classes.append({"type_id": tid,
                            "type_name": "🎬 %s" % (c.get("name") or "未命名分类")})
            sub = [s for s in (subs.get(int(cid)) or []) if s.get("id") not in (None, "")]
            if sub:
                filters[tid] = [{"key": "sub", "name": "子分类",
                                 "value": [{"n": "全部", "v": ""}] +
                                          [{"n": str(s.get("name") or ""), "v": str(s.get("id"))}
                                           for s in sub]}]
        first = []
        if tops:
            try:
                first = self._videos_page(1, parent_id=tops[0].get("id"))["list"]
            except Exception:
                first = []
        classes.append({"type_id": "settings", "type_name": "⚙️ 设置"})
        out = {"class": classes, "list": first}
        if filters:
            out["filters"] = filters
        return out

    def homeVideoContent(self):
        return {"list": self.homeContent(False).get("list") or []}

    def categoryContent(self, tid, pg, filter, extend):
        if str(tid) == "settings":
            items = self._settings_items()
            return _page(items, 1, max(len(items), 1), len(items))
        try:
            pg = max(int(pg or 1), 1)
        except Exception:
            pg = 1
        ext = extend if isinstance(extend, dict) else {}
        sub = str(ext.get("sub") or "").strip()
        try:
            if sub:
                return self._videos_page(pg, category_id=sub)
            cid = str(tid)[len("cat:"):] if str(tid).startswith("cat:") else str(tid)
            return self._videos_page(pg, parent_id=cid)
        except Exception as exc:
            return self._err(exc)

    def detailContent(self, ids):
        raw_id = str((ids or [""])[0] or "")
        if raw_id.startswith("set:") or raw_id.startswith("anbo_set:"):
            # 不支持动作卡的壳子误进详情：只弹窗，不给播放页
            self._setting_popup(raw_id.split(":", 1)[1])
            return {"list": []}
        if raw_id.startswith("{"):
            try:
                payload = json.loads(raw_id)
            except Exception:
                payload = {}
            act = str(payload.get("action") or "") if isinstance(payload, dict) else ""
            if act.startswith("anbo_set:"):
                self._setting_popup(act[len("anbo_set:"):])
                return {"list": []}
        vid = (raw_id[len("uvod:"):] if raw_id.startswith("uvod:") else raw_id).split("_")[0]
        try:
            data = self._client().info(vid)
        except Exception as exc:
            return {"list": [{"vod_id": raw_id, "vod_name": "安博点播详情失败",
                              "vod_pic": "", "vod_remarks": "",
                              "vod_content": "取详情失败：%s" % str(exc)[:150]}]}
        frags = [f for f in (data.get("video_fragment_list") or []) if isinstance(f, dict)]
        episodes = []
        for i, f in enumerate(frags):
            if f.get("id") in (None, ""):
                continue
            episodes.append("第%s集$uvod:%s_%s" % (f.get("symbol") or (i + 1), vid, f.get("id")))
        vod = self._vod(data.get("video") or {})
        vod.update({"vod_id": raw_id, "vod_play_from": "🎬 安博点播",
                    "vod_play_url": "#".join(episodes) or "正片$uvod:%s_" % vid,
                    "vod_total": len(episodes) or 1})
        return {"list": [vod]}

    def playerContent(self, flag, id, vipFlags):
        body = str(id or "")
        if body.startswith("uvod:"):
            body = body[len("uvod:"):]
        parts = body.split("_")
        if not parts or not parts[0]:
            return {"parse": 0, "url": "", "msg": "安博点播播放失败：缺片子 id"}
        fid = parts[1] if len(parts) > 1 and parts[1] != "" else ""
        try:
            src = self._client().source(parts[0], fid)
        except Exception as exc:
            return {"parse": 0, "url": "", "msg": "安博点播取流失败：%s" % str(exc)[:150]}
        if not src.get("url"):
            return {"parse": 0, "url": "", "msg": "安博点播没给播放地址（这一集可能没片源）"}
        header = {"User-Agent": UVOD_UA, "Referer": "https://www.uvod.tv/"}
        return {"parse": 0, "url": src["url"],
                "header": json.dumps(header, ensure_ascii=False)}

    def searchContent(self, key, quick, pg="1"):
        try:
            pg = max(int(pg or 1), 1)
        except Exception:
            pg = 1
        try:
            return self._videos_page(pg, keyword=str(key or ""))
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
        return [404, "text/plain", ""]
