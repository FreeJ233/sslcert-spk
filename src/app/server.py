#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""到点 · 群晖 SSL 证书自动续期 —— 后端服务

纯 python3 标准库：HTTP API + 静态页面 + 续期调度 + 签发/部署任务，单进程。
__author__ freej233
"""

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ═══════════════════════════════════════════════════════════
#  路径
# ═══════════════════════════════════════════════════════════
APP_DIR = os.path.dirname(os.path.abspath(__file__))
PKG_DIR = os.path.dirname(os.path.dirname(APP_DIR))   # /var/packages/SSLCert
WEB_DIR = os.path.join(APP_DIR, "web")
ACME_DIR = os.path.join(APP_DIR, "acme")
ETC_DIR = os.path.join(PKG_DIR, "etc")
VAR_DIR = os.path.join(PKG_DIR, "var")

CONFIG_FILE = os.path.join(ETC_DIR, "config.json")
SECRET_FILE = os.path.join(ETC_DIR, "secret")
STATE_FILE = os.path.join(VAR_DIR, "state.json")
LOG_DIR = os.path.join(VAR_DIR, "log")
LOG_FILE = os.path.join(LOG_DIR, "certd.log")
RUN_DIR = os.path.join(VAR_DIR, "run")
ACME_DATA = os.path.join(VAR_DIR, "acme")
CERT_HOME = os.path.join(ACME_DATA, "certs")
BACKUP_DIR = os.path.join(VAR_DIR, "backups")
DEPLOY_COPY = os.path.join(VAR_DIR, "cert", "deployed")
PREV_COPY = os.path.join(VAR_DIR, "cert", "previous")

PORT = 6699
CERT_ROOT = "/usr/syno/etc/certificate"
ARCHIVE_DIR = os.path.join(CERT_ROOT, "_archive")
SYS_DEFAULT_DIR = os.path.join(CERT_ROOT, "system", "default")
WWW_DEF_DIR = "/usr/syno/etc/www/certificate/system_default"
DSM_BIND = "127.0.0.1"

OPENSSL = "/usr/bin/openssl"
BASH = "/usr/bin/bash" if os.path.exists("/usr/bin/bash") else "/bin/sh"
THREAD_LOCK = threading.RLock()

# ═══════════════════════════════════════════════════════════
#  配置 / 状态
# ═══════════════════════════════════════════════════════════
DEFAULT_CONFIG = {
    "domains": [],
    "email": "",
    "ca": "letsencrypt",
    "provider": "aliyun",
    "credentials": {},
    "keylength": "ec-256",
    "dnssleep": 60,
    "autoRenew": True,
    "thresholdDays": 30,
    "checkIntervalHours": 12,
    "setDefault": True,
    "deployDesc": "到点",
    "dsmPort": 5000,
    "dsmUser": "",
    "dsmPassEnc": "",
}

PROVIDERS = {
    "aliyun": {
        "name": "阿里云 DNS", "short": "阿里云", "dns": "dns_ali",
        "hint": "建议用 RAM 子账号，只给 AliyunDNSFullAccess 权限。",
        "fields": [
            {"key": "Ali_Key", "label": "AccessKey ID", "secret": False},
            {"key": "Ali_Secret", "label": "AccessKey Secret", "secret": True},
        ],
    },
    "cloudflare": {
        "name": "Cloudflare", "short": "Cloudflare", "dns": "dns_cf",
        "hint": "Token 的权限是 Zone → DNS → Edit，建议限定到具体域名。",
        "fields": [
            {"key": "CF_Token", "label": "API Token", "secret": True},
        ],
    },
    "dnspod": {
        "name": "DNSPod", "short": "DNSPod", "dns": "dns_dp",
        "hint": "在 DNSPod 控制台的密钥管理里生成 Token。",
        "fields": [
            {"key": "DP_Id", "label": "Token ID", "secret": False},
            {"key": "DP_Key", "label": "Token", "secret": True},
        ],
    },
    "tencent": {
        "name": "腾讯云 DNSPod", "short": "腾讯云", "dns": "dns_tencent",
        "hint": "CAM 子账号授予 QcloudDNSPodFullAccess 就行。",
        "fields": [
            {"key": "Tencent_SecretId", "label": "SecretId", "secret": False},
            {"key": "Tencent_SecretKey", "label": "SecretKey", "secret": True},
        ],
    },
    "huaweicloud": {
        "name": "华为云 DNS", "short": "华为云", "dns": "dns_huaweicloud",
        "hint": "用 IAM 子账号，账号名就是 IAM 里的「账号名」。",
        "fields": [
            {"key": "HUAWEICLOUD_Username", "label": "IAM 用户名", "secret": False},
            {"key": "HUAWEICLOUD_Password", "label": "IAM 密码", "secret": True},
            {"key": "HUAWEICLOUD_DomainName", "label": "账号名（DomainName）", "secret": False},
            {"key": "HUAWEICLOUD_Region", "label": "区域", "secret": False, "default": "ap-southeast-1"},
        ],
    },
}

CA_NAMES = {"letsencrypt": "Let's Encrypt", "zerossl": "ZeroSSL"}

# ═══════════════════════════════════════════════════════════
#  小工具
# ═══════════════════════════════════════════════════════════ ==


class HttpError(Exception):
    def __init__(self, msg, code=400):
        super(HttpError, self).__init__(msg)
        self.code = code


def ensure_dirs():
    for d in (ETC_DIR, VAR_DIR, LOG_DIR, RUN_DIR, ACME_DATA, CERT_HOME, BACKUP_DIR):
        try:
            os.makedirs(d, exist_ok=True)
        except Exception:
            pass


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(load_json(CONFIG_FILE, {}))
    if not isinstance(cfg.get("domains"), list):
        cfg["domains"] = []
    if not isinstance(cfg.get("credentials"), dict):
        cfg["credentials"] = {}
    return cfg


def save_config(cfg):
    save_json(CONFIG_FILE, cfg)


def load_state():
    return load_json(STATE_FILE, {})


def save_state(st):
    save_json(STATE_FILE, st)


def is_configured(cfg):
    return bool(cfg.get("domains")) and bool(cfg.get("email")) and cfg.get("provider") in PROVIDERS


def log(msg, lv="info"):
    try:
        ensure_dirs()
        line = "%s\t%s\t%s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), lv, msg.replace("\n", " ").replace("\t", " "))
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
        try:
            if os.path.getsize(LOG_FILE) > 2 * 1024 * 1024:
                shutil.move(LOG_FILE, LOG_FILE + ".1")
        except Exception:
            pass
    except Exception:
        pass


def read_log(lines=80):
    try:
        with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            rows = f.read().splitlines()[-lines:]
    except Exception:
        return []
    out = []
    for row in rows:
        parts = row.split("\t", 2)
        if len(parts) == 3:
            t = parts[0][11:] if len(parts[0]) >= 19 else parts[0]
            out.append({"t": t, "lv": parts[1], "m": parts[2]})
    return out


def scrub(s):
    """把文本里可能出现的凭据替换掉（日志脱敏）"""
    try:
        cfg = load_config()
        for v in (cfg.get("credentials") or {}).values():
            if v and len(str(v)) >= 4:
                s = s.replace(str(v), "•••")
    except Exception:
        pass
    return s


def session_secret():
    try:
        s = open(SECRET_FILE, "r", encoding="utf-8").read().strip()
        if len(s) >= 32:
            return s
    except Exception:
        pass
    s = secrets.token_hex(32)
    try:
        with open(SECRET_FILE, "w", encoding="utf-8") as f:
            f.write(s)
        os.chmod(SECRET_FILE, 0o600)
    except Exception:
        pass
    return s


def enc_secret(plain):
    """用 etc/secret 作密钥，openssl 加密（存储 DSM 管理员凭据用）"""
    p = subprocess.run([OPENSSL, "enc", "-aes-256-cbc", "-salt", "-pbkdf2", "-iter", "10000",
                        "-pass", "pass:" + session_secret()],
                       input=plain.encode("utf-8"), capture_output=True, timeout=20)
    if p.returncode != 0:
        raise RuntimeError("encrypt failed")
    return base64.b64encode(p.stdout).decode("ascii")


def dec_secret(b64text):
    p = subprocess.run([OPENSSL, "enc", "-d", "-aes-256-cbc", "-salt", "-pbkdf2", "-iter", "10000",
                        "-pass", "pass:" + session_secret()],
                       input=base64.b64decode(b64text), capture_output=True, timeout=20)
    if p.returncode != 0:
        raise RuntimeError("decrypt failed")
    return p.stdout.decode("utf-8")


def get_dsm_creds(cfg):
    """返回 (user, password)；没存过返回 (None, None)"""
    user = cfg.get("dsmUser") or ""
    enc = cfg.get("dsmPassEnc") or ""
    if not user or not enc:
        return None, None
    try:
        return user, dec_secret(enc)
    except Exception:
        return None, None


# ═══════════════════════════════════════════════════════════
#  会话（登录）
# ═══════════════════════════════════════════════════════════
SESSIONS = {}          # token -> {"user": str, "exp": ts}
LOGIN_FAILS = {}       # ip -> [ts, ...]


def new_session(user):
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = {"user": user, "exp": time.time() + 12 * 3600}
    return token


def get_session(token):
    if not token:
        return None
    s = SESSIONS.get(token)
    if not s:
        return None
    if s["exp"] < time.time():
        SESSIONS.pop(token, None)
        return None
    return s


def admin_in_group(username):
    try:
        with open("/etc/group", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if p and p[0] == "administrators" and len(p) >= 4 and username in p[3].split(","):
                    return True
    except Exception:
        pass
    return False


def dsm_login(account, password, port):
    qs = urllib.parse.urlencode({
        "api": "SYNO.API.Auth", "version": "6", "method": "login",
        "account": account, "passwd": password, "session": "sslcert", "format": "sid",
        "enable_syno_token": "yes",
    })
    url = "http://%s:%d/webapi/auth.cgi?%s" % (DSM_BIND, port, qs)
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            j = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:
        raise HttpError("连不上 DSM 的登录接口：%s" % e)
    if not j.get("success"):
        code = (j.get("error") or {}).get("code")
        msg = {
            400: "账号或密码不对",
            401: "账号不存在",
            403: "账号被停用或需要两步验证",
            404: "两步验证码不对",
            406: "这个账号启用了两步验证，先关掉再登录",
            407: "IP 被 DSM 封了，等一会儿再试",
        }.get(code, "DSM 拒绝了登录（错误 %s）" % code)
        raise HttpError(msg)
    return j["data"]["sid"], (j["data"] or {}).get("synotoken")


def dsm_logout(sid, port):
    try:
        qs = urllib.parse.urlencode({"api": "SYNO.API.Auth", "version": "6", "method": "logout", "_sid": sid})
        urllib.request.urlopen("http://%s:%d/webapi/auth.cgi?%s" % (DSM_BIND, port, qs), timeout=10).read()
    except Exception:
        pass


def login_rate_ok(ip):
    now = time.time()
    arr = [t for t in LOGIN_FAILS.get(ip, []) if now - t < 300]
    LOGIN_FAILS[ip] = arr
    return len(arr) < 5


def login_rate_fail(ip):
    LOGIN_FAILS.setdefault(ip, []).append(time.time())


# ═══════════════════════════════════════════════════════════
#  证书解析
# ═══════════════════════════════════════════════════════════
def parse_x509(path):
    """openssl 解析 PEM 证书，返回 dict（失败返回 None）"""
    try:
        p = subprocess.run(
            [OPENSSL, "x509", "-in", path, "-noout", "-subject", "-issuer", "-dates",
             "-serial", "-fingerprint", "-sha256", "-nameopt", "RFC2253"],
            capture_output=True, text=True, timeout=20)
        if p.returncode != 0:
            return None
        out = p.stdout or ""
        d = {}
        for line in out.splitlines():
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            d[k] = v.strip()
        info = {
            "subject": d.get("subject", ""),
            "issuer": d.get("issuer", ""),
            "serial": d.get("serial", ""),
            "fingerprint": d.get("sha256 Fingerprint") or d.get("SHA256 Fingerprint") or "",
        }
        nb = d.get("notBefore", "")
        na = d.get("notAfter", "")
        info["notBefore"] = _openssl_time(nb)
        info["notAfter"] = _openssl_time(na)
        info["notBeforeRaw"] = nb
        info["notAfterRaw"] = na

        # SAN
        p2 = subprocess.run([OPENSSL, "x509", "-in", path, "-noout", "-ext", "subjectAltName"],
                            capture_output=True, text=True, timeout=20)
        doms = re.findall(r"DNS:([^,\s]+)", p2.stdout or "")
        info["domains"] = [x.strip() for x in doms if x.strip()]
        if not info["notAfter"]:
            return None
        return info
    except Exception:
        return None


def _openssl_time(s):
    s = (s or "").strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            import calendar
            t = time.strptime(s.replace("GMT", "").strip(), fmt.replace(" %Z", "").replace(" %Z", "").strip())
            return calendar.timegm(t)
        except Exception:
            continue
    return 0


def cert_days_left(info):
    if not info or not info.get("notAfter"):
        return 0
    return int((info["notAfter"] - time.time()) // 86400)


def find_our_cert_id(cfg):
    """在 _archive/INFO 里按 desc 找我们的证书 id"""
    info = load_json(os.path.join(ARCHIVE_DIR, "INFO"), {})
    desc = cfg.get("deployDesc", "到点")
    if isinstance(info, dict):
        for cid, v in info.items():
            if isinstance(v, dict) and v.get("desc") == desc:
                return cid
    st = load_state()
    cid = st.get("certId")
    if cid and os.path.isdir(os.path.join(ARCHIVE_DIR, cid)):
        return cid
    return None


def deployed_cert(cfg):
    """读我们部署后留的副本（包用户读不了 /usr/syno/etc/certificate）"""
    p = os.path.join(DEPLOY_COPY, "fullchain.pem")
    if not os.path.isfile(p):
        return None
    info = parse_x509(p)
    if not info:
        return None
    info["present"] = True
    info["daysLeft"] = cert_days_left(info)
    return info


def split_pem_chain(full_pem):
    """fullchain → (leaf, chain)"""
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\s*", full_pem, re.S)
    if not blocks:
        return "", ""
    leaf = blocks[0].strip() + "\n"
    chain = ("\n".join(b.strip() for b in blocks[1:]) + "\n") if len(blocks) > 1 else ""
    return leaf, chain


def pem_der_sha256(pem_text):
    try:
        der = ssl.PEM_cert_to_DER_cert(pem_text)
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return ""


# ═══════════════════════════════════════════════════════════
#  凭据预检
# ═══════════════════════════════════════════════════════════
def _http_get(url, headers=None, timeout=25):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode("utf-8", "replace")
        except Exception:
            return e.code, ""
    except Exception as e:
        return 0, str(e)


def _ali_pct(v):
    return urllib.parse.quote(str(v), safe="-_.~")


def test_aliyun(creds):
    key = (creds.get("Ali_Key") or "").strip()
    sec = (creds.get("Ali_Secret") or "").strip()
    if not key or not sec:
        return False, "AccessKey ID 和 AccessKey Secret 要填完"
    params = {
        "Action": "DescribeDomains", "Version": "2015-01-09", "Format": "JSON",
        "AccessKeyId": key, "SignatureMethod": "HMAC-SHA1", "SignatureVersion": "1.0",
        "SignatureNonce": uuid.uuid4().hex,
        "Timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "PageNumber": "1", "PageSize": "1",
    }
    canon = "&".join(_ali_pct(k) + "=" + _ali_pct(params[k]) for k in sorted(params))
    sts = "GET&%2F&" + _ali_pct(canon)
    sig = base64.b64encode(hmac.new((sec + "&").encode(), sts.encode(), hashlib.sha1).digest()).decode()
    url = "https://alidns.aliyuncs.com/?" + canon + "&Signature=" + _ali_pct(sig)
    st, body = _http_get(url)
    try:
        j = json.loads(body)
    except Exception:
        return False, "阿里云返回看不懂（HTTP %s）" % st
    if "TotalCount" in j:
        return True, "凭据有效，能访问 %s 个域名区" % j.get("TotalCount")
    return False, "阿里云说：%s（%s）" % (j.get("Message") or j.get("Code") or "被拒绝", j.get("Code") or st)


def test_cloudflare(creds):
    token = (creds.get("CF_Token") or "").strip()
    if not token:
        return False, "API Token 要填"
    st, body = _http_get("https://api.cloudflare.com/client/v4/zones?per_page=1",
                         headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
    try:
        j = json.loads(body)
    except Exception:
        return False, "Cloudflare 返回看不懂（HTTP %s）" % st
    if j.get("success"):
        total = (j.get("result_info") or {}).get("total", 0)
        return True, "凭据有效，能访问 %s 个域名区" % total
    err = (j.get("errors") or [{}])[0]
    return False, "Cloudflare 说：%s" % (err.get("message") or ("被拒绝 %s" % st))


def test_dnspod(creds):
    did = (creds.get("DP_Id") or "").strip()
    key = (creds.get("DP_Key") or "").strip()
    if not did or not key:
        return False, "Token ID 和 Token 要填完"
    data = urllib.parse.urlencode({"login_token": did + "," + key, "format": "json", "lang": "cn"}).encode()
    req = urllib.request.Request("https://dnsapi.cn/Domain.List", data=data,
                                 headers={"User-Agent": "daodian-sslcert/1.0 (synology)"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            body = r.read().decode("utf-8", "replace")
    except Exception as e:
        return False, "连不上 DNSPod：%s" % e
    try:
        j = json.loads(body)
    except Exception:
        return False, "DNSPod 返回看不懂"
    if (j.get("status") or {}).get("code") == "1":
        total = (j.get("info") or {}).get("domain_total", "?")
        return True, "凭据有效，能访问 %s 个域名区" % total
    return False, "DNSPod 说：%s" % ((j.get("status") or {}).get("message") or "被拒绝")


def test_credentials(provider, creds):
    if provider == "aliyun":
        return test_aliyun(creds)
    if provider == "cloudflare":
        return test_cloudflare(creds)
    if provider == "dnspod":
        return test_dnspod(creds)
    return None, "这个平台不做预检，签发时再验证"


# ═══════════════════════════════════════════════════════════
#  acme.sh
# ═══════════════════════════════════════════════════════════
def run_acme(cfg):
    """调 acme.sh --issue；返回 (ok, message)"""
    prov = PROVIDERS.get(cfg.get("provider"))
    if not prov:
        return False, "没选好 DNS 平台"
    if not os.path.isfile(os.path.join(ACME_DIR, "acme.sh")):
        return False, "acme.sh 不在包里（安装不完整？）"

    env = os.environ.copy()
    env["HOME"] = VAR_DIR
    for k, v in (cfg.get("credentials") or {}).items():
        if v:
            env[str(k)] = str(v)

    args = [BASH, os.path.join(ACME_DIR, "acme.sh"),
            "--home", ACME_DIR, "--config-home", ACME_DATA, "--cert-home", CERT_HOME,
            "--issue",
            "--server", cfg.get("ca", "letsencrypt"),
            "--keylength", cfg.get("keylength", "ec-256"),
            "--dns", prov["dns"],
            "--dnssleep", str(int(cfg.get("dnssleep", 60) or 60))]
    for d in cfg["domains"]:
        args += ["-d", d]
    args += ["--force"]

    log("开始 ACME 申请：%s（%s，%s）" % (", ".join(cfg["domains"]), prov["name"], cfg.get("ca", "")))
    try:
        p = subprocess.run(args, cwd=ACME_DIR, env=env, capture_output=True, text=True, timeout=900)
    except subprocess.TimeoutExpired:
        return False, "acme.sh 跑了 15 分钟还没完，超时了"
    out = (p.stdout or "") + "\n" + (p.stderr or "")
    if p.returncode == 0 and "Cert success" in out:
        return True, "ACME 签发成功"
    tail = [l.strip() for l in out.splitlines() if l.strip()][-6:]
    return False, "ACME 失败：" + " | ".join(scrub(l) for l in tail)[:400]


def newest_issued_cert():
    """找 acme.sh 刚签出来的证书目录"""
    lib = glob_newest_fullchain()
    if not lib:
        return None
    fullchain = lib
    d = os.path.dirname(fullchain)
    keys = sorted([f for f in os.listdir(d) if f.endswith(".key")])
    if not keys:
        return None
    return fullchain, os.path.join(d, keys[0])


def glob_newest_fullchain():
    try:
        cands = []
        for f in os.listdir(CERT_HOME):
            p = os.path.join(CERT_HOME, f, "fullchain.cer")
            if os.path.isfile(p):
                cands.append(p)
        if not cands:
            return None
        cands.sort(key=os.path.getmtime, reverse=True)
        return cands[0]
    except Exception:
        return None


# ═══════════════════════════════════════════════════════════
#  DSM API（证书导入 / 设为默认）
# ═══════════════════════════════════════════════════════════
class DeployError(Exception):
    pass


def _http_call(url, data=None, headers=None, timeout=40):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode("utf-8", "replace")
        except Exception:
            return e.code, ""
    except Exception as e:
        return 0, str(e)


def _iter_certs(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("certs", "cert", "list", "items"):
            v = data.get(k)
            if isinstance(v, list):
                return v
        # 兜底：找第一个 list 值
        for v in data.values():
            if isinstance(v, list):
                return v
    return []


def _crt_list(port, sid, token=None):
    q = urllib.parse.urlencode({"api": "SYNO.Core.Certificate.CRT", "version": "1", "method": "list", "_sid": sid})
    hdr = {"X-SYNO-TOKEN": token} if token else None
    st, body = _http_call("http://%s:%d/webapi/entry.cgi?%s" % (DSM_BIND, port, q), headers=hdr)
    try:
        j = json.loads(body)
    except Exception:
        raise DeployError("列证书看不懂：%s" % body[:200])
    if not j.get("success"):
        raise DeployError("列证书失败：%s" % (j.get("error") or j))
    return _iter_certs(j.get("data"))


def _find_desc_item(items, desc):
    for it in items:
        if isinstance(it, dict) and (it.get("desc") == desc):
            return it
    return None


def _multipart(fields, files):
    boundary = "----daodian" + secrets.token_hex(10)
    chunks = []
    for k, v in fields.items():
        chunks.append(("--%s\r\n" % boundary).encode())
        chunks.append(('Content-Disposition: form-data; name="%s"\r\n\r\n' % k).encode())
        chunks.append(str(v).encode("utf-8"))
        chunks.append(b"\r\n")
    for k, (fname, content) in files.items():
        chunks.append(("--%s\r\n" % boundary).encode())
        chunks.append(('Content-Disposition: form-data; name="%s"; filename="%s"\r\n' % (k, fname)).encode())
        chunks.append(b"Content-Type: application/octet-stream\r\n\r\n")
        chunks.append(content.encode("utf-8") if isinstance(content, str) else content)
        chunks.append(b"\r\n")
    chunks.append(("--%s--\r\n" % boundary).encode())
    return boundary, b"".join(chunks)


def deploy_via_api(cfg, leaf_pem, chain_pem, key_pem):
    """用 DSM 证书 API：导入 → 设为默认 → 迁移服务映射（触发 nginx 重载）。返回 cert id"""
    port = int(cfg.get("dsmPort", 5000))
    desc = cfg.get("deployDesc", "到点")
    set_default = bool(cfg.get("setDefault", True))

    user, pwd = get_dsm_creds(cfg)
    if not user or not pwd:
        raise DeployError("没有记住 DSM 管理员账号，没法调证书接口（重新登录时勾选「记住账号」）")

    sid, token = dsm_login(user, pwd, port)
    token_hdr = {"X-SYNO-TOKEN": token} if token else None
    restart_httpd = False
    try:
        items = _crt_list(port, sid, token)
        found = _find_desc_item(items, desc)
        cid = (found or {}).get("id", "")

        boundary, body = _multipart(
            {"id": cid, "desc": desc, "as_default": ("true" if set_default else "false")},
            {"key": ("privkey.pem", key_pem), "cert": ("cert.pem", leaf_pem), "inter_cert": ("chain.pem", chain_pem or "\n")},
        )
        q = urllib.parse.urlencode({"api": "SYNO.Core.Certificate", "method": "import", "version": "1", "_sid": sid})
        st, resp = _http_call("http://%s:%d/webapi/entry.cgi?%s" % (DSM_BIND, port, q), data=body,
                              headers=dict({"Content-Type": "multipart/form-data; boundary=%s" % boundary},
                                           **token_hdr), timeout=120)
        try:
            j = json.loads(resp)
        except Exception:
            raise DeployError("导入证书返回看不懂：%s" % resp[:200])
        if not j.get("success"):
            raise DeployError("导入证书失败：" + str(j.get("error") or j)[:200])

        items2 = _crt_list(port, sid, token)
        found2 = _find_desc_item(items2, desc)
        if not found2:
            raise DeployError("导入返回成功，但证书列表里找不到它")
        cid = found2.get("id", cid)

        # 设为默认（import 已带 as_default，这里再确保一次）
        if set_default and not found2.get("is_default"):
            q2 = urllib.parse.urlencode({"api": "SYNO.Core.Certificate.CRT", "method": "set", "version": "1", "_sid": sid})
            data2 = urllib.parse.urlencode({"id": cid, "desc": desc, "as_default": "true"}).encode()
            st3, resp3 = _http_call("http://%s:%d/webapi/entry.cgi?%s" % (DSM_BIND, port, q2), data=data2,
                                    headers=dict({"Content-Type": "application/x-www-form-urlencoded"}, **token_hdr), timeout=60)
            try:
                j3 = json.loads(resp3)
            except Exception:
                j3 = {"success": False, "raw": resp3[:200]}
            if not j3.get("success"):
                raise DeployError("设为默认证书失败：" + str(j3.get("error") or j3)[:200])

        # 服务映射统一指向新证书（其它证书的服务是迁移，自身是无操作；
        # 但这步会让 DSM 重新生成 nginx 的证书文件并重载，重新导入后必须做）
        if set_default:
            settings = []
            for cc in items2:
                for svc in (cc.get("services") or []):
                    settings.append({"service": svc, "old_id": cc.get("id"), "id": cid})
            if settings:
                q4 = urllib.parse.urlencode({"api": "SYNO.Core.Certificate.Service", "method": "set", "version": "1", "_sid": sid})
                data4 = urllib.parse.urlencode({"settings": json.dumps(settings)}).encode()
                st4, resp4 = _http_call("http://%s:%d/webapi/entry.cgi?%s" % (DSM_BIND, port, q4), data=data4,
                                        headers=dict({"Content-Type": "application/x-www-form-urlencoded"}, **token_hdr), timeout=120)
                try:
                    j4 = json.loads(resp4)
                except Exception:
                    j4 = {"success": False, "raw": resp4[:200]}
                if not j4.get("success"):
                    raise DeployError("服务证书映射迁移失败：" + str(j4.get("error") or j4)[:200])
                restart_httpd = (j4.get("data") or {}).get("restart_httpd") is True
                log("服务映射已迁移（%d 项），restart_httpd=%s" % (len(settings), restart_httpd), "info")

        return cid, restart_httpd
    finally:
        if sid:
            dsm_logout(sid, port)
        # 同步也把 OUR 证书副本留档（供状态页解析）


def served_leaf_sha256():
    """从 https://127.0.0.1:5001 读回实际下发的证书，返回 sha256"""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((DSM_BIND, 5001), timeout=5) as sock:
            with ctx.wrap_socket(sock) as ss:
                der = ss.getpeercert(binary_form=True)
        return hashlib.sha256(der).hexdigest() if der else ""
    except Exception:
        return ""


def verify_served(leaf_pem, tries=10, wait=2.0):
    want = pem_der_sha256(leaf_pem)
    if not want:
        return False
    for _ in range(tries):
        if served_leaf_sha256() == want:
            return True
        time.sleep(wait)
    return False


# ═══════════════════════════════════════════════════════════
#  任务（签发 / 续期）
# ═══════════════════════════════════════════════════════════
JOB_LOCK = threading.Lock()
JOB = {"id": "", "state": "idle", "mode": "", "started": 0, "finished": 0,
       "message": "", "steps": []}
JOB_STEP_NAMES = [
    "读取配置，检查凭据",
    "向 CA 申请证书（DNS-01）",
    "校验证书",
    "部署到 DSM 证书库",
    "确认生效（读回线上证书）",
]


def job_snapshot():
    with JOB_LOCK:
        return json.loads(json.dumps(JOB))


def job_running():
    with JOB_LOCK:
        return JOB["state"] == "running"


def start_job(mode):
    with JOB_LOCK:
        if JOB["state"] == "running":
            return None
        jid = secrets.token_hex(4)
        JOB.clear()
        JOB.update({"id": jid, "state": "running", "mode": mode, "started": int(time.time()),
                    "finished": 0, "message": "", "steps": [{"name": n, "state": "wait"} for n in JOB_STEP_NAMES]})
        t = threading.Thread(target=run_job, args=(mode,), daemon=True)
        t.start()
        return jid


def _set_step(idx, state, msg=""):
    with JOB_LOCK:
        if 0 <= idx < len(JOB["steps"]):
            JOB["steps"][idx]["state"] = state
        if msg:
            JOB["message"] = msg


def _job_fail(msg):
    with JOB_LOCK:
        JOB["state"] = "error"
        JOB["message"] = msg
        JOB["finished"] = int(time.time())


def _job_ok(msg):
    with JOB_LOCK:
        JOB["state"] = "ok"
        JOB["message"] = msg
        JOB["finished"] = int(time.time())


def run_job(mode):
    cfg = load_config()
    st = load_state()
    try:
        # 1 读取配置
        _set_step(0, "run")
        if not is_configured(cfg):
            raise DeployError("还没配置好域名 / 邮箱 / DNS 平台")
        prov = PROVIDERS.get(cfg.get("provider"))
        if not prov:
            raise DeployError("DNS 平台不认识")
        missing = [f["label"] for f in prov.get("fields", [])
                   if not f.get("default") and not (cfg.get("credentials") or {}).get(f["key"])]
        if missing:
            raise DeployError("凭据没填全：" + "、".join(missing))
        log("任务开始（%s），域名：%s" % ("续期" if mode == "renew" else "签发", "、".join(cfg["domains"])), "info")
        _set_step(0, "ok")

        # 2 ACME
        _set_step(1, "run")
        ok, msg = run_acme(cfg)
        if not ok:
            raise DeployError(msg)
        _set_step(1, "ok")

        # 3 校验
        _set_step(2, "run")
        got = newest_issued_cert()
        if not got:
            raise DeployError("acme.sh 说成功了，但找不到签出来的证书文件")
        fullchain_path, key_path = got
        full_pem = open(fullchain_path, "r", encoding="utf-8", errors="replace").read()
        key_pem = open(key_path, "r", encoding="utf-8", errors="replace").read()
        leaf_pem, chain_pem = split_pem_chain(full_pem)
        if not leaf_pem:
            raise DeployError("签出来的证书文件里没有证书块")

        tmp_cert = os.path.join(VAR_DIR, "tmp_cert.pem")
        with open(tmp_cert, "w", encoding="utf-8") as f:
            f.write(leaf_pem)
        info = parse_x509(tmp_cert)
        if not info:
            raise DeployError("新证书解析不了")
        if info["notAfter"] and info["notAfter"] < time.time():
            raise DeployError("新证书已经过期了")
        # SAN 覆盖
        san = set(x.lower() for x in info.get("domains", []))
        need = [d.lower() for d in cfg["domains"]]
        not_covered = [d for d in need if d not in san and not _wild_covered(d, san)]
        if not_covered:
            raise DeployError("新证书没覆盖这些域名：" + "、".join(not_covered))
        # 私钥 / 证书匹配
        if not _key_matches(leaf_pem, key_pem):
            raise DeployError("证书和私钥对不上")
        _set_step(2, "ok")

        # 4 部署（先备份上一张）
        _set_step(3, "run")
        prev_files = None
        if os.path.isfile(os.path.join(DEPLOY_COPY, "fullchain.pem")) and os.path.isfile(os.path.join(DEPLOY_COPY, "privkey.pem")):
            prev_files = (open(os.path.join(DEPLOY_COPY, "fullchain.pem"), encoding="utf-8").read(),
                          open(os.path.join(DEPLOY_COPY, "privkey.pem"), encoding="utf-8").read())
            try:
                os.makedirs(PREV_COPY, exist_ok=True)
                open(os.path.join(PREV_COPY, "fullchain.pem"), "w", encoding="utf-8").write(prev_files[0])
                open(os.path.join(PREV_COPY, "privkey.pem"), "w", encoding="utf-8").write(prev_files[1])
            except Exception:
                prev_files = None

        cid, restart_httpd = deploy_via_api(cfg, leaf_pem, chain_pem, key_pem)
        log("证书已通过 DSM 接口导入并部署（id=%s，restart_httpd=%s）" % (cid, restart_httpd), "ok")

        try:
            os.makedirs(DEPLOY_COPY, exist_ok=True)
            open(os.path.join(DEPLOY_COPY, "fullchain.pem"), "w", encoding="utf-8").write(full_pem)
            open(os.path.join(DEPLOY_COPY, "privkey.pem"), "w", encoding="utf-8").write(key_pem)
            open(os.path.join(DEPLOY_COPY, "leaf.pem"), "w", encoding="utf-8").write(leaf_pem)
        except Exception:
            pass
        _set_step(3, "ok")

        # 5 生效验证（DSM 重启 httpd 需要几秒）
        _set_step(4, "run")
        if restart_httpd:
            time.sleep(4)
        if not verify_served(leaf_pem, tries=10, wait=2.0):
            log("部署后读回的证书不对，尝试回滚上一张", "warn")
            if prev_files:
                pl, pc = split_pem_chain(prev_files[0])
                try:
                    deploy_via_api(cfg, pl, pc, prev_files[1])
                    verify_served(pl, tries=6, wait=2.0)
                except Exception:
                    pass
            raise DeployError("证书已经导入，但 5001 端口读回来的还是旧证书（DSM 可能需要一点时间刷新，稍后在仪表盘里点「立即续期」再确认）")
        _set_step(4, "ok")

        # 记录
        st["certId"] = cid
        st["lastIssue"] = {"ts": int(time.time()), "ok": True, "mode": mode}
        st["lastError"] = ""
        st["failCount"] = 0
        interval = int(cfg.get("checkIntervalHours", 12)) * 3600
        st["nextCheck"] = int(time.time()) + interval
        st["lastCheck"] = int(time.time())
        save_state(st)

        _job_ok("证书已签发并部署：%s 到期" % time.strftime("%Y-%m-%d", time.localtime(info["notAfter"])))
        log("任务完成：新证书有效期至 %s" % time.strftime("%Y-%m-%d %H:%M", time.localtime(info["notAfter"])), "ok")

    except Exception as e:
        msg = scrub(str(e))
        log("任务失败：%s" % msg, "bad")
        st["lastError"] = msg
        st["failCount"] = int(st.get("failCount", 0)) + 1
        backoff = min(3600 * (3 ** (st["failCount"] - 1)), 12 * 3600)
        st["nextCheck"] = int(time.time()) + backoff
        save_state(st)
        _job_fail(msg)


def _wild_covered(domain, san):
    # 请求的是具体域名，SAN 里有 *.parent 也算覆盖
    parts = domain.split(".")
    if len(parts) >= 2:
        parent = "*." + ".".join(parts[1:])
        if parent in san:
            return True
    return False


def _key_matches(cert_pem, key_pem):
    try:
        tmpc = os.path.join(VAR_DIR, "tmp_a.pem")
        tmpk = os.path.join(VAR_DIR, "tmp_a.key")
        open(tmpc, "w").write(cert_pem)
        open(tmpk, "w").write(key_pem)
        a1 = subprocess.run([OPENSSL, "x509", "-in", tmpc, "-noout", "-pubkey"], capture_output=True, text=True).stdout.strip()
        a2 = subprocess.run([OPENSSL, "pkey", "-in", tmpk, "-pubout"], capture_output=True, text=True).stdout.strip()
        return bool(a1) and a1 == a2
    except Exception:
        return False
    finally:
        for p in ("tmp_a.pem", "tmp_a.key"):
            try:
                os.remove(os.path.join(VAR_DIR, p))
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════
#  续期调度
# ═══════════════════════════════════════════════════════════
def scheduler_loop():
    while True:
        try:
            cfg = load_config()
            if is_configured(cfg) and cfg.get("autoRenew", True) and not job_running():
                st = load_state()
                now = int(time.time())
                if now >= int(st.get("nextCheck", 0) or 0):
                    st["lastCheck"] = now
                    info = deployed_cert(cfg)
                    st["daysLeft"] = info["daysLeft"] if info else None
                    if info and info["daysLeft"] <= int(cfg.get("thresholdDays", 30)):
                        log("自动续期：还剩 %d 天（≤ %s 天），开始续期" % (info["daysLeft"], cfg.get("thresholdDays")), "info")
                        save_state(st)
                        start_job("renew")
                    else:
                        st["nextCheck"] = now + int(cfg.get("checkIntervalHours", 12)) * 3600
                        save_state(st)
        except Exception:
            log("调度出错：" + traceback.format_exc().replace("\n", " "), "bad")
        time.sleep(20)


# ═══════════════════════════════════════════════════════════
#  HTTP
# ═══════════════════════════════════════════════════════════
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8", ".woff2": "font/woff2",
        ".png": "image/png", ".svg": "image/svg+xml"}


def build_status(user):
    cfg = load_config()
    st = load_state()
    cert = deployed_cert(cfg) if is_configured(cfg) else None
    creds_set = {k: bool(v) for k, v in (cfg.get("credentials") or {}).items()}
    return {
        "ok": True,
        "user": user,
        "configured": is_configured(cfg),
        "domains": cfg.get("domains", []),
        "email": cfg.get("email", ""),
        "ca": cfg.get("ca", "letsencrypt"),
        "provider": cfg.get("provider", "aliyun"),
        "providerName": (PROVIDERS.get(cfg.get("provider"), {}) or {}).get("name", ""),
        "credsSet": creds_set,
        "autoRenew": bool(cfg.get("autoRenew", True)),
        "thresholdDays": int(cfg.get("thresholdDays", 30)),
        "checkIntervalHours": int(cfg.get("checkIntervalHours", 12)),
        "setDefault": bool(cfg.get("setDefault", True)),
        "dsmStored": bool(cfg.get("dsmPassEnc")),
        "cert": cert,
        "lastCheck": st.get("lastCheck"),
        "nextCheck": st.get("nextCheck"),
        "lastError": st.get("lastError", ""),
        "lastIssue": st.get("lastIssue"),
        "job": job_snapshot() if job_snapshot().get("state") in ("running", "ok", "error") else None,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "daodian/1.0"

    def log_message(self, fmt, *args):
        pass

    # ---------- 基础 ----------
    def _send(self, code, body, ctype, extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, obj, code=200, extra=None):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8", extra)

    def _cookie_token(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            p = part.strip()
            if p.startswith("sslv_session="):
                return p.split("=", 1)[1].strip()
        return ""

    def _auth(self):
        s = get_session(self._cookie_token())
        if not s:
            return None
        return s["user"]

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        raw = self.rfile.read(n) if n else b""
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return {}

    def _same_origin(self):
        origin = self.headers.get("Origin")
        host = self.headers.get("Host") or ""
        if not origin:
            return True
        try:
            h = urllib.parse.urlparse(origin).netloc
            return h == host
        except Exception:
            return False

    # ---------- 静态文件 ----------
    def _static(self, rel):
        rel = urllib.parse.unquote(rel.split("?", 1)[0])
        if rel in ("", "/"):
            rel = "index.html"
        rel = rel.lstrip("/")
        path = os.path.normpath(os.path.join(WEB_DIR, rel))
        if not path.startswith(WEB_DIR):
            self._send(403, "forbidden", "text/plain")
            return
        if not os.path.isfile(path):
            self._send(404, "not found", "text/plain")
            return
        ext = os.path.splitext(path)[1].lower()
        ctype = MIME.get(ext) or mimetypes.guess_type(path)[0] or "application/octet-stream"
        with open(path, "rb") as f:
            data = f.read()
        self._send(200, data, ctype)

    # ---------- GET ----------
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        p = u.path
        qs = urllib.parse.parse_qs(u.query or "")

        if p == "/api/health":
            self._json({"ok": True, "time": int(time.time())})
            return
        if p.startswith("/api/"):
            if p == "/api/providers":
                self._json({"ok": True, "providers": PROVIDERS})
                return
            user = self._auth()
            if not user:
                self._json({"ok": False, "message": "请先登录"}, 401)
                return
            try:
                if p == "/api/session":
                    self._json({"ok": True, "authed": True, "user": user})
                elif p == "/api/providers":
                    self._json({"ok": True, "providers": PROVIDERS})
                elif p == "/api/status":
                    self._json(build_status(user))
                elif p == "/api/config":
                    cfg = load_config()
                    cfg_out = {k: v for k, v in cfg.items() if k != "credentials"}
                    cfg_out["credentials"] = {}
                    cfg_out["ok"] = True
                    self._json(cfg_out)
                elif p == "/api/log":
                    n = int((qs.get("lines") or ["80"])[0])
                    n = max(1, min(500, n))
                    self._json({"ok": True, "lines": read_log(n)})
                elif p == "/api/job":
                    self._json(job_snapshot())
                else:
                    self._json({"ok": False, "message": "没有这个接口"}, 404)
            except Exception:
                log("GET %s 出错：%s" % (p, traceback.format_exc().replace("\n", " ")), "bad")
                self._json({"ok": False, "message": "服务端出错了，看日志"}, 500)
            return

        # 非 /api → 静态
        self._static(p)

    # ---------- POST ----------
    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        p = u.path
        body = self._read_json()

        try:
            if p == "/api/login":
                if not self._same_origin():
                    self._json({"ok": False, "message": "跨源请求被拒绝"}, 403)
                    return
                ip = self.client_address[0]
                if not login_rate_ok(ip):
                    self._json({"ok": False, "message": "输错太多次了，过 5 分钟再试"}, 429)
                    return
                user = str(body.get("username") or "").strip()
                pwd = str(body.get("password") or "")
                if not user or not pwd:
                    self._json({"ok": False, "message": "账号和密码都要填"})
                    return
                cfg = load_config()
                port = int(cfg.get("dsmPort", 5000) or 5000)
                try:
                    sid, _tok = dsm_login(user, pwd, port)
                except HttpError as e:
                    login_rate_fail(ip)
                    self._json({"ok": False, "message": str(e)})
                    return
                dsm_logout(sid, port)
                if not admin_in_group(user):
                    self._json({"ok": False, "message": "这个账号不在 administrators 组，进不来"})
                    return
                if body.get("remember", True):
                    cfg0 = load_config()
                    cfg0["dsmUser"] = user
                    cfg0["dsmPassEnc"] = enc_secret(pwd)
                    cfg0["dsmPort"] = port
                    save_config(cfg0)
                token = new_session(user)
                log("用户 %s 登录了" % user, "info")
                self._json({"ok": True, "user": user},
                           extra={"Set-Cookie": "sslv_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200" % token})
                return

            user = self._auth()
            if not user:
                self._json({"ok": False, "message": "请先登录"}, 401)
                return
            if not self._same_origin():
                self._json({"ok": False, "message": "跨源请求被拒绝"}, 403)
                return

            if p == "/api/logout":
                tok = self._cookie_token()
                SESSIONS.pop(tok, None)
                self._json({"ok": True}, extra={"Set-Cookie": "sslv_session=; Path=/; Max-Age=0"})
                return

            if p == "/api/test-credentials":
                prov = str(body.get("provider") or "")
                creds = body.get("credentials") or {}
                if not isinstance(creds, dict):
                    creds = {}
                # 没填的字段沿用已保存的
                cfg = load_config()
                merged = dict(cfg.get("credentials") or {})
                merged.update({k: v for k, v in creds.items() if v})
                try:
                    ok, msg = test_credentials(prov, merged)
                except Exception as e:
                    ok, msg = False, "预检出错：%s" % e
                self._json({"ok": ok, "message": msg})
                return

            if p == "/api/config":
                r = apply_config(body)
                self._json(r)
                return

            if p == "/api/issue":
                if not is_configured(load_config()):
                    self._json({"ok": False, "message": "先把域名、邮箱、DNS 凭据配好"})
                    return
                mode = str(body.get("mode") or "issue")
                if mode not in ("issue", "renew"):
                    mode = "issue"
                if job_running():
                    self._json({"ok": True, "jobId": job_snapshot().get("id"), "message": "已经有任务在跑"})
                    return
                jid = start_job(mode)
                if not jid:
                    self._json({"ok": False, "message": "任务没能启动"})
                    return
                self._json({"ok": True, "jobId": jid})
                return

            self._json({"ok": False, "message": "没有这个接口"}, 404)
        except Exception:
            log("POST %s 出错：%s" % (p, traceback.format_exc().replace("\n", " ")), "bad")
            self._json({"ok": False, "message": "服务端出错了，看日志"}, 500)


def apply_config(body):
    cfg = load_config()
    changed = False

    if "domains" in body:
        doms = body.get("domains") or []
        if not isinstance(doms, list):
            return {"ok": False, "message": "domains 要是数组"}
        clean = []
        for d in doms:
            d = str(d).strip().lower()
            if d and re.match(r"^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$", d) and d not in clean:
                clean.append(d)
        if not clean:
            return {"ok": False, "message": "至少要有一个格式正确的域名"}
        cfg["domains"] = clean
        changed = True

    if "email" in body:
        email = str(body.get("email") or "").strip()
        if not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email):
            return {"ok": False, "message": "邮箱格式不对"}
        cfg["email"] = email
        changed = True

    if "ca" in body:
        ca = str(body.get("ca") or "")
        if ca not in ("letsencrypt", "zerossl"):
            return {"ok": False, "message": "签发机构只能是 letsencrypt / zerossl"}
        cfg["ca"] = ca
        changed = True

    if "provider" in body:
        prov = str(body.get("provider") or "")
        if prov not in PROVIDERS:
            return {"ok": False, "message": "这个 DNS 平台不认识"}
        cfg["provider"] = prov
        changed = True

    if "credentials" in body:
        creds = body.get("credentials") or {}
        if isinstance(creds, dict):
            store = dict(cfg.get("credentials") or {})
            for k, v in creds.items():
                if v is None:
                    continue
                v = str(v).strip()
                if v:
                    store[str(k)] = v
            cfg["credentials"] = store
            changed = True

    for key, cast in (("autoRenew", bool), ("setDefault", bool)):
        if key in body:
            cfg[key] = bool(body[key])
            changed = True
    for key, lo, hi in (("thresholdDays", 1, 60), ("checkIntervalHours", 1, 48), ("dnssleep", 0, 600)):
        if key in body:
            try:
                v = int(body[key])
                if lo <= v <= hi:
                    cfg[key] = v
                    changed = True
            except Exception:
                pass

    if changed:
        save_config(cfg)
    ok = is_configured(cfg)
    return {"ok": True, "configured": ok, "message": "已保存"}


# ═══════════════════════════════════════════════════════════
#  main
# ═══════════════════════════════════════════════════════════
def main():
    ensure_dirs()
    session_secret()
    if not os.path.exists(CONFIG_FILE):
        save_config(load_config())

    t = threading.Thread(target=scheduler_loop, daemon=True)
    t.start()

    log("服务启动，监听 :%d" % PORT, "info")
    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()