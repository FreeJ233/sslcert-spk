# -*- coding: utf-8 -*-
import os, tarfile, hashlib, time, io

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, "src")
OUT = os.path.join(BASE, "dist")
VERSION = "1.0.0-10"
ARCHS = ["x86_64", "armv8"]
DISPLAY = "到点"
DESC = "到点 - 群晖 SSL 证书自动续期（DNS-01，支持阿里云/Cloudflare/DNSPod 等，泛域名、多域名）"

os.makedirs(OUT, exist_ok=True)

def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort(); filenames.sort()
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            yield full, rel

# ---------- package.tgz（两个 arch 共用同一份） ----------
pkg_tgz = os.path.join(OUT, "_package.tgz")
with tarfile.open(pkg_tgz, "w:gz", compresslevel=9) as t:
    # app/
    approot = os.path.join(SRC, "app")
    for full, rel in iter_files(approot):
        if "__pycache__" in rel or rel.endswith(".pyc"):
            continue
        ti = t.gettarinfo(full, arcname="app/" + rel)
        ti.uid = ti.gid = 0; ti.uname = ti.gname = "root"
        ti.mode = 0o755 if full.endswith(("server.py", "acme.sh")) or rel.endswith(".sh") else 0o644
        with open(full, "rb") as f:
            t.addfile(ti, f)
    # ui/
    uroot = os.path.join(SRC, "ui")
    for full, rel in iter_files(uroot):
        ti = t.gettarinfo(full, arcname="ui/" + rel)
        ti.uid = ti.gid = 0; ti.uname = ti.gname = "root"
        ti.mode = 0o644
        with open(full, "rb") as f:
            t.addfile(ti, f)

md5 = hashlib.md5(open(pkg_tgz, "rb").read()).hexdigest()
size_pkg = os.path.getsize(pkg_tgz)

sdir = os.path.join(SRC, "scripts")
script_names = sorted(os.listdir(sdir))


def build_one(arch):
    spk = os.path.join(OUT, "sslcert_%s_%s.spk" % (VERSION, arch))
    info = f'''package="sslcert"
version="{VERSION}"
os_min_ver="7.0-40000"
description="{DESC}"
arch="{arch}"
maintainer="freej233"
thirdparty="yes"
displayname="{DISPLAY}"
dsmuidir="ui"
dsmappname="com.freej233.sslcert"
startable="yes"
checksum="{md5}"
'''
    with tarfile.open(spk, "w", format=tarfile.USTAR_FORMAT) as t:
        def add_bytes(name, data, mode=0o644):
            ti = tarfile.TarInfo(name); ti.size = len(data)
            ti.uid = ti.gid = 0; ti.uname = ti.gname = "root"
            ti.mode = mode; ti.mtime = int(time.time())
            t.addfile(ti, io.BytesIO(data))

        def add_dir(name):
            ti = tarfile.TarInfo(name); ti.type = tarfile.DIRTYPE
            ti.uid = ti.gid = 0; ti.uname = ti.gname = "root"
            ti.mode = 0o755; ti.mtime = int(time.time())
            t.addfile(ti)

        add_bytes("INFO", info.encode("utf-8"))
        add_bytes("package.tgz", open(pkg_tgz, "rb").read())
        add_bytes("PACKAGE_ICON.PNG", open(os.path.join(SRC, "PACKAGE_ICON.PNG"), "rb").read())
        add_bytes("PACKAGE_ICON_256.PNG", open(os.path.join(SRC, "PACKAGE_ICON_256.PNG"), "rb").read())
        add_dir("scripts")
        for n in script_names:
            add_bytes("scripts/" + n, open(os.path.join(sdir, n), "rb").read(), 0o755)
        add_dir("conf")
        add_bytes("conf/privilege", open(os.path.join(SRC, "conf", "privilege"), "rb").read())

    sha = hashlib.sha256(open(spk, "rb").read()).hexdigest()
    print("SPK:", spk)
    print("  size:", os.path.getsize(spk), "sha256:", sha)
    return spk, sha


for a in ARCHS:
    build_one(a)

os.remove(pkg_tgz)
print("package.tgz md5:", md5, "size:", size_pkg)
