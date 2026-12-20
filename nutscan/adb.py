# -*- coding: utf-8 -*-
"""การเรียกใช้ ADB และการเชื่อมต่อมือถือ (USB / Wireless debugging)"""

import os
import re
import shutil
import stat
import subprocess
import urllib.request
import zipfile
import platform
from pathlib import Path

from .config import BASE_DIR, BUNDLE_DIR, DATA_DIR, HOME_DIR, IS_WINDOWS, LOCAL_PT_DIR, PLATFORM_TOOLS_URL, USER_AGENT


class AdbError(Exception):
    pass


SAFE_PKG = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")


def check_pkg(pkg):
    """กันชื่อแพ็กเกจแปลกๆ ก่อนนำไปต่อในคำสั่ง shell"""
    if not SAFE_PKG.match(pkg or ""):
        raise AdbError("ชื่อแพ็กเกจไม่ถูกต้อง: %r" % pkg)
    return pkg


def _popen_kwargs():
    return {"creationflags": 0x08000000} if IS_WINDOWS else {}  # CREATE_NO_WINDOW


def find_adb():
    exe = "adb.exe" if IS_WINDOWS else "adb"
    candidates = []
    if os.environ.get("ADB"):
        candidates.append(Path(os.environ["ADB"]))
    candidates.append(LOCAL_PT_DIR / exe)
    candidates.append(BASE_DIR / "platform-tools" / exe)
    candidates.append(BUNDLE_DIR / "platform-tools" / exe)
    which = shutil.which("adb")
    if which:
        candidates.append(Path(which))
    if IS_WINDOWS and os.environ.get("LOCALAPPDATA"):
        candidates.append(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk" / "platform-tools" / exe)
    home = Path.home()
    candidates += [home / "Library/Android/sdk/platform-tools" / exe, home / "Android/Sdk/platform-tools" / exe]
    for c in candidates:
        if c.is_file():
            return str(c)
    return None


def download_platform_tools(progress=None):
    """ดาวน์โหลด ADB (platform-tools) จาก Google มาไว้ในโฟลเดอร์โปรแกรม"""
    url = PLATFORM_TOOLS_URL.get(platform.system())
    if not url:
        raise AdbError("ไม่รองรับระบบปฏิบัติการนี้ ให้ติดตั้ง ADB เอง")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = DATA_DIR / "platform-tools.zip"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as r, open(zip_path, "wb") as f:
        total, done = int(r.headers.get("Content-Length") or 0), 0
        while True:
            chunk = r.read(65536)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if progress and total:
                progress(done * 100 // total)
    with zipfile.ZipFile(zip_path) as z:
        base = str(HOME_DIR.resolve())
        for member in z.namelist():
            if not str((HOME_DIR / member).resolve()).startswith(base):
                raise AdbError("ไฟล์ zip ไม่ถูกต้อง")
        z.extractall(HOME_DIR)
    zip_path.unlink()
    if not IS_WINDOWS:
        for f in LOCAL_PT_DIR.iterdir():
            if f.is_file():
                f.chmod(f.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(LOCAL_PT_DIR / ("adb.exe" if IS_WINDOWS else "adb"))


class Adb:
    def __init__(self, path=None, serial=None, prefix_args=()):
        self.path = path or find_adb()
        self.serial = serial
        self.prefix_args = list(prefix_args)   # ใช้ตอนทดสอบกับ ADB จำลอง

    @property
    def is_wireless(self):
        s = self.serial or ""
        return ":" in s or "adb-tls-connect" in s

    def run(self, *args, timeout=90, use_serial=True):
        if not self.path:
            raise AdbError("ไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB' หรือใช้คำสั่ง get-adb")
        cmd = [self.path] + self.prefix_args
        if use_serial and self.serial:
            cmd += ["-s", self.serial]
        cmd += [str(a) for a in args]
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=timeout, **_popen_kwargs())
        except subprocess.TimeoutExpired:
            raise AdbError("ADB ไม่ตอบสนอง (หมดเวลา): " + " ".join(map(str, args))[:120])
        except OSError as e:
            raise AdbError("เรียก ADB ไม่ได้: %s" % e)
        out = p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("utf-8", "replace")
        if p.returncode != 0 and not out.strip():
            msg = err.strip() or "exit code %d" % p.returncode
            if "unauthorized" in msg:
                msg += "\n→ ปลดล็อกมือถือแล้วกด 'อนุญาต' ที่หน้าต่าง USB debugging"
            elif "no devices" in msg or "not found" in msg:
                msg += "\n→ ยังไม่ได้เชื่อมต่อมือถือ (Samsung: ปิด Auto Blocker ก่อน)"
            raise AdbError(msg)
        if p.returncode != 0 and err.strip():
            out += "\n" + err
        return out

    def shell(self, command, timeout=90):
        return self.run("shell", command, timeout=timeout)

    def setting(self, namespace, key):
        """อ่าน settings — คำสั่งพังให้ยก AdbError (ผู้เรียกต้องบันทึกว่าสแกนไม่ครบ ไม่ใช่แกล้งว่าค่าว่าง)"""
        v = self.shell("settings get %s %s" % (namespace, key), timeout=20).strip()
        return "" if v == "null" else v

    def prop(self, name):
        try:
            return self.shell("getprop " + name, timeout=15).strip()
        except AdbError:
            return ""

    # ---- การเชื่อมต่อ ----
    def mdns_services(self):
        """ข้อความดิบจาก `adb mdns services` (รายการมือถือ Wireless debugging ในวง WiFi)"""
        return self.run("mdns", "services", use_serial=False, timeout=15)

    def devices(self):
        out = self.run("devices", "-l", use_serial=False, timeout=20)
        result = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 2 or line.startswith("*"):
                continue
            info = {"serial": parts[0], "state": parts[1], "model": ""}
            for p in parts[2:]:
                if p.startswith("model:"):
                    info["model"] = p.split(":", 1)[1].replace("_", " ")
            result.append(info)
        return result

    def pair(self, address, code):
        out = self.run("pair", address.strip(), code.strip(), use_serial=False, timeout=40)
        if "Successfully paired" not in out:
            raise AdbError("จับคู่ไม่สำเร็จ: " + out.strip())
        return out.strip()

    def connect(self, address):
        out = self.run("connect", address.strip(), use_serial=False, timeout=30)
        low = out.lower()
        if "connected to" not in low or "failed" in low or "cannot" in low:
            raise AdbError("เชื่อมต่อไม่สำเร็จ: " + out.strip())
        return out.strip()

    def disconnect(self, address=None):
        return self.run(*(["disconnect"] + ([address] if address else [])), use_serial=False, timeout=20).strip()

    def restart_server(self):
        """รีสตาร์ตเซิร์ฟเวอร์ ADB เมื่อเครื่องค้างสถานะ offline หรือเชื่อมต่อไม่ขึ้น"""
        try:
            self.run("kill-server", use_serial=False, timeout=20)
        except AdbError:
            pass
        self.run("start-server", use_serial=False, timeout=30)
        return "รีสตาร์ตเซิร์ฟเวอร์ ADB เรียบร้อยแล้ว"

    def device_info(self):
        return {
            "brand": self.prop("ro.product.brand"),
            "manufacturer": self.prop("ro.product.manufacturer"),
            "model": self.prop("ro.product.model"),
            "android": self.prop("ro.build.version.release"),
            "sdk": self.prop("ro.build.version.sdk"),
            "patch": self.prop("ro.build.version.security_patch"),
            "fingerprint": self.prop("ro.build.fingerprint"),
            "tags": self.prop("ro.build.tags"),
            "verifiedboot": self.prop("ro.boot.verifiedbootstate"),
            "serial": self.serial or "",
            "hwserial": self.prop("ro.serialno"),
        }

    # ---- ไฟล์ APK ----
    def apk_paths(self, pkg):
        out = self.shell("pm path %s" % check_pkg(pkg))
        return [l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("package:")]

    def pull_apks(self, pkg, dest_dir):
        """ดึงไฟล์ APK ทั้งหมดของแอป (base + split) → รายการไฟล์ในเครื่อง base มาก่อน"""
        paths = self.apk_paths(pkg)
        if not paths:
            raise AdbError("หาไฟล์ APK ของ %s ไม่เจอ" % pkg)
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        files = []
        for p in sorted(paths, key=lambda x: (not x.endswith("/base.apk"), x)):
            local = dest / Path(p).name
            self.run("pull", p, str(local), timeout=900)
            if not local.is_file():
                raise AdbError("ดึงไฟล์ไม่สำเร็จ: " + p)
            files.append(local)
        return files
