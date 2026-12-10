# -*- coding: utf-8 -*-
"""การจัดการแอป (ถอน ปิด ถอนสิทธิ์ ฯลฯ) พร้อมบันทึกสิ่งที่ทำสำหรับใบผลตรวจ"""

import json
import re
import urllib.error
import urllib.request
from datetime import datetime

from .adb import AdbError, check_pkg
from .config import EVIDENCE_DIR, SHOWN_PERMS, USER_AGENT


class ActionLog:
    """บันทึกการกระทำระหว่างตรวจ (ใช้ในใบผลตรวจลูกค้า)"""

    def __init__(self):
        self.items = []

    def add(self, action, pkg, result, ok=True):
        self.items.append({"time": datetime.now().strftime("%H:%M"), "action": action, "package": pkg,
                           "result": result, "ok": ok})


def uninstall_app(adb, pkg):
    check_pkg(pkg)
    out = adb.run("uninstall", pkg, timeout=90)
    if "Success" in out:
        return "ถอนการติดตั้ง %s สำเร็จ" % pkg
    if "DEVICE_POLICY" in out or "device admin" in out.lower():
        raise AdbError("แอปนี้เป็นผู้ดูแลอุปกรณ์ ต้องยกเลิกสิทธิ์ก่อน\n"
                       "→ บูต Safe Mode หรือกด 'เปิดหน้าผู้ดูแลอุปกรณ์' แล้วปิดสวิตช์ของแอปนี้ จากนั้นถอนอีกครั้ง")
    out2 = adb.shell("pm uninstall --user 0 %s" % pkg, timeout=90)
    if "Success" in out2:
        return "ถอน %s ออกจากผู้ใช้ปัจจุบันสำเร็จ" % pkg
    raise AdbError("ถอนไม่สำเร็จ: " + (out.strip() or out2.strip())
                   + "\n→ ถ้าแอปเด้งกลับหรือกดย้อนกลับเอง ให้ 'ปิดใช้งาน' ก่อนแล้วค่อยถอน")


def disable_app(adb, pkg):
    out = adb.shell("pm disable-user --user 0 %s" % check_pkg(pkg))
    if "disabled" not in out.lower():
        raise AdbError("ปิดใช้งานไม่สำเร็จ: " + out.strip())
    return "ปิดใช้งาน %s แล้ว" % pkg


def force_stop(adb, pkg):
    adb.shell("am force-stop %s" % check_pkg(pkg))
    return "หยุดการทำงาน %s แล้ว" % pkg


def revoke_risky(adb, app):
    """ถอนสิทธิ์ runtime ที่อันตราย และปิด overlay/ติดตั้งแอป"""
    pkg = check_pkg(app.package)
    done, failed = [], []
    for perm in app.granted:
        out = adb.shell("pm revoke %s %s" % (pkg, perm))
        (failed if ("Exception" in out or "Error" in out) else done).append(SHOWN_PERMS.get(perm, perm))
    for op, label in (("SYSTEM_ALERT_WINDOW", "แสดงทับแอปอื่น"), ("REQUEST_INSTALL_PACKAGES", "ติดตั้งแอปอื่น")):
        if app.appops.get(op) == "allow":
            out = adb.shell("appops set %s %s deny" % (pkg, op))
            (failed if "Error" in out or "Exception" in out else done).append(label)
    msg = "ถอนสิทธิ์แล้ว: " + (", ".join(done) or "-")
    if failed:
        msg += "\nถอนไม่ได้: " + ", ".join(failed)
    return msg


def open_app_info(adb, pkg):
    adb.shell("am start -a android.settings.APPLICATION_DETAILS_SETTINGS -d package:%s" % check_pkg(pkg))
    return "เปิดหน้าข้อมูลแอป %s บนมือถือแล้ว" % pkg


def open_device_admin_settings(adb):
    out = adb.shell("am start -n com.android.settings/.DeviceAdminSettings")
    if "Error" in out or "Exception" in out:
        adb.shell("am start -a android.settings.SECURITY_SETTINGS")
        return "เปิดหน้าความปลอดภัยแล้ว → หาเมนู 'แอปผู้ดูแลอุปกรณ์'"
    return "เปิดหน้าแอปผู้ดูแลอุปกรณ์แล้ว → ปิดสวิตช์ของแอปที่น่าสงสัย"


def open_accessibility_settings(adb):
    adb.shell("am start -a android.settings.ACCESSIBILITY_SETTINGS")
    return "เปิดหน้าการช่วยเหลือพิเศษแล้ว → ปิดบริการของแอปที่น่าสงสัย"


def pull_evidence(adb, pkg):
    dest = EVIDENCE_DIR / ("%s_%s" % (datetime.now().strftime("%Y%m%d-%H%M"), check_pkg(pkg)))
    files = adb.pull_apks(pkg, dest)
    (dest / "README.txt").write_text("ไฟล์ APK หลักฐานจากมือถือลูกค้า — ห้ามเปิดติดตั้ง\n", encoding="utf-8")
    return "เก็บไฟล์ APK %d ไฟล์ไว้ที่ %s (ห้ามเปิดติดตั้ง)" % (len(files), dest)


def virustotal_check(adb, pkg, api_key):
    """ส่งเฉพาะค่า SHA-256 ไปตรวจ ไม่ได้อัปโหลดไฟล์"""
    paths = adb.apk_paths(pkg)
    if not paths:
        raise AdbError("หาไฟล์ APK ไม่เจอ")
    out = adb.shell("sha256sum %s" % paths[0])
    m = re.match(r"^([0-9a-fA-F]{64})", out.strip())
    if not m:
        raise AdbError("คำนวณ hash ไม่ได้: " + out.strip())
    sha = m.group(1).lower()
    req = urllib.request.Request("https://www.virustotal.com/api/v3/files/" + sha,
                                 headers={"x-apikey": api_key, "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return ("VirusTotal: ไม่เคยพบไฟล์นี้ (SHA-256 %s)\n"
                    "ไม่ได้แปลว่าปลอดภัย — มัลแวร์ปี 2026 เปลี่ยนไฟล์บ่อยมาก" % sha)
        if e.code in (401, 403):
            raise AdbError("API key ของ VirusTotal ไม่ถูกต้อง")
        if e.code == 429:
            raise AdbError("ตรวจถี่เกินไป (บัญชีฟรี 4 ครั้ง/นาที) รอสักครู่")
        raise AdbError("VirusTotal ตอบกลับ %d" % e.code)
    stats = data["data"]["attributes"].get("last_analysis_stats", {})
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    verdict = "⚠ มีแอนตี้ไวรัสตรวจพบ" if (mal or sus) else "ไม่พบว่าเป็นอันตราย"
    return ("VirusTotal: %s — อันตราย %d, น่าสงสัย %d จาก %d โปรแกรม\nhttps://www.virustotal.com/gui/file/%s"
            % (verdict, mal, sus, sum(stats.values()) or 0, sha))


def finish_session(adb):
    """ปิด Wireless/USB debugging บนมือถือ (การเชื่อมต่อจะหลุด)"""
    for cmd in ("settings put global adb_wifi_enabled 0", "settings put global development_settings_enabled 0",
                "settings put global adb_enabled 0"):
        try:
            adb.shell(cmd, timeout=10)
        except AdbError:
            pass
    return "สั่งปิด Wireless debugging, Developer options และ USB debugging แล้ว\n(ถ้ายังเปิดอยู่ ให้ปิดเองในตั้งค่า)"
