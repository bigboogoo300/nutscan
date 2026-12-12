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


_FAIL_HINTS = {
    "DELETE_FAILED_INTERNAL_ERROR": "ระบบมือถือปฏิเสธการถอน (อาจเป็นแอประบบ)",
    "DELETE_FAILED_USER_RESTRICTED": "ผู้ใช้นี้ถูกจำกัดไม่ให้ถอนแอป",
    "DELETE_FAILED_OWNER_BLOCKED": "แอปถูกล็อกโดยผู้ดูแลเครื่อง (MDM/โปรไฟล์งาน)",
}


def _is_offline(err):
    msg = str(err).lower()
    return any(x in msg for x in ("offline", "no devices", "device not found", "unauthorized"))


def same_phone(a, b):
    """ข้อมูลเครื่อง 2 ชุดเป็นมือถือเครื่องเดียวกันไหม (ต่อ WiFi ใหม่ serial ของ adb เปลี่ยนได้)"""
    if a.get("hwserial") and b.get("hwserial"):
        return a["hwserial"] == b["hwserial"]
    return bool(a.get("serial")) and a.get("serial") == b.get("serial")


def ensure_same_phone(adb, device):
    """กันจัดการแอปผิดเครื่อง: ผลสแกนต้องเป็นของมือถือที่ต่ออยู่ตอนนี้
    (ต่อ WiFi ใหม่แล้วพอร์ตเปลี่ยนได้ จึงเทียบเลขเครื่อง ro.serialno ด้วย)"""
    want_serial, want_hw = device.get("serial", ""), device.get("hwserial", "")
    if not want_serial and not want_hw:
        return adb
    if want_serial and adb.serial == want_serial:
        return adb
    if want_hw and adb.prop("ro.serialno") == want_hw:
        return adb
    raise AdbError("มือถือที่ต่ออยู่ตอนนี้ไม่ใช่เครื่องที่สแกนไว้ (ผลสแกนเป็นของ %s %s)\n"
                   "→ กด 'เริ่มสแกน' กับเครื่องนี้ใหม่ก่อนจัดการแอป"
                   % (device.get("brand", ""), device.get("model", "")))


def _try(fn):
    """เรียกคำสั่ง ถ้ามือถือตอบ error (ไม่ใช่หลุด) ให้คืนข้อความ error แทนการหยุดทั้งหมด"""
    try:
        return fn()
    except AdbError as e:
        if _is_offline(e):
            raise
        return str(e)


def list_users(adb):
    """ผู้ใช้ทั้งหมดในเครื่อง: 0 = หลัก, อื่นๆ = พื้นที่ที่สอง/Secure Folder/โปรไฟล์งาน/แอปโคลน"""
    try:
        out = adb.shell("pm list users", timeout=20)
    except AdbError as e:
        if _is_offline(e):
            raise
        return [(0, "")]
    users = [(int(m.group(1)), m.group(2)) for m in re.finditer(r"UserInfo\{(\d+):([^:}]*)", out)]
    return users or [(0, "")]


def is_installed(adb, pkg, user=None):
    """ตรวจจริงว่าแอปยังอยู่ (pm path) — 'Success' จากคำสั่งถอนอย่างเดียวไม่พอ"""
    cmd = "pm path %s%s" % (("--user %d " % user) if user is not None else "", check_pkg(pkg))
    try:
        return "package:" in adb.shell(cmd, timeout=20)
    except AdbError as e:
        if _is_offline(e):
            raise
        return False


def installer_of(adb, pkg):
    try:
        out = adb.shell("pm list packages -i %s" % check_pkg(pkg), timeout=20)
    except AdbError:
        return ""
    m = re.search(r"package:%s\s+installer=(\S+)" % re.escape(pkg), out)
    return "" if not m or m.group(1) == "null" else m.group(1)


def admin_components(adb, pkg):
    """คอมโพเนนต์ผู้ดูแลอุปกรณ์ของแอป (อ่านได้ทั้ง 'pkg/.Receiver:' และ ComponentInfo{pkg/cls})"""
    try:
        out = adb.shell("dumpsys device_policy", timeout=30)
    except AdbError:
        return []
    comps = set(re.findall(r"ComponentInfo\{(%s/[\w.$]+)\}" % re.escape(pkg), out))
    comps |= set(re.findall(r"^\s+(%s/[\w.$]+):\s*$" % re.escape(pkg), out, re.M))
    return sorted(comps)


def remove_admin(adb, pkg):
    """ลองปลดสิทธิ์ผู้ดูแลอุปกรณ์ด้วย dpm — ได้เฉพาะบางเครื่อง ส่วนใหญ่ต้องปิดเองบนมือถือ"""
    ok = False
    for comp in admin_components(adb, pkg):
        try:
            ok = "success" in adb.shell("dpm remove-active-admin --user 0 %s" % comp, timeout=20).lower() or ok
        except AdbError:
            pass
    return ok


def _installer_text(inst):
    from .config import INSTALLER_LABELS, TRUSTED_INSTALLERS
    if not inst:
        return ""
    label = TRUSTED_INSTALLERS.get(inst) or INSTALLER_LABELS.get(inst)
    return label if label else "แอป %s" % inst


def uninstall_app(adb, pkg):
    """ถอนแอปแล้ว 'ตรวจซ้ำว่าหายจริง' รวมสำเนาในพื้นที่ที่สอง/Secure Folder/แอปโคลน
    ลำดับ: หยุดแอป → adb uninstall → pm uninstall --user 0 → cmd package uninstall --user 0
    ถ้าติดผู้ดูแลอุปกรณ์จะลองปลดด้วย dpm ก่อน"""
    check_pkg(pkg)
    installer = installer_of(adb, pkg)
    try:
        adb.shell("am force-stop %s" % pkg, timeout=20)
    except AdbError as e:
        if _is_offline(e):
            raise
    attempts = (lambda: adb.run("uninstall", pkg, timeout=90),
                lambda: adb.shell("pm uninstall --user 0 %s" % pkg, timeout=90),
                lambda: adb.shell("cmd package uninstall --user 0 %s" % pkg, timeout=90))
    done, first_fail, admin_tried = False, "", False
    for attempt in attempts:
        out = _try(attempt)
        if ("DEVICE_POLICY" in out or "device admin" in out.lower()) and not admin_tried:
            admin_tried = True
            if not remove_admin(adb, pkg):
                raise AdbError("แอปนี้เป็นผู้ดูแลอุปกรณ์ ต้องยกเลิกสิทธิ์ก่อน (ลองปลดผ่าน ADB แล้วเครื่องไม่ยอม)\n"
                               "→ บูต Safe Mode หรือกด 'เปิดหน้าผู้ดูแลอุปกรณ์' แล้วปิดสวิตช์ของแอปนี้ จากนั้นถอนอีกครั้ง")
            out = _try(attempt)
        if "Success" in out or "Unknown package" in out or "not installed" in out:
            done = True
            break
        first_fail = first_fail or out.strip()
    if not done:
        hint = next((th for code, th in _FAIL_HINTS.items() if code in first_fail), "")
        raise AdbError("ถอนไม่สำเร็จ (ลองแล้ว 3 วิธี): " + (hint or first_fail[:150] or "ไม่ทราบสาเหตุ")
                       + "\n→ ถ้าแอปเด้งกลับหรือกดย้อนกลับเอง ให้ 'ปิดใช้งาน' ก่อนแล้วค่อยถอน")
    notes = []
    for uid, name in list_users(adb):
        if uid != 0 and is_installed(adb, pkg, uid):
            out = _try(lambda: adb.shell("pm uninstall --user %d %s" % (uid, pkg), timeout=60))
            notes.append("ลบสำเนาใน%s (ผู้ใช้ %d)%s" % (name or "พื้นที่อื่น", uid,
                                                     "" if "Success" in out else " — ไม่สำเร็จ"))
    still = [uid for uid, _n in list_users(adb) if is_installed(adb, pkg, uid)]
    if still:
        raise AdbError("สั่งถอนแล้วแต่แอปยังอยู่ (ผู้ใช้ %s) — อาจถูกติดตั้งกลับโดยแอปอื่น%s\n"
                       "→ ถอนแอปตัวติดตั้งก่อน แล้วถอนแอปนี้อีกครั้ง หรือรีเซ็ตเครื่อง"
                       % (", ".join(map(str, still)),
                          (" (ติดตั้งโดย %s)" % _installer_text(installer)) if installer else ""))
    msg = "ถอนการติดตั้ง %s สำเร็จ — ตรวจซ้ำแล้วว่าหายจริง" % pkg
    return msg + ("\n" + "\n".join(notes) if notes else "")


def disable_app(adb, pkg):
    out = adb.shell("pm disable-user --user 0 %s" % check_pkg(pkg))
    if "disabled" not in out.lower():
        raise AdbError("ปิดใช้งานไม่สำเร็จ: " + out.strip())
    return "ปิดใช้งาน %s แล้ว" % pkg


def list_disabled(adb):
    """แอปที่ผู้ใช้ติดตั้งและถูกปิดใช้งานอยู่"""
    out = adb.shell("pm list packages -d -3", timeout=30)
    return sorted(l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("package:"))


def enable_app(adb, pkg):
    out = adb.shell("pm enable %s" % check_pkg(pkg))
    if "enabled" not in out.lower():
        raise AdbError("เปิดใช้งานคืนไม่สำเร็จ: " + out.strip())
    return "เปิดใช้งาน %s คืนแล้ว" % pkg


def force_stop(adb, pkg):
    adb.shell("am force-stop %s" % check_pkg(pkg))
    return "หยุดการทำงาน %s แล้ว" % pkg


def revoke_risky(adb, app):
    """ถอนสิทธิ์ runtime ที่อันตราย และปิด overlay/ติดตั้งแอป"""
    pkg = check_pkg(app.package)
    done, failed = [], []
    for perm in app.granted:
        out = _try(lambda: adb.shell("pm revoke %s %s" % (pkg, perm)))
        (failed if ("Exception" in out or "Error" in out) else done).append(SHOWN_PERMS.get(perm, perm))
    for op, label in (("SYSTEM_ALERT_WINDOW", "แสดงทับแอปอื่น"), ("REQUEST_INSTALL_PACKAGES", "ติดตั้งแอปอื่น")):
        if app.appops.get(op) == "allow":
            out = _try(lambda: adb.shell("appops set %s %s deny" % (pkg, op)))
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
