# -*- coding: utf-8 -*-
"""การจัดการแอป (ถอน ปิด ถอนสิทธิ์ ฯลฯ) พร้อมบันทึกสิ่งที่ทำสำหรับใบผลตรวจ"""

import hashlib
import json
import re
import shlex
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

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
    """ผู้ใช้ทั้งหมดในเครื่อง: 0 = หลัก, อื่นๆ = พื้นที่ที่สอง/Secure Folder/โปรไฟล์งาน/แอปโคลน

    อ่านไม่ได้หรือรูปแบบไม่ตรงให้ยกข้อผิดพลาด — ห้ามสมมติว่ามีแค่ผู้ใช้หลัก
    """
    try:
        out = adb.shell("pm list users", timeout=20)
    except AdbError as e:
        if _is_offline(e):
            raise
        raise AdbError("อ่านรายชื่อผู้ใช้ในเครื่องไม่ได้: %s" % e)
    users = [(int(m.group(1)), m.group(2)) for m in re.finditer(r"UserInfo\{(\d+):([^:}]*)", out)]
    if users:
        return users
    if (out or "").strip():
        raise AdbError("อ่านรายชื่อผู้ใช้ในเครื่องไม่ได้: รูปแบบไม่รู้จัก")
    raise AdbError("อ่านรายชื่อผู้ใช้ในเครื่องไม่ได้: คำสั่งไม่ตอบรายชื่อ")


def is_installed(adb, pkg, user=None):
    """ตรวจจริงว่าแอปยังอยู่ (pm path) — คำสั่งพังให้ยกข้อผิดพลาด ไม่ใช่ตอบว่าไม่มีแอป"""
    cmd = "pm path %s%s" % (("--user %d " % user) if user is not None else "", check_pkg(pkg))
    try:
        return "package:" in adb.shell(cmd, timeout=20)
    except AdbError as e:
        if _is_offline(e):
            raise
        who = "ผู้ใช้ %d" % user if user is not None else "ผู้ใช้ปัจจุบัน"
        raise AdbError("ตรวจไม่ไดว่า %s ยังติดตั้งอยู่หรือไม่ (%s): %s" % (pkg, who, e))


def installer_of(adb, pkg):
    """แอปที่ควรบอกช่างว่าเป็นคนติดตั้ง — ถ้าเป็นหน้าติดตั้งของระบบ ให้ใช้ initiating/originating"""
    from .scanner import best_install_source, parse_dumpsys_packages
    check_pkg(pkg)
    installer = initiating = originating = ""
    try:
        dump = adb.shell("dumpsys package %s" % pkg, timeout=30)
        info = parse_dumpsys_packages(dump, {pkg}).get(pkg, {})
        installer = info.get("installer") or ""
        initiating = info.get("initiating") or ""
        originating = info.get("originating") or ""
    except AdbError as e:
        if _is_offline(e):
            raise
    try:
        out = adb.shell("pm list packages -i %s" % pkg, timeout=20)
    except AdbError as e:
        if _is_offline(e):
            raise
        out = ""
    m = re.search(r"package:%s\s+installer=(\S+)" % re.escape(pkg), out)
    if m and m.group(1) not in ("null", ""):
        installer = m.group(1)
    return best_install_source(installer, initiating, originating)


def admin_components(adb, pkg):
    """คอมโพเนนต์ผู้ดูแลอุปกรณ์ของแอป (อ่านได้ทั้ง 'pkg/.Receiver:' และ ComponentInfo{pkg/cls})"""
    try:
        out = adb.shell("dumpsys device_policy", timeout=30)
    except AdbError as e:
        if _is_offline(e):
            raise
        return []
    comps = set(re.findall(r"ComponentInfo\{(%s/[\w.$]+)\}" % re.escape(pkg), out))
    comps |= set(re.findall(r"^\s+(%s/[\w.$]+):\s*$" % re.escape(pkg), out, re.M))
    return sorted(comps)


def _user_ids(adb):
    try:
        return [u for u, _n in list_users(adb)] or [0]
    except AdbError as e:
        if _is_offline(e):
            raise
        return [0]


def remove_admin(adb, pkg):
    """ลองปลดสิทธิ์ผู้ดูแลอุปกรณ์ด้วย dpm ทุกผู้ใช้ — ได้เฉพาะบางเครื่อง ส่วนใหญ่ต้องปิดเองบนมือถือ"""
    comps = admin_components(adb, pkg)
    if not comps:
        return False
    ok = False
    for uid in _user_ids(adb):
        for comp in comps:
            try:
                out = adb.shell("dpm remove-active-admin --user %d %s" % (uid, comp), timeout=20)
                ok = "success" in out.lower() or ok
            except AdbError as e:
                if _is_offline(e):
                    raise
    return ok


_A11Y_COMP = re.compile(r"^[A-Za-z][\w.]*/[\w.$]+$")


def _split_a11y(value):
    if not value or value.strip() == "null":
        return []
    out = []
    for part in value.strip().split(":"):
        base = part.split(";")[0].strip()
        if base:
            out.append(base)
    return out


def _settings_get_user(adb, uid, key):
    try:
        return adb.shell("settings --user %d get secure %s" % (uid, key), timeout=20).strip()
    except AdbError as e:
        if _is_offline(e):
            raise
        if uid != 0:
            return None
        return adb.shell("settings get secure %s" % key, timeout=20).strip()


def _settings_put_user(adb, uid, key, value):
    value = value if value else "null"
    try:
        adb.shell("settings --user %d put secure %s %s" % (uid, key, value), timeout=20)
        return
    except AdbError as e:
        if _is_offline(e):
            raise
        if uid == 0:
            adb.shell("settings put secure %s %s" % (key, value), timeout=20)


def clear_accessibility(adb, pkg):
    """ดึงแอปออกจาก enabled_accessibility_services ทุกผู้ใช้ ก่อนถอน — กันบริการ Accessibility กดยกเลิกการถอน"""
    check_pkg(pkg)
    for uid in _user_ids(adb):
        try:
            cur = _settings_get_user(adb, uid, "enabled_accessibility_services")
        except AdbError as e:
            if _is_offline(e):
                raise
            continue
        if cur is None:
            continue
        comps = _split_a11y(cur)
        if not any(c.split("/")[0] == pkg for c in comps):
            continue
        kept = [c for c in comps if c.split("/")[0] != pkg and _A11Y_COMP.match(c)]
        try:
            _settings_put_user(adb, uid, "enabled_accessibility_services", ":".join(kept))
            if not kept:
                _settings_put_user(adb, uid, "accessibility_enabled", "0")
        except AdbError as e:
            if _is_offline(e):
                raise


def _installer_text(inst):
    from .config import INSTALLER_LABELS, TRUSTED_INSTALLERS
    if not inst:
        return ""
    label = TRUSTED_INSTALLERS.get(inst) or INSTALLER_LABELS.get(inst)
    return label if label else "แอป %s" % inst


def _uninstall_succeeded(out):
    text = out or ""
    return "Success" in text or "Unknown package" in text or "not installed" in text


def _looks_like_admin(out):
    low = (out or "").lower()
    return "DEVICE_POLICY" in (out or "") or "device admin" in low or "device-admin" in low


def _require_users(adb):
    try:
        return list_users(adb)
    except AdbError as e:
        if _is_offline(e):
            raise
        raise AdbError("ตรวจผู้ใช้อื่นในเครื่องไม่ได้ (Secure Folder / พื้นที่ที่สอง / โปรไฟล์งาน "
                       "อาจยังมีแอปนี้) — ห้ามสรุปว่าถอนสำเร็จ\n%s" % e)


def uninstall_app(adb, pkg):
    """ถอนแอปแล้วตรวจซ้ำว่าหายจริงทุกผู้ใช้ รวมพื้นที่ที่สอง/Secure Folder/แอปโคลน

    ก่อนถอน: ปิด Accessibility ของแอปนี้ทุกผู้ใช้ แล้วหยุดแอป
    ลำดับถอน: adb uninstall → pm uninstall --user 0 → cmd package uninstall --user 0
    ถอนไม่ผ่านไม่ว่ารหัสจะเป็นอะไร จะลอง dpm remove-active-admin ทุกผู้ใช้ก่อน
    """
    check_pkg(pkg)
    installer = installer_of(adb, pkg)
    clear_accessibility(adb, pkg)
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
        if not _uninstall_succeeded(out) and not admin_tried:
            admin_tried = True
            if remove_admin(adb, pkg):
                out = _try(attempt)
            elif _looks_like_admin(out):
                raise AdbError("แอปนี้เป็นผู้ดูแลอุปกรณ์ ต้องยกเลิกสิทธิ์ก่อน (ลองปลดผ่าน ADB แล้วเครื่องไม่ยอม)\n"
                               "→ บูต Safe Mode หรือกด 'เปิดหน้าผู้ดูแลอุปกรณ์' แล้วปิดสวิตช์ของแอปนี้ จากนั้นถอนอีกครั้ง")
        if _uninstall_succeeded(out):
            done = True
            break
        first_fail = first_fail or (out or "").strip()
    if not done:
        hint = next((th for code, th in _FAIL_HINTS.items() if code in first_fail), "")
        raise AdbError("ถอนไม่สำเร็จ (ลองแล้ว 3 วิธี): " + (hint or first_fail[:150] or "ไม่ทราบสาเหตุ")
                       + "\n→ ถ้าแอปเด้งกลับหรือกดย้อนกลับเอง ให้ 'ปิดใช้งาน' ก่อนแล้วค่อยถอน")
    users = _require_users(adb)
    notes = []
    for uid, name in users:
        if uid == 0:
            continue
        try:
            present = is_installed(adb, pkg, uid)
        except AdbError as e:
            if _is_offline(e):
                raise
            continue
        if not present:
            continue
        out = _try(lambda uid=uid: adb.shell("pm uninstall --user %d %s" % (uid, pkg), timeout=60))
        notes.append("ลบสำเนาใน%s (ผู้ใช้ %d)%s" % (name or "พื้นที่อื่น", uid,
                                                 "" if "Success" in (out or "") else " — ไม่สำเร็จ"))
    still, unknown = [], []
    for uid, _name in users:
        try:
            if is_installed(adb, pkg, uid):
                still.append(uid)
        except AdbError as e:
            if _is_offline(e):
                raise
            unknown.append(uid)
    if unknown:
        raise AdbError("ตรวจซ้ำไม่ได้ว่า %s ถูกลบออกแล้วหรือไม่ (ผู้ใช้ %s) — ห้ามสรุปว่าถอนสำเร็จ"
                       % (pkg, ", ".join(map(str, unknown))))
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


def package_uid(adb, pkg):
    """uid ของแอปจาก `pm list packages -U` — ใช้กับ appops ที่เก็บระดับ uid"""
    try:
        out = adb.shell("pm list packages -U %s" % check_pkg(pkg), timeout=20)
    except AdbError as e:
        if _is_offline(e):
            raise
        return None
    m = re.search(r"\buid:(\d+)", out)
    return int(m.group(1)) if m else None


def revoke_risky(adb, app):
    """ถอนสิทธิ์ runtime ที่อันตราย และปิด overlay/ติดตั้งแอป"""
    pkg = check_pkg(app.package)
    done, failed = [], []
    for perm in app.granted:
        out = _try(lambda perm=perm: adb.shell("pm revoke %s %s" % (pkg, perm)))
        (failed if ("Exception" in out or "Error" in out) else done).append(SHOWN_PERMS.get(perm, perm))
    for op, label in (("SYSTEM_ALERT_WINDOW", "แสดงทับแอปอื่น"), ("REQUEST_INSTALL_PACKAGES", "ติดตั้งแอปอื่น")):
        if app.appops.get(op) != "allow":
            continue
        outs = []
        if op == "REQUEST_INSTALL_PACKAGES":
            uid = package_uid(adb, pkg)
            if uid is not None:
                outs.append(_try(lambda uid=uid, op=op: adb.shell("appops set --uid %d %s deny" % (uid, op))))
        outs.append(_try(lambda op=op: adb.shell("appops set %s %s deny" % (pkg, op))))
        bad = any("Error" in o or "Exception" in o for o in outs)
        (failed if bad else done).append(label)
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


def _activity_start_failed(out):
    text = out or ""
    return "Error" in text or "Exception" in text


def open_accessibility_settings(adb):
    out = adb.shell("am start -a android.settings.ACCESSIBILITY_SETTINGS")
    if not _activity_start_failed(out):
        return "เปิดหน้าการช่วยเหลือพิเศษแล้ว → ปิดบริการของแอปที่น่าสงสัย"
    out2 = adb.shell("am start -a android.settings.SETTINGS")
    if not _activity_start_failed(out2):
        return "เปิดหน้าตั้งค่าแล้ว → หาเมนู 'การช่วยเหลือพิเศษ' แล้วปิดบริการของแอปที่น่าสงสัย"
    raise AdbError("เปิดหน้าการช่วยเหลือพิเศษไม่สำเร็จ: " + ((out or out2).strip()[:200]))


def pull_evidence(adb, pkg):
    dest = EVIDENCE_DIR / ("%s_%s" % (datetime.now().strftime("%Y%m%d-%H%M"), check_pkg(pkg)))
    files = adb.pull_apks(pkg, dest)
    (dest / "README.txt").write_text("ไฟล์ APK หลักฐานจากมือถือลูกค้า — ห้ามเปิดติดตั้ง\n", encoding="utf-8")
    return "เก็บไฟล์ APK %d ไฟล์ไว้ที่ %s (ห้ามเปิดติดตั้ง)" % (len(files), dest)


def open_browser_notification_settings(adb):
    """เปิดหน้าตั้งค่าการแจ้งเตือนของ Chrome / Samsung Internet บนมือถือ เพื่อปิดสแปมเว็บพนัน/โฆษณา"""
    opened = []
    for pkg, label in (("com.android.chrome", "Chrome"), ("com.sec.android.app.sbrowser", "Samsung Internet")):
        try:
            if "package:" not in adb.shell("pm path " + pkg, timeout=15):
                continue
        except AdbError:
            continue
        out = adb.shell(
            "am start -a android.settings.APP_NOTIFICATION_SETTINGS "
            "--es android.provider.extra.APP_PACKAGE %s" % pkg,
            timeout=20,
        )
        if not _activity_start_failed(out):
            opened.append(label)
            break
    if opened:
        return ("เปิดหน้าตั้งค่าแจ้งเตือนของ %s บนมือถือแล้ว\n"
                "→ เลื่อนลงไปที่หัวข้อ 'เว็บไซต์ / Sites' แล้วปิดสวิตช์เว็บแปลกปลอม (เว็บพนัน/โฆษณา)" % opened[0])
    adb.shell("am start -a android.settings.ALL_APPS_NOTIFICATION_SETTINGS", timeout=20)
    return "เปิดหน้าแจ้งเตือนแอปทั้งหมดแล้ว → เลือก Chrome / Samsung Internet แล้วปิดแจ้งเตือนเว็บไซต์แปลกปลอม"


def sha256_file(path):
    """คำนวณค่า SHA-256 ของไฟล์บนเครื่องคอมพิวเตอร์"""
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def virustotal_check_sha256(sha, api_key):
    """ตรวจค่า SHA-256 กับ VirusTotal (ส่งเฉพาะ hash ไม่ได้อัปโหลดไฟล์)"""
    sha = (sha or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise AdbError("รูปแบบ SHA-256 ไม่ถูกต้อง")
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


def virustotal_check(adb, pkg, api_key):
    """ส่งเฉพาะค่า SHA-256 ไปตรวจ ไม่ได้อัปโหลดไฟล์"""
    paths = adb.apk_paths(pkg)
    if not paths:
        raise AdbError("หาไฟล์ APK ไม่เจอ")
    out = adb.shell("sha256sum %s" % shlex.quote(paths[0]))
    m = re.match(r"^([0-9a-fA-F]{64})", out.strip())
    if not m:
        raise AdbError("คำนวณ hash ไม่ได้: " + out.strip())
    return virustotal_check_sha256(m.group(1).lower(), api_key)


def finish_session(adb):
    """ปิด Wireless/USB debugging บนมือถือ (การเชื่อมต่อจะหลุด)"""
    for cmd in ("settings put global adb_wifi_enabled 0", "settings put global development_settings_enabled 0",
                "settings put global adb_enabled 0"):
        try:
            adb.shell(cmd, timeout=10)
        except AdbError:
            pass
    return "สั่งปิด Wireless debugging, Developer options และ USB debugging แล้ว\n(ถ้ายังเปิดอยู่ ให้ปิดเองในตั้งค่า)"
