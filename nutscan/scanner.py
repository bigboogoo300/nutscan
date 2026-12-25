# -*- coding: utf-8 -*-
"""เก็บข้อมูลจากมือถือ ให้คะแนนความเสี่ยงรายแอป และธงระดับเครื่อง"""

import re
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from .adb import AdbError, check_pkg
from .apkinfo import analyze_apk
from .config import (ACCESSIBILITY_TOOLS, AOSP_TEST_KEY_HASHCODES, APPOPS_CHECKED, CACHE_DIR,
                     COMMON_FILE_SOURCES, DEEP_CHECK_MAX_APPS, DEEP_CHECK_MIN_SCORE, GENERIC_INSTALLERS,
                     IMPERSONATION_EXACT, IMPERSONATION_SUBSTR, INSTALLER_LABELS, KNOWN_LEGIT_UTILITY_APPS, KNOWN_ADWARE, KNOWN_SECURITY_VENDORS, KNOWN_SMS_APPS, LEVEL_DANGER,
                     LEVEL_HIGH, LEVEL_OK, LEVEL_ORDER, LEVEL_SUSPECT, MIN_SUPPORTED_SDK, OEM_ADWARE_PREFIXES, OEM_FACTORY_APPS, OEM_PACKAGE_PREFIXES,
                     PATCH_MAX_AGE_DAYS, SAFE_HIDDEN_HELPERS, SHOWN_PERMS, SMS_PERMS, THRESHOLD_HIGH,
                     THRESHOLD_SUSPECT, TRUSTED_INSTALLERS, WEIGHTS, WELL_KNOWN_STORE_APPS)
from .reference import compare_baseline
from .rules import CATEGORY_TO_GROUP, SYSTEM_PREFIXES, category_hits, is_simple_tool, looks_random

APPOPS_CHUNK = 40


# --------------------------------------------------------------------------- #
#  โครงสร้างผลลัพธ์
# --------------------------------------------------------------------------- #
@dataclass
class Reason:
    key: str
    points: int
    text: str


@dataclass
class AppResult:
    package: str
    installer: str = ""
    initiating: str = ""       # แอปที่กดติดตั้ง (Android 11+) — มักเป็นดรอปเปอร์ ไม่ใช่ packageinstaller
    originating: str = ""      # แอปต้นทาง เช่น Chrome ที่ดาวน์โหลดไฟล์
    version: str = ""
    first_install: str = ""
    granted: list = field(default_factory=list)
    sig_hashcodes: list = field(default_factory=list)
    appops: dict = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    ioc_name: str = ""
    official_name: str = ""
    impersonates: str = ""
    deep: dict = field(default_factory=dict)
    categories: list = field(default_factory=list)   # หมวดเสี่ยงจากชื่อแพ็กเกจ (rules.CATEGORY_RULES)

    def add(self, key, text, points=None):
        if self.has(key):
            return
        self.reasons.append(Reason(key, WEIGHTS.get(key, 0) if points is None else points, text))

    def note(self, key, text):
        self.add(key, text, points=0)

    def has(self, key):
        return any(r.key == key for r in self.reasons)

    def drop(self, key):
        self.reasons = [r for r in self.reasons if r.key != key]

    @property
    def score(self):
        return sum(r.points for r in self.reasons)

    @property
    def from_store(self):
        return self.installer in TRUSTED_INSTALLERS

    @property
    def level(self):
        if self.ioc_name or self.has("official_modified"):
            return LEVEL_DANGER
        if self.score >= THRESHOLD_HIGH:
            return LEVEL_HIGH
        if self.score >= THRESHOLD_SUSPECT:
            return LEVEL_SUSPECT
        return LEVEL_OK

    @property
    def installer_label(self):
        if not self.installer or self.installer == "null":
            return "ไม่ทราบ (ไฟล์ APK/ADB)"
        return TRUSTED_INSTALLERS.get(self.installer) or INSTALLER_LABELS.get(self.installer) or self.installer

    @property
    def display_name(self):
        return self.official_name or self.package

    @property
    def behaviour_group(self):
        """กลุ่มพฤติกรรม (families.GROUP_TH) เพื่อแสดงวิธีจัดการ — ไม่ได้ระบุว่าเป็นตระกูลใด"""
        if self.level == LEVEL_OK:
            return None
        if self.ioc_name:
            return "stalker"
        controls = self.has("sms_perm") or self.has("overlay") or self.has("notif_listener")
        if self.has("official_modified") or self.has("tool_overreach") or \
                (self.has("accessibility") and not self.from_store and controls):
            return "bank"
        for c in self.categories:
            if c in CATEGORY_TO_GROUP:
                return CATEGORY_TO_GROUP[c]
        if any(r.key.startswith("popup_") for r in self.reasons) or self.has("adware_combo") or \
                self.has("oem_adware") or (self.has("hidden_icon") and not self.from_store):
            return "adware"
        if self.has("accessibility") and not self.from_store:
            return "spy"
        return None

    @property
    def profile(self):
        from .families import FAMILIES, GROUP_TH, STEPS
        g = self.behaviour_group
        if not g:
            return None
        return {"group": g, "title": GROUP_TH[g], "steps": list(STEPS[g]),
                "examples": [f["name"] for f in FAMILIES if f["group"] == g][:4]}

    def to_dict(self):
        return {
            "package": self.package, "official_name": self.official_name, "level": self.level,
            "score": self.score, "installer": self.installer_label, "installer_package": self.installer,
            "initiating_package": self.initiating, "originating_package": self.originating,
            "version": self.version, "first_install": self.first_install,
            "stalkerware_family": self.ioc_name,
            "reasons": [{"points": r.points, "text": r.text} for r in self.reasons],
            "permissions": [SHOWN_PERMS.get(p, p) for p in self.granted],
            "deep_check": self.deep,
            "behaviour_group": self.behaviour_group,
        }


@dataclass
class DeviceFlag:
    severity: str   # high | warn | info | ok
    text: str


@dataclass
class ScanResult:
    device: dict
    flags: list
    apps: list
    extra_system: list
    has_baseline: bool
    deep_enabled: bool
    failed_checks: list = field(default_factory=list)   # ส่วนที่ตรวจไม่ได้ (มือถือหลุด/ไม่ตอบ)
    scanned_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))

    @property
    def incomplete(self):
        return bool(self.failed_checks)

    def counts(self):
        return {k: sum(1 for a in self.apps if a.level == k) for k in LEVEL_ORDER}

    def find(self, pkg):
        return next((a for a in self.apps if a.package == pkg), None)


# --------------------------------------------------------------------------- #
#  ตัวอ่านผลคำสั่ง (แยกไว้ทดสอบได้)
# --------------------------------------------------------------------------- #
def parse_pm_list(out):
    """อ่าน `pm list packages` รวมบรรทัดที่มีช่องท้าย เช่น `uid:10123` ของบางยี่ห้อ"""
    apps = {}
    for line in out.splitlines():
        m = re.match(r"^package:(\S+?)(?:\s+installer=(\S+))?(?:\s+\S+)*\s*$", line.strip())
        if m:
            apps[m.group(1)] = "" if m.group(2) in (None, "null") else m.group(2)
    return apps


def _clean_pkg_name(value):
    value = (value or "").strip()
    return "" if value in ("", "null", "NULL", "None") else value


def _extract_sigs(blob):
    """ลายเซ็นจาก dumpsys ทั้งรูปแบบใหม่ signatures:[hex] และรูปแบบเก่า PackageSignatures{hash [hex]}"""
    m = re.search(r"\bsignatures:\s*\[([0-9a-fA-F, ]*)\]", blob)
    if m and m.group(1).strip():
        return [x.strip().lower() for x in m.group(1).split(",") if x.strip()]
    m = re.search(r"PackageSignatures\{[0-9a-fA-F]+\s+\[([0-9a-fA-F, ]+)\]", blob)
    if m:
        return [x.strip().lower() for x in m.group(1).split(",") if x.strip()]
    return []


def _capture_install_fields(d, line):
    """installer / initiating / originating ทั้งบรรทัดเดี่ยวและก้อน installSource: ของ Android 13+"""
    for key, field in (("installerPackageName", "installer"), ("initiatingPackageName", "initiating"),
                       ("originatingPackageName", "originating")):
        if d.get(field):
            continue
        m = re.search(r"\b%s=(\S+)" % key, line)
        if m:
            d[field] = _clean_pkg_name(m.group(1))


def best_install_source(installer, initiating="", originating=""):
    """ชื่อแอปที่ควรบอกช่าง: ถ้า installer เป็นหน้าติดตั้งของระบบ ให้ใช้ตัวที่กดติดตั้งจริง"""
    installer = _clean_pkg_name(installer)
    initiating = _clean_pkg_name(initiating)
    originating = _clean_pkg_name(originating)
    if installer and installer not in GENERIC_INSTALLERS:
        return installer
    for cand in (initiating, originating, installer):
        if cand:
            return cand
    return ""


def _is_real_timestamp(ts):
    ts = (ts or "").strip()
    if not ts or len(ts) < 10:
        return False
    return not ts.startswith(("1970-01-01", "1969-12-31", "0000-"))


def parse_dumpsys_packages(text, wanted):
    info, cur = {}, None
    sig_buf, perm_wait = "", None

    def flush_sig():
        nonlocal sig_buf
        if sig_buf and cur and cur in info and not info[cur]["sigs"]:
            info[cur]["sigs"] = _extract_sigs(sig_buf)
        sig_buf = ""

    for line in text.splitlines():
        m = re.match(r"^\s*Package \[([^\]]+)\]", line)
        if m:
            flush_sig()
            perm_wait = None
            pkg = m.group(1)
            cur = pkg if (pkg in wanted and pkg not in info) else None
            if cur:
                info[cur] = {"version": "", "first_install": "", "last_update": "", "granted": set(), "sigs": [],
                             "installer": "", "initiating": "", "originating": ""}
            continue
        if not cur:
            continue
        s = line.strip()
        d = info[cur]
        _capture_install_fields(d, s)
        if "PackageSignatures{" in s or sig_buf:
            sig_buf = (sig_buf + " " + s).strip()
            if sig_buf.count("{") and sig_buf.count("{") <= sig_buf.count("}"):
                if not d["sigs"]:
                    d["sigs"] = _extract_sigs(sig_buf)
                sig_buf = ""
            continue
        if s.startswith("versionName="):
            d["version"] = s.split("=", 1)[1]
            perm_wait = None
        elif "firstInstallTime=" in s or "lastUpdateTime=" in s:
            m_fi = re.search(r"firstInstallTime=(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", s)
            if m_fi and (_is_real_timestamp(m_fi.group(1)) or not d["first_install"]):
                if _is_real_timestamp(m_fi.group(1)) or not _is_real_timestamp(d["first_install"]):
                    d["first_install"] = m_fi.group(1)
            m_lu = re.search(r"lastUpdateTime=(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", s)
            if m_lu and _is_real_timestamp(m_lu.group(1)):
                d["last_update"] = m_lu.group(1)
            perm_wait = None
        else:
            m = re.match(r"^([\w.]+):\s*granted=(true|false)\b", s)
            if m:
                if m.group(2) == "true":
                    d["granted"].add(m.group(1))
                perm_wait = None
                continue
            m = re.match(r"^(android\.permission\.[\w.]+):\s*$", s)
            if m:
                perm_wait = m.group(1)
                continue
            if perm_wait and re.match(r"^granted=true\b", s):
                d["granted"].add(perm_wait)
                perm_wait = None
                continue
            if perm_wait and (re.match(r"^granted=false\b", s) or not s.startswith("flags=")):
                perm_wait = None
    flush_sig()
    for d in info.values():
        if not _is_real_timestamp(d["first_install"]):
            d["first_install"] = d["last_update"] if _is_real_timestamp(d["last_update"]) else ""
    return info


def parse_components(value):
    pkgs = set()
    for comp in re.split(r"[:\s]+", (value or "").strip()):
        if "/" in comp:
            pkgs.add(comp.split("/", 1)[0])
    return pkgs


def parse_device_admins(text):
    """รองรับทั้งรูปแบบจริงของ Android ('  pkg/.Receiver:' ใต้หัวข้อ Enabled Device Admins)
    และรูปแบบ ComponentInfo{pkg/cls}"""
    pkgs = set(re.findall(r"ComponentInfo\{([^/}\s]+)/", text))
    in_admins = False
    for line in text.splitlines():
        if "Device Admins" in line or "Active admins" in line:
            in_admins = True
            continue
        if in_admins:
            m = re.match(r"^\s+([A-Za-z][\w.]*)/[\w.$]+:\s*$", line)
            if m:
                pkgs.add(m.group(1))
            elif re.match(r"^\S|^ {1,2}\S", line):   # หัวข้อใหม่ (ย่อหน้า 0–2 ช่อง) = จบรายการผู้ดูแล
                in_admins = False
    return pkgs


def parse_launcher(text):
    """กิจกรรม launcher ได้ทั้ง `pkg/.Cls`, `activity: pkg/.Cls:`, `pkg/.Cls priority=0` และ packageName="""
    pkgs = set()
    for line in text.splitlines():
        s = line.strip()
        m = re.search(r"packageName=([\w.]+)", s)
        if m:
            pkgs.add(m.group(1))
        m = re.search(r"(?:^|\s)(?:activity:\s*)?([A-Za-z][\w.]*)/([\w.$]+)", s)
        if m:
            pkgs.add(m.group(1))
    return pkgs


def launcher_is_untrusted(text, pkgs):
    """ผล query-activities ใช้ตัดสินไอคอนซ่อนไม่ได้ (คำสั่งพังหรืออ่านบรรทัดกิจกรรมไม่ครบ)"""
    raw = (text or "").strip()
    if not raw:
        return True
    low = raw.lower()
    if len(pkgs) < 3 and any(x in low for x in ("unknown command", "not recognized", "no such command",
                                                 "error:", "exception", "no activities")):
        return True
    componentish = 0
    for line in raw.splitlines():
        s = line.strip()
        if re.search(r"[A-Za-z][\w.]*/[\w.$]+", s) or "packageName=" in s:
            componentish += 1
    if componentish == 0 or len(pkgs) == 0:
        return True
    return False


_APPOP_LINE = re.compile(
    r"^(?:Uid mode:\s*|Package mode:\s*)?([A-Z_]+)(?:\s*\(\d+\))?:\s*(?:mode=)?([A-Za-z_]+)"
)


def parse_appops(text):
    result, cur = {}, None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("@@"):
            cur = s[2:]
            result[cur] = {}
        elif cur:
            # `OP: allow`, `Uid mode: OP: allow`, `OP (24): allow`, `OP (24): mode=allow`
            m = _APPOP_LINE.match(s)
            if m and m.group(1) in APPOPS_CHECKED and result[cur].get(m.group(1)) != "allow":
                result[cur][m.group(1)] = m.group(2)
    return result


def parse_deviceidle_user(text):
    return {m.group(1) for m in re.finditer(r"^\s*user,([\w.]+),", text, re.M)}


def impersonation_keyword(pkg):
    for token in re.split(r"[._]", pkg.lower()):
        if token in IMPERSONATION_EXACT:
            return token
        for kw in IMPERSONATION_SUBSTR:
            if kw in token:
                return kw
    return ""


def patch_age_days(patch, today=None):
    try:
        d = datetime.strptime(patch.strip(), "%Y-%m-%d").date()
    except ValueError:
        return None
    return ((today or date.today()) - d).days


# --------------------------------------------------------------------------- #
#  การสแกน
# --------------------------------------------------------------------------- #
def _safe_shell(adb, cmd, log, label, timeout=90, failures=None):
    try:
        return adb.shell(cmd, timeout=timeout)
    except AdbError as e:
        log("⚠ %s ไม่ได้: %s" % (label, e))
        if failures is not None and label not in failures:
            failures.append(label)
        return ""


def _setting(adb, ns, key, log, label, failures):
    out = _safe_shell(adb, "settings get %s %s" % (ns, key), log, label, 20, failures).strip()
    return "" if out == "null" else out


def read_user_packages(adb, failures, log=lambda *_: None):
    """รายชื่อแอปที่ผู้ใช้ติดตั้ง พร้อม installer ถ้าอ่านได้

    บรรทัด `-i` ที่รูปแบบไม่ตรง หรือคำสั่งพัง จะถอยไปใช้ `pm list packages -3`
    แล้วบันทึก failed_checks แทนการสแกน 0 แอปแบบเงียบ
    """
    raw_i, i_failed = "", False
    try:
        raw_i = adb.shell("pm list packages -3 -i", timeout=60)
    except AdbError as e:
        if _offline(e):
            raise
        i_failed = True
        log("⚠ อ่านแหล่งติดตั้งแอปไม่ได้: %s" % e)
    pm = parse_pm_list(raw_i)
    if pm and not i_failed:
        return pm
    user_failed = False
    try:
        raw_user = adb.shell("pm list packages -3", timeout=60)
    except AdbError as e:
        if _offline(e):
            raise
        user_failed = True
        raw_user = ""
        log("⚠ อ่านรายชื่อแอปที่ติดตั้งเองไม่ได้: %s" % e)
    pm = parse_pm_list(raw_user)
    try:
        raw_all = adb.shell("pm list packages", timeout=60)
    except AdbError as e:
        if _offline(e):
            raise
        if not pm:
            raise AdbError("อ่านรายชื่อแอปไม่ได้ — ตรวจว่ามือถือปลดล็อกและอนุญาต debugging แล้ว")
        raw_all = ""
    if not pm and not parse_pm_list(raw_all):
        raise AdbError("อ่านรายชื่อแอปไม่ได้ — ตรวจว่ามือถือปลดล็อกและอนุญาต debugging แล้ว")
    if pm and (i_failed or (raw_i.strip() and not parse_pm_list(raw_i))):
        if "อ่านแหล่งติดตั้งแอป" not in failures:
            failures.append("อ่านแหล่งติดตั้งแอป")
        log("อ่านแหล่งที่ติดตั้งไม่ได้ — ใช้แค่รายชื่อแอป จึงถือว่าสแกนไม่ครบ")
    if user_failed and "อ่านรายชื่อแอปที่ติดตั้งเอง" not in failures:
        failures.append("อ่านรายชื่อแอปที่ติดตั้งเอง")
    return pm


def attach_dropper_reasons(apps):
    """ถ้า dumpsys บอกว่าแอปนี้ถูกติดตั้งโดยแอปอื่นที่ไม่ใช่สโตร์ ให้ชี้ตัวดรอปเปอร์"""
    by = {a.package: a for a in apps}
    for a in apps:
        src = ""
        for cand in (a.initiating, a.originating):
            cand = _clean_pkg_name(cand)
            if cand and cand != a.package and cand not in GENERIC_INSTALLERS and cand not in TRUSTED_INSTALLERS:
                src = cand
                break
        if not src:
            continue
        if src in COMMON_FILE_SOURCES:
            a.note("installed_via_file", "เปิดไฟล์ APK ติดตั้งผ่าน %s" % (INSTALLER_LABELS.get(src) or src))
            continue
        a.add("installed_by", "ถูกติดตั้งโดย %s — ถ้าแอปนี้กลับมาหลังถอน ให้ถอนตัวติดตั้งนี้ก่อน" % src, 2)
        host = by.get(src)
        if host is not None and not host.has("dropper_host"):
            host.add("dropper_host", "เป็นตัวติดตั้งของ %s (ดรอปเปอร์ — ถอนตัวนี้ด้วย ไม่งั้นแอปที่โดนถอนจะกลับมา)"
                     % a.package, 3)


def _device_setting(adb, namespace, key, failures, label):
    """อ่าน settings ถ้าคำสั่งพังให้บันทึก failed_checks แทนการแกล้งว่าค่าว่าง"""
    try:
        return adb.setting(namespace, key), True
    except AdbError as e:
        if failures is not None and label not in failures:
            failures.append(label)
        return "", False


def scan_device(adb, iocs, official_db, deep=True, progress=None, log=print):
    def step(pct, msg):
        if progress:
            progress(pct, msg)

    step(2, "อ่านข้อมูลเครื่อง...")
    device = adb.device_info()

    failures = []
    step(6, "อ่านรายชื่อแอปที่ติดตั้งเอง...")
    pm = read_user_packages(adb, failures, log)
    # ตรวจแอปในผู้ใช้ที่ 2 (Dual App / Second Space / โปรไฟล์งาน / Secure Folder)
    secondary_users = {}

    def _sec_failed(label):
        if label not in failures:
            failures.append(label)
        log("⚠ %s ไม่ได้ — แอปที่ซ่อนในผู้ใช้อื่นอาจไม่ถูกตรวจ จึงถือว่าสแกนไม่ครบ" % label)

    try:
        u_out = adb.shell("pm list users", timeout=20)
    except AdbError as e:
        if _offline(e):
            raise
        u_out = None
        _sec_failed("ตรวจผู้ใช้อื่นในเครื่อง")
    if u_out is not None:
        users_found = re.findall(r"UserInfo\{(\d+):([^:}]*)", u_out)
        if not users_found:
            # ไม่มีรายชื่อผู้ใช้เลย (แม้แต่ผู้ใช้ 0) = อ่านไม่ได้ ไม่ใช่ "มีผู้ใช้เดียว"
            _sec_failed("ตรวจผู้ใช้อื่นในเครื่อง")
        for uid_s, uname in users_found:
            uid = int(uid_s)
            if uid == 0:
                continue
            label = "ตรวจแอปในผู้ใช้ %d" % uid
            try:
                sec_raw = adb.shell("pm list packages -3 --user %d -i" % uid, timeout=40)
                sec_pm = parse_pm_list(sec_raw)
                if not sec_pm:
                    sec_raw2 = adb.shell("pm list packages -3 --user %d" % uid, timeout=40)
                    sec_pm = parse_pm_list(sec_raw2)
                    if not sec_pm and _looks_like_pm_error(sec_raw + "\n" + sec_raw2):
                        _sec_failed(label)
                        continue
            except AdbError as e:
                if _offline(e):
                    raise
                _sec_failed(label)
                continue
            for spkg, sinst in sec_pm.items():
                # แอปที่อยู่ในผู้ใช้ 0 ด้วยก็ยังต้องติดป้ายว่ามีสำเนาในผู้ใช้อื่น
                secondary_users.setdefault(spkg, []).append((uid, uname.strip()))
                if spkg not in pm:
                    pm[spkg] = sinst
    log("พบแอปที่ติดตั้งเอง %d แอป%s" % (len(pm), (" (รวมผู้ใช้ที่ 2: %d)" % len(secondary_users)) if secondary_users else ""))
    pkgs = [p for p in pm if check_pkg_ok(p)]

    step(15, "อ่านสิทธิ์และลายเซ็นของแอป...")
    pinfo = parse_dumpsys_packages(_safe_shell(adb, "dumpsys package packages", log, "อ่านสิทธิ์และลายเซ็น", 240, failures), set(pkgs))

    step(40, "ตรวจผู้ดูแลอุปกรณ์ / Accessibility / แจ้งเตือน / SMS / คีย์บอร์ด...")
    admins = parse_device_admins(_safe_shell(adb, "dumpsys device_policy", log, "ตรวจ Device admin", failures=failures))
    acc = parse_components(_setting(adb, "secure", "enabled_accessibility_services", log, "ตรวจ Accessibility", failures))
    notif = parse_components(_setting(adb, "secure", "enabled_notification_listeners", log, "ตรวจการอ่านแจ้งเตือน", failures))
    sms_default = _setting(adb, "secure", "sms_default_application", log, "ตรวจแอป SMS", failures)
    ime = parse_components(_setting(adb, "secure", "enabled_input_methods", log, "ตรวจคีย์บอร์ด", failures)) | parse_components(
        _setting(adb, "secure", "default_input_method", log, "ตรวจคีย์บอร์ด", failures))

    step(50, "ตรวจแอปที่ซ่อนไอคอน...")
    launcher_text = _safe_shell(
        adb, "cmd package query-activities --brief -a android.intent.action.MAIN "
             "-c android.intent.category.LAUNCHER", log, "ตรวจไอคอน", failures=failures)
    if "ตรวจไอคอน" in failures:
        launcher = None
    else:
        launcher = parse_launcher(launcher_text)
        if launcher_is_untrusted(launcher_text, launcher):
            failures.append("ตรวจไอคอน")
            launcher = None
            log("⚠ ตรวจไอคอนไม่ได้ — ไม่ตัดสินว่าแอปไหนซ่อนไอคอน")

    step(58, "ตรวจสิทธิ์พิเศษ (แสดงทับ / ติดตั้งแอป / Restricted settings)...")
    ops = {}
    for i in range(0, len(pkgs), APPOPS_CHUNK):   # แบ่งเป็นชุด — มือถือรุ่นเก่ารับคำสั่งยาวไม่ได้
        script = "for p in %s; do echo \"@@$p\"; for o in %s; do appops get $p $o 2>&1; done; done" % (
            " ".join(pkgs[i:i + APPOPS_CHUNK]), " ".join(APPOPS_CHECKED))
        ops.update(parse_appops(_safe_shell(adb, script, log, "ตรวจสิทธิ์พิเศษ (appops)", 240, failures)))
    battery = parse_deviceidle_user(_safe_shell(adb, "dumpsys deviceidle whitelist", log, "ตรวจการจำกัดแบต", failures=failures))

    step(66, "ตรวจแอประบบเทียบกับรายการอ้างอิง...")
    sys_out = _safe_shell(adb, "pm list packages -s", log, "ตรวจแอประบบ", 60, failures)
    if "ตรวจแอประบบ" in failures:
        system_pkgs, system_list_ok = [], False
        has_baseline, extra_system = False, []
    else:
        system_pkgs = [l.split(":", 1)[1].strip() for l in sys_out.splitlines() if l.startswith("package:")]
        system_list_ok = True
        has_baseline, extra_system = compare_baseline(device, system_pkgs) if system_pkgs else (False, [])

    step(72, "วิเคราะห์ความเสี่ยง...")
    apps = []
    for pkg in pkgs:
        d = pinfo.get(pkg, {})
        app = AppResult(package=pkg, installer=pm[pkg] or d.get("installer", ""),
                        initiating=d.get("initiating", ""), originating=d.get("originating", ""),
                        version=d.get("version", ""), first_install=d.get("first_install", ""),
                        granted=sorted(p for p in d.get("granted", ()) if p in SHOWN_PERMS),
                        sig_hashcodes=d.get("sigs", []), appops=ops.get(pkg, {}))
        score_app(app, iocs, official_db, admins, acc, notif, sms_default, ime, launcher, battery)
        if pkg in secondary_users:
            ulabels = ", ".join("%s (user %d)" % (n or "พื้นที่ที่สอง", u) for u, n in secondary_users[pkg])
            app.add("secondary_user", "ติดตั้งซ่อนอยู่ในผู้ใช้อื่น: %s" % ulabels)
        apps.append(app)
    # ตรวจแอประบบโฆษณาแถมจากเครื่อง/ค่ายที่เปิดใช้งานอยู่ (OEM Adware)
    if system_list_ok and system_pkgs:
        disabled_sys = set()
        try:
            dis_out = adb.shell("pm list packages -d", timeout=25)
            disabled_sys = {l.split(":", 1)[1].strip() for l in dis_out.splitlines() if l.startswith("package:")}
        except AdbError:
            pass
        seen_pkgs = {a.package for a in apps}
        for spkg in system_pkgs:
            if spkg in seen_pkgs or spkg in disabled_sys:
                continue
            low_s = spkg.lower()
            if any(low_s.startswith(pref) for pref in OEM_ADWARE_PREFIXES):
                oad = AppResult(package=spkg, installer="ระบบ/ค่ายมือถือ")
                oad.add("oem_adware", "แอประบบโฆษณาแถมจากเครื่อง/ค่ายมือถือ (มักเด้งโฆษณาหรือแอบลงแอปเอง — ปิดใช้งานได้)")
                apps.append(oad)
    # แอประบบที่ไม่อยู่ในเครื่องสะอาดรุ่นเดียวกัน — แสดงเป็นแถวให้ช่างตรวจ/ปิดใช้งานได้ (ไม่ใช่แค่ข้อความธง)
    seen_pkgs = {a.package for a in apps}
    for xpkg in extra_system or []:
        if xpkg in seen_pkgs or not check_pkg_ok(xpkg):
            continue
        xs = AppResult(package=xpkg, installer="ระบบ/ค่ายมือถือ")
        xs.add("extra_system", "แอประบบที่ไม่มีในเครื่องสะอาดรุ่นเดียวกัน — ตรวจว่าเป็นแอปแถม/โฆษณาหรือไม่ "
                               "(เป็นแอประบบ แนะนำปิดใช้งานแทนการถอน)")
        apps.append(xs)
        seen_pkgs.add(xpkg)
    attach_dropper_reasons(apps)

    if deep:
        candidates = [a for a in apps if needs_deep_check(a)]
        candidates.sort(key=lambda a: -a.score)
        if len(candidates) > DEEP_CHECK_MAX_APPS:
            log("มีแอปต้องตรวจเชิงลึก %d แอป — ตรวจ %d แอปที่คะแนนสูงสุดก่อน" % (len(candidates), DEEP_CHECK_MAX_APPS))
            candidates = candidates[:DEEP_CHECK_MAX_APPS]
        for i, app in enumerate(candidates):
            step(75 + 23 * i // max(1, len(candidates)), "ตรวจเชิงลึก (ดึง APK) %s..." % app.package)
            deep_check(adb, app, official_db, log)
            err = app.deep.get("error", "")
            if err and _offline(err):          # มือถือหลุด = ผลทั้งเครื่องไม่ครบ
                if "ตรวจเชิงลึก (ดึง APK)" not in failures:
                    failures.append("ตรวจเชิงลึก (ดึง APK)")
            elif err:                          # ดึงไฟล์แอปตัวนี้ไม่ได้ = หมายเหตุเฉพาะแอปนี้
                app.note("deep_failed", "ตรวจลายเซ็นไม่ได้ (ดึงไฟล์ APK ไม่ได้) — ผลของแอปนี้มาจากสิทธิ์และพฤติกรรมเท่านั้น")

    flags = device_flags(adb, device, has_baseline, extra_system, failures, system_list_ok)
    if failures:
        flags.insert(0, DeviceFlag("high", "สแกนไม่ครบ — ตรวจไม่ได้: %s (มือถือหลุดหรือไม่ตอบ) "
                                           "ต่อสายใหม่แล้วสแกนซ้ำ ห้ามใช้ผลนี้สรุปว่าเครื่องปลอดภัย"
                                           % ", ".join(failures)))
    step(100, "สแกนเสร็จ")
    # แอป PDF/ล้างเครื่อง/เครื่องมือหลายตัวที่ลงวันเดียวกัน (รูปแบบถูกกดติดตั้งจากโฆษณา)
    by_day = {}
    for a in apps:
        day = (a.first_install or "")[:10]
        if len(day) == 10 and (is_junk_tool(a.package) or a.has("junk_tool") or a.has("known_adware")) \
                and a.package not in OEM_FACTORY_APPS and a.package not in KNOWN_LEGIT_UTILITY_APPS \
                and not a.package.lower().startswith(("com.google.", "com.samsung.", "com.sec.", "com.adobe.", "com.microsoft.")):
            by_day.setdefault(day, []).append(a)
    for day, group in by_day.items():
        if len(group) >= 2:
            for a in group:
                a.add("burst_install", "ลงพร้อมกันหลายตัวในวันเดียวกัน %s (%d แอป) — รูปแบบแอปขยะ/แอดแวร์ที่ถูกกดติดตั้งจากโฆษณา"
                      % (day, len(group)))
    apps.sort(key=lambda a: (LEVEL_ORDER[a.level], -a.score, a.package))
    return ScanResult(device=device, flags=flags, apps=apps, extra_system=extra_system,
                      has_baseline=has_baseline, deep_enabled=deep, failed_checks=failures)


def _looks_like_pm_error(text):
    low = (text or "").lower()
    return any(x in low for x in ("error", "exception", "denied", "unknown command", "failure"))


def _offline(msg):
    msg = str(msg).lower()
    return any(x in msg for x in ("offline", "no devices", "device not found", "unauthorized", "closed"))


def check_pkg_ok(pkg):
    try:
        check_pkg(pkg)
        return True
    except AdbError:
        return False


def score_app(app, iocs, official_db, admins, acc, notif, sms_default, ime, launcher, battery):
    pkg = app.package
    official = official_db.get(pkg)
    test_key_hits = [AOSP_TEST_KEY_HASHCODES[h] for h in app.sig_hashcodes if h in AOSP_TEST_KEY_HASHCODES]

    if pkg in iocs:
        app.ioc_name = iocs[pkg]
        app.add("ioc", "ตรงกับฐานข้อมูลแอปแอบติดตาม (stalkerware): %s" % iocs[pkg])

    if test_key_hits and (official or impersonation_keyword(pkg)):
        app.add("official_modified", "เซ็นด้วย test key สาธารณะของ AOSP (%s) — แบบที่ Hirudo ใช้ "
                                     "(ลบแล้วลงใหม่จาก Play Store เท่านั้น)" % test_key_hits[0])
    elif test_key_hits:
        app.add("test_key", "เซ็นด้วย test key สาธารณะของ AOSP (%s)" % test_key_hits[0])

    if official:
        app.official_name = official.get("name", "")
        if not app.from_store:
            app.add("official_not_store", "แอป %s ไม่ได้ติดตั้งจากสโตร์ (%s) — อาจเป็นตัวดัดแปลง"
                    % (app.official_name, app.installer_label))
        known = set(official.get("sig_hashcodes", []))
        if known and app.sig_hashcodes:
            if known & set(app.sig_hashcodes):
                app.note("official_ok", "ลายเซ็นตรงกับแอปทางการที่ร้านบันทึกไว้")
            else:
                app.add("official_modified", "ลายเซ็นไม่ตรงกับแอปทางการ — แอปธนาคาร/หน่วยงานถูกดัดแปลง "
                                             "(ลบแล้วลงใหม่จาก Play Store เท่านั้น)")
    elif not app.from_store:
        kw = impersonation_keyword(pkg)
        if kw:
            app.impersonates = kw
            app.add("impersonation", "ชื่อแพ็กเกจเลียนแบบธนาคาร/หน่วยงาน (\"%s\") แต่ไม่ใช่แอปทางการ" % kw)

    if pkg in acc:
        if pkg in ACCESSIBILITY_TOOLS and app.from_store:
            app.note("accessibility_tool", "เปิด Accessibility แต่เป็นเครื่องมือช่วยเหลือพิเศษตัวจริง (ยกเว้นคะแนน)")
        else:
            app.add("accessibility", "เปิดบริการช่วยเหลือพิเศษ (Accessibility) — อ่านหน้าจอและกดแทนเจ้าของได้")
    if pkg in admins:
        app.add("device_admin", "เป็นผู้ดูแลอุปกรณ์ (Device admin) — ทำให้ถอนการติดตั้งไม่ได้")
    if sms_default.split("/")[0] == pkg and pkg not in KNOWN_SMS_APPS:
        app.add("sms_default", "ตั้งตัวเองเป็นแอป SMS หลัก — อ่านและซ่อน OTP ได้")
    if not app.from_store and not official:   # แอปทางการมีข้อความเฉพาะอยู่แล้ว
        app.add("sideload", "ไม่ได้ติดตั้งจากร้านค้าแอป (%s)" % app.installer_label)
    # ลดคะแนนเฉพาะแอปยอดนิยมที่รู้จักจริงจากสโตร์ (ไม่ยกเว้นให้แอดแวร์แปลกหน้าจาก Play Store!)
    trusted_popular = app.from_store and pkg in WELL_KNOWN_STORE_APPS
    store_cut = {"notif_listener": 1, "overlay": 0, "battery_whitelist": 0} if trusted_popular else {}
    if pkg in notif:
        app.add("notif_listener", "อ่านการแจ้งเตือนทั้งหมดได้ (รวม OTP และข้อความแชท)", store_cut.get("notif_listener"))
    sms = [p for p in app.granted if p in SMS_PERMS]
    if sms:
        app.add("sms_perm", "ได้สิทธิ์ " + ", ".join(SHOWN_PERMS[p] for p in sms))
    if app.appops.get("REQUEST_INSTALL_PACKAGES") == "allow":
        app.add("install_packages", "ได้สิทธิ์ติดตั้งแอปอื่น (ใช้โหลดมัลแวร์ตัวจริงเพิ่ม)")
    if launcher is not None and pkg not in launcher:
        if not (app.from_store and (pkg in SAFE_HIDDEN_HELPERS or pkg.startswith(("com.google.android.", "com.samsung.android.", "com.sec.android.")))):
            app.add("hidden_icon", "ไม่มีไอคอนในหน้าแอป (ซ่อนตัว)")
    if app.appops.get("SYSTEM_ALERT_WINDOW") == "allow":
        app.add("overlay", "แสดงทับแอปอื่นได้ (หน้าล็อกอินปลอม/โฆษณาเด้ง)", store_cut.get("overlay"))
    if app.appops.get("GET_USAGE_STATS") == "allow" and not trusted_popular:
        app.add("usage_stats", "อ่านได้ว่าเปิดแอปอะไรอยู่ (Usage Access — แอดแวร์/โทรจันใช้ดักจังหวะเด้งโฆษณาหรือหน้าปลอม)")
    if app.appops.get("USE_FULL_SCREEN_INTENT") == "allow" and not trusted_popular:
        if not app.from_store or app.has("hidden_icon") or is_simple_tool(pkg):
            app.add("full_screen_intent", "ได้สิทธิ์เด้งหน้าจอเต็มจออัตโนมัติ (Full-Screen Intent)")
    if pkg in battery:
        app.add("battery_whitelist", "ไม่ถูกจำกัดแบต (รันค้างตลอด)", store_cut.get("battery_whitelist"))
    if app.appops.get("ACCESS_RESTRICTED_SETTINGS") == "allow" and not app.from_store:
        app.add("restricted_settings", "ผู้ใช้กด 'อนุญาตการตั้งค่าที่จำกัด' ให้แอปที่ลงเอง (Android 13+)")
    if pkg in ime and not app.from_store:
        app.add("keyboard_sideload", "เป็นคีย์บอร์ดที่ลงจากนอกสโตร์ — เห็นทุกอย่างที่พิมพ์")
    # ---- กฎจากชื่อแพ็กเกจ (นำมาจาก NutScan ตัวเดิม) ----
    for cid, _words, pts, always, why in category_hits(pkg):
        app.categories.append(cid)
        app.add("cat_" + cid, why, pts if (always or not app.from_store) else 0)
        if cid == "loan" and {"android.permission.READ_CONTACTS", "android.permission.READ_CALL_LOG"} & set(app.granted):
            app.add("loan_data", "แอปเงินกู้ได้สิทธิ์อ่านรายชื่อ/ประวัติโทร (รูปแบบแอปทวงหนี้ข่มขู่)")
    # แอปเครื่องมือที่ขอสิทธิ์ควบคุมเครื่องหรือติดตั้งแอปอื่น (รูปแบบโทรจันธนาคาร)
    strong = ("accessibility", "sms_perm", "install_packages")
    controls = [k for k in strong + (() if app.from_store else ("notif_listener", "overlay")) if app.has(k)]
    if controls and is_simple_tool(pkg):
        app.add("tool_overreach", "แอปเครื่องมือ (ไฟฉาย/QR/PDF/ล้างเครื่อง) แต่ใช้สิทธิ์ควบคุมเครื่องหรือแสดงทับหน้าจอ "
                                  "— รูปแบบแอปบังหน้าของแอดแวร์/โทรจัน")
    # ชุดพฤติกรรมแอดแวร์เด้งโฆษณา (จับได้แม้โหลดมาจาก Play Store!)
    if not trusted_popular and not official:
        ad_signals = sum(1 for k in ("overlay", "usage_stats", "full_screen_intent", "battery_whitelist") if app.has(k))
        is_ad_cat = is_simple_tool(pkg) or any(c in ("generic", "scanedit", "reward", "fleece", "hiddenads") for c in app.categories)
        if (app.has("hidden_icon") and ad_signals >= 1) or (is_ad_cat and ad_signals >= 2) or (app.has("overlay") and app.has("usage_stats")):
            app.add("adware_combo", "ชุดพฤติกรรมแอดแวร์เด้งโฆษณา (ซ่อนไอคอน/แอปเครื่องมือ + สิทธิ์เด้งทับจอหรือดักการเปิดแอป)")
    if not app.from_store and not official and pkg.lower().startswith(SYSTEM_PREFIXES):
        prefix = next(p for p in SYSTEM_PREFIXES if pkg.lower().startswith(p))
        app.add("fake_system", "ชื่อแพ็กเกจขึ้นต้นแบบแอประบบ (%s) แต่ลงนอกสโตร์ — แอประบบจริงไม่ได้มาแบบนี้" % prefix)
    if not app.from_store and looks_random(pkg):
        app.add("random_name", "ชื่อแพ็กเกจเป็นชุดตัวอักษรสุ่ม (ผู้สร้างมัลแวร์มักเปลี่ยนชื่อบ่อย)")
    others = [SHOWN_PERMS[p] for p in app.granted if p not in SMS_PERMS]
    if others:
        app.note("perms", "สิทธิ์อื่นที่ได้รับ: " + ", ".join(others))
    # ---- v2.3.3: แอปขยะ/PDF/ล้างเครื่อง ที่ช่างเห็นบนจอแต่มักได้คะแนนต่ำจนถูกซ่อน ----
    low = pkg.lower()
    oem_factory = pkg in OEM_FACTORY_APPS
    oem_from_store = app.from_store and low.startswith(OEM_PACKAGE_PREFIXES)
    if oem_factory and not app.ioc_name and not app.has("official_modified"):
        # แอประบบของ OPPO/OnePlus ที่อัปเดตแล้วขึ้นในรายการแอปผู้ใช้ — ไม่ใช่แอปที่ลูกค้าลงเอง
        for r in app.reasons:
            if r.points and r.key in OEM_FACTORY_SOFT_REASONS:
                r.points = 0
        app.note("oem_factory", "แอประบบ/แอปแถมจากโรงงานของเครื่อง (OPPO/OnePlus/ColorOS)")
    legit_known = (bool(official) or pkg in WELL_KNOWN_STORE_APPS or pkg in KNOWN_LEGIT_UTILITY_APPS
                   or oem_factory or oem_from_store or any(v in low for v in KNOWN_SECURITY_VENDORS)
                   or low.startswith(("com.google.", "com.android.", "com.samsung.", "com.sec.", "com.microsoft.",
                                      "com.adobe.")))
    if low.startswith(WEBAPK_PREFIXES) or ".webapk." in low:
        app.add("webapk", "เว็บแอป / ไอคอนลัดจากเบราว์เซอร์ (WebAPK) — ถ้าไม่รู้จักเว็บนี้หรือเด้งโฆษณา ให้ถอนออกได้",
                max(0, THRESHOLD_SUSPECT - app.score))
    known_adware = load_known_adware()
    if pkg in known_adware and not app.ioc_name:
        camp = known_adware[pkg]
        anatsa = "Anatsa" in camp
        app.add("known_adware", ("เคยถูกรายงานเป็นแอปอ่านเอกสารปลอมที่แอบโหลดมัลแวร์ Anatsa (%s) — แนะนำให้ถอนออก" % camp) if anatsa else
                "เคยถูกรายงานในแคมเปญแอดแวร์ (%s — Vapor/Bitdefender, IconAds/HUMAN; stoppopups.app) "
                "— อาจเป็นเวอร์ชันอื่นหรือชื่อซ้ำ แนะนำให้ตรวจสอบ/ถอนออก" % (camp or "แคมเปญแอดแวร์"),
                max(4 if not anatsa else 8, 0) if app.score < (8 if anatsa else 4) else 0)
        if app.score < (8 if anatsa else 4):
            app.add("known_adware_boost", "", (8 if anatsa else 4) - app.score)
    if not legit_known and is_signal_tool(pkg) and not is_junk_tool(pkg) and app.score < THRESHOLD_SUSPECT:
        signals = [k for k in ("overlay", "full_screen_intent", "usage_stats", "battery_whitelist", "hidden_icon")
                   if app.has(k)]
        if signals or not app.from_store:
            app.add("signal_tool", "แอปแต่งหน้าจอ/สุขภาพ/สแกน จากผู้พัฒนาทั่วไป%s — ให้ช่างลองเปิดดูว่ามีโฆษณาเด้งหรือไม่"
                    % (" ที่มีสัญญาณแอดแวร์" if signals else " ที่ไม่ได้ลงจากสโตร์"),
                    THRESHOLD_SUSPECT - app.score)
    elif is_junk_tool(pkg) and not legit_known and app.score < THRESHOLD_SUSPECT:
        app.add("junk_tool", "แอปเครื่องมือ/PDF/ล้างเครื่อง/บูสต์จากผู้พัฒนาทั่วไป — พบบ่อยว่าเป็นแอดแวร์เด้งโฆษณาในไทย "
                             "แนะนำให้ช่างเช็กชื่อและถามลูกค้าก่อนลบ",
                THRESHOLD_SUSPECT - app.score)
WEBAPK_PREFIXES = ("org.chromium.webapk.",)
JUNK_TOOL_WORDS = ("pdf", "reader", "docview", "alldoc", "documentreader", "docreader", "junk", "clean", "boost",
                   "sweep", "broom", "optimiz", "cooler", "trash", "cache", "antivirus", "virus", "batterysaver",
                   "phonemaster", "qrscan", "barcodescan", "translatescan", "scanhawk", "filehorizon", "filestation", "ramclean", "ramboost", "speedboost", "phoneclean", "convert")
JUNK_TOOL_SEGMENTS = {"ram", "pdf", "cleaner", "clean", "booster", "junk"}
OEM_FACTORY_SOFT_REASONS = {"sideload", "hidden_icon", "overlay", "battery_whitelist", "usage_stats",
                            "full_screen_intent", "install_packages", "notif_listener", "adware_combo",
                            "restricted_settings", "random_name", "accessibility", "device_admin",
                            "tool_overreach"}


SIGNAL_TH = {"overlay": "แสดงทับแอปอื่น", "full_screen_intent": "เด้งเต็มจอ", "usage_stats": "Usage Access",
             "install_packages": "ติดตั้งแอปอื่น", "battery_whitelist": "ไม่จำกัดแบต", "hidden_icon": "ซ่อนไอคอน",
             "notif_listener": "อ่านการแจ้งเตือน"}


def is_junk_tool(pkg):
    """แอปเครื่องมือ/อ่านไฟล์ที่มักถูกใช้บังหน้าแอดแวร์ (PDF, reader, cleaner, booster, junk)"""
    low = pkg.lower()
    soft = is_signal_tool(pkg) and not any(w in low for w in ("pdf", "clean", "boost", "junk", "broom", "sweep"))
    if soft:
        return False          # วอลเปเปอร์/ธีม/สุขภาพ/สแกน QR — ดูใน signal_tool เฉพาะเมื่อมีสัญญาณแอดแวร์
    if is_simple_tool(pkg) or any(w in low for w in JUNK_TOOL_WORDS):
        return True
    return bool(JUNK_TOOL_SEGMENTS & set(re.split(r"[._\-]", low)))


_KNOWN_ADWARE = None


def load_known_adware():
    """รายชื่อแพ็กเกจที่เคยถูกรายงานในแคมเปญแอดแวร์ (ไฟล์ในตัว ไม่ต้องต่อเน็ต)"""
    global _KNOWN_ADWARE
    if _KNOWN_ADWARE is None:
        found = {}
        try:
            for line in KNOWN_ADWARE.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                pkg, _, camp = line.partition("\t")
                found[pkg.strip()] = camp.strip()
        except OSError:
            found = {}
        _KNOWN_ADWARE = found
    return _KNOWN_ADWARE


SIGNAL_ONLY_WORDS = ("wallpaper", "theme", "sticker", "emoji", "launcher", "keyboard", "ringtone",
                     "step", "pedometer", "water", "diary", "expense", "health", "fitness", "tracker",
                     )


def is_signal_tool(pkg):
    low = pkg.lower()
    return any(w in low for w in SIGNAL_ONLY_WORDS)


def needs_deep_check(app):
    if app.official_name:
        return not app.has("official_ok") or not app.from_store
    if app.impersonates or app.has("test_key"):
        return True
    return not app.from_store and app.score >= DEEP_CHECK_MIN_SCORE


def deep_check(adb, app, official_db, log=print):
    """ดึง APK มาตรวจลายเซ็นและไลบรารี hook"""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(dir=CACHE_DIR))
    try:
        files = adb.pull_apks(app.package, tmp)
        info = analyze_apk(files[0], files[1:])
    except Exception as e:  # noqa: BLE001 — แอปเดียวมีปัญหา ต้องไม่ทำให้การสแกนทั้งเครื่องหยุด
        app.deep = {"error": str(e)}
        log("⚠ ตรวจเชิงลึก %s ไม่ได้: %s" % (app.package, e))
        return app
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    app.deep = {
        "schemes": info.schemes,
        "certs": [{"sha256": c.sha256, "subject": c.subject, "weak_key": c.weak_key_label} for c in info.certs],
        "hook_libs": info.hook_libs,
        "native_libs": len(info.native_libs),
        "errors": info.errors,
    }
    official = official_db.get(app.package)
    weak = info.weak_keys
    if official and official.get("cert_sha256"):
        if set(official["cert_sha256"]) & set(info.cert_sha256):
            app.drop("official_modified")   # ยืนยันด้วยใบรับรองเต็ม
            app.note("official_ok", "ยืนยันแล้ว: ใบรับรองตรงกับแอปทางการ")
        elif info.certs:
            app.add("official_modified", "ใบรับรองไม่ตรงกับแอปทางการ (%s…) — แอปถูกดัดแปลง"
                    % info.certs[0].sha256[:16])
    if weak:
        if official or app.impersonates:
            app.drop("official_modified")   # หลักฐานจากไฟล์จริงชัดกว่า → ใช้ข้อความนี้แทน
            app.add("official_modified", "เซ็นด้วย %s — แอปธนาคาร/หน่วยงานของจริงไม่ใช้คีย์นี้" % weak[0])
        else:
            app.add("test_key", "เซ็นด้วย %s" % weak[0])
    if info.hook_libs:
        app.add("hook_lib", "มีไลบรารี hook/ดัดแปลงแอป: " + ", ".join(sorted({p.rsplit("/", 1)[-1] for p in info.hook_libs})))
    if any("ZIP" in e for e in info.errors):
        app.add("anti_analysis", "ไฟล์ APK ถูกแก้ให้เครื่องมือวิเคราะห์เปิดไม่ได้")
    # ถ้าใบรับรองเป็นของผู้ผลิตจริง (Samsung/Google) และไม่มีคีย์อ่อน/hook ให้ลดการเตือนชื่อระบบปลอม
    if info.certs and not weak and not info.hook_libs:
        subj = (info.certs[0].subject or "").lower()
        if any(v in subj for v in ("o=samsung corporation", "o=google llc", "o=google inc")):
            app.drop("fake_system")
    return app


def device_flags(adb, device, has_baseline, extra_system, failures=None, system_list_ok=True):
    flags = []
    wifi, wifi_ok = _device_setting(adb, "global", "adb_wifi_enabled", failures, "ตรวจ Wireless debugging")
    if wifi_ok and wifi == "1":
        if adb.is_wireless:
            flags.append(DeviceFlag("info", "Wireless debugging เปิดอยู่ (ร้านเชื่อมต่อผ่าน WiFi) — ปิดก่อนคืนเครื่อง"))
        else:
            flags.append(DeviceFlag("high", "Wireless debugging เปิดค้างโดยร้านไม่ได้เปิด — สัญญาณแบบ RatHat"))
    age = patch_age_days(device.get("patch", ""))
    if age is None:
        flags.append(DeviceFlag("info", "อ่านวันแพตช์ความปลอดภัยไม่ได้"))
    elif age > PATCH_MAX_AGE_DAYS:
        flags.append(DeviceFlag("warn", "แพตช์ความปลอดภัยเก่า %d เดือน (%s)" % (age // 30, device["patch"])))
    else:
        flags.append(DeviceFlag("ok", "แพตช์ความปลอดภัย %s" % device["patch"]))
    try:
        sdk = int(device.get("sdk") or 0)
    except ValueError:
        sdk = 0
    if 0 < sdk < MIN_SUPPORTED_SDK:
        flags.append(DeviceFlag("warn", "Android %s — ไม่ได้รับแพตช์ความปลอดภัยแล้ว ไม่ควรใช้ทำธุรกรรม"
                                % device.get("android", "?")))
    consent, consent_ok = _device_setting(adb, "global", "package_verifier_user_consent", failures, "ตรวจ Play Protect")
    verifier, verifier_ok = _device_setting(adb, "global", "package_verifier_enable", failures, "ตรวจ Play Protect")
    if consent_ok and verifier_ok:
        if consent == "-1" or verifier == "0":
            flags.append(DeviceFlag("high", "Google Play Protect ถูกปิด — เปิดคืนก่อนคืนเครื่อง"))
        elif consent == "1":
            flags.append(DeviceFlag("ok", "Google Play Protect เปิดอยู่"))
        else:
            flags.append(DeviceFlag("info", "ตรวจสถานะ Play Protect ไม่ได้ — ดูเองใน Play Store > Play Protect"))
    if system_list_ok and has_baseline:
        if extra_system:
            shown = ", ".join(extra_system[:8]) + (" …" if len(extra_system) > 8 else "")
            flags.append(DeviceFlag("high", "แอประบบไม่ตรงกับเครื่องสะอาดรุ่นเดียวกัน %d แอป: %s "
                                            "(อาจเป็นมัลแวร์ในเฟิร์มแวร์ ต้องแฟลชรอม)" % (len(extra_system), shown)))
        else:
            flags.append(DeviceFlag("ok", "แอประบบตรงกับรายการอ้างอิงของรุ่นนี้"))
    elif system_list_ok:
        flags.append(DeviceFlag("info", "ยังไม่มีรายการแอประบบอ้างอิงของรุ่นนี้ — บันทึกได้จากเครื่องสะอาดรุ่นเดียวกัน"))
    tags = {x.strip() for x in (device.get("tags") or "").split(",")}
    bad_tags = sorted(tags & {"test-keys", "dev-keys"})
    if bad_tags:
        flags.append(DeviceFlag("warn", "เฟิร์มแวร์เซ็นด้วย %s (รอมแต่ง/ไม่ผ่านการรับรอง) — เสี่ยงมัลแวร์ฝังเฟิร์มแวร์ "
                                        "ไม่ควรใช้ทำธุรกรรม" % ", ".join(bad_tags)))
    vb = (device.get("verifiedboot") or "").strip()
    if vb == "orange":
        flags.append(DeviceFlag("warn", "Bootloader ถูกปลดล็อก (verified boot: orange) — ระบบป้องกันของเครื่องลดลง"))
    elif vb == "yellow":
        flags.append(DeviceFlag("warn", "เครื่องบูตด้วยกุญแจที่ไม่ใช่ของผู้ผลิต (verified boot: yellow) — "
                                        "น่าจะเป็นรอมแต่ง ระบบป้องกันของเครื่องลดลง"))
    if (device.get("brand") or "").lower() == "samsung":
        flags.append(DeviceFlag("info", "Samsung: เปิด Auto Blocker คืนหลังตรวจเสร็จ"))
    # ตรวจสแปมแจ้งเตือนจากเบราว์เซอร์ (Chrome / Samsung Internet) และไฟล์ .apk ค้างใน Download
    try:
        from .popups import parse_browser_notifications
        notif_dump = adb.shell("dumpsys notification --noredact", timeout=20)
        spam_count = parse_browser_notifications(notif_dump)
        if spam_count:
            flags.append(DeviceFlag("warn", "พบแจ้งเตือนจากเว็บไซต์ในเบราว์เซอร์ (%d รายการ) — หากมีโฆษณา/เว็บพนันเด้ง ให้กด 'ล้างสแปมเบราว์เซอร์' ในเมนูเพิ่มเติม" % spam_count))
    except AdbError:
        pass
    try:
        dl_out = adb.shell("ls -1 /sdcard/Download/*.apk 2>/dev/null", timeout=15)
        apks = [l.strip() for l in dl_out.splitlines() if l.strip().lower().endswith(".apk")]
        if apks:
            names = ", ".join(Path(x).name for x in apks[:5]) + (" …" if len(apks) > 5 else "")
            flags.append(DeviceFlag("warn", "พบไฟล์ติดตั้ง .apk ค้างในโฟลเดอร์ Download %d ไฟล์ (%s) — ควรลบทิ้งหลังตรวจเสร็จ" % (len(apks), names)))
    except AdbError:
        pass
    flags.append(DeviceFlag("info", "ปิด Developer options / USB debugging ก่อนคืนเครื่อง"))
    order = {"high": 0, "warn": 1, "info": 2, "ok": 3}
    return sorted(flags, key=lambda f: order[f.severity])
