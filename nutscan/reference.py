# -*- coding: utf-8 -*-
"""
ข้อมูลอ้างอิงที่ร้านเก็บเองจากเครื่องสะอาด:
1) แอปทางการ (ธนาคาร/หน่วยงาน) — แพ็กเกจ + ลายเซ็นของจริง
2) รายการแอประบบของแต่ละรุ่น — ใช้จับมัลแวร์ที่ฝังมากับเฟิร์มแวร์
"""

import json
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path

from .adb import AdbError, check_pkg
from .apkinfo import analyze_apk
from .config import BASELINE_DIR, CACHE_DIR, OFFICIAL_DB, SETTINGS_FILE, TRUSTED_INSTALLERS


def _load(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _save(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


# ---------------------------- แอปทางการ ---------------------------------- #
def load_official():
    return _load(OFFICIAL_DB, {})


def record_official(adb, pkg, label, allow_non_store=False):
    """บันทึกลายเซ็นของแอปทางการจากเครื่องที่ลงจากสโตร์ (เครื่องสะอาด)"""
    check_pkg(pkg)
    out = adb.shell("pm list packages -i %s" % pkg)
    m = re.search(r"package:%s\s+installer=(\S+)" % re.escape(pkg), out)
    if not m:
        raise AdbError("ไม่พบแอป %s ในเครื่องนี้" % pkg)
    installer = m.group(1)
    if installer not in TRUSTED_INSTALLERS and not allow_non_store:
        raise AdbError("แอปนี้ไม่ได้ติดตั้งจากสโตร์ (%s) — ใช้เป็นค่าอ้างอิงไม่ได้\n"
                       "ให้บันทึกจากเครื่องที่ลงจาก Play Store เท่านั้น"
                       % ("ไม่ทราบแหล่ง/ไฟล์ APK" if installer in ("null", "") else installer))
    tmp = Path(tempfile.mkdtemp(dir=_ensure(CACHE_DIR)))
    try:
        files = adb.pull_apks(pkg, tmp)
        info = analyze_apk(files[0])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not info.certs:
        raise AdbError("อ่านลายเซ็นไม่ได้: " + "; ".join(info.errors))
    if info.weak_keys:
        raise AdbError("แอปนี้เซ็นด้วย %s — ไม่ใช่แอปทางการแน่นอน" % info.weak_keys[0])
    db = load_official()
    entry = db.get(pkg, {"name": label, "cert_sha256": [], "sig_hashcodes": []})
    entry["name"] = label or entry.get("name") or pkg
    for c in info.certs:
        if c.sha256 not in entry["cert_sha256"]:
            entry["cert_sha256"].append(c.sha256)
        if c.hashcode not in entry["sig_hashcodes"]:
            entry["sig_hashcodes"].append(c.hashcode)
    entry["recorded"] = datetime.now().strftime("%Y-%m-%d")
    entry["installer"] = installer
    db[pkg] = entry
    _save(OFFICIAL_DB, db)
    return "บันทึก %s (%s) เป็นแอปทางการแล้ว — ลายเซ็น %s…" % (entry["name"], pkg, info.certs[0].sha256[:16])


def _ensure(d):
    Path(d).mkdir(parents=True, exist_ok=True)
    return d


# ---------------------------- แอประบบ ------------------------------------ #
def baseline_key(info):
    raw = "%s_%s_sdk%s" % (info.get("brand", ""), info.get("model", ""), info.get("sdk", ""))
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", raw).strip("_") or "unknown"


def system_packages(adb):
    out = adb.shell("pm list packages -s", timeout=60)
    return sorted({l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("package:")})


def record_baseline(adb, info):
    pkgs = system_packages(adb)
    key = baseline_key(info)
    _save(BASELINE_DIR / (key + ".json"), {"device": info, "recorded": datetime.now().strftime("%Y-%m-%d"),
                                           "packages": pkgs})
    return "บันทึกรายการแอประบบของรุ่น %s แล้ว (%d แอป)" % (key, len(pkgs))


def compare_baseline(info, current_pkgs):
    """คืน (มี baseline หรือไม่, แอประบบที่เกินมา)"""
    data = _load(BASELINE_DIR / (baseline_key(info) + ".json"), None)
    if not data:
        return False, []
    known = set(data.get("packages", []))
    return True, sorted(set(current_pkgs) - known)


# ---------------------------- ตั้งค่าร้าน ----------------------------------- #
def load_settings():
    defaults = {"shop": "", "branch": "", "technician": "", "phone": "", "theme": "green", "vt_api_key": ""}
    data = _load(SETTINGS_FILE, {})
    if isinstance(data, dict):
        defaults.update(data)
    return defaults


def save_settings(data):
    _save(SETTINGS_FILE, data)
