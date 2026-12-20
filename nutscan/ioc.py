# -*- coding: utf-8 -*-
"""ฐานข้อมูลแอปแอบติดตาม (stalkerware-indicators โดย Echap)"""

import re
import time
import urllib.request

from .config import DATA_DIR, IOC_CACHE, IOC_SEED, IOC_URL, USER_AGENT


def parse_ioc_yaml(text):
    """อ่าน ioc.yaml แบบง่าย (ไม่ต้องใช้ PyYAML) → {package: ชื่อตระกูล}"""
    result = {}
    entry = {"name": None, "pkgs": []}
    in_packages = False

    def flush():
        for p in entry["pkgs"]:
            result[p] = entry["name"] or "?"

    def clean(v):
        return v.split(" #", 1)[0].strip().strip("'\"")

    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        # คีย์ของรายการ: "- name: X" (เริ่มรายการใหม่) หรือ "  packages:" — รองรับ "name : X" ที่มีเว้นวรรค
        m = re.match(r"^(- |  )([A-Za-z_]+)\s*:\s*(.*)$", line)
        if m:
            if m.group(1) == "- ":
                flush()
                entry = {"name": None, "pkgs": []}
            key, value = m.group(2), m.group(3).strip()
            in_packages = key == "packages"
            if key == "name":
                entry["name"] = clean(value)
            elif in_packages and value.startswith("["):       # รูปแบบ packages: [a, b]
                entry["pkgs"] += [clean(x) for x in value.strip("[]").split(",") if clean(x)]
                in_packages = False
            continue
        if in_packages:
            m = re.match(r"^\s*-\s+(\S+)", line)
            if m:
                entry["pkgs"].append(clean(m.group(1)))
            else:
                in_packages = False
    flush()
    return result


def update_ioc():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(IOC_URL, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read().decode("utf-8")
    iocs = parse_ioc_yaml(data)
    if len(iocs) < 50:
        raise ValueError("ไฟล์ฐานข้อมูลที่ได้มาผิดรูปแบบ")
    IOC_CACHE.write_text(data, encoding="utf-8")
    return iocs


def _load_seed(log=print):
    if IOC_SEED.is_file():
        try:
            text = IOC_SEED.read_text(encoding="utf-8")
            iocs = parse_ioc_yaml(text)
            if iocs:
                log("ใช้ฐานข้อมูล stalkerware ในตัว (%d แพ็กเกจ)" % len(iocs))
                return iocs
        except OSError:
            pass
    return {}


def load_ioc(auto_download=True, log=print):
    if IOC_CACHE.exists():
        iocs = parse_ioc_yaml(IOC_CACHE.read_text(encoding="utf-8"))
        if auto_download and (time.time() - IOC_CACHE.stat().st_mtime) > 14 * 86400:
            try:
                iocs = update_ioc()
                log("อัปเดตฐานข้อมูล stalkerware แล้ว (%d แพ็กเกจ)" % len(iocs))
            except Exception as e:  # noqa: BLE001
                log("อัปเดตฐานข้อมูล stalkerware ไม่ได้ (%s) ใช้ฉบับเดิม" % e)
        return iocs
    if auto_download:
        try:
            iocs = update_ioc()
            log("ดาวน์โหลดฐานข้อมูล stalkerware แล้ว (%d แพ็กเกจ)" % len(iocs))
            return iocs
        except Exception as e:  # noqa: BLE001
            seeded = _load_seed(log=log)
            if seeded:
                return seeded
            log("⚠ ดาวน์โหลดฐานข้อมูล stalkerware ไม่ได้ (%s) — สแกนจากพฤติกรรมอย่างเดียว" % e)
    return _load_seed(log=log)
