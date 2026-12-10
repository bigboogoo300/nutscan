# -*- coding: utf-8 -*-
"""ฐานข้อมูลแอปแอบติดตาม (stalkerware-indicators โดย Echap)"""

import re
import time
import urllib.request

from .config import DATA_DIR, IOC_CACHE, IOC_URL, USER_AGENT


def parse_ioc_yaml(text):
    """อ่าน ioc.yaml แบบง่าย (ไม่ต้องใช้ PyYAML) → {package: ชื่อตระกูล}"""
    result, name, in_packages = {}, None, False
    for line in text.splitlines():
        if line.startswith("- name:"):
            name = line.split(":", 1)[1].strip().strip("'\"")
            in_packages = False
            continue
        m = re.match(r"^\s{2}([A-Za-z_]+):", line)
        if m:
            in_packages = m.group(1) == "packages"
            continue
        if in_packages:
            m = re.match(r"^\s*-\s+(\S+)", line)
            if m:
                result[m.group(1).strip("'\"")] = name or "?"
            elif line.strip():
                in_packages = False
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
            log("⚠ ดาวน์โหลดฐานข้อมูล stalkerware ไม่ได้ (%s) — สแกนจากพฤติกรรมอย่างเดียว" % e)
    return {}
