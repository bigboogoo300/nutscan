# -*- coding: utf-8 -*-
"""คู่มือเข้า Safe Mode แยกตามยี่ห้อ — ข้อมูลอยู่ใน assets/safemode_guides.json (เพิ่มยี่ห้อได้โดยไม่แก้โค้ด)"""
import json

from .config import ASSETS_DIR

GUIDES_FILE = ASSETS_DIR / "safemode_guides.json"

_FALLBACK = {
    "common": {
        "success": "เข้าสำเร็จเมื่อเห็นคำว่า \"Safe mode\" ที่มุมล่างซ้ายของหน้าจอ",
        "exit": "ออกจาก Safe Mode: รีสตาร์ตเครื่องตามปกติ",
        "shop_note": "Safe Mode ปิดแอปที่โหลดมาชั่วคราว แต่ต้องเปิด USB debugging ได้ก่อนจึงจะใช้ NutScan ผ่านสาย USB ได้",
    },
    "brands": [{
        "id": "other", "name": "Android ทั่วไป", "os": "Android",
        "match": {"manufacturer": [], "model_prefix": []},
        "methods": [
            {"title": "วิธีที่ 1 (กดบนหน้าจอ)", "steps": ["กดปุ่มเปิด-ปิดค้างไว้", "แตะ \"ปิดเครื่อง\" ค้างไว้ แล้วแตะ Safe mode"]},
            {"title": "วิธีที่ 2 (กดปุ่มตอนเปิดเครื่อง)", "steps": ["ปิดเครื่องแล้วเปิดใหม่", "เมื่อโลโก้ขึ้น ให้กดปุ่มลดเสียงค้างไว้จนเข้าหน้าจอ"]},
        ],
        "alt": "", "source": "",
    }],
}


def load_safemode_guides():
    try:
        data = json.loads(GUIDES_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("brands"):
            data.setdefault("common", _FALLBACK["common"])
            return data
    except (OSError, ValueError):
        pass
    return json.loads(json.dumps(_FALLBACK))


def detect_brand(manufacturer="", model="", brand="", guides=None):
    """คืน id ของยี่ห้อจากข้อมูลเครื่อง (ro.product.*) — ไม่รู้ให้คืน None"""
    guides = guides or load_safemode_guides()
    man = " ".join(x for x in (manufacturer, brand) if x).lower()
    mod = (model or "").lower().strip()
    ids = {b.get("id") for b in guides["brands"]}
    for b in guides["brands"]:
        m = b.get("match") or {}
        if any(k and k in man for k in m.get("manufacturer", [])):
            return b["id"]
    for b in guides["brands"]:
        m = b.get("match") or {}
        if any(mod.startswith(p) for p in m.get("model_prefix", []) if p):
            return b["id"]
    # รุ่น OnePlus บางรุ่นใช้รหัสขึ้นต้นแบบอื่น — ดูจากชื่อรุ่น
    for key, bid in (("oneplus", "oneplus"), ("redmi", "xiaomi"), ("poco", "xiaomi"), ("iqoo", "vivo")):
        if (key in man or key in mod) and bid in ids:
            return bid
    return None


def guide_text(guide, common):
    """ข้อความสำหรับคัดลอกส่งลูกค้าทาง LINE"""
    lines = ["วิธีเข้า Safe Mode — %s (%s)" % (guide.get("name", ""), guide.get("os", ""))]
    for m in guide.get("methods", []):
        lines.append("")
        lines.append(m.get("title", ""))
        for i, s in enumerate(m.get("steps", []), 1):
            lines.append("%d. %s" % (i, s))
    if guide.get("alt"):
        lines += ["", "หมายเหตุ: " + guide["alt"]]
    lines += ["", common.get("success", ""), common.get("exit", "")]
    return "\n".join(l for l in lines if l is not None).strip() + "\n"
