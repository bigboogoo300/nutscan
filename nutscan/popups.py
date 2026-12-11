# -*- coding: utf-8 -*-
"""
หาแอปที่เด้งโฆษณา/ขึ้นหน้าจอเอง — นำมาจาก NutScan ตัวเดิม (android.scan_popups)

วิธี: (1) เฝ้าดู `dumpsys window windows` ทุก ~2 วินาที ขณะที่ไม่มีใครแตะมือถือ
      ว่าแอปไหนมีหน้าต่างแสดงทับ (overlay) หรือขึ้นมาอยู่หน้าจอเอง
      (2) อ่านประวัติการขึ้นหน้าจอจาก `dumpsys usagestats`
แล้วเพิ่มหลักฐานเป็นเหตุผลให้แอปในผลสแกน — เป็นสัญญาณ ไม่ใช่คำตัดสิน
(แอปนาฬิกาปลุก/แชทลอย/นำทาง ก็ขึ้นหน้าจอเองได้)
"""

import re
import time
from collections import Counter
from dataclasses import dataclass, field

from .adb import AdbError

OVERLAY_WIN_TYPES = {"APPLICATION_OVERLAY", "SYSTEM_ALERT", "SYSTEM_OVERLAY", "PHONE", "PRIORITY_PHONE",
                     "SYSTEM_ERROR"}
_WIN_HEAD = re.compile(r"Window\{[0-9a-f]+ u\d+ ([A-Za-z][\w.]*)(?:/\S+)?\}")


def parse_windows(text):
    """→ {'overlay': {แพ็กเกจที่มีหน้าต่างแสดงทับที่มองเห็นอยู่}, 'focus': แพ็กเกจที่อยู่หน้าจอ}"""
    focus = None
    m = re.search(r"mCurrentFocus=Window\{[0-9a-f]+ u\d+ ([A-Za-z][\w.]*)(?:/\S+)?\}", text)
    if m:
        focus = m.group(1)
    overlay = set()
    for blk in re.split(r"\n\s*Window #\d+ ", "\n" + text)[1:]:
        # เจ้าของจริงอยู่ที่ package= (หัวหน้าต่างเป็นแค่ title ซึ่งแอปตั้งเองหรือเว้นว่างได้)
        owner = re.search(r"\bpackage=([A-Za-z][\w.]*)", blk) or _WIN_HEAD.search(blk[:300])
        ty = re.search(r"\bty=(\w+)", blk)
        is_overlay = (ty and ty.group(1) in OVERLAY_WIN_TYPES) or "appop=SYSTEM_ALERT_WINDOW" in blk
        if owner and is_overlay and \
                ("isVisible=true" in blk or "mHasSurface=true" in blk or "isOnScreen=true" in blk):
            overlay.add(owner.group(1))
    return {"overlay": overlay, "focus": focus}


def parse_usage_events(text):
    """`dumpsys usagestats` → {แพ็กเกจ: {'count', 'last'}} (นับเฉพาะเหตุการณ์ที่แอปขึ้นหน้าจอ)"""
    out = {}
    for line in text.splitlines():
        t = re.search(r"type=(ACTIVITY_RESUMED|MOVE_TO_FOREGROUND)\b", line)
        pk = re.search(r"package=([A-Za-z][\w.]*)", line)
        if not (t and pk):
            continue
        ts = re.search(r'time="?(\d{4}-\d\d-\d\d[ T][\d:.]+)', line)
        e = out.setdefault(pk.group(1), {"count": 0, "last": ""})
        e["count"] += 1
        if ts:
            e["last"] = max(e["last"], ts.group(1))
    return out


def default_launcher(adb):
    try:
        out = adb.shell("cmd package resolve-activity --brief -a android.intent.action.MAIN "
                        "-c android.intent.category.HOME", timeout=20)
    except AdbError:
        return None
    hits = re.findall(r"^\s*([A-Za-z][\w.]*)/[\w.$]+\s*$", out, re.M)
    return hits[-1] if hits else None


@dataclass
class Evidence:
    seconds: int
    samples: int = 0
    overlay: Counter = field(default_factory=Counter)
    focus: Counter = field(default_factory=Counter)
    history: dict = field(default_factory=dict)
    skip: set = field(default_factory=set)       # ตัวเปิดแอปหลัก/คีย์บอร์ด — ไม่นับ


def watch(adb, seconds=120, progress=None, interval=2, sleep=time.sleep):
    """เฝ้าดูหน้าจอ seconds วินาที (0 = ดูครั้งเดียว + ประวัติ) — ห้ามแตะมือถือระหว่างนี้"""
    ev = Evidence(seconds=seconds)
    ev.skip = {p for p in (default_launcher(adb),) if p}
    ime = adb.setting("secure", "default_input_method")
    if "/" in ime:
        ev.skip.add(ime.split("/")[0])
    n = max(1, seconds // interval) if seconds > 0 else 1
    for i in range(n):
        out = adb.shell("dumpsys window windows", timeout=30)
        w = parse_windows(out)
        ev.overlay.update(w["overlay"])
        if w["focus"]:
            ev.focus[w["focus"]] += 1
        ev.samples += 1
        if progress:
            progress(int(100 * (i + 1) / n), "เฝ้าดูหน้าจอ %d/%d — อย่าแตะมือถือ" % (i + 1, n))
        if i < n - 1:
            sleep(interval)
    try:
        ev.history = parse_usage_events(adb.shell("dumpsys usagestats", timeout=60))
    except AdbError:
        ev.history = {}
    return ev


def apply_evidence(result, ev):
    """เพิ่มหลักฐานการเด้งเข้าไปในแอปของผลสแกน → คืนรายการแอปที่มีหลักฐาน"""
    hits = []
    for app in result.apps:
        p = app.package
        if p in ev.skip:
            continue
        o = ev.overlay.get(p, 0)
        f = ev.focus.get(p, 0) if ev.seconds > 0 else 0
        h = ev.history.get(p)
        hidden = app.has("hidden_icon")
        if not (o or f or (h and hidden)):
            continue
        quiet_store_app = app.from_store and not hidden and not o
        for key in ("popup_overlay", "popup_focus", "popup_history"):
            app.drop(key)
        if o:
            app.add("popup_overlay", "พบหน้าต่างแสดงทับหน้าจอ %d/%d รอบที่เฝ้าดู (โฆษณาเด้ง/หน้าจอปลอม)" % (o, ev.samples))
        if f:
            app.add("popup_focus", "ขึ้นมาอยู่หน้าจอเอง %d/%d รอบขณะเฝ้าดู (ถ้าไม่มีใครแตะมือถือ)" % (f, ev.samples),
                    0 if quiet_store_app else None)
            if quiet_store_app:
                app.note("popup_store", "มาจากสโตร์ — ถ้าเป็นแอปที่ตั้งให้เด้งเอง (นาฬิกาปลุก/แชทลอย/นำทาง) ให้เก็บไว้")
        if h and hidden:
            app.add("popup_history", "ประวัติระบบ: ขึ้นหน้าจอ %d ครั้ง%s ทั้งที่ไม่มีไอคอนเปิดแอป"
                    % (h["count"], (" ล่าสุด " + h["last"]) if h["last"] else ""))
        hits.append(app)
    return hits
