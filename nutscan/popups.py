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
from .config import THRESHOLD_SUSPECT, WEIGHTS

OVERLAY_WIN_TYPES = {"APPLICATION_OVERLAY", "SYSTEM_ALERT", "SYSTEM_OVERLAY", "PHONE", "PRIORITY_PHONE",
                     "SYSTEM_ERROR"}


def _package_from_title(title):
    """ชื่อหน้าต่างเป็นแพ็กเกจได้ก็ต่อเมื่อเป็น pkg/cls หรือชื่อแพ็กเกจ (มีจุด) — title ลอยๆ เช่น AdPopup ไม่นับ"""
    title = re.sub(r"\s+EXITING$", "", (title or "").strip()).strip().rstrip(":")
    if not title or title.lower() in ("null", "no title"):
        return None
    m = re.match(r"^([A-Za-z][\w.]*)/[\w.$]+$", title)
    if m and "." in m.group(1):
        return m.group(1)
    if re.match(r"^[A-Za-z][\w.]*\.[A-Za-z][\w.]*$", title):
        return title
    return None


def _window_title(blob):
    """(hash, title) จาก Window{hash uN [dN] title} — วงเล็บปิดและคำว่า EXITING มีหรือไม่มีก็ได้"""
    m = re.search(r"Window\{([0-9a-fA-F]+)\s+u\d+(?:\s+d\d+)?\s*(.*?)(?:\s+EXITING)?\}", blob)
    if m:
        return m.group(1), m.group(2).strip()
    m = re.search(r"Window\{([0-9a-fA-F]+)\s+u\d+(?:\s+d\d+)?\s*([^}\s:]*)", blob)
    if m:
        return m.group(1), m.group(2).strip()
    return None, ""


def parse_windows(text):
    """→ {'overlay': {แพ็กเกจที่มีหน้าต่างแสดงทับที่มองเห็นอยู่}, 'focus': แพ็กเกจที่อยู่หน้าจอ}"""
    focus, focus_hash = None, None
    for line in text.splitlines():
        if "mCurrentFocus=Window{" not in line:
            continue
        focus_hash, title = _window_title(line)
        focus = _package_from_title(title)
        break
    overlay = set()
    for blk in re.split(r"\n\s*Window #\d+ ", "\n" + text)[1:]:
        wh, title = _window_title(blk[:500])
        # เจ้าของจริงอยู่ที่ package= (หัวหน้าต่างเป็นแค่ title ซึ่งแอปตั้งเองหรือเว้นว่างได้)
        owner = re.search(r"\bpackage=([A-Za-z][\w.]*)", blk)
        pkg = owner.group(1) if owner else _package_from_title(title)
        if focus_hash and wh == focus_hash and pkg:
            focus = pkg
        ty = re.search(r"\bty=(\w+)", blk)
        is_overlay = (ty and ty.group(1) in OVERLAY_WIN_TYPES) or "appop=SYSTEM_ALERT_WINDOW" in blk
        if pkg and is_overlay and \
                ("isVisible=true" in blk or "mHasSurface=true" in blk or "isOnScreen=true" in blk):
            overlay.add(pkg)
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
    try:
        ime = adb.setting("secure", "default_input_method")
    except AdbError:
        ime = ""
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
    """เพิ่มหลักฐานการเด้งเข้าไปในแอปของผลสแกน → คืนรายการแอปที่มีหลักฐาน

    แอประบบอย่าง Chrome ที่ไม่อยู่ในรายชื่อแอปที่ผู้ใช้ติดตั้ง ก็ได้แถวของตัวเอง
    แอปจากสโตร์ที่ขึ้นเต็มจอได้คะแนน (ไม่ใช่ 0) — ถ้าเด้งซ้ำจะถึงระดับน่าสงสัย
    """
    from .scanner import AppResult

    hits = []
    known = {a.package for a in result.apps}
    synthesized = set()
    for p in list(ev.overlay) + list(ev.focus):
        if not p or p in known or p in ev.skip or p in synthesized:
            continue
        o = ev.overlay.get(p, 0)
        f = ev.focus.get(p, 0) if ev.seconds > 0 else 0
        if not (o or f):
            continue
        app = AppResult(package=p)
        app.note("outside_user_list",
                 "ไม่ได้อยู่ในรายชื่อแอปที่ผู้ใช้ติดตั้ง (แอประบบ เบราว์เซอร์ หรือผู้ใช้อื่น) แต่ขึ้นหน้าจอระหว่างเฝ้าดู")
        result.apps.append(app)
        synthesized.add(p)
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
        store_fullscreen = app.from_store and not hidden and not o
        for key in ("popup_overlay", "popup_focus", "popup_history"):
            app.drop(key)
        if o:
            app.add("popup_overlay", "พบหน้าต่างแสดงทับหน้าจอ %d/%d รอบที่เฝ้าดู (โฆษณาเด้ง/หน้าจอปลอม)" % (o, ev.samples))
        if f:
            if p in synthesized:
                points = THRESHOLD_SUSPECT
            elif store_fullscreen:
                # เด้งครั้งเดียวได้คะแนนตามน้ำหนัก เด้งซ้ำถึงเกณฑ์น่าสงสัย — ไม่ใช่ 0 เหมือนเดิม
                points = THRESHOLD_SUSPECT if f >= 2 else WEIGHTS["popup_focus"]
                app.note("popup_store", "มาจากสโตร์ — ถ้าเป็นแอปที่ตั้งให้เด้งเอง (นาฬิกาปลุก/แชทลอย/นำทาง) ให้เก็บไว้")
            else:
                points = None
            app.add("popup_focus", "ขึ้นมาอยู่หน้าจอเอง %d/%d รอบขณะเฝ้าดู (ถ้าไม่มีใครแตะมือถือ)" % (f, ev.samples),
                    points)
        if h and hidden:
            app.add("popup_history", "ประวัติระบบ: ขึ้นหน้าจอ %d ครั้ง%s ทั้งที่ไม่มีไอคอนเปิดแอป"
                    % (h["count"], (" ล่าสุด " + h["last"]) if h["last"] else ""))
        hits.append(app)
    return hits
