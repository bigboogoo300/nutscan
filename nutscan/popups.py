# -*- coding: utf-8 -*-
"""
จับแอปที่เด้งโฆษณา/ขึ้นหน้าจอเอง (v2.3.0 — จับได้ทั้ง Overlay, เต็มจอ, ตัวสั่งเปิด Chrome และประวัติล่าสุด)

รวม 5 แหล่งหลักฐานจาก Android จริง:
1) `dumpsys activity activities` — topResumedActivity + launchedFromPackage (รู้ทั้งหน้าบนสุดและตัวที่สั่งเปิด)
2) `dumpsys window windows`      — หน้าต่างที่โฟกัสทุกจอ + หน้าต่าง Overlay ที่มองเห็นอยู่
3) `logcat` (ActivityTaskManager)— จับแอปที่แอบสั่งเปิด Chrome/โฆษณาแล้วปิดตัวเองหนีในเสี้ยววินาที
4) `dumpsys usagestats`          — ประวัติแอปที่เพิ่งเด้งขึ้นหน้าจอล่าสุด (จับทั้งแบบซ่อนไอคอนและมีไอคอน)
5) `dumpsys notification`        — ตรวจสแปมแจ้งเตือนจากเว็บไซต์ใน Chrome / Samsung Internet
"""

import re
import time
from collections import Counter
from dataclasses import dataclass, field

from .adb import AdbError
from .config import THRESHOLD_SUSPECT, WEIGHTS

OVERLAY_WIN_TYPES = {
    "APPLICATION_OVERLAY", "SYSTEM_ALERT", "SYSTEM_OVERLAY",
    "PHONE", "PRIORITY_PHONE", "SYSTEM_ERROR", "TOAST",
}

IGNORE_SYSTEM_UI = {
    "android", "com.android.systemui", "com.android.launcher", "com.android.launcher3",
    "com.sec.android.app.launcher", "com.miui.home", "com.oppo.launcher", "com.bbk.launcher2",
    "com.huawei.android.launcher", "com.transsion.hilauncher", "com.google.android.apps.nexuslauncher",
    "com.android.settings", "com.android.permissioncontroller", "com.google.android.permissioncontroller",
    "com.android.packageinstaller", "com.google.android.packageinstaller",
    "com.samsung.android.incallui", "com.android.incallui",
}

BROWSER_PKGS = {
    "com.android.chrome", "com.sec.android.app.sbrowser", "org.mozilla.firefox",
    "com.brave.browser", "com.opera.browser", "com.microsoft.emmx", "com.UCMobile.intl",
    "com.heytap.browser", "com.mi.globalbrowser", "com.vivo.browser",
}


def _package_from_title(title):
    """ดึงชื่อแพ็กเกจจาก title รูปแบบ pkg/cls หรือ pkg"""
    title = re.sub(r"\s+EXITING$", "", (title or "").strip()).strip().rstrip(":")
    if not title or title.lower() in ("null", "no title", "notificationshade", "statusbar", "navigationbar"):
        return None
    m = re.match(r"^([A-Za-z][\w.]*)/[\w.$]+$", title)
    if m and "." in m.group(1):
        return m.group(1)
    if re.match(r"^[A-Za-z][\w.]*\.[A-Za-z][\w.]*$", title):
        return title
    return None


def _window_title(blob):
    """(hash, title) จาก Window{hash uN [dN] title}"""
    m = re.search(r"Window\{([0-9a-fA-F]+)\s+u\d+(?:\s+d\d+)?\s*(.*?)(?:\s+EXITING)?\}", blob)
    if m:
        return m.group(1), m.group(2).strip()
    m = re.search(r"Window\{([0-9a-fA-F]+)\s+u\d+(?:\s+d\d+)?\s*([^}\s:]*)", blob)
    if m:
        return m.group(1), m.group(2).strip()
    return None, ""


def parse_windows(text):
    """→ {'overlay': set(), 'focus': pkg} — อ่านทุก mCurrentFocus และ mFocusedApp (ไม่หยุดแค่บรรทัดแรกที่เป็น null)"""
    focus, focus_hash = None, None
    for line in (text or "").splitlines():
        if "mCurrentFocus=Window{" in line:
            wh, title = _window_title(line)
            pkg = _package_from_title(title)
            if pkg and pkg not in ("com.android.systemui",):
                focus, focus_hash = pkg, wh
                break
            elif wh and not focus_hash:
                focus_hash = wh
        elif not focus and "mFocusedApp=" in line:
            m = re.search(r"([A-Za-z][\w.]*\.[A-Za-z][\w.]*)/[\w.$]+", line)
            if m and m.group(1) not in ("com.android.systemui",):
                focus = m.group(1)
    overlay = set()
    for blk in re.split(r"\n\s*Window #\d+ ", "\n" + (text or ""))[1:]:
        wh, title = _window_title(blk[:500])
        owner = re.search(r"\bpackage=([A-Za-z][\w.]*)", blk)
        pkg = owner.group(1) if owner else _package_from_title(title)
        if focus_hash and wh == focus_hash and pkg and not focus:
            focus = pkg
        ty = re.search(r"\bty=(\w+)", blk)
        is_overlay = (ty and ty.group(1) in OVERLAY_WIN_TYPES) or "appop=SYSTEM_ALERT_WINDOW" in blk
        visible = ("isVisible=true" in blk or "mHasSurface=true" in blk or "isOnScreen=true" in blk
                   or "mViewVisibility=0x0" in blk)
        if pkg and is_overlay and visible:
            overlay.add(pkg)
    return {"overlay": overlay, "focus": focus}


def parse_top_activities(text):
    """อ่าน `dumpsys activity activities` → {'top_pkg', 'top_act', 'launchers': set(), 'tasks': [(pkg, act)]}"""
    top_pkg, top_act = None, ""
    launchers = set()
    tasks = []
    cur_pkg = None
    for line in (text or "").splitlines():
        s = line.strip()
        if any(k in s for k in ("topResumedActivity=", "mResumedActivity:", "ResumedActivity:")):
            m = re.search(r"([A-Za-z][\w.]*\.[A-Za-z][\w.]*)/([\w.$]+)", s)
            if m:
                pkg, act = m.group(1), m.group(2)
                if not top_pkg:
                    top_pkg, top_act = pkg, act
                cur_pkg = pkg
                tasks.append((pkg, act))
        elif "realActivity=" in s:
            m = re.search(r"realActivity=([A-Za-z][\w.]*\.[A-Za-z][\w.]*)/([\w.$]+)", s)
            if m:
                cur_pkg = m.group(1)
                if len(tasks) < 10 and (m.group(1), m.group(2)) not in tasks:
                    tasks.append((m.group(1), m.group(2)))
        elif "launchedFromPackage=" in s:
            m = re.search(r"launchedFromPackage=([A-Za-z][\w.]*\.[A-Za-z][\w.]*)", s)
            if m:
                lp = m.group(1)
                if cur_pkg and lp != cur_pkg and lp not in IGNORE_SYSTEM_UI:
                    launchers.add((lp, cur_pkg))
    return {"top_pkg": top_pkg, "top_act": top_act, "launchers": launchers, "tasks": tasks}


def parse_uid_map(text):
    """อ่าน `pm list packages -U` → {uid_int: [pkg, ...]}"""
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^package:(\S+)\s+uid:(\d+)", line.strip())
        if m:
            out.setdefault(int(m.group(2)), []).append(m.group(1))
    return out


def parse_logcat_launches(text, uid_map=None):
    """อ่าน logcat ของ ActivityTaskManager / ActivityManager เพื่อหาตัวการที่สั่งเปิดโฆษณาหรือเปิด Chrome"""
    uid_map = uid_map or {}
    events = []  # [(caller_pkg, target_pkg, detail)]
    for line in (text or "").splitlines():
        if "START u0" not in line and "startActivity" not in line:
            continue
        target_m = re.search(r"\bcmp=([A-Za-z][\w.]*\.[A-Za-z][\w.]*)/([\w.$]+)", line)
        target_pkg = target_m.group(1) if target_m else ""
        target_act = target_m.group(2) if target_m else ""
        url_m = re.search(r"\bdat=(https?://\S+)", line)
        caller_pkg = ""
        m_cp = re.search(r"\bcallingPackage=([A-Za-z][\w.]*\.[A-Za-z][\w.]*)", line)
        if m_cp:
            caller_pkg = m_cp.group(1)
        if not caller_pkg:
            m_uid = re.search(r"\bfrom uid (\d+)(?:\s*\(([A-Za-z][\w.]*)\))?", line)
            if m_uid:
                if m_uid.group(2) and "." in m_uid.group(2):
                    caller_pkg = m_uid.group(2)
                else:
                    pkgs = uid_map.get(int(m_uid.group(1)), [])
                    if len(pkgs) == 1:
                        caller_pkg = pkgs[0]
        if not caller_pkg and not target_pkg:
            continue
        detail = ""
        if url_m:
            detail = "สั่งเปิดเว็บ " + url_m.group(1)[:60]
        elif target_act and any(k in target_act.lower() for k in ("adactivity", "interstitial", "applovin", "unityads", "vungle", "ironsource", "popup", "offerwall")):
            detail = "เปิดหน้าโฆษณา (%s)" % target_act.rsplit(".", 1)[-1]
        elif target_pkg in BROWSER_PKGS:
            detail = "สั่งเปิดเบราว์เซอร์ (%s)" % target_pkg
        elif target_pkg:
            detail = "เปิดหน้าจอ %s" % target_pkg
        events.append((caller_pkg, target_pkg, detail))
    return events


def parse_usage_events(text):
    """`dumpsys usagestats` → {แพ็กเกจ: {'count', 'last'}}"""
    out = {}
    for line in (text or "").splitlines():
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


_BROWSER_NOTIF_PKG = re.compile(
    r"\bpkg=(com\.android\.chrome|com\.sec\.android\.app\.sbrowser|com\.brave\.browser|"
    r"com\.opera\.browser|com\.microsoft\.emmx|com\.heytap\.browser|com\.coloros\.browser|"
    r"com\.nearme\.browser|com\.mi\.globalbrowser|com\.android\.browser|com\.vivo\.browser|"
    r"com\.huawei\.browser|org\.mozilla\.firefox)\b",
    re.I,
)
_WEB_PUSH_HINT = re.compile(
    # ช่องแจ้งเตือนของเว็บ (Chrome/Samsung Internet: "sites", WebAPK) หรือ tag แบบ p#https:// ของเว็บพุช
    # ไม่นับแค่มี "http" ในข้อความ เพราะการแจ้งเตือนทั่วไปของเบราว์เซอร์ (ดาวน์โหลด ฯลฯ) ก็มีลิงก์ได้
    r"(?:mId='(?:sites|webapk)[^']*'|channel=(?:sites|webapk)|\btag=\S*p#https?://|\bwebapk)", re.I,
)


def parse_browser_notifications(text):
    """ตรวจแจ้งเตือนจากเว็บไซต์ในเบราว์เซอร์ รองรับทั้งรูปแบบบรรทัดเดียวและหลายบรรทัดต่อ NotificationRecord"""
    raw = text or ""
    blocks = re.split(r"(?m)^\s*NotificationRecord\(", raw)
    if len(blocks) > 1:
        count = 0
        for blk in blocks[1:]:
            if _BROWSER_NOTIF_PKG.search(blk) and _WEB_PUSH_HINT.search(blk):
                count += 1
        return count
    # fallback กรณีผลลัพธ์เป็นรูปแบบย่อบรรทัดเดียว
    return sum(1 for line in raw.splitlines() if _BROWSER_NOTIF_PKG.search(line) and _WEB_PUSH_HINT.search(line))


def default_launcher(adb):
    try:
        out = adb.shell("cmd package resolve-activity --brief -a android.intent.action.MAIN "
                        "-c android.intent.category.HOME", timeout=20)
    except AdbError:
        return None
    hits = re.findall(r"^\s*([A-Za-z][\w.]*)/[\w.$]+\s*$", out, re.M)
    return hits[-1] if hits else None


def _skip_packages(adb):
    skip = set(IGNORE_SYSTEM_UI)
    home = default_launcher(adb)
    if home:
        skip.add(home)
    try:
        ime = adb.setting("secure", "default_input_method")
    except AdbError:
        ime = ""
    if "/" in ime:
        skip.add(ime.split("/")[0])
    return skip


@dataclass
class LiveCandidate:
    package: str
    role: str         # "กำลังอยู่บนหน้าจอ" | "ตัวการสั่งเปิด (logcat)" | "หน้าต่างทับหน้าจอ" | "เพิ่งเด้งล่าสุด"
    detail: str
    priority: int = 0
    is_user_app: bool = True


@dataclass
class LiveSnapshot:
    top_pkg: str = ""
    top_act: str = ""
    overlays: list = field(default_factory=list)
    browser_spam_count: int = 0
    candidates: list = field(default_factory=list)
    serial: str = ""               # เครื่องที่จับภาพนี้ (adb serial) — ใช้กันจัดการผิดเครื่อง
    hwserial: str = ""             # ro.serialno ของเครื่องที่จับภาพนี้
    failed_checks: list = field(default_factory=list)


def _adb_lost(err):
    """มือถือหลุด / ยังไม่อนุญาต / ไม่ตอบ — ต้องแจ้งผู้ใช้ ไม่ใช่แกล้งว่าไม่พบอะไร"""
    msg = str(err).lower()
    return any(x in msg for x in ("offline", "no devices", "device not found", "unauthorized",
                                  "หมดเวลา", "timed out", "closed", "ยังไม่ได้เลือกมือถือ", "ไม่พบ adb"))


def _live_shell(adb, command, timeout, failed):
    """เรียกคำสั่งตอนจับตัวการ: คำสั่งเสริมที่เครื่องไม่รองรับให้ข้ามและจดไว้ แต่มือถือหลุดให้โยนต่อ"""
    try:
        return adb.shell(command, timeout=timeout)
    except AdbError as e:
        if _adb_lost(e):
            raise
        parts = command.split()
        failed.append(" ".join(parts[:2]) if parts[0] in ("dumpsys", "pm") else parts[0])
        return None


def capture_live_culprit(adb):
    """จับตัวการที่กำลังเด้งอยู่บนหน้าจอมือถือ 'ตอนนี้' ทันที (ไม่ต้องรอสแกนทั้งเครื่องก่อน)

    มือถือหลุด/ยังไม่อนุญาต/ไม่ตอบ → โยน AdbError (ไม่คืนผลว่างที่ดูเหมือน "ไม่พบแอปเด้ง")
    ผลที่ได้จำเครื่องที่จับไว้ (serial + ro.serialno) เพื่อกันไปจัดการผิดเครื่องภายหลัง
    """
    failed = []
    skip = _skip_packages(adb)
    user_pkgs = set()
    out_u = _live_shell(adb, "pm list packages -3", 25, failed)
    if out_u:
        user_pkgs = {l.split(":", 1)[1].strip() for l in out_u.splitlines() if l.startswith("package:")}
    uid_map = {}
    out_uid = _live_shell(adb, "pm list packages -U", 25, failed)
    if out_uid:
        uid_map = parse_uid_map(out_uid)

    act_info = {"top_pkg": None, "top_act": "", "launchers": set(), "tasks": []}
    act_out = _live_shell(adb, "dumpsys activity activities", 30, failed)
    if act_out:
        act_info = parse_top_activities(act_out)

    win_info = {"overlay": set(), "focus": None}
    win_out = _live_shell(adb, "dumpsys window windows", 30, failed)
    if win_out:
        win_info = parse_windows(win_out)

    log_events = []
    log_out = _live_shell(adb, "logcat -d -t 250 -v time ActivityTaskManager:I ActivityManager:I *:S", 20, failed)
    if log_out:
        log_events = parse_logcat_launches(log_out, uid_map)

    usage = {}
    usage_out = _live_shell(adb, "dumpsys usagestats", 35, failed)
    if usage_out:
        usage = parse_usage_events(usage_out)

    browser_spam = 0
    notif_out = _live_shell(adb, "dumpsys notification --noredact", 20, failed)
    if notif_out:
        browser_spam = parse_browser_notifications(notif_out)

    if len(failed) >= 7:
        raise AdbError("อ่านข้อมูลจากมือถือไม่ได้เลย (คำสั่งตรวจไม่สำเร็จทั้งหมด)\n"
                       "→ ตรวจสาย/การเชื่อมต่อ ปลดล็อกมือถือ แล้วลองกดจับอีกครั้ง")
    hwserial = adb.prop("ro.serialno")

    top_pkg = act_info["top_pkg"] or win_info["focus"] or ""
    top_act = act_info["top_act"] or ""
    overlays = sorted(p for p in win_info["overlay"] if p not in skip)

    by_pkg = {}

    def add_cand(pkg, role, detail, priority):
        if not pkg or pkg in skip:
            return
        cur = by_pkg.get(pkg)
        if cur is None or priority < cur.priority:
            by_pkg[pkg] = LiveCandidate(
                package=pkg, role=role, detail=detail, priority=priority,
                is_user_app=(pkg in user_pkgs),
            )
        elif detail not in cur.detail:
            cur.detail += " · " + detail

    # 1. แอปตัวการที่สั่งเปิดหน้าต่างบนสุด (launchedFromPackage) หรือสั่งเปิดโฆษณา/Chrome ใน logcat
    for caller, target in act_info["launchers"]:
        if caller not in skip:
            add_cand(caller, "🎯 ตัวการสั่งเปิดหน้าจอนี้",
                     "เป็นตัวสั่งเปิด %s (อาจเปิดแล้วปิดตัวเองหนี)" % target, 1)

    for caller, target, detail in reversed(log_events[-40:]):
        if caller and caller not in skip and caller != target:
            if target in BROWSER_PKGS or "โฆษณา" in detail or target == top_pkg:
                add_cand(caller, "🎯 ตัวการใน Logcat", detail or ("สั่งเปิด " + target), 1)
        if target and target not in skip and "โฆษณา" in detail:
            add_cand(target, "⚠ หน้าโฆษณา (Logcat)", detail, 2)

    # 2. หน้าต่างแสดงทับหน้าจอ (Overlay) ที่กำลังเปิดอยู่
    for op in overlays:
        add_cand(op, "⚠ หน้าต่างแสดงทับหน้าจอ", "กำลังแสดง Overlay ทับแอปอื่นอยู่ตอนนี้", 2)

    # 3. แอปที่กำลังแสดงอยู่บนหน้าจอตอนนี้
    if top_pkg and top_pkg not in skip:
        note = "กำลังแสดงอยู่บนหน้าจอ (%s)" % (top_act.rsplit(".", 1)[-1] if top_act else "หน้าหลัก")
        if top_pkg in BROWSER_PKGS:
            note += " — ถ้าเป็นหน้าเว็บพนัน/โฆษณา ให้ดู 'ตัวการสั่งเปิด' ด้านบน หรือล้างแจ้งเตือนสแปมของเบราว์เซอร์"
        add_cand(top_pkg, "📱 กำลังอยู่บนหน้าจอตอนนี้", note, 3)

    # 4. แอปที่เพิ่งเด้งขึ้นหน้าจอล่าสุดจากประวัติระบบ (usagestats) — เรียงตามเวลาล่าสุด
    recent = sorted(
        ((p, info["last"], info["count"]) for p, info in usage.items() if p not in skip and info["last"]),
        key=lambda x: x[1], reverse=True,
    )
    for p, last_ts, cnt in recent[:8]:
        if p in user_pkgs or p in BROWSER_PKGS:
            add_cand(p, "🕑 เพิ่งขึ้นหน้าจอล่าสุด", "ขึ้นหน้าจอ %d ครั้ง (ล่าสุด %s)" % (cnt, last_ts), 4)

    ranked = sorted(by_pkg.values(), key=lambda c: (c.priority, not c.is_user_app, c.package))
    return LiveSnapshot(
        top_pkg=top_pkg, top_act=top_act, overlays=overlays,
        browser_spam_count=browser_spam, candidates=ranked,
        serial=getattr(adb, "serial", "") or "", hwserial=hwserial or "", failed_checks=failed,
    )


@dataclass
class Evidence:
    seconds: int
    samples: int = 0
    overlay: Counter = field(default_factory=Counter)
    focus: Counter = field(default_factory=Counter)
    callers: Counter = field(default_factory=Counter)
    history: dict = field(default_factory=dict)
    skip: set = field(default_factory=set)


def watch(adb, seconds=120, progress=None, interval=1, sleep=time.sleep):
    """เฝ้าดูหน้าจอ seconds วินาที (ตรวจทุก ~1 วินาที + logcat + topResumedActivity + usagestats)"""
    ev = Evidence(seconds=seconds)
    ev.skip = _skip_packages(adb)
    uid_map = {}
    try:
        uid_map = parse_uid_map(adb.shell("pm list packages -U", timeout=25))
    except AdbError:
        pass
    try:
        adb.shell("logcat -c", timeout=10)
    except AdbError:
        pass

    n = max(1, seconds // max(1, interval)) if seconds > 0 else 1
    for i in range(n):
        out_w = adb.shell("dumpsys window windows", timeout=30)
        w = parse_windows(out_w)
        ev.overlay.update(w["overlay"])
        focus = w["focus"]
        try:
            act = parse_top_activities(adb.shell("dumpsys activity activities", timeout=25))
            if not focus and act["top_pkg"]:
                focus = act["top_pkg"]
            for caller, _target in act["launchers"]:
                if caller not in ev.skip:
                    ev.callers[caller] += 1
        except AdbError:
            pass
        if focus:
            ev.focus[focus] += 1
        ev.samples += 1
        if progress:
            progress(int(100 * (i + 1) / n), "เฝ้าดูหน้าจอ %d/%d — อย่าแตะมือถือ" % (i + 1, n))
        if i < n - 1:
            sleep(interval)

    try:
        log_out = adb.shell("logcat -d -t 300 -v time ActivityTaskManager:I ActivityManager:I *:S", timeout=20)
        for caller, target, detail in parse_logcat_launches(log_out, uid_map):
            if caller and caller not in ev.skip and caller != target:
                if target in BROWSER_PKGS or "โฆษณา" in detail or target in ev.focus:
                    ev.callers[caller] += 1
    except AdbError:
        pass

    try:
        ev.history = parse_usage_events(adb.shell("dumpsys usagestats", timeout=60))
    except AdbError:
        ev.history = {}
    return ev


def apply_evidence(result, ev):
    """เพิ่มหลักฐานการเด้ง (Overlay / Focus / ตัวการใน Logcat / ประวัติ usagestats) เข้าไปในผลสแกน"""
    from .scanner import AppResult

    hits = []
    known = {a.package for a in result.apps}
    synthesized = set()
    for p in list(ev.overlay) + list(ev.focus) + list(ev.callers):
        if not p or p in known or p in ev.skip or p in synthesized:
            continue
        o = ev.overlay.get(p, 0)
        f = ev.focus.get(p, 0) if ev.seconds > 0 else 0
        c = ev.callers.get(p, 0)
        if not (o or f or c):
            continue
        app = AppResult(package=p)
        app.note("outside_user_list",
                 "ไม่ได้อยู่ในรายชื่อแอปผู้ใช้หลัก (แอประบบ เบราว์เซอร์ หรือผู้ใช้อื่น) แต่ขึ้นหน้าจอ/สั่งเปิดระหว่างเฝ้าดู")
        result.apps.append(app)
        synthesized.add(p)

    for app in result.apps:
        p = app.package
        if p in ev.skip:
            continue
        o = ev.overlay.get(p, 0)
        f = ev.focus.get(p, 0) if ev.seconds > 0 else 0
        c = ev.callers.get(p, 0)
        h = ev.history.get(p)
        hidden = app.has("hidden_icon")
        # ตรวจประวัติ usagestats ทั้งแอปที่ซ่อนไอคอน และแอปที่เด้งซ้ำบ่อยผิดปกติขณะไม่ได้แตะ
        hist_hit = bool(h and (hidden or (ev.seconds == 0 and h["count"] >= 5 and not app.from_store)))
        if not (o or f or c or hist_hit):
            continue
        store_fullscreen = app.from_store and not hidden and not o and not c
        for key in ("popup_overlay", "popup_focus", "popup_caller", "popup_history"):
            app.drop(key)
        if o:
            app.add("popup_overlay", "พบหน้าต่างแสดงทับหน้าจอ %d/%d รอบที่เฝ้าดู (โฆษณาเด้ง/หน้าจอปลอม)" % (o, ev.samples))
        if c:
            app.add("popup_caller", "หลักฐานจากระบบ (Logcat): แอบสั่งเปิดหน้าจอ/เบราว์เซอร์โฆษณาเอง %d ครั้ง" % c)
        if f:
            if p in synthesized:
                points = THRESHOLD_SUSPECT
            elif store_fullscreen:
                points = THRESHOLD_SUSPECT if f >= 2 else WEIGHTS["popup_focus"]
                app.note("popup_store", "มาจากสโตร์ — ถ้าเป็นแอปที่ตั้งให้เด้งเอง (นาฬิกาปลุก/แชทลอย/นำทาง) ให้เก็บไว้")
            else:
                points = None
            app.add("popup_focus", "ขึ้นมาอยู่หน้าจอเอง %d/%d รอบขณะเฝ้าดู (ถ้าไม่มีใครแตะมือถือ)" % (f, ev.samples),
                    points)
        if hist_hit:
            why_h = "ทั้งที่ไม่มีไอคอนเปิดแอป" if hidden else "(ลงนอกสโตร์และขึ้นหน้าจอบ่อยผิดปกติ)"
            app.add("popup_history", "ประวัติระบบ: ขึ้นหน้าจอ %d ครั้ง%s %s"
                    % (h["count"], (" ล่าสุด " + h["last"]) if h["last"] else "", why_h))
        hits.append(app)
    return hits
