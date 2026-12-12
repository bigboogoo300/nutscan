# -*- coding: utf-8 -*-
"""รายงานสำหรับช่าง (HTML/CSV/JSON) และใบผลตรวจสำหรับลูกค้า (พิมพ์ได้)"""

import csv
import html
import json
from datetime import datetime
from pathlib import Path

from .config import APP_NAME, APP_VERSION, LEVEL_DANGER, LEVEL_HIGH, LEVEL_OK, LEVEL_SUSPECT, REPORT_DIR

COLORS = {LEVEL_DANGER: "#c62828", LEVEL_HIGH: "#e65100", LEVEL_SUSPECT: "#9a7b00", LEVEL_OK: "#2e7d32"}
FLAG_COLORS = {"high": "#c62828", "warn": "#e65100", "info": "#455a64", "ok": "#2e7d32"}
FLAG_ICONS = {"high": "⚠", "warn": "!", "info": "•", "ok": "✓"}

BASE_CSS = """
:root{--ink:#1f2328;--muted:#5f6b76;--line:#d9dee3;--bg:#ffffff;--soft:#f5f7f9}
*{box-sizing:border-box}body{font-family:"Sarabun","Noto Sans Thai","Leelawadee UI",Tahoma,sans-serif;
color:var(--ink);background:var(--bg);margin:0;padding:24px;line-height:1.5}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:22px 0 8px;border-bottom:2px solid var(--line);padding-bottom:4px}
.muted{color:var(--muted)}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);
padding:6px 8px;text-align:left;vertical-align:top}th{background:var(--soft);font-weight:600}
ul{margin:0;padding-left:18px}code{font-size:12.5px;word-break:break-all}.wrap{max-width:960px;margin:0 auto}
.sum span{display:inline-block;margin:0 14px 6px 0}.flag{margin:2px 0}
@media print{body{padding:0}.noprint{display:none}h2{break-after:avoid}tr{break-inside:avoid}}
"""


def _dev_line(d):
    return "%s %s · Android %s · แพตช์ %s" % (d.get("brand", ""), d.get("model", ""), d.get("android", ""),
                                              d.get("patch", "") or "-")


def export_technician(result, log_items=(), folder=REPORT_DIR):
    folder.mkdir(parents=True, exist_ok=True)
    base = folder / ("scan-%s" % datetime.now().strftime("%Y%m%d-%H%M%S"))

    data = {"tool": "%s %s" % (APP_NAME, APP_VERSION), "scanned_at": result.scanned_at, "device": result.device,
            "device_flags": [{"severity": f.severity, "text": f.text} for f in result.flags],
            "extra_system_apps": result.extra_system, "apps": [a.to_dict() for a in result.apps],
            "actions": list(log_items)}
    Path(str(base) + ".json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    with open(str(base) + ".csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ระดับ", "คะแนน", "แพ็กเกจ", "ชื่อแอปทางการ", "ติดตั้งจาก", "เวอร์ชัน", "วันที่ติดตั้ง", "เหตุผล"])
        for a in result.apps:
            w.writerow([a.level, a.score, a.package, a.official_name, a.installer_label, a.version,
                        a.first_install, " | ".join(r.text for r in a.reasons)])

    rows = []
    for a in result.apps:
        deep = ""
        if a.deep.get("certs"):
            c = a.deep["certs"][0]
            deep = "<div class='muted'>ลายเซ็น %s: <code>%s</code>%s</div>" % (
                "/".join(a.deep.get("schemes", [])), c["sha256"][:32] + "…",
                (" — " + html.escape(c["weak_key"])) if c["weak_key"] else "")
        elif a.deep.get("error"):
            deep = "<div class='muted'>ตรวจเชิงลึกไม่ได้: %s</div>" % html.escape(a.deep["error"])
        prof = a.profile
        if prof:
            deep += "<div class='muted'>เข้าข่าย <b>%s</b> · วิธีจัดการ: %s</div>" % (
                html.escape(prof["title"]), html.escape(" → ".join(prof["steps"])))
        rows.append("<tr><td style='color:%s;font-weight:700'>%s</td><td>%d</td><td><code>%s</code>%s</td>"
                    "<td>%s</td><td><ul>%s</ul>%s</td></tr>" % (
                        COLORS[a.level], a.level, a.score, html.escape(a.package),
                        ("<div>%s</div>" % html.escape(a.official_name)) if a.official_name else "",
                        html.escape(a.installer_label),
                        "".join("<li>%s%s</li>" % (html.escape(r.text), " (+%d)" % r.points if r.points else "")
                                for r in a.reasons) or "<li>-</li>", deep))
    flags = "".join("<div class='flag' style='color:%s'>%s %s</div>" % (
        FLAG_COLORS[f.severity], FLAG_ICONS[f.severity], html.escape(f.text)) for f in result.flags)
    counts = result.counts()
    acts = "".join("<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>" % (
        i["time"], html.escape(i["action"]), html.escape(i["package"]), html.escape(i["result"])) for i in log_items)
    page = """<!doctype html><html lang="th"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>รายงานตรวจมือถือ (ช่าง)</title>
<style>%s</style></head><body><div class="wrap">
<h1>รายงานตรวจมือถือ — สำหรับช่าง</h1><div class="muted">%s · %s · ตรวจเชิงลึก: %s</div>
<p class="sum">%s</p>
<h2>สถานะเครื่อง</h2>%s
<h2>แอปที่ติดตั้งเอง</h2>
<table><tr><th>ระดับ</th><th>คะแนน</th><th>แพ็กเกจ</th><th>ติดตั้งจาก</th><th>เหตุผล</th></tr>%s</table>
%s
<p class="muted">เกณฑ์: 0–3 ปกติ · 4–7 น่าสงสัย ให้ช่างดูเอง · 8 ขึ้นไป เสี่ยงสูง · ตรงฐานข้อมูล stalkerware
หรือแอปทางการถูกดัดแปลง = อันตราย ผลนี้เป็นการคัดกรอง ไม่เจอไม่ได้แปลว่าปลอดภัย 100%%</p>
</div></body></html>""" % (
        BASE_CSS, html.escape(_dev_line(result.device)), result.scanned_at, "เปิด" if result.deep_enabled else "ปิด",
        "".join("<span style='color:%s'>%s <b>%d</b></span>" % (COLORS[k], k, v) for k, v in counts.items()),
        flags, "".join(rows),
        ("<h2>สิ่งที่ทำระหว่างตรวจ</h2><table><tr><th>เวลา</th><th>การกระทำ</th><th>แพ็กเกจ</th><th>ผล</th></tr>%s</table>"
         % acts) if acts else "")
    Path(str(base) + ".html").write_text(page, encoding="utf-8")
    return str(base) + ".html"


CHECKLIST = [
    "ไม่มีแอปแปลกถือสิทธิ์ Accessibility / ผู้ดูแลอุปกรณ์ / อ่านการแจ้งเตือน",
    "ปิด USB debugging, Wireless debugging และ Developer options แล้ว",
    "เปิด Google Play Protect (และ Auto Blocker บน Samsung)",
    "แนะนำเปลี่ยนรหัสปลดล็อก รหัสแอปธนาคาร และ LINE จากเครื่องอื่น",
]
ADVICE = [
    "ธนาคารและหน่วยงานรัฐไม่ส่งลิงก์ให้โหลดแอปทาง SMS หรือ LINE",
    "อย่าเปิด \"การช่วยเหลือพิเศษ\" หรือ \"ติดตั้งแอปที่ไม่รู้จัก\" ให้แอปที่ไม่รู้จัก",
    "อย่าแตะบัตร ATM/บัตรเครดิตกับมือถือ และอย่ากรอก PIN บัตรในแอปใดๆ",
    "ถ้าเงินหาย โทรธนาคารทันที แล้วแจ้งสายด่วน 1441 หรือ thaipoliceonline.go.th",
]


def export_customer(result, customer, shop, log_items=(), folder=REPORT_DIR):
    """ใบผลตรวจสำหรับลูกค้า — ภาษาง่าย ไม่มีศัพท์เทคนิคเกินจำเป็น พิมพ์ได้"""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / ("customer-%s.html" % datetime.now().strftime("%Y%m%d-%H%M%S"))
    risky = [a for a in result.apps if a.level != LEVEL_OK]
    removed = []
    for i in log_items:
        if not i["ok"]:
            continue
        if i["action"] in ("ถอนการติดตั้ง", "ปิดใช้งาน"):
            removed.append(i)
        elif i["action"] == "เปิดใช้งานคืน":      # ปิดผิดตัวแล้วเปิดคืน = ไม่ได้ปิดจริง
            removed = [r for r in removed if not (r["package"] == i["package"] and r["action"] == "ปิดใช้งาน")]
    if getattr(result, "incomplete", False) and not any(a.level == LEVEL_DANGER for a in risky):
        verdict, vcolor = "สแกนไม่สมบูรณ์ — ต้องตรวจซ้ำ", COLORS[LEVEL_HIGH]
    elif any(a.level == LEVEL_DANGER for a in risky):
        verdict, vcolor = "พบแอปอันตราย", COLORS[LEVEL_DANGER]
    elif any(a.level == LEVEL_HIGH for a in risky):
        verdict, vcolor = "พบแอปเสี่ยงสูง", COLORS[LEVEL_HIGH]
    elif risky:
        verdict, vcolor = "พบแอปที่ควรระวัง", COLORS[LEVEL_SUSPECT]
    else:
        verdict, vcolor = "ไม่พบแอปอันตรายจากการคัดกรอง", COLORS[LEVEL_OK]
    def top_reasons(a):
        main = sorted((r for r in a.reasons if r.points), key=lambda r: -r.points)[:4]
        return "<ul>%s</ul>" % "".join("<li>%s</li>" % html.escape(r.text) for r in main)

    found = "".join("<tr><td style='color:%s;font-weight:700'>%s</td><td><code>%s</code>%s</td><td>%s</td></tr>" % (
        COLORS[a.level], a.level, html.escape(a.package),
        ("<br>%s" % html.escape(a.official_name)) if a.official_name else "", top_reasons(a)) for a in risky)
    done = "".join("<tr><td>%s</td><td>%s</td><td><code>%s</code></td></tr>" % (
        i["time"], html.escape(i["action"]), html.escape(i["package"])) for i in removed)
    warn_flags = "".join("<li>%s</li>" % html.escape(f.text) for f in result.flags if f.severity in ("high", "warn"))
    shop_line = " · ".join(x for x in (shop.get("shop"), shop.get("branch"), shop.get("phone")) if x)
    page = """<!doctype html><html lang="th"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ใบผลตรวจมือถือ</title>
<style>%s .box{border:2px solid %s;border-radius:8px;padding:10px 14px;margin:12px 0;font-size:18px;
font-weight:700;color:%s}.sig{display:flex;gap:40px;margin-top:40px}.sig div{flex:1;border-top:1px solid #999;
padding-top:4px;text-align:center}.chk li{list-style:none;margin:3px 0}.chk li:before{content:"☐ ";}
.btn{padding:6px 14px;font-size:14px;cursor:pointer}</style></head><body><div class="wrap">
<div class="noprint" style="text-align:right"><button class="btn" onclick="print()">พิมพ์</button></div>
<h1>ใบผลตรวจความปลอดภัยมือถือ</h1><div class="muted">%s</div>
<table style="margin-top:12px"><tr><th style="width:28%%">ลูกค้า</th><td>%s</td></tr>
<tr><th>เบอร์ติดต่อ</th><td>%s</td></tr><tr><th>เครื่อง</th><td>%s</td></tr>
<tr><th>วันที่ตรวจ</th><td>%s</td></tr><tr><th>ช่างผู้ตรวจ</th><td>%s</td></tr></table>
<div class="box">ผลตรวจ: %s</div>
%s
%s
%s
<h2>ตรวจก่อนคืนเครื่อง</h2><ul class="chk">%s</ul>
<h2>คำแนะนำ</h2><ul>%s</ul>
<p class="muted">ผลนี้เป็นการคัดกรองด้วยเครื่องมือ ณ วันที่ตรวจ ไม่ได้รับประกันว่าเครื่องปลอดภัย 100%%
เอกสารนี้ใช้ประกอบการแจ้งความหรือติดต่อธนาคารได้</p>
<div class="sig"><div>ลูกค้า</div><div>ช่างผู้ตรวจ</div></div>
<p class="muted" style="margin-top:24px;font-size:12px">ออกโดย %s %s</p>
</div></body></html>""" % (
        BASE_CSS, vcolor, vcolor, html.escape(shop_line or "ร้าน"),
        html.escape(customer.get("name", "") or "-"), html.escape(customer.get("phone", "") or "-"),
        html.escape(_dev_line(result.device)), result.scanned_at, html.escape(shop.get("technician", "") or "-"),
        verdict,
        ("<h2>แอปที่ตรวจพบ</h2><table><tr><th>ระดับ</th><th>แอป</th><th>เหตุผล</th></tr>%s</table>" % found) if found else "",
        ("<h2>แอปที่ร้านลบหรือปิดให้</h2><table><tr><th>เวลา</th><th>การกระทำ</th><th>แอป</th></tr>%s</table>" % done) if done else "",
        ("<h2>ข้อควรรู้เกี่ยวกับเครื่อง</h2><ul>%s</ul>" % warn_flags) if warn_flags else "",
        "".join("<li>%s</li>" % html.escape(c) for c in CHECKLIST),
        "".join("<li>%s</li>" % html.escape(c) for c in ADVICE), APP_NAME, APP_VERSION)
    path.write_text(page, encoding="utf-8")
    return str(path)
