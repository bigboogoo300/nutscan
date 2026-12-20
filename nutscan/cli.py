# -*- coding: utf-8 -*-
"""โหมดคำสั่ง: python run_nutscan.py --cli <คำสั่ง>"""

import argparse
import os
import sys

from . import actions
from .adb import Adb, AdbError, download_platform_tools
from .qrcode import encode as encode_qr, new_pairing_credentials, pairing_payload, to_ascii
from .wifi_adb import PairingCancelled, connect_discovered, run_qr_pairing
from .apkinfo import analyze_apk
from .config import APP_NAME, APP_VERSION, LEVEL_DANGER, LEVEL_HIGH, LEVEL_OK
from .errors import friendly_error
from .ioc import load_ioc, update_ioc
from .reference import load_official, load_settings, record_baseline, record_official
from .report import export_customer, export_technician
from .scanner import scan_device

SEV = {"high": "[!!]", "warn": "[! ]", "info": "[ i]", "ok": "[ok]"}


def _pick_device(adb):
    if adb.serial:
        return
    ready = [d for d in adb.devices() if d["state"] == "device"]
    if not ready:
        raise AdbError("ไม่พบมือถือที่พร้อมใช้งาน (ดูด้วยคำสั่ง devices)")
    if len(ready) > 1:
        raise AdbError("มีมือถือหลายเครื่อง ระบุด้วย -s SERIAL")
    adb.serial = ready[0]["serial"]


def main(argv):
    ap = argparse.ArgumentParser(prog="run_nutscan.py --cli", description="%s %s — ตรวจมือถือ Android ผ่าน ADB"
                                 % (APP_NAME, APP_VERSION))
    ap.add_argument("-s", "--serial", help="เลือกเครื่อง (ดูจากคำสั่ง devices)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("devices", help="แสดงมือถือที่เชื่อมต่อ")
    sub.add_parser("get-adb", help="ดาวน์โหลด ADB จาก Google")
    sub.add_parser("update-ioc", help="อัปเดตฐานข้อมูล stalkerware")
    p = sub.add_parser("pair", help="จับคู่ Wireless debugging ด้วย IP:พอร์ต และรหัส")
    p.add_argument("address")
    p.add_argument("code")
    p = sub.add_parser("pair-qr", help="จับคู่ด้วย QR แล้วเชื่อมต่อเอง (ไม่ต้องพิมพ์ IP/รหัส)")
    p.add_argument("--timeout", type=int, default=90, help="เวลารอให้มือถือสแกน QR (วินาที)")
    p = sub.add_parser("connect", help="เชื่อมต่อผ่าน WiFi ด้วย IP:พอร์ต")
    p.add_argument("address")
    p = sub.add_parser("wifi", help="ค้นหาและเชื่อมต่อมือถือที่เปิด Wireless debugging ในวง WiFi")
    p.add_argument("index", nargs="?", type=int, help="ลำดับเครื่อง ถ้าพบหลายเครื่อง (เริ่มที่ 1)")
    p = sub.add_parser("scan", help="สแกนเครื่อง")
    p.add_argument("--no-deep", action="store_true", help="ไม่ดึง APK มาตรวจลายเซ็น/ไลบรารี")
    p.add_argument("--all", action="store_true", help="แสดงแอปปกติด้วย")
    p.add_argument("--report", action="store_true", help="บันทึกรายงานช่าง (HTML/CSV/JSON)")
    p.add_argument("--customer", help="ออกใบผลตรวจลูกค้า ระบุชื่อลูกค้า")
    p.add_argument("--customer-phone", default="")
    p = sub.add_parser("record-official", help="บันทึกแอปทางการจากเครื่องสะอาด")
    p.add_argument("package")
    p.add_argument("name", help="ชื่อแอป เช่น \"K PLUS\"")
    p.add_argument("--allow-non-store", action="store_true")
    sub.add_parser("record-baseline", help="บันทึกรายการแอประบบของรุ่นนี้ (จากเครื่องสะอาด)")
    p = sub.add_parser("apk-info", help="วิเคราะห์ไฟล์ APK ในคอม")
    p.add_argument("files", nargs="+")
    for name, h in (("uninstall", "ถอนการติดตั้ง"), ("disable", "ปิดใช้งาน"), ("stop", "หยุดแอป"),
                    ("pull", "ดึง APK เก็บเป็นหลักฐาน"), ("vt", "ตรวจ hash กับ VirusTotal (ตั้ง VT_API_KEY)")):
        sp = sub.add_parser(name, help=h)
        sp.add_argument("package")
    sub.add_parser("admin-settings", help="เปิดหน้าผู้ดูแลอุปกรณ์บนมือถือ")
    sub.add_parser("live-culprit", help="จับแอปตัวการที่กำลังเด้งอยู่บนหน้าจอตอนนี้ (top activity + overlay + logcat)")
    p = sub.add_parser("popups", help="หาแอปที่เด้งโฆษณา/ขึ้นหน้าจอเอง (สแกนก่อนแล้วเฝ้าดู)")
    p.add_argument("--seconds", type=int, default=120, help="เวลาเฝ้าดู (วินาที) ห้ามแตะมือถือระหว่างนี้")
    sub.add_parser("disabled", help="แสดงแอปที่ปิดใช้งานอยู่")
    sp = sub.add_parser("enable", help="เปิดใช้งานแอปที่ปิดไว้คืน")
    sp.add_argument("package")
    p = sub.add_parser("families", help="ค้นฐานข้อมูลตระกูลมัลแวร์ (48 ตระกูล)")
    p.add_argument("query", nargs="?", default="")
    sub.add_parser("finish", help="ปิด debugging บนมือถือ (จบงาน)")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "get-adb":
            print("ADB อยู่ที่:", download_platform_tools(lambda x: print("\r  %d%%" % x, end="")))
            return 0
        if a.cmd == "update-ioc":
            print("ได้ฐานข้อมูล %d แพ็กเกจ" % len(update_ioc()))
            return 0
        if a.cmd == "families":
            from .families import search
            for f in search(a.query):
                print("%s [%s · %s] %s\n  แพร่ทาง: %s\n  วิธีจัดการ: %s%s" % (
                    f["name"], f["type"], f["severity"], f["does"], f["spread"], f["removal"],
                    "" if f["verified"] else "\n  (ข้อมูลเดิม ยังไม่ได้ตรวจซ้ำ)"))
            return 0
        if a.cmd == "apk-info":
            for f in a.files:
                info = analyze_apk(f)
                print("%s\n  ลายเซ็น: %s" % (f, ", ".join(info.schemes) or "-"))
                for c in info.certs:
                    print("  SHA-256: %s\n  ผู้เซ็น: %s%s" % (c.sha256, c.subject,
                                                             ("\n  ⚠ " + c.weak_key_label) if c.weak_key_label else ""))
                if info.hook_libs:
                    print("  ⚠ ไลบรารี hook:", ", ".join(info.hook_libs))
                for e in info.errors:
                    print("  ⚠", e)
            return 0

        adb = Adb(serial=a.serial)
        if a.cmd == "devices":
            devs = adb.devices()
            if not devs:
                print("ไม่พบมือถือ — เปิด USB debugging แล้วเสียบสาย หรือใช้คำสั่ง pair/connect")
            for d in devs:
                print("%-28s %-14s %s" % (d["serial"], d["state"], d["model"]))
            return 0
        if a.cmd == "pair":
            print(adb.pair(a.address, a.code))
            return 0
        if a.cmd == "pair-qr":
            service, password = new_pairing_credentials()
            print(to_ascii(encode_qr(pairing_payload(service, password)).matrix()))
            print()
            print("สแกน QR นี้บนมือถือ:")
            print("การแก้ไขข้อบกพร่องแบบไร้สาย → จับคู่อุปกรณ์ด้วยคิวอาร์โค้ด")
            print("(Android 11 ขึ้นไป, WiFi วงเดียวกับคอมนี้ — ไม่ต้องพิมพ์อะไร)")
            try:
                result = run_qr_pairing(adb, service, password, timeout=a.timeout,
                                        on_status=lambda text: print(text, flush=True))
            except (KeyboardInterrupt, PairingCancelled):
                print("\nยกเลิกแล้ว")
                return 2
            print("%s %s" % (result["status"], result["address"]))
            return 0
        if a.cmd == "connect":
            print(adb.connect(a.address))
            return 0
        if a.cmd == "wifi":
            message, targets = connect_discovered(adb, a.index)
            if message is None:
                print("พบ %d เครื่อง — สั่ง wifi <ลำดับ> เพื่อเชื่อมต่อ เช่น wifi 1" % len(targets))
                for i, service in enumerate(targets, 1):
                    print("%d  %-28s %s" % (i, service.name, service.address))
                return 0
            if len(targets) > 1:
                for i, service in enumerate(targets, 1):
                    mark = ">" if i == a.index else " "
                    print("%s%d  %-28s %s" % (mark, i, service.name, service.address))
            print(message)
            return 0

        _pick_device(adb)
        if a.cmd == "scan":
            res = scan_device(adb, load_ioc(), load_official(), deep=not a.no_deep,
                              progress=lambda p, m: print("  [%3d%%] %s" % (p, m)))
            print("\nเครื่อง: %s %s  Android %s  แพตช์ %s" % (res.device["brand"], res.device["model"],
                                                             res.device["android"], res.device["patch"]))
            for f in res.flags:
                print("%s %s" % (SEV[f.severity], f.text))
            print()
            for r in res.apps:
                if not a.all and r.level == LEVEL_OK:
                    continue
                print("[%s] %s%s  (คะแนน %d, ติดตั้งจาก: %s)" % (
                    r.level, r.package, (" — " + r.official_name) if r.official_name else "", r.score,
                    r.installer_label))
                for reason in r.reasons:
                    print("    %s %s" % ("+%d" % reason.points if reason.points else " ·", reason.text))
                if r.profile and r.level in (LEVEL_DANGER, LEVEL_HIGH):
                    print("    → เข้าข่าย %s: %s" % (r.profile["title"], " → ".join(r.profile["steps"])))
            counts = res.counts()
            print("\nสรุป: " + "  ".join("%s %d" % kv for kv in counts.items()))
            if a.report:
                print("รายงานช่าง:", export_technician(res))
            if a.customer:
                print("ใบผลตรวจลูกค้า:", export_customer(res, {"name": a.customer, "phone": a.customer_phone},
                                                          load_settings()))
            if res.incomplete:
                print("⚠ สแกนไม่ครบ — ต่อสายใหม่แล้วสแกนซ้ำ", file=sys.stderr)
                return 3
            return 1 if counts[LEVEL_DANGER] else 0
        if a.cmd == "record-official":
            print(record_official(adb, a.package, a.name, a.allow_non_store))
        elif a.cmd == "record-baseline":
            print(record_baseline(adb, adb.device_info()))
        elif a.cmd == "uninstall":
            print(actions.uninstall_app(adb, a.package))
        elif a.cmd == "disable":
            print(actions.disable_app(adb, a.package))
        elif a.cmd == "stop":
            print(actions.force_stop(adb, a.package))
        elif a.cmd == "pull":
            print(actions.pull_evidence(adb, a.package))
        elif a.cmd == "vt":
            key = os.environ.get("VT_API_KEY")
            if not key:
                raise AdbError("ตั้งค่าตัวแปร VT_API_KEY ก่อน (สมัครฟรีที่ virustotal.com)")
            print(actions.virustotal_check(adb, a.package, key))
        elif a.cmd == "live-culprit":
            from .popups import capture_live_culprit
            snap = capture_live_culprit(adb)
            print("หน้าจอตอนนี้:", snap.top_pkg or "-")
            if snap.overlays:
                print("Overlay:", ", ".join(snap.overlays))
            if snap.browser_spam_count:
                print("⚠ พบสแปมแจ้งเตือนจากเว็บในเบราว์เซอร์:", snap.browser_spam_count)
            for c in snap.candidates:
                print("[%s] %s (%s) — %s" % (c.role, c.package, "ผู้ใช้" if c.is_user_app else "ระบบ", c.detail))
        elif a.cmd == "popups":
            from .popups import apply_evidence, watch
            res = scan_device(adb, load_ioc(), load_official(), deep=False, log=lambda *_: None)
            print("วางมือถือไว้ อย่าแตะ — เฝ้าดู %d วินาที" % a.seconds)
            ev = watch(adb, a.seconds, progress=lambda p, m: print("\r  " + m, end=""))
            print()
            hits = apply_evidence(res, ev)
            if not hits:
                print("ไม่พบแอปที่เด้งขึ้นหน้าจอเอง (เฝ้าดู %d รอบ)" % ev.samples)
            for r in sorted(hits, key=lambda x: -x.score):
                print("[%s] %s (คะแนน %d)" % (r.level, r.package, r.score))
                for reason in r.reasons:
                    if reason.key.startswith("popup_"):
                        print("    %s %s" % ("+%d" % reason.points if reason.points else " ·", reason.text))
        elif a.cmd == "disabled":
            pkgs = actions.list_disabled(adb)
            print("\n".join(pkgs) if pkgs else "ไม่มีแอปที่ปิดใช้งานอยู่")
        elif a.cmd == "enable":
            print(actions.enable_app(adb, a.package))
        elif a.cmd == "admin-settings":
            print(actions.open_device_admin_settings(adb))
        elif a.cmd == "finish":
            print(actions.finish_session(adb))
        return 0
    except (AdbError, OSError, ValueError) as e:   # รวมอินเทอร์เน็ตใช้ไม่ได้ / ไฟล์ / ข้อมูลเสีย
        print("ผิดพลาด:", friendly_error(e), file=sys.stderr)
        return 2
