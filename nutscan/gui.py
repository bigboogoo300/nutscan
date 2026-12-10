# -*- coding: utf-8 -*-
"""หน้าจอโปรแกรม NutScan (tkinter — มากับ Python บน Windows/Mac อยู่แล้ว)"""

import os
import re
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk

from . import actions
from .adb import Adb, AdbError, download_platform_tools
from .config import (APP_NAME, APP_VERSION, IS_WINDOWS, LEVEL_DANGER, LEVEL_HIGH, LEVEL_OK, LEVEL_ORDER,
                     LEVEL_SUSPECT)
from .ioc import load_ioc, update_ioc
from .reference import load_official, load_settings, record_baseline, record_official, save_settings
from .report import export_customer, export_technician
from .scanner import deep_check

CONNECT_HELP = """วิธีเชื่อมต่อมือถือ

เตรียม: ตั้งค่า > เกี่ยวกับโทรศัพท์ > กด "หมายเลขบิลด์" 7 ครั้ง
Samsung (One UI 6+): ปิด Auto Blocker ชั่วคราวก่อน
Xiaomi: เปิด "USB debugging (Security settings)" ด้วย
OPPO/realme: อาจต้องเปิด "Disable permission monitoring"

แบบสาย USB
1) ตัวเลือกสำหรับนักพัฒนา > เปิด "การแก้จุดบกพร่อง USB"
2) เสียบสาย > ปลดล็อกจอ > กด "อนุญาต" > กด "รีเฟรช"

แบบ WiFi (Android 11+, WiFi วงเดียวกัน)
1) เปิด "การแก้จุดบกพร่องแบบไร้สาย" > "จับคู่อุปกรณ์ด้วยรหัส"
2) ใส่ IP:พอร์ต + รหัส 6 หลัก ในช่อง "จับคู่" แล้วกดจับคู่
3) ใส่ IP:พอร์ต จากหน้าหลักของการแก้จุดบกพร่องแบบไร้สาย
   (คนละพอร์ตกับตอนจับคู่) ในช่อง "เชื่อมต่อ" แล้วกดเชื่อมต่อ"""

STEPS_HELP = """ขั้นตอนช่างหน้าร้าน (15–30 นาที)

A — รับเครื่อง (ก่อนแตะอะไร)
• ถามลูกค้า: เพิ่งลงแอปจากลิงก์ไหม มีใครโทรมาให้กดอะไร เงินหายหรือยัง (จดเวลา)
• เปิดโหมดเครื่องบินทันที เพื่อตัดการควบคุมจากระยะไกล
• เงินหาย → ให้ลูกค้าโทรธนาคารจากเบอร์อื่น แล้วแจ้ง 1441 / thaipoliceonline.go.th
• ถ่ายรูปแชทที่ส่งลิงก์และชื่อแอปเก็บไว้ ก่อนลบอะไร
• ให้ลูกค้าเซ็นยินยอม และแจ้งว่าอาจต้องรีเซ็ตเครื่อง

B — เชื่อมต่อ ADB (ปุ่ม 'วิธีเชื่อมต่อ')

C — สแกน แล้วดูตามลำดับ
• ธงระดับเครื่อง (กรอบบน) • แอประดับ อันตราย/เสี่ยงสูง
• แอปที่ติดตั้งใกล้เวลาที่ลูกค้าเล่า = ผู้ต้องสงสัยอันดับแรก
• แอปธนาคารที่ไม่ได้ลงจาก Play Store หรือลายเซ็นไม่ตรง = ตัวดัดแปลง

D — กำจัดและคืนเครื่อง
• ดึง APK เก็บหลักฐานก่อนลบ (ถ้าลูกค้าจะแจ้งความ)
• ปิด Accessibility ของแอป → ถอน  |  ถอนไม่ได้ → ยกเลิกผู้ดูแลอุปกรณ์ / Safe Mode
• แอปเด้งกลับ → ปิดใช้งานก่อนแล้วค่อยถอน
• แอปธนาคารถูกดัดแปลง → ลบแล้วลงใหม่จาก Play Store เท่านั้น
• แอประบบแปลกปลอม (เฟิร์มแวร์) → รีเซ็ตไม่หาย ต้องแฟลชรอมทางการ
• สแกนซ้ำ → ออกใบผลตรวจ → กด 'จบงาน' (ปิด debugging)"""


def friendly_error(err):
    """แปลง error ทางเทคนิคเป็นข้อความที่ช่างอ่านแล้วรู้ว่าต้องทำอะไร"""
    import socket
    import urllib.error
    if isinstance(err, AdbError):
        return str(err)
    if isinstance(err, (urllib.error.URLError, socket.timeout, ConnectionError)):
        return ("เชื่อมต่ออินเทอร์เน็ตไม่ได้ — ตรวจสาย LAN/WiFi ของคอม หรือไฟร์วอลล์ แล้วลองใหม่\n\n(%s)"
                % getattr(err, "reason", err))
    if isinstance(err, PermissionError):
        return ("บันทึกไฟล์ไม่ได้ (ไม่มีสิทธิ์เขียนโฟลเดอร์) — ย้ายโฟลเดอร์ NutScan ไปไว้ที่ C:\\NutScan "
                "หรือ Desktop แล้วเปิดใหม่\n\n(%s)" % err)
    if isinstance(err, OSError):
        return "เกิดข้อผิดพลาดกับไฟล์หรือดิสก์: %s" % err
    return "เกิดข้อผิดพลาด: %s: %s" % (type(err).__name__, err)


class NutScanApp:
    def __init__(self, root):
        self.root = root
        self.adb = Adb()
        self.result = None
        self.iocs = None
        self.official = load_official()
        self.settings = load_settings()
        self.log_actions = actions.ActionLog()
        self.vt_key = os.environ.get("VT_API_KEY", "")
        self.busy = False
        self._build()
        self.log("%s %s — คัดกรองเบื้องต้น ผลไม่เจอไม่ได้แปลว่าปลอดภัย 100%%" % (APP_NAME, APP_VERSION))
        self.log("แอปทางการที่บันทึกไว้: %d แอป" % len(self.official))
        if self.adb.path:
            root.after(300, self.refresh_devices)
        else:
            self.log("ยังไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB'")

    # ------------------------------------------------------------------ #
    def _build(self):
        r = self.root
        r.title("%s %s — ตรวจแอปดูดเงิน/มัลแวร์บนมือถือ Android" % (APP_NAME, APP_VERSION))
        r.geometry("1220x840")
        r.minsize(980, 680)
        try:
            ttk.Style().theme_use("vista" if IS_WINDOWS else "clam")
        except tk.TclError:
            pass
        self.status_var = tk.StringVar(value="พร้อม")
        self.progress_var = tk.IntVar(value=0)

        # ---- ส่วนล่าง (วางก่อนเพื่อไม่ให้ถูกดันตกจอ) ----
        ttk.Label(r, textvariable=self.status_var, anchor="w").pack(side="bottom", fill="x", padx=10, pady=(2, 6))
        self.logbox = tk.Text(r, height=5, state="disabled", background="#1e1e1e", foreground="#d4d4d4",
                              padx=6, pady=4, font="TkDefaultFont")
        self.logbox.pack(side="bottom", fill="x", padx=10)
        self._build_actions()

        # ---- 1. เชื่อมต่อ ----
        f1 = ttk.LabelFrame(r, text=" 1. เชื่อมต่อมือถือ ")
        f1.pack(fill="x", padx=10, pady=(8, 4))
        row = ttk.Frame(f1)
        row.pack(fill="x", padx=8, pady=4)
        ttk.Label(row, text="มือถือ:").pack(side="left")
        self.device_var = tk.StringVar()
        self.device_cb = ttk.Combobox(row, textvariable=self.device_var, width=46, state="readonly")
        self.device_cb.pack(side="left", padx=6)
        ttk.Button(row, text="รีเฟรช", command=self.refresh_devices).pack(side="left")
        ttk.Button(row, text="วิธีเชื่อมต่อ", command=lambda: self.info_window("วิธีเชื่อมต่อ", CONNECT_HELP)).pack(
            side="left", padx=4)
        ttk.Button(row, text="ขั้นตอนช่าง", command=lambda: self.info_window("ขั้นตอนช่าง", STEPS_HELP)).pack(
            side="left")
        ttk.Button(row, text="ตั้งค่าร้าน", command=self.edit_settings).pack(side="right")
        ttk.Button(row, text="ดาวน์โหลด ADB", command=self.get_adb).pack(side="right", padx=4)

        row2 = ttk.Frame(f1)
        row2.pack(fill="x", padx=8, pady=(0, 6))
        ttk.Label(row2, text="WiFi — จับคู่ IP:พอร์ต").pack(side="left")
        self.pair_addr = ttk.Entry(row2, width=20)
        self.pair_addr.pack(side="left", padx=4)
        ttk.Label(row2, text="รหัส").pack(side="left")
        self.pair_code = ttk.Entry(row2, width=8)
        self.pair_code.pack(side="left", padx=4)
        ttk.Button(row2, text="จับคู่", command=self.do_pair).pack(side="left", padx=(0, 16))
        ttk.Label(row2, text="เชื่อมต่อ IP:พอร์ต").pack(side="left")
        self.conn_addr = ttk.Entry(row2, width=20)
        self.conn_addr.pack(side="left", padx=4)
        ttk.Button(row2, text="เชื่อมต่อ", command=self.do_connect).pack(side="left")

        # ---- 2. สแกน ----
        f2 = ttk.LabelFrame(r, text=" 2. สแกน ")
        f2.pack(fill="both", expand=True, padx=10, pady=4)
        bar = ttk.Frame(f2)
        bar.pack(fill="x", padx=8, pady=4)
        self.deep_var = tk.BooleanVar(value=True)
        self.only_risky = tk.BooleanVar(value=True)
        self.summary_var = tk.StringVar(value="ยังไม่ได้สแกน")
        ttk.Button(bar, text="▶ เริ่มสแกน", command=self.do_scan).pack(side="left")
        ttk.Checkbutton(bar, text="ตรวจเชิงลึก (ดึง APK ตรวจลายเซ็น)", variable=self.deep_var).pack(side="left", padx=6)
        ttk.Checkbutton(bar, text="เฉพาะแอปที่น่าสงสัย", variable=self.only_risky,
                        command=self.fill_tree).pack(side="left")
        ttk.Button(bar, text="อัปเดตฐานข้อมูล", command=self.do_update_ioc).pack(side="left", padx=6)
        ttk.Progressbar(bar, variable=self.progress_var, maximum=100, length=150).pack(side="left", padx=6)
        ttk.Label(bar, textvariable=self.summary_var, font=("", 10, "bold")).pack(side="left", padx=6)

        self.flagbox = tk.Text(f2, height=5, state="disabled", wrap="word", padx=6, pady=3,
                               font="TkDefaultFont", background="#fafafa")
        for tag, color in (("high", "#c62828"), ("warn", "#e65100"), ("info", "#455a64"), ("ok", "#2e7d32")):
            self.flagbox.tag_configure(tag, foreground=color)
        self.flagbox.pack(fill="x", padx=8, pady=(0, 4))

        pane = ttk.PanedWindow(f2, orient="horizontal")
        pane.pack(fill="both", expand=True, padx=8, pady=(0, 6))
        tf = ttk.Frame(pane)
        cols = ("ระดับ", "คะแนน", "แอป", "ติดตั้งจาก", "เหตุผลหลัก")
        self.tree = ttk.Treeview(tf, columns=cols, show="headings", selectmode="browse", height=8)
        for c, w in zip(cols, (75, 62, 250, 150, 330)):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor="w", stretch=(c == "เหตุผลหลัก"))
        self.tree.tag_configure(LEVEL_DANGER, background="#ffcdd2")
        self.tree.tag_configure(LEVEL_HIGH, background="#ffe0b2")
        self.tree.tag_configure(LEVEL_SUSPECT, background="#fff9c4")
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        pane.add(tf, weight=3)
        self.detail = tk.Text(pane, wrap="word", width=42, height=8, state="disabled", padx=8, pady=6,
                              font="TkDefaultFont")
        pane.add(self.detail, weight=2)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        self.tree.bind("<Double-1>", lambda e: self._search_app())

    def _build_actions(self):
        f3 = ttk.LabelFrame(self.root, text=" 3. จัดการ ")
        f3.pack(side="bottom", fill="x", padx=10, pady=4)
        rows = [
            [("🗑 ถอนการติดตั้ง", self.act_uninstall), ("⏸ ปิดใช้งาน", self.act_disable),
             ("■ หยุดแอป", lambda: self.app_action(actions.force_stop, "หยุดแอป")),
             ("🔒 ถอนสิทธิ์อันตราย", self.act_revoke),
             ("📱 ข้อมูลแอปบนมือถือ", lambda: self.app_action(actions.open_app_info, None)),
             ("🛡 หน้าผู้ดูแลอุปกรณ์", lambda: self.device_action(actions.open_device_admin_settings)),
             ("♿ หน้า Accessibility", lambda: self.device_action(actions.open_accessibility_settings))],
            [("🔬 ตรวจเชิงลึกแอปนี้", self.act_deep), ("🔎 VirusTotal", self.act_vt),
             ("💾 ดึง APK เก็บหลักฐาน", lambda: self.app_action(actions.pull_evidence, "ดึง APK เป็นหลักฐาน")),
             ("⭐ บันทึกเป็นแอปทางการ", self.act_record_official),
             ("📋 บันทึกแอประบบของรุ่นนี้", self.act_record_baseline)],
            [("📄 รายงานช่าง", self.act_tech_report), ("🧾 ใบผลตรวจลูกค้า", self.act_customer_report)],
        ]
        for i, items in enumerate(rows):
            fr = ttk.Frame(f3)
            fr.pack(fill="x", padx=8, pady=(4 if i == 0 else 0, 4))
            for text, cmd in items:
                ttk.Button(fr, text=text, command=cmd).pack(side="left", padx=2)
            if i == 2:
                ttk.Button(fr, text="⏻ จบงาน (ปิด debugging)", command=self.act_finish).pack(side="right", padx=2)

    # ------------------------------------------------------------------ #
    def log(self, msg):
        def _do():
            self.logbox.configure(state="normal")
            self.logbox.insert("end", time.strftime("%H:%M:%S  ") + str(msg) + "\n")
            self.logbox.see("end")
            self.logbox.configure(state="disabled")
        self.root.after(0, _do)

    def run_bg(self, work, done=None, busy_text="กำลังทำงาน..."):
        if self.busy:
            messagebox.showinfo(APP_NAME, "รอให้งานก่อนหน้าเสร็จก่อน")
            return
        self.busy = True
        self.status_var.set(busy_text)

        def _thread():
            try:
                res, err = work(), None
            except Exception as e:  # noqa: BLE001
                res, err = None, e

            def _finish():
                self.busy = False
                self.status_var.set("พร้อม")
                if err:
                    msg = friendly_error(err)
                    self.log("ผิดพลาด: %s" % msg.splitlines()[0])
                    messagebox.showerror(APP_NAME, msg)
                elif done:
                    done(res)
            self.root.after(0, _finish)
        threading.Thread(target=_thread, daemon=True).start()

    def info_window(self, title, text):
        w = tk.Toplevel(self.root)
        w.title(title)
        t = tk.Text(w, wrap="word", width=78, height=30, padx=12, pady=10, font="TkDefaultFont")
        t.insert("1.0", text)
        t.configure(state="disabled")
        t.pack(fill="both", expand=True)
        ttk.Button(w, text="ปิด", command=w.destroy).pack(pady=6)

    def device(self):
        if not self.adb.path:
            raise AdbError("ไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB' ก่อน")
        sel = self.device_var.get().split("  ")[0].strip()
        if not sel:
            raise AdbError("ยังไม่ได้เลือกมือถือ — เชื่อมต่อแล้วกด 'รีเฟรช'")
        self.adb.serial = sel
        return self.adb

    def selected(self):
        sel = self.tree.selection()
        if not sel or not self.result:
            messagebox.showinfo(APP_NAME, "เลือกแอปในตารางก่อน")
            return None
        return self.result.find(self.tree.item(sel[0], "values")[2].split("  ")[0])

    # ------------------------------ เชื่อมต่อ ----------------------------- #
    def refresh_devices(self):
        def done(devs):
            items = ["%s  [%s] %s" % (d["serial"], d["state"], d["model"]) for d in devs]
            self.device_cb["values"] = items
            ready = [i for i, d in zip(items, devs) if d["state"] == "device"]
            if ready:
                if self.device_var.get() not in items:
                    self.device_var.set(ready[0])
                self.log("พบมือถือ %d เครื่อง" % len(devs))
            else:
                self.device_var.set("")
                if any(d["state"] == "unauthorized" for d in devs):
                    self.log("มือถือยังไม่อนุญาต — ปลดล็อกจอแล้วกด 'อนุญาต' จากนั้นกดรีเฟรช")
                else:
                    self.log("ไม่พบมือถือ — ดู 'วิธีเชื่อมต่อ' (Samsung: ปิด Auto Blocker ก่อน)")
        self.run_bg(self.adb.devices, done, "กำลังค้นหามือถือ...")

    def get_adb(self):
        if not messagebox.askyesno(APP_NAME, "ดาวน์โหลด ADB (platform-tools) จาก Google ประมาณ 7–15 MB?"):
            return

        def done(path):
            self.adb = Adb(path)
            self.log("ติดตั้ง ADB แล้ว: " + path)
            self.refresh_devices()
        self.run_bg(lambda: download_platform_tools(lambda p: self.root.after(0, lambda: self.progress_var.set(p))),
                    done, "กำลังดาวน์โหลด ADB...")

    def do_pair(self):
        addr, code = self.pair_addr.get().strip(), self.pair_code.get().strip()
        if not addr or not code:
            messagebox.showinfo(APP_NAME, "ใส่ IP:พอร์ต และรหัส 6 หลักจากหน้า 'จับคู่อุปกรณ์ด้วยรหัส'")
            return

        def done(out):
            self.log(out)
            self.log("จับคู่แล้ว → ใส่ IP:พอร์ต ของหน้าหลักในช่อง 'เชื่อมต่อ'")
            self.conn_addr.delete(0, "end")
            self.conn_addr.insert(0, addr.split(":")[0] + ":")
        self.run_bg(lambda: self.adb.pair(addr, code), done, "กำลังจับคู่...")

    def do_connect(self):
        addr = self.conn_addr.get().strip()
        if not re.match(r"^[\w.\-]+:\d+$", addr):
            messagebox.showinfo(APP_NAME, "ใส่ในรูปแบบ 192.168.1.50:41234")
            return
        self.run_bg(lambda: self.adb.connect(addr), lambda out: (self.log(out), self.refresh_devices()),
                    "กำลังเชื่อมต่อ...")

    # ------------------------------ สแกน -------------------------------- #
    def do_scan(self):
        deep = self.deep_var.get()

        def work():
            from .scanner import scan_device
            adb = self.device()
            if self.iocs is None:
                self.iocs = load_ioc(log=self.log)
            self.official = load_official()
            return scan_device(adb, self.iocs, self.official, deep=deep, log=self.log,
                               progress=lambda p, m: self.root.after(
                                   0, lambda: (self.progress_var.set(p), self.status_var.set(m))))

        def done(res):
            # เก็บรายการที่ร้านลบ/ปิดไว้ เมื่อสแกนซ้ำเครื่องเดิม (ใช้ในใบผลตรวจ) — ล้างเมื่อเปลี่ยนเครื่อง
            if not self.result or self.result.device.get("serial") != res.device.get("serial"):
                self.log_actions = actions.ActionLog()
            self.result = res
            d = res.device
            self.log("เครื่อง: %s %s · Android %s · แพตช์ %s" % (d["brand"], d["model"], d["android"], d["patch"]))
            self.fill_flags()
            self.fill_tree()
            c = res.counts()
            self.summary_var.set("อันตราย %d · เสี่ยงสูง %d · น่าสงสัย %d · ปกติ %d" % tuple(c.values()))
            self.log("สแกนเสร็จ: " + self.summary_var.get())
            if res.incomplete:
                messagebox.showwarning(APP_NAME, "สแกนไม่ครบ — ตรวจไม่ได้: %s\n\nมือถืออาจหลุดหรือไม่ตอบ "
                                       "ต่อสายใหม่แล้วกดสแกนอีกครั้ง\nห้ามใช้ผลนี้สรุปว่าเครื่องปลอดภัย"
                                       % ", ".join(res.failed_checks))
            elif c[LEVEL_DANGER]:
                messagebox.showwarning(APP_NAME, "พบแอประดับอันตราย %d แอป\n\n"
                                       "ก่อนลบ: ดึง APK เก็บหลักฐาน และให้ลูกค้าติดต่อธนาคาร\n"
                                       "ถ้าเป็นแอปแอบติดตาม คนติดตั้งอาจรู้ตัวเมื่อแอปหายไป" % c[LEVEL_DANGER])
        self.run_bg(work, done, "กำลังสแกน...")

    def do_update_ioc(self):
        def done(iocs):
            self.iocs = iocs
            self.log("อัปเดตฐานข้อมูล stalkerware แล้ว: %d แพ็กเกจ" % len(iocs))
        self.run_bg(update_ioc, done, "กำลังอัปเดตฐานข้อมูล...")

    def fill_flags(self):
        self.flagbox.configure(state="normal")
        self.flagbox.delete("1.0", "end")
        icons = {"high": "⚠ ", "warn": "! ", "info": "• ", "ok": "✓ "}
        for f in self.result.flags:
            self.flagbox.insert("end", icons[f.severity] + f.text + "\n", f.severity)
        self.flagbox.configure(state="disabled")

    def fill_tree(self):
        self.tree.delete(*self.tree.get_children())
        if not self.result:
            return
        self.result.apps.sort(key=lambda a: (LEVEL_ORDER[a.level], -a.score, a.package))
        for a in self.result.apps:
            if self.only_risky.get() and a.level == LEVEL_OK:
                continue
            main = [r for r in a.reasons if r.points] or a.reasons
            short = max(main, key=lambda r: r.points).text if main else "-"
            name = a.package + (("  (%s)" % a.official_name) if a.official_name else "")
            self.tree.insert("", "end", values=(a.level, a.score, name, a.installer_label, short), tags=(a.level,))

    def show_detail(self):
        sel = self.tree.selection()
        if not sel or not self.result:
            return
        a = self.result.find(self.tree.item(sel[0], "values")[2].split("  ")[0])
        if not a:
            return
        lines = ["แอป: " + a.package]
        if a.official_name:
            lines.append("แอปทางการ: " + a.official_name)
        lines += ["ระดับ: %s (คะแนน %d)" % (a.level, a.score), "ติดตั้งจาก: " + a.installer_label,
                  "เวอร์ชัน: " + (a.version or "-"), "ติดตั้งเมื่อ: " + (a.first_install or "-"), "", "เหตุผล:"]
        lines += ["  • %s%s" % (r.text, " (+%d)" % r.points if r.points else "") for r in a.reasons] or ["  -"]
        if a.deep.get("certs"):
            c = a.deep["certs"][0]
            lines += ["", "ตรวจเชิงลึก: ลายเซ็น " + "/".join(a.deep.get("schemes", [])),
                      "  ผู้เซ็น: " + (c["subject"] or "-"), "  SHA-256: " + c["sha256"]]
        elif a.deep.get("error"):
            lines += ["", "ตรวจเชิงลึกไม่ได้: " + a.deep["error"]]
        lines += ["", "ดับเบิลคลิกแถว = ค้นชื่อแอปใน Google"]
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "\n".join(lines))
        self.detail.configure(state="disabled")

    def _search_app(self):
        a = self.selected()
        if a:
            webbrowser.open("https://www.google.com/search?q=%22" + a.package + "%22")

    # ------------------------------ จัดการ ------------------------------ #
    def app_action(self, fn, log_label, confirm=None, remove_row=False):
        a = self.selected()
        if not a:
            return
        if confirm and not messagebox.askyesno(APP_NAME, confirm % a.package):
            return

        def done(msg):
            self.log(msg)
            if log_label:
                self.log_actions.add(log_label, a.package, msg)
            if remove_row:
                self.result.apps = [x for x in self.result.apps if x.package != a.package]
                self.fill_tree()
            messagebox.showinfo(APP_NAME, msg)

        def work():
            try:
                return fn(self.device(), a.package)
            except AdbError as e:
                if log_label:
                    self.log_actions.add(log_label, a.package, str(e).splitlines()[0], ok=False)
                raise
        self.run_bg(work, done)

    def device_action(self, fn):
        self.run_bg(lambda: fn(self.device()), lambda m: (self.log(m), messagebox.showinfo(APP_NAME, m)))

    def act_uninstall(self):
        self.app_action(actions.uninstall_app, "ถอนการติดตั้ง",
                        "ถอนการติดตั้ง %s ?\n\nถ้าลูกค้าจะแจ้งความ ให้ 'ดึง APK เก็บหลักฐาน' ก่อน", remove_row=True)

    def act_disable(self):
        self.app_action(actions.disable_app, "ปิดใช้งาน", "ปิดใช้งาน %s ?")

    def act_revoke(self):
        a = self.selected()
        if a and messagebox.askyesno(APP_NAME, "ถอนสิทธิ์อันตรายของ %s ?" % a.package):
            self.run_bg(lambda: actions.revoke_risky(self.device(), a),
                        lambda m: (self.log(m), self.log_actions.add("ถอนสิทธิ์", a.package, m),
                                   messagebox.showinfo(APP_NAME, m)))

    def act_deep(self):
        a = self.selected()
        if not a:
            return

        def done(_):
            self.fill_tree()
            self.show_detail()
            self.log("ตรวจเชิงลึก %s แล้ว: %s (คะแนน %d)" % (a.package, a.level, a.score))
        self.run_bg(lambda: deep_check(self.device(), a, load_official(), self.log), done, "กำลังดึง APK มาตรวจ...")

    def act_vt(self):
        a = self.selected()
        if not a:
            return
        if not self.vt_key:
            key = simpledialog.askstring(APP_NAME, "ใส่ VirusTotal API key (สมัครฟรีที่ virustotal.com)\n"
                                         "ส่งไปแค่ค่า hash ของไฟล์ ไม่ได้อัปโหลดแอป", show="*", parent=self.root)
            if not key:
                return
            self.vt_key = key.strip()
        self.run_bg(lambda: actions.virustotal_check(self.device(), a.package, self.vt_key),
                    lambda m: (self.log(m), messagebox.showinfo("VirusTotal", m)), "กำลังตรวจกับ VirusTotal...")

    def act_record_official(self):
        a = self.selected()
        if not a:
            return
        name = simpledialog.askstring(APP_NAME, "บันทึก %s เป็นแอปทางการ\n\nใช้กับเครื่องสะอาดที่ลงแอปจาก Play Store "
                                      "เท่านั้น\nชื่อแอป (เช่น K PLUS):" % a.package, parent=self.root)
        if not name:
            return

        def done(msg):
            self.official = load_official()
            self.log(msg)
            messagebox.showinfo(APP_NAME, msg)
        self.run_bg(lambda: record_official(self.device(), a.package, name.strip()), done, "กำลังบันทึกลายเซ็น...")

    def act_record_baseline(self):
        if not messagebox.askyesno(APP_NAME, "บันทึกรายการแอประบบของเครื่องนี้เป็นค่าอ้างอิงของรุ่นนี้?\n\n"
                                   "ทำกับเครื่องสะอาด (เครื่องใหม่/รอมทางการ) เท่านั้น"):
            return
        self.run_bg(lambda: record_baseline(self.device(), self.device().device_info()),
                    lambda m: (self.log(m), messagebox.showinfo(APP_NAME, m)))

    def act_tech_report(self):
        if not self.result:
            messagebox.showinfo(APP_NAME, "สแกนก่อน")
            return
        path = export_technician(self.result, self.log_actions.items)
        self.log("บันทึกรายงานช่าง: %s (+ .csv .json)" % path)
        webbrowser.open(Path(path).as_uri())

    def act_customer_report(self):
        if not self.result:
            messagebox.showinfo(APP_NAME, "สแกนก่อน")
            return
        if not self.settings.get("shop"):
            self.edit_settings()
        w = tk.Toplevel(self.root)
        w.title("ใบผลตรวจลูกค้า")
        entries = {}
        for i, (key, label) in enumerate((("name", "ชื่อลูกค้า"), ("phone", "เบอร์โทร"))):
            ttk.Label(w, text=label).grid(row=i, column=0, padx=8, pady=6, sticky="e")
            e = ttk.Entry(w, width=34)
            e.grid(row=i, column=1, padx=8, pady=6)
            entries[key] = e

        def ok():
            cust = {k: e.get().strip() for k, e in entries.items()}
            w.destroy()
            path = export_customer(self.result, cust, self.settings, self.log_actions.items)
            self.log("ออกใบผลตรวจลูกค้า: " + path)
            webbrowser.open(Path(path).as_uri())
        ttk.Button(w, text="ออกใบผลตรวจ", command=ok).grid(row=2, column=1, sticky="e", padx=8, pady=8)
        entries["name"].focus_set()

    def edit_settings(self):
        w = tk.Toplevel(self.root)
        w.title("ตั้งค่าร้าน")
        fields = (("shop", "ชื่อร้าน"), ("branch", "สาขา"), ("phone", "เบอร์ร้าน"), ("technician", "ชื่อช่าง"))
        entries = {}
        for i, (key, label) in enumerate(fields):
            ttk.Label(w, text=label).grid(row=i, column=0, padx=8, pady=5, sticky="e")
            e = ttk.Entry(w, width=34)
            e.insert(0, self.settings.get(key, ""))
            e.grid(row=i, column=1, padx=8, pady=5)
            entries[key] = e

        def save():
            self.settings = {k: e.get().strip() for k, e in entries.items()}
            save_settings(self.settings)
            self.log("บันทึกการตั้งค่าร้านแล้ว")
            w.destroy()
        ttk.Button(w, text="บันทึก", command=save).grid(row=len(fields), column=1, sticky="e", padx=8, pady=8)
        w.transient(self.root)
        w.grab_set()
        self.root.wait_window(w)

    def act_finish(self):
        if not messagebox.askyesno(APP_NAME, "จบงาน: ปิด Wireless/USB debugging และ Developer options บนมือถือ?\n"
                                   "(ทำหลังออกใบผลตรวจแล้ว)"):
            return

        def work():
            adb = self.device()
            brand = (self.result.device.get("brand", "") if self.result else "").lower()
            msg = actions.finish_session(adb)
            try:
                self.adb.disconnect()
            except AdbError:
                pass
            if brand == "samsung":
                msg += "\n\nSamsung: อย่าลืมเปิด Auto Blocker คืน"
            return msg
        self.run_bg(work, lambda m: (self.log(m), self.device_cb.set(""), messagebox.showinfo(APP_NAME, m)))


def run():
    root = tk.Tk()
    NutScanApp(root)
    root.mainloop()
