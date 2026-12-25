# -*- coding: utf-8 -*-
"""หน้าจอโปรแกรม NutScan (tkinter — มากับ Python บน Windows/Mac อยู่แล้ว)"""

import os
import queue
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from . import actions, apkinfo, appkind, families, popups, reported_apps
from .adb import Adb, AdbError, download_platform_tools
from .qrcode import encode as encode_qr, new_pairing_credentials, pairing_payload
from .wifi_adb import (STATUS_DONE, STATUS_WAIT, PairingCancelled, connect_target, discover_connect_targets,
                       normalize_endpoint, run_qr_pairing)
from .config import (APP_NAME, APP_VERSION, DATA_DIR, EVIDENCE_DIR, HOME_DIR, ICON_ICO, ICON_PNG, IS_WINDOWS,
                     LEVEL_DANGER, LEVEL_HIGH, LEVEL_OK, LEVEL_ORDER, LEVEL_SUSPECT, REPORT_DIR)
from .errors import friendly_error
from . import safemode
from .ioc import load_ioc, update_ioc
from .reference import load_official, load_settings, record_baseline, record_official, save_settings
from .report import export_customer, export_technician
from .scanner import deep_check
from .screen_mirror import (EMBED_VIEW_H, EMBED_VIEW_W, LiveScreenPane, MIRROR_COL_HIDDEN, MIRROR_COL_W,
                            selected_ready_serial)

# --------------------------------------------------------------------------- #
#  สีและตัวอักษร
# --------------------------------------------------------------------------- #
THEMES = {
    # ธีมเขียว (ค่าเริ่มต้น)
    "green": dict(
        BRAND="#0b6e4f", BRAND_DARK="#0a4f3a", BRAND_SOFT="#e3f2ec", BRAND_HOVER="#0d5f46", ACCENT_FG="#ffffff",
        HEADER_BG="#0b6e4f", HEADER_SUB="#cfe8dd", HEADER_TEXT="#e8f5ef", HEADER_BTN="#0a4f3a",
        HEADER_BTN_HOVER="#0d5f46", HEADER_BTN_FG="#ffffff", LOGO_BG="#ffffff", LOGO_FG="#0b6e4f",
        BG="#f2f4f7", CARD="#ffffff", LINE="#dde3ea", INK="#1f2933", MUTED="#66727f",
        BTN="#e9edf2", BTN_HOVER="#dde3e9", BTN_PRESS="#d5dbe2", BTN_DIS="#f1f3f5", DIS_FG="#a6adb4",
        DANGER_BG="#fdecec", DANGER_FG="#b71c1c", DANGER_HOVER="#f8d3d3", SOFT_FG="#0a4f3a", SOFT_HOVER="#cfe8dd",
        FIELD="#ffffff", SELECT="#cfe3f7", HEAD_BG="#eef2f6", HEAD_HOVER="#e3e9ef", TROUGH="#e3e8ed",
        LOG_BG="#1e2a2f", LOG_FG="#d6e2e7", STEP_OFF="#e6eaee", STEP_OFF_FG="#8a949e", STEP_SEP="#a6adb4",
        DOT_OFF="#b0b7be", DOT_OK="#2e7d32", DOT_WARN="#e0a800", TIP_BG="#263238",
        QR_DARK="#000000", QR_LIGHT="#ffffff",
        LEVEL_STYLE={LEVEL_DANGER: ("#c62828", "#fdecec", "#fde4e4"), LEVEL_HIGH: ("#d84315", "#fff1e8", "#ffeadd"),
                     LEVEL_SUSPECT: ("#9a6b00", "#fff8e1", "#fff6d6"), LEVEL_OK: ("#2e7d32", "#ecf7ee", "#ffffff")},
        FLAG_COLORS={"high": "#c62828", "warn": "#d84315", "info": "#66727f", "ok": "#2e7d32"}),
    # ธีมส้ม-ดำ (สีเดียวกับ NutScan ตัวเดิม)
    "orange": dict(
        BRAND="#FF7A00", BRAND_DARK="#CC6200", BRAND_SOFT="#33240f", BRAND_HOVER="#e86e00", ACCENT_FG="#0D0D0D",
        HEADER_BG="#0D0D0D", HEADER_SUB="#FFB060", HEADER_TEXT="#F2F2F2", HEADER_BTN="#262626",
        HEADER_BTN_HOVER="#333333", HEADER_BTN_FG="#F2F2F2", LOGO_BG="#FF7A00", LOGO_FG="#0D0D0D",
        BG="#121212", CARD="#1F1F1F", LINE="#2E2E2E", INK="#F2F2F2", MUTED="#9A9A9A",
        BTN="#2A2A2A", BTN_HOVER="#353535", BTN_PRESS="#404040", BTN_DIS="#1A1A1A", DIS_FG="#5C5C5C",
        DANGER_BG="#3A1717", DANGER_FG="#FF6B6B", DANGER_HOVER="#4A1D1D", SOFT_FG="#FFB060", SOFT_HOVER="#44301a",
        FIELD="#262626", SELECT="#4A3215", HEAD_BG="#262626", HEAD_HOVER="#303030", TROUGH="#2A2A2A",
        LOG_BG="#0A0A0A", LOG_FG="#CFCFCF", STEP_OFF="#262626", STEP_OFF_FG="#7A7A7A", STEP_SEP="#5C5C5C",
        DOT_OFF="#5C5C5C", DOT_OK="#3DDC84", DOT_WARN="#FFC107", TIP_BG="#333333",
        QR_DARK="#000000", QR_LIGHT="#ffffff",
        LEVEL_STYLE={LEVEL_DANGER: ("#FF6B6B", "#3A1A1A", "#2D1515"), LEVEL_HIGH: ("#FF9A4D", "#3A2614", "#2D1D10"),
                     LEVEL_SUSPECT: ("#FFD54F", "#38321A", "#2B2614"), LEVEL_OK: ("#3DDC84", "#173326", "#1F1F1F")},
        FLAG_COLORS={"high": "#FF6B6B", "warn": "#FF9A4D", "info": "#9A9A9A", "ok": "#3DDC84"}),
}
THEME_NAMES = {"green": "เขียว", "orange": "ส้ม-ดำ"}
FLAG_ICONS = {"high": "⚠", "warn": "!", "info": "•", "ok": "✓"}


# ชื่อสีที่ใช้ทั้งไฟล์ (ค่าจริงมาจาก apply_theme)
BRAND = THEMES["green"]["BRAND"]
BRAND_DARK = THEMES["green"]["BRAND_DARK"]
BRAND_SOFT = THEMES["green"]["BRAND_SOFT"]
BRAND_HOVER = THEMES["green"]["BRAND_HOVER"]
ACCENT_FG = THEMES["green"]["ACCENT_FG"]
HEADER_BG = THEMES["green"]["HEADER_BG"]
HEADER_SUB = THEMES["green"]["HEADER_SUB"]
HEADER_TEXT = THEMES["green"]["HEADER_TEXT"]
HEADER_BTN = THEMES["green"]["HEADER_BTN"]
HEADER_BTN_HOVER = THEMES["green"]["HEADER_BTN_HOVER"]
HEADER_BTN_FG = THEMES["green"]["HEADER_BTN_FG"]
LOGO_BG = THEMES["green"]["LOGO_BG"]
LOGO_FG = THEMES["green"]["LOGO_FG"]
BG = THEMES["green"]["BG"]
CARD = THEMES["green"]["CARD"]
LINE = THEMES["green"]["LINE"]
INK = THEMES["green"]["INK"]
MUTED = THEMES["green"]["MUTED"]
BTN = THEMES["green"]["BTN"]
BTN_HOVER = THEMES["green"]["BTN_HOVER"]
BTN_PRESS = THEMES["green"]["BTN_PRESS"]
BTN_DIS = THEMES["green"]["BTN_DIS"]
DIS_FG = THEMES["green"]["DIS_FG"]
DANGER_BG = THEMES["green"]["DANGER_BG"]
DANGER_FG = THEMES["green"]["DANGER_FG"]
DANGER_HOVER = THEMES["green"]["DANGER_HOVER"]
SOFT_FG = THEMES["green"]["SOFT_FG"]
SOFT_HOVER = THEMES["green"]["SOFT_HOVER"]
FIELD = THEMES["green"]["FIELD"]
SELECT = THEMES["green"]["SELECT"]
HEAD_BG = THEMES["green"]["HEAD_BG"]
HEAD_HOVER = THEMES["green"]["HEAD_HOVER"]
TROUGH = THEMES["green"]["TROUGH"]
LOG_BG = THEMES["green"]["LOG_BG"]
LOG_FG = THEMES["green"]["LOG_FG"]
STEP_OFF = THEMES["green"]["STEP_OFF"]
STEP_OFF_FG = THEMES["green"]["STEP_OFF_FG"]
STEP_SEP = THEMES["green"]["STEP_SEP"]
DOT_OFF = THEMES["green"]["DOT_OFF"]
DOT_OK = THEMES["green"]["DOT_OK"]
DOT_WARN = THEMES["green"]["DOT_WARN"]
TIP_BG = THEMES["green"]["TIP_BG"]
QR_DARK = THEMES["green"]["QR_DARK"]
QR_LIGHT = THEMES["green"]["QR_LIGHT"]
LEVEL_STYLE = THEMES["green"]["LEVEL_STYLE"]
FLAG_COLORS = THEMES["green"]["FLAG_COLORS"]


def apply_theme(name):
    """ตั้งชุดสีทั้งโปรแกรม (เรียกก่อนสร้างหน้าต่าง)"""
    globals().update(THEMES.get(name) or THEMES["green"])


def paint_qr_canvas(canvas, matrix, dark, light, module_px=7):
    """วาดตาราง QR ลง Canvas หนึ่งช่องต่อหนึ่งโมดูล คืนขนาดเป็นพิกเซล"""
    canvas.delete("all")
    if not matrix:
        canvas.configure(width=1, height=1, bg=light, highlightthickness=0)
        return 0
    module_px = max(1, int(module_px))
    n = len(matrix)
    size = n * module_px
    canvas.configure(width=size, height=size, bg=light, highlightthickness=0)
    for y, row in enumerate(matrix):
        for x, bit in enumerate(row):
            if bit:
                canvas.create_rectangle(x * module_px, y * module_px, (x + 1) * module_px, (y + 1) * module_px,
                                        fill=dark, outline=dark)
    return size

STEPS = ("เชื่อมต่อมือถือ", "สแกน", "จัดการแอป", "ใบผลตรวจ & จบงาน")

CONNECT_HELP = """วิธีเชื่อมต่อมือถือ

เตรียม: ตั้งค่า > เกี่ยวกับโทรศัพท์ > กด "หมายเลขบิลด์" 7 ครั้ง
Samsung (One UI 6+): ปิด Auto Blocker ชั่วคราวก่อน
Xiaomi: เปิด "USB debugging (Security settings)" ด้วย
OPPO/realme: อาจต้องเปิด "Disable permission monitoring"

แบบสาย USB
1) ตัวเลือกสำหรับนักพัฒนา > เปิด "การแก้จุดบกพร่อง USB"
2) เสียบสาย > ปลดล็อกจอ > กด "อนุญาต" > กด "รีเฟรช"

แบบ WiFi (Android 11 ขึ้นไป, WiFi วงเดียวกัน) — ไม่ต้องพิมพ์
1) กด "จับคู่ด้วย QR"
2) บนมือถือ: การแก้ไขข้อบกพร่องแบบไร้สาย → จับคู่อุปกรณ์ด้วยคิวอาร์โค้ด
   แล้วส่องกล้องที่ QR โปรแกรมจะจับคู่และเชื่อมต่อให้เอง
3) มือถือที่เคยจับคู่ไว้แล้ว: กด "ค้นหาใน WiFi"

ถ้าค้นหาไม่เจอ (เครือข่ายบล็อก mDNS หรือ Android เก่า): กด "กรอก IP"
1) เปิด "จับคู่อุปกรณ์ด้วยรหัสจับคู่" ใส่ IP:พอร์ต + รหัส 6 หลัก แล้วกดจับคู่
2) ใส่ IP:พอร์ต จากหน้าหลักของการแก้ไขข้อบกพร่องแบบไร้สาย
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
• กรอบ "สถานะเครื่อง" • การ์ด อันตราย/เสี่ยงสูง (กดเพื่อกรองตาราง)
• แอปที่ติดตั้งใกล้เวลาที่ลูกค้าเล่า = ผู้ต้องสงสัยอันดับแรก
• แอปธนาคารที่ไม่ได้ลงจาก Play Store หรือลายเซ็นไม่ตรง = ตัวดัดแปลง

D — กำจัดและคืนเครื่อง
• ดึง APK เก็บหลักฐานก่อนลบ (ถ้าลูกค้าจะแจ้งความ)
• ปิด Accessibility ของแอป → ถอน  |  ถอนไม่ได้ → ยกเลิกผู้ดูแลอุปกรณ์ / Safe Mode
• แอปเด้งกลับ → ปิดใช้งานก่อนแล้วค่อยถอน
• แอปธนาคารถูกดัดแปลง → ลบแล้วลงใหม่จาก Play Store เท่านั้น
• แอประบบแปลกปลอม (เฟิร์มแวร์) → รีเซ็ตไม่หาย ต้องแฟลชรอมทางการ
• สแกนซ้ำ → ออกใบผลตรวจ → กด 'จบงาน' (ปิด debugging)"""


def _pick_font_family(root):
    available = set(tkfont.families(root))
    for fam in ("Leelawadee UI", "Leelawadee", "Noto Sans Thai UI", "Noto Sans Thai", "Sarabun", "Loma",
                "Garuda", "Tahoma"):
        if fam in available:
            return fam
    return tkfont.nametofont("TkDefaultFont").actual("family")


class ToolTip:
    """คำอธิบายสั้นๆ เมื่อชี้เมาส์ค้างบนปุ่ม"""

    def __init__(self, widget, text, font):
        self.widget, self.text, self.font, self.tip, self.job = widget, text, font, None, None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _e=None):
        self._hide()
        self.job = self.widget.after(550, self._show)

    def _show(self):
        x = self.widget.winfo_rootx() + 8
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry("+%d+%d" % (x, y))
        tk.Label(self.tip, text=self.text, font=self.font, bg=TIP_BG, fg="#ffffff", padx=10, pady=6,
                 justify="left", wraplength=340).pack()

    def _hide(self, _e=None):
        if self.job:
            self.widget.after_cancel(self.job)
            self.job = None
        if self.tip:
            self.tip.destroy()
            self.tip = None


class NutScanApp:
    def __init__(self, root):
        self.root = root
        self.adb = Adb()
        self.result = None
        self.iocs = None
        self.official = load_official()
        self.settings = load_settings()
        self.log_actions = actions.ActionLog()
        self._action_device = None
        self.vt_key = os.environ.get("VT_API_KEY") or self.settings.get("vt_api_key", "")
        self.busy = False
        # คิวงาน UI: เธรดพื้นหลังห้ามเรียก Tk เอง ให้ส่งงานมาเข้าคิว แล้วเธรดหลักดึงไปทำ
        self._ui_jobs = queue.Queue()
        self._ui_thread = threading.get_ident()
        self._pump_id = None
        self._pump_ui()
        self.root.bind("<Destroy>", self._stop_pump, add="+")
        self._qr_win = None
        self._qr_phase = ""
        self._qr_status_var = None
        self._qr_cancel = None
        self._disc_win = None
        self.screen = None
        self.level_filter = None
        self._sort_col = None
        self._sort_desc = False
        self._icon_photo = None
        self._logo_photo = None
        self.reported = False
        self.app_buttons = []
        self.result_buttons = []
        self._apply_icon(root)
        self._setup_style()
        self._build()
        self.log("%s %s — คัดกรองเบื้องต้น ผลไม่เจอไม่ได้แปลว่าปลอดภัย 100%%" % (APP_NAME, APP_VERSION))
        self.log("แอปทางการที่บันทึกไว้: %d แอป" % len(self.official))
        self._update_state()
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        if self.adb.path:
            root.after(300, self.refresh_devices)
        else:
            self.log("ยังไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB'")

    # ------------------------------------------------------------------ #
    #  สไตล์
    # ------------------------------------------------------------------ #
    def _setup_style(self):
        r = self.root
        fam = _pick_font_family(r)
        self.f_base = (fam, 10)
        self.f_small = (fam, 9)
        self.f_bold = (fam, 10, "bold")
        self.f_h = (fam, 11, "bold")
        self.f_title = (fam, 17, "bold")
        self.f_num = (fam, 22, "bold")
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            try:
                tkfont.nametofont(name).configure(family=fam, size=10)
            except tk.TclError:
                pass
        r.configure(bg=BG)
        s = ttk.Style(r)
        s.theme_use("clam")   # clam ให้เปลี่ยนสีปุ่ม/ตารางได้ทั้ง Windows และ Linux
        s.configure(".", font=self.f_base, background=BG, foreground=INK)
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=CARD)
        s.configure("TLabel", background=BG, foreground=INK)
        s.configure("Card.TLabel", background=CARD)
        s.configure("Muted.TLabel", background=CARD, foreground=MUTED, font=self.f_small)
        s.configure("H.TLabel", background=CARD, font=self.f_h)
        s.configure("TButton", padding=(9, 5), background=BTN, foreground=INK, bordercolor=LINE, lightcolor=BTN,
                    darkcolor=BTN, focuscolor=BTN, relief="flat")
        s.map("TButton", background=[("disabled", BTN_DIS), ("pressed", BTN_PRESS), ("active", BTN_HOVER)],
              foreground=[("disabled", DIS_FG)])
        for name, bg, fg, act in (("Accent", BRAND, ACCENT_FG, BRAND_DARK), ("Danger", DANGER_BG, DANGER_FG, DANGER_HOVER),
                                  ("Soft", BRAND_SOFT, SOFT_FG, SOFT_HOVER)):
            s.configure(name + ".TButton", background=bg, foreground=fg, lightcolor=bg, darkcolor=bg,
                        bordercolor=bg, focuscolor=bg, font=self.f_bold)
            s.map(name + ".TButton", background=[("disabled", BTN_DIS), ("pressed", act), ("active", act)],
                  foreground=[("disabled", DIS_FG)])
        s.configure("Tight.TButton", padding=(4, 5))
        s.configure("Bar.TButton", padding=(3, 4))   # v2.3.5: ปุ่มในแถบกรอง ให้พอดีแถวเดียวที่ 1220x740
        s.configure("Mirror.TButton", padding=(6, 3))
        s.configure("TightLink.TButton", background=CARD, foreground=BRAND, lightcolor=CARD, darkcolor=CARD,
                    bordercolor=CARD, focuscolor=CARD, padding=(2, 5))
        s.map("TightLink.TButton", background=[("active", CARD)], foreground=[("active", BRAND_DARK)])
        s.configure("Big.Accent.TButton", padding=(18, 8), font=(self.f_h[0], 12, "bold"))
        # v2.3.4: ปุ่มในคอลัมน์ซ้ายเตี้ยลงเล็กน้อย เพื่อให้การ์ด "สถานะเครื่อง" มีที่อ่าน 3-4 บรรทัด
        for base in ("TButton", "Accent.TButton", "Soft.TButton", "Danger.TButton", "Tight.TButton"):
            s.configure("Left." + base, padding=(9 if base != "Tight.TButton" else 4, 3))
        s.configure("Left.Big.Accent.TButton", padding=(18, 5), font=(self.f_h[0], 12, "bold"))
        s.configure("Left.TightLink.TButton", padding=(2, 3))
        s.configure("Header.TButton", background=HEADER_BTN, foreground=HEADER_BTN_FG, lightcolor=HEADER_BTN,
                    darkcolor=BRAND_DARK, bordercolor=BRAND_DARK, focuscolor=BRAND_DARK, padding=(10, 4))
        s.map("Header.TButton", background=[("active", HEADER_BTN_HOVER), ("pressed", HEADER_BTN_HOVER)])
        s.configure("Link.TButton", background=CARD, foreground=BRAND, lightcolor=CARD, darkcolor=CARD,
                    bordercolor=CARD, focuscolor=CARD, padding=(2, 2))
        s.map("Link.TButton", background=[("active", CARD)], foreground=[("active", BRAND_DARK)])
        s.configure("TMenubutton", padding=(10, 5), background=BTN, foreground=INK, bordercolor=BTN,
                    lightcolor=BTN, darkcolor=BTN, arrowcolor=INK, relief="flat", font=self.f_bold)
        s.map("TMenubutton", background=[("active", BTN_HOVER), ("pressed", BTN_PRESS)])
        s.configure("Card.TCheckbutton", background=CARD)
        s.map("Card.TCheckbutton", background=[("active", CARD)])
        s.configure("TCheckbutton", background=BG)
        s.map("TCheckbutton", background=[("active", BG)])
        s.configure("Brand.Horizontal.TProgressbar", background=BRAND, troughcolor=TROUGH, bordercolor=TROUGH,
                    lightcolor=BRAND, darkcolor=BRAND)
        s.configure("Treeview", rowheight=30, background=CARD, fieldbackground=CARD, bordercolor=LINE,
                    font=self.f_base)
        s.map("Treeview", background=[("selected", SELECT)], foreground=[("selected", INK)])
        s.configure("Treeview.Heading", font=self.f_bold, background=HEAD_BG, foreground=MUTED, relief="flat",
                    padding=(6, 6))
        s.map("Treeview.Heading", background=[("active", HEAD_HOVER)])
        s.configure("TEntry", padding=(6, 4), fieldbackground=FIELD, foreground=INK, insertcolor=INK, bordercolor=LINE,
                    lightcolor=FIELD, darkcolor=FIELD)
        s.configure("TCombobox", padding=(6, 4), fieldbackground=FIELD, foreground=INK, bordercolor=LINE,
                    arrowcolor=INK, background=BTN, lightcolor=FIELD, darkcolor=FIELD)
        s.map("TCombobox", fieldbackground=[("readonly", FIELD)], foreground=[("readonly", INK)],
              selectbackground=[("readonly", FIELD)], selectforeground=[("readonly", INK)])
        s.configure("TCheckbutton", foreground=INK, indicatorbackground=FIELD, indicatorforeground=INK)
        s.configure("Card.TCheckbutton", foreground=INK, indicatorbackground=FIELD, indicatorforeground=INK)
        for orient in ("Vertical", "Horizontal"):
            s.configure(orient + ".TScrollbar", background=BTN, troughcolor=CARD, bordercolor=LINE, arrowcolor=INK,
                        lightcolor=BTN, darkcolor=BTN)
        s.configure("TPanedwindow", background=BG)
        s.configure("TNotebook", background=CARD, bordercolor=LINE, tabmargins=(0, 0, 0, 0))
        s.configure("TNotebook.Tab", background=BTN, foreground=MUTED, padding=(12, 5), bordercolor=LINE,
                    lightcolor=BTN, font=self.f_bold)
        s.map("TNotebook.Tab", background=[("selected", BRAND)], foreground=[("selected", ACCENT_FG)],
              lightcolor=[("selected", BRAND)])
        s.configure("Sash", sashthickness=6, background=BG, lightcolor=BG, bordercolor=BG)
        r.option_add("*TCombobox*Listbox.background", FIELD)
        r.option_add("*TCombobox*Listbox.foreground", INK)
        r.option_add("*TCombobox*Listbox.selectBackground", SELECT)
        r.option_add("*TCombobox*Listbox.selectForeground", INK)
        r.option_add("*Menu.background", CARD)
        r.option_add("*Menu.foreground", INK)
        r.option_add("*Menu.activeBackground", SELECT)
        r.option_add("*Menu.activeForeground", INK)

    def _card(self, parent, title=None, **pack):
        outer = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        outer.pack(**pack)
        body = tk.Frame(outer, bg=CARD)
        body.pack(fill="both", expand=True, padx=12, pady=(8, 8) if parent is not getattr(self, "_left_col", None)
                  else 3)
        if title:
            ttk.Label(body, text=title, style="H.TLabel").pack(anchor="w", pady=(0, 4))
        return body

    def _btn(self, parent, text, cmd, style="TButton", tip=None, kind=None, **pack):
        b = ttk.Button(parent, text=text, command=cmd, style=style)
        if not pack.pop("no_pack", False):
            b.pack(**pack)
        if tip:
            ToolTip(b, tip, self.f_small)
        if kind == "app":
            self.app_buttons.append(b)
        elif kind == "result":
            self.result_buttons.append(b)
        return b

    # ------------------------------------------------------------------ #
    #  หน้าจอ
    # ------------------------------------------------------------------ #
    def _build(self):
        r = self.root
        r.title("%s %s — ตรวจแอปดูดเงิน/มัลแวร์บนมือถือ Android" % (APP_NAME, APP_VERSION))
        sw, sh = r.winfo_screenwidth(), r.winfo_screenheight()
        w, h = min(1220, sw - 24), min(740, sh - 48)
        r.geometry("%dx%d+%d+%d" % (w, h, max(0, (sw - w) // 2), max(0, (sh - h) // 5)))
        r.minsize(min(1020, sw - 16), min(620, sh - 32))
        if IS_WINDOWS and sw <= 1600:
            try:
                r.state("zoomed")   # จอร้านส่วนใหญ่ 1366×768 — เปิดเต็มจอให้เลย
            except tk.TclError:
                pass
        self.status_var = tk.StringVar(value="พร้อม")
        self.progress_var = tk.IntVar(value=0)
        self._build_header()
        self._build_steps()
        self._build_footer()
        body = ttk.Frame(r)
        body.pack(fill="both", expand=True, padx=10, pady=(4, 6))
        self.mirror_col = ttk.Frame(body, width=MIRROR_COL_W)
        self.mirror_col.pack(side="right", fill="y")
        self.mirror_col.pack_propagate(False)
        left = ttk.Frame(body, width=336)
        self._left_col = left
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        center = ttk.Frame(body)
        center.pack(side="left", fill="both", expand=True, padx=(10, 8))
        self._build_left(left)
        self._build_right(center)
        self.screen = LiveScreenPane(
            self.mirror_col,
            colors={"bg": BG, "card": CARD, "ink": INK, "muted": MUTED, "bezel": LOG_BG, "bezel_fg": HEADER_TEXT},
            view_box=(EMBED_VIEW_W, EMBED_VIEW_H), compact=True,
            on_visibility=self._mirror_visibility, on_resume=self._sync_mirror)
        self.screen.pack(fill="both", expand=True)
        # ปุ่มใต้จอสด: เปิดแอปแปลก ๆ บนมือถือแล้วกดปุ่มนี้ เพื่อดูชื่อแพ็กเกจและจัดการได้ทันที
        self.current_app_btn = ttk.Button(self.mirror_col, text="📱 เช็กแอปบนจอตอนนี้",
                                          command=self.act_live_culprit)
        self.current_app_btn.pack(fill="x", padx=6, pady=(4, 6))
        ToolTip(self.current_app_btn, "เปิดแอปที่สงสัยบนมือถือ (เช่นแอป PDF/แอปขยะ) แล้วกดปุ่มนี้ "
                                      "จะแสดงแอปที่เปิดอยู่บนจอ พร้อมปุ่มถอน/ปิดใช้งาน/เก็บหลักฐาน (F6)", self.f_small)
        self.screen.session.yield_for_adb = lambda: self.busy
        r.bind("<F5>", lambda e: self.do_scan())
        r.bind("<F6>", lambda e: self.act_live_culprit())
        r.bind("<Control-f>", lambda e: (self.search_entry.focus_set(), self.search_entry.select_range(0, "end")))
        r.bind("<Control-F>", lambda e: (self.search_entry.focus_set(), self.search_entry.select_range(0, "end")))
        r.bind("<Control-r>", lambda e: self.refresh_devices())
        r.bind("<Control-R>", lambda e: self.refresh_devices())

    def _build_header(self):
        h = tk.Frame(self.root, bg=HEADER_BG, height=56)
        h.pack(fill="x")
        logo = tk.Canvas(h, width=40, height=40, bg=HEADER_BG, highlightthickness=0)
        logo.pack(side="left", padx=(16, 10), pady=8)
        logo_drawn = False
        if ICON_PNG.is_file():
            try:
                from PIL import Image, ImageTk
                im = Image.open(ICON_PNG).resize((38, 38), Image.Resampling.LANCZOS)
                self._logo_photo = ImageTk.PhotoImage(im)
                logo.create_image(20, 20, image=self._logo_photo)
                logo_drawn = True
            except Exception:  # noqa: BLE001
                pass
        if not logo_drawn:
            logo.create_rectangle(2, 2, 38, 38, fill=LOGO_BG, outline=LOGO_BG)
            logo.create_text(20, 21, text="N", fill=LOGO_FG, font=(self.f_title[0], 20, "bold"))
        titles = tk.Frame(h, bg=HEADER_BG)
        titles.pack(side="left")
        trow = tk.Frame(titles, bg=HEADER_BG)
        trow.pack(anchor="w")
        tk.Label(trow, text="NutScan", font=self.f_title, bg=HEADER_BG, fg=HEADER_TEXT).pack(side="left")
        tk.Label(trow, text=" v%s " % APP_VERSION, font=self.f_small, bg=HEADER_BTN, fg=HEADER_SUB,
                 padx=4, pady=1).pack(side="left", padx=(8, 0), pady=(4, 0))
        tk.Label(titles, text="ตรวจแอปดูดเงินและแอดแวร์เด้งบนมือถือ Android", font=self.f_small, bg=HEADER_BG,
                 fg=HEADER_SUB).pack(anchor="w")
        self._btn(h, "ตั้งค่าร้าน", self.edit_settings, "Header.TButton", side="right", padx=(4, 16))
        self._btn(h, "ขั้นตอนช่าง", lambda: self.info_window("ขั้นตอนช่าง", STEPS_HELP), "Header.TButton",
                  side="right", padx=4)
        self._btn(h, "📚 ตระกูลมัลแวร์", self.families_window, "Header.TButton",
                  tip="ค้นข้อมูลตระกูลมัลแวร์ 48 ตระกูล และชื่อแอปบังหน้าที่ถูกรายงาน 41 ชื่อ", side="right", padx=4)
        self._btn(h, "📦 ตรวจไฟล์ APK", self.act_inspect_apk, "Header.TButton",
                  tip="วิเคราะห์ไฟล์ .apk ในเครื่องคอม (ลายเซ็น v1/v2/v3, test key, ไลบรารี hook, VirusTotal)",
                  side="right", padx=4)
        self.shop_label = tk.Label(h, text="", font=self.f_base, bg=HEADER_BG, fg=HEADER_TEXT)
        self.shop_label.pack(side="right", padx=12)
        self._refresh_shop_label()

    def _build_steps(self):
        bar = ttk.Frame(self.root)
        bar.pack(fill="x", padx=12, pady=(8, 2))
        self.step_labels = []
        for i, name in enumerate(STEPS):
            lbl = tk.Label(bar, text="  %d  %s  " % (i + 1, name), font=self.f_bold, padx=10, pady=5)
            lbl.pack(side="left")
            self.step_labels.append(lbl)
            if i < len(STEPS) - 1:
                tk.Label(bar, text="›", font=self.f_h, bg=BG, fg=STEP_SEP).pack(side="left", padx=6)
        self.hint_var = tk.StringVar()
        ttk.Label(bar, textvariable=self.hint_var, foreground=MUTED).pack(side="right")

    def _build_left(self, left):
        # v2.3.4: จองที่ให้การ์ดสถานะเครื่องก่อน เพื่อให้อ่านได้อย่างน้อย 3-4 บรรทัดที่ 1220x740
        c = self._card(left, "สถานะเครื่อง", side="bottom", fill="both", expand=True, pady=(6, 0))
        self.flagbox = tk.Text(c, wrap="word", bd=0, highlightthickness=0, bg=CARD, fg=INK, font=self.f_small, height=4, cursor="arrow",
                               padx=0, pady=0, spacing1=2, spacing3=4)
        fsb = ttk.Scrollbar(c, orient="vertical", command=self.flagbox.yview)
        self.flagbox.configure(yscrollcommand=fsb.set)
        fsb.pack(side="right", fill="y", pady=(0, 6))
        self.flagbox.pack(side="left", fill="both", expand=True, pady=(0, 6))   # เว้นขอบล่าง ไม่ให้บรรทัดท้ายชิดกรอบ
        for sev, color in FLAG_COLORS.items():
            self.flagbox.tag_configure(sev, foreground=color, lmargin2=16)
        self._set_text(self.flagbox, [("ยังไม่ได้สแกน", "info")])


        # ---- มือถือ ----
        c = self._card(left, "มือถือ", fill="x")
        st = tk.Frame(c, bg=CARD)
        st.pack(fill="x", pady=(0, 2))
        self.dot = tk.Canvas(st, width=12, height=12, bg=CARD, highlightthickness=0)
        self.dot.pack(side="left", padx=(0, 6))
        self.dot_item = self.dot.create_oval(1, 1, 11, 11, fill=DOT_OFF, outline="")
        self.conn_var = tk.StringVar(value="ยังไม่ได้เชื่อมต่อ")
        ttk.Label(st, textvariable=self.conn_var, style="Card.TLabel", font=self.f_bold).pack(side="left")
        self.device_var = tk.StringVar()
        self.device_cb = ttk.Combobox(c, textvariable=self.device_var, state="readonly")
        self.device_cb.pack(fill="x", pady=(0, 2))
        self.device_cb.bind("<<ComboboxSelected>>", lambda e: self._update_state())
        row = tk.Frame(c, bg=CARD)
        row.pack(fill="x")
        self._btn(row, "รีเฟรช", self.refresh_devices, "Left.Tight.TButton",
                  tip="ค้นหามือถือที่เสียบสายหรือเชื่อมต่อ WiFi อยู่", side="left")
        self._btn(row, "วิธีเชื่อมต่อ", lambda: self.info_window("วิธีเชื่อมต่อ", CONNECT_HELP), "Left.Tight.TButton",
                  side="left", padx=4)
        # ปุ่มกรอก IP ใช้ระยะขอบแคบ เพื่อให้อยู่แถวเดียวกับ 'วิธีเชื่อมต่อ' ในคอลัมน์ซ้ายที่กว้างคงที่
        self.wifi_btn = self._btn(row, "▸ กรอก IP", self._toggle_wifi, "Left.TightLink.TButton",
                                  tip="ใส่ IP:พอร์ต และรหัสเอง ถ้า QR หรือการค้นหาใช้ไม่ได้", side="right")
        self.adb_btn = ttk.Button(c, text="⬇ ดาวน์โหลด ADB (ครั้งแรกครั้งเดียว)", command=self.get_adb,
                                  style="Left.Soft.TButton")
        ToolTip(self.adb_btn, "โหลดโปรแกรม ADB จาก Google ประมาณ 7–15 MB ใช้สั่งงานมือถือ", self.f_small)
        self._btn(c, "จับคู่ด้วย QR", self.do_qr_pair, "Left.Accent.TButton",
                  tip="ให้มือถือสแกน QR แล้วโปรแกรมจับคู่และเชื่อมต่อให้เอง (Android 11 ขึ้นไป)",
                  fill="x", pady=(3, 0))
        self._btn(c, "ค้นหาใน WiFi", self.do_wifi_discover,
                  tip="เชื่อมต่อมือถือที่เปิดการแก้ไขข้อบกพร่องแบบไร้สายและจับคู่ไว้แล้ว",
                  fill="x", pady=(2, 0))
        # ปุ่มกรอก IP อยู่แถวของตัวเอง เพราะคอลัมน์ซ้ายกว้างคงที่ ถ้าวางต่อจาก 'วิธีเชื่อมต่อ' จะโดนตัด
        self.wifi_box = tk.Frame(c, bg=CARD)
        ttk.Label(self.wifi_box, text="ใช้เมื่อ QR หรือการค้นหาใช้ไม่ได้", style="Muted.TLabel").pack(
            anchor="w", pady=(0, 2))
        for lbl, attr, width in (("จับคู่ IP:พอร์ต", "pair_addr", 16), ("รหัส 6 หลัก", "pair_code", 8)):
            fr = tk.Frame(self.wifi_box, bg=CARD)
            fr.pack(fill="x", pady=2)
            ttk.Label(fr, text=lbl, style="Muted.TLabel", width=13).pack(side="left")
            e = ttk.Entry(fr, width=width)
            e.pack(side="left", fill="x", expand=True)
            setattr(self, attr, e)
        self._btn(self.wifi_box, "จับคู่", self.do_pair, anchor="e", pady=(2, 6))
        fr = tk.Frame(self.wifi_box, bg=CARD)
        fr.pack(fill="x", pady=2)
        ttk.Label(fr, text="เชื่อมต่อ IP:พอร์ต", style="Muted.TLabel", width=13).pack(side="left")
        self.conn_addr = ttk.Entry(fr)
        self.conn_addr.pack(side="left", fill="x", expand=True)
        self._btn(self.wifi_box, "เชื่อมต่อ", self.do_connect, anchor="e", pady=(2, 0))

        # ---- สแกน ----
        c = self._card(left, "สแกน", fill="x", pady=(4, 0))
        self.scan_btn = self._btn(c, "▶  เริ่มสแกน", self.do_scan, "Left.Big.Accent.TButton",
                                  tip="สแกนแอปทั้งหมดในมือถือ (ปุ่มลัด F5)", fill="x")
        self.deep_var = tk.BooleanVar(value=True)
        cb = ttk.Checkbutton(c, text="ตรวจเชิงลึก (ดึง APK ตรวจลายเซ็น)", variable=self.deep_var,
                             style="Card.TCheckbutton")
        cb.pack(anchor="w", pady=(3, 0))
        ToolTip(cb, "ดึงไฟล์แอปที่น่าสงสัยมาตรวจลายเซ็นและไลบรารี hook — แนะนำให้เปิดไว้", self.f_small)
        self.live_btn = self._btn(
            c, "🎯 จับแอปที่เด้งบนจอตอนนี้", self.act_live_culprit, "Left.Danger.TButton",
            tip="พอโฆษณาเด้งบนจอมือถือ กดปุ่มนี้ทันที (F6) — จับได้ทั้งตัวที่แสดงอยู่, Overlay และตัวการใน Logcat ที่แอบสั่งเปิด Chrome แล้วหนี!",
            fill="x", pady=(3, 0),
        )
        self.popup_btn = self._btn(c, "🔔 เฝ้าจับโฆษณาเด้ง (ตั้งเวลา)", self.act_popups, "Left.Soft.TButton", kind="result",
                                   tip="เฝ้าดูหน้าจอ 1–5 นาทีขณะไม่มีใครแตะมือถือ (ตรวจทุก 1 วินาที + Logcat + ประวัติระบบ)",
                                   fill="x", pady=(2, 0))
        ttk.Progressbar(c, variable=self.progress_var, maximum=100, style="Brand.Horizontal.TProgressbar").pack(
            fill="x", pady=(3, 2))
        ttk.Label(c, textvariable=self.status_var, style="Muted.TLabel", wraplength=290).pack(anchor="w")

        # ---- สถานะเครื่อง ----
    def _build_right(self, right):
        # ---- การ์ดสรุป ----
        tiles = ttk.Frame(right)
        tiles.pack(fill="x")
        self.tiles = {}
        for i, level in enumerate((LEVEL_DANGER, LEVEL_HIGH, LEVEL_SUSPECT, LEVEL_OK)):
            fg, soft, _row = LEVEL_STYLE[level]
            t = tk.Frame(tiles, bg=soft, highlightthickness=2, highlightbackground=soft, cursor="hand2")
            t.pack(side="left", fill="x", expand=True, padx=(0 if i == 0 else 8, 0))
            num = tk.Label(t, text="–", font=self.f_num, bg=soft, fg=fg)
            num.pack(side="left", padx=(14, 8), pady=8)
            lab = tk.Label(t, text=level, font=self.f_bold, bg=soft, fg=fg)
            lab.pack(side="left", pady=8)
            for w in (t, num, lab):
                w.bind("<Button-1>", lambda e, lv=level: self._toggle_level(lv))
            self.tiles[level] = (t, num, soft, fg)

        # ---- แถบค้นหา ----
        tb = ttk.Frame(right)
        tb.pack(fill="x", pady=(10, 6))
        self.search_var = tk.StringVar()
        se = ttk.Entry(tb, textvariable=self.search_var, width=6)
        se.pack(side="left", padx=(4, 6))
        self.search_entry = se
        self.search_var.trace_add("write", lambda *_: self.fill_tree())
        self.only_risky = tk.BooleanVar(value=True)
        self.only_risky_cb = ttk.Checkbutton(tb, text="เฉพาะน่าสงสัย", variable=self.only_risky,
                                             command=self.fill_tree)
        self.only_risky_cb.pack(side="left")
        self.show_all_btn = ttk.Button(tb, text="ดูทั้งหมด", style="Bar.TButton", command=self._show_all_apps)
        self.show_all_btn.pack(side="left", padx=(2, 0))
        self.check_all_btn = ttk.Button(tb, text="ติ๊กทั้งหมด", style="Bar.TButton", command=self._check_all_visible)
        self.check_all_btn.pack(side="left", padx=(2, 0))
        self.clear_check_btn = ttk.Button(tb, text="ล้าง", style="Bar.TButton", command=self._clear_checks)
        self.clear_check_btn.pack(side="left", padx=(2, 0))
        self.filter_var = tk.StringVar()
        self.filter_lbl = ttk.Label(tb, textvariable=self.filter_var, foreground=BRAND)
        tb.bind("<Configure>", lambda e: self._layout_filter_label(), add="+")

        # ---- ปุ่มจัดการ (วางก่อนตารางเพื่อให้อยู่ล่างเสมอ) ----
        self._build_actions(right)

        # ---- ตาราง + รายละเอียด ----
        pane = ttk.PanedWindow(right, orient="horizontal")
        pane.pack(fill="both", expand=True)
        tf = tk.Frame(pane, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        cols = ("sel", "ระดับ", "คะแนน", "แอป", "ประเภท", "ติดตั้งเมื่อ", "ติดตั้งจาก", "เหตุผลหลัก")
        self._tree_cols = cols
        self._checked = set()
        self.tree = ttk.Treeview(tf, columns=cols, show="headings", selectmode="extended")
        for c, w, anchor in zip(cols, (34, 76, 56, 200, 110, 118, 120, 260),
                                ("center", "w", "center", "w", "w", "w", "w", "w")):
            if c == "sel":
                self.tree.heading(c, text="☐", anchor="center", command=self._toggle_all_visible)
            else:
                self.tree.heading(c, text=c, anchor=anchor, command=lambda col=c: self._sort_by(col))
            self.tree.column(c, width=w, minwidth=30 if c == "sel" else 48, anchor=anchor,
                             stretch=(c in ("แอป", "เหตุผลหลัก")))
        self.tree.bind("<Button-1>", self._on_tree_click, add="+")
        self.tree.bind("<space>", self._on_tree_space)
        for level, (fg, _soft, row) in LEVEL_STYLE.items():
            self.tree.tag_configure(level, background=row, foreground=fg if level != LEVEL_OK else INK)
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        pane.add(tf, weight=3)
        df = tk.Frame(pane, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        self.detail = tk.Text(df, wrap="word", width=40, bd=0, highlightthickness=0, bg=CARD, fg=INK, padx=14, pady=12, font=self.f_base,
                              cursor="arrow", spacing1=1, spacing3=3)
        # แถบเลื่อนแนวตั้ง เผื่อหน้าต่างเตี้ยจนข้อความรายละเอียด/เริ่มต้นใช้งานยาวเกินช่อง
        dsb = ttk.Scrollbar(df, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=dsb.set)
        dsb.pack(side="right", fill="y")
        self.detail.pack(side="left", fill="both", expand=True)
        self.detail.tag_configure("title", font=self.f_h)
        self.detail.tag_configure("muted", foreground=MUTED, font=self.f_small)
        self.detail.tag_configure("head", font=self.f_bold, spacing1=10)
        self.detail.tag_configure("mono", font=("Courier New", 9), foreground=MUTED)
        for level, (fg, soft, _row) in LEVEL_STYLE.items():
            self.detail.tag_configure("lv_" + level, foreground=fg, background=soft, font=self.f_bold)
        self.detail.tag_configure("pts", foreground=DANGER_FG, font=self.f_bold)
        self.detail.tag_configure("note", foreground=MUTED)
        self.detail.tag_configure("reason", lmargin1=0, lmargin2=30)
        pane.add(df, weight=2)
        self.main_pane = pane
        pane.bind("<Configure>", lambda e: self._layout_main_pane())
        self.tree.bind("<<TreeviewSelect>>", lambda e: (self.show_detail(), self._update_state()))
        self.tree.bind("<Double-1>", lambda e: self._search_app())
        self.tree.bind("<Button-3>", self._tree_popup)
        self._show_placeholder()

    def _layout_main_pane(self):
        """กันความกว้างให้ช่องรายละเอียดอ่านได้ แม้หน้าต่างแคบ (ไม่ให้ข้อความตัดทีละตัวอักษร)"""
        pane = self.main_pane
        try:
            w, h = pane.winfo_width(), pane.winfo_height()
            if w < 50 or h < 50:
                return
            detail_w = min(max(270, int(w * 0.36)), max(150, w - 180))
            pane.sashpos(0, max(120, w - detail_w))
        except tk.TclError:
            pass

    def _build_actions(self, right):
        bar = tk.Frame(right, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        bar.pack(side="bottom", fill="x", pady=(8, 0))
        inner = tk.Frame(bar, bg=CARD)
        inner.pack(fill="x", padx=10, pady=8)

        g1 = tk.Frame(inner, bg=CARD)
        g1.pack(fill="x")
        g2 = tk.Frame(inner, bg=CARD)
        g2.pack(fill="x", pady=(8, 0))
        # เมนู "เพิ่มเติม" อยู่แถวล่างคู่กับปุ่มรายงาน — ไม่ไปแทรกแถวปุ่มจัดการแอปจนตกไปอยู่คนเดียวอีกบรรทัด
        more = ttk.Menubutton(g2, text="เพิ่มเติม")
        more.grid(row=0, column=3, sticky="e", padx=(8, 4))
        m = tk.Menu(more, tearoff=False, font=self.f_base)
        m.add_command(label="🎯 จับแอปที่เด้งบนจอตอนนี้ (F6)", command=self.act_live_culprit)
        m.add_command(label="🔔 เฝ้าจับโฆษณาเด้ง (ตั้งเวลา)", command=self.act_popups)
        m.add_command(label="🌐 ล้างสแปมแจ้งเตือน Chrome / เบราว์เซอร์",
                      command=lambda: self.device_action(actions.open_browser_notification_settings))
        m.add_command(label="⛔ แอปที่ปิดใช้งานอยู่ / เปิดคืน", command=self.disabled_window)
        m.add_separator()
        m.add_command(label="■ หยุดแอป", command=lambda: self.app_action(actions.force_stop, "หยุดแอป"))
        m.add_command(label="🔎 ตรวจกับ VirusTotal", command=self.act_vt)
        m.add_command(label="📱 เปิดหน้าข้อมูลแอปบนมือถือ",
                      command=lambda: self.app_action(actions.open_app_info, None))
        m.add_separator()
        m.add_command(label="🛟 วิธีเข้า Safe Mode (แยกยี่ห้อ)", command=self.safemode_window)
        m.add_command(label="🛡 เปิดหน้าผู้ดูแลอุปกรณ์บนมือถือ",
                      command=lambda: self.device_action(actions.open_device_admin_settings))
        m.add_command(label="♿ เปิดหน้า Accessibility บนมือถือ",
                      command=lambda: self.device_action(actions.open_accessibility_settings))
        m.add_separator()
        m.add_command(label="📦 ตรวจไฟล์ APK ในเครื่องคอม", command=self.act_inspect_apk)
        m.add_command(label="🔄 รีสตาร์ต ADB (เมื่อเชื่อมต่อค้าง)", command=self.act_restart_adb)
        m.add_separator()
        m.add_command(label="⭐ บันทึกเป็นแอปทางการ (จากเครื่องสะอาด)", command=self.act_record_official)
        m.add_command(label="📋 บันทึกแอประบบของรุ่นนี้ (จากเครื่องสะอาด)", command=self.act_record_baseline)
        m.add_separator()
        m.add_command(label="📂 เปิดโฟลเดอร์รายงาน (reports)", command=lambda: self._open_folder(REPORT_DIR))
        m.add_command(label="📂 เปิดโฟลเดอร์หลักฐาน (evidence)", command=lambda: self._open_folder(EVIDENCE_DIR))
        m.add_command(label="🔄 อัปเดตฐานข้อมูลแอปแอบติดตาม", command=self.do_update_ioc)
        m.add_separator()
        m.add_command(label="ℹ เกี่ยวกับ NutScan", command=self.about_window)
        more["menu"] = m
        self.more_menu = m
        app_lbl = ttk.Label(g1, text="แอปที่เลือก", style="Muted.TLabel")
        app_lbl.grid(row=0, column=0, sticky="w", padx=(0, 8))
        sel_btns = [
            self._btn(g1, "▶ เปิดแอป", self.act_launch, kind="app", no_pack=True,
                      tip="เปิดแอปที่เลือกบนมือถือ (เหมือนแตะไอคอน) แล้วดูหน้าจอมือถือในโปรแกรม"),
            self._btn(g1, "🗑 ถอนแอป", self.act_uninstall, "Danger.TButton", kind="app", no_pack=True,
                      tip="ลบแอปออกจากมือถือ — ถ้าลูกค้าจะแจ้งความ ให้เก็บหลักฐานก่อน"),
            self._btn(g1, "⏸ ปิดใช้งาน", self.act_disable, kind="app", no_pack=True,
                      tip="ปิดแอปไว้ก่อน (ใช้เมื่อแอปเด้งกลับหรือถอนไม่ได้) เปิดคืนได้ในตั้งค่า"),
            self._btn(g1, "🔒 ถอนสิทธิ์", self.act_revoke, kind="app", no_pack=True,
                      tip="ถอนสิทธิ์ SMS กล้อง ตำแหน่ง แสดงทับแอปอื่น และติดตั้งแอปอื่น"),
            self._btn(g1, "🔬 ตรวจเชิงลึก", self.act_deep, kind="app", no_pack=True,
                      tip="ดึงไฟล์แอปมาตรวจลายเซ็นและไลบรารี hook"),
            self._btn(g1, "💾 เก็บหลักฐาน", lambda: self.app_action(actions.pull_evidence, "ดึง APK เป็นหลักฐาน"),
                      kind="app", no_pack=True, tip="ดึงไฟล์ APK เก็บในโฟลเดอร์ evidence สำหรับแจ้งความ (ห้ามเปิดติดตั้ง)"),
        ]
        self._sel_row = (g1, app_lbl, sel_btns, more)
        self.launch_btn, self.uninstall_btn = sel_btns[0], sel_btns[1]
        self._sel_cols = None
        g1.bind("<Configure>", lambda e: self._layout_sel_buttons())

        g2.columnconfigure(3, weight=1)
        ttk.Label(g2, text="เมื่อเสร็จแล้ว", style="Muted.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self._btn(g2, "📄 รายงานช่าง", self.act_tech_report, kind="result", no_pack=True,
                  tip="รายงานละเอียดสำหรับช่าง (HTML + CSV สำหรับ Excel)").grid(row=0, column=1, sticky="w", padx=(0, 4))
        self._btn(g2, "🧾 ใบผลตรวจลูกค้า", self.act_customer_report, "Accent.TButton", kind="result", no_pack=True,
                  tip="ใบผลตรวจภาษาง่ายสำหรับลูกค้า พิมพ์ได้ ใช้แจ้งความหรือติดต่อธนาคาร").grid(row=0, column=2, sticky="w", padx=4)
        self.finish_btn = self._btn(g2, "⏻ จบงาน (ปิด debugging)", self.act_finish, "Soft.TButton", no_pack=True,
                                    tip="ปิด USB/Wireless debugging และ Developer options บนมือถือ ก่อนคืนเครื่อง")
        self.finish_btn.grid(row=0, column=4, sticky="e")
        self._g2 = g2
        self._g2_finish_below = False
        g2.bind("<Configure>", lambda e: self._layout_finish_button())
        # ปุ่มเดิมที่ย้ายเข้าเมนู "เพิ่มเติม" — เก็บไว้ให้สคริปต์ทดสอบ/ปุ่มลัดเรียกได้
        hidden = tk.Frame(inner, bg=CARD)
        for text, cmd in (("🔎 VirusTotal", self.act_vt), ("📋 บันทึกแอประบบของรุ่นนี้", self.act_record_baseline),
                          ("⭐ บันทึกเป็นแอปทางการ", self.act_record_official),
                          ("■ หยุดแอป", lambda: self.app_action(actions.force_stop, "หยุดแอป")),
                          ("⛔ แอปที่ปิดใช้งานอยู่", self.disabled_window)):
            ttk.Button(hidden, text=text, command=cmd)

    def _layout_filter_label(self):
        """แสดงจำนวน 'แสดง N จาก M แอป' ทางขวาของแถบกรอง เฉพาะเมื่อมีที่ว่างพอ ไม่ให้ทับปุ่ม"""
        tb = self.filter_lbl.master
        used = 0
        for ch in tb.pack_slaves():
            if ch is self.filter_lbl:
                continue
            used = max(used, ch.winfo_x() + ch.winfo_width())
        if used + self.filter_lbl.winfo_reqwidth() + 8 <= tb.winfo_width():
            if not self.filter_lbl.winfo_ismapped():
                self.filter_lbl.pack(side="right")
        elif self.filter_lbl.winfo_ismapped():
            self.filter_lbl.pack_forget()

    def _layout_sel_buttons(self):
        """วางปุ่มจัดการแอปแถวเดียวถ้าพอ ถ้าแคบให้ขึ้นบรรทัดใหม่ ไม่ให้ปุ่มโดนตัดหาย"""
        g1, lbl, btns, more = self._sel_row
        avail = g1.winfo_width()
        if avail < 50:
            return
        gap = 8
        btn_w = max(b.winfo_reqwidth() for b in btns) + gap
        lbl_w = lbl.winfo_reqwidth() + gap
        more_w = more.winfo_reqwidth() + gap
        n = len(btns)
        if lbl_w + n * btn_w + more_w <= avail:
            per_row, more_below = n, False
        else:
            more_below = True
            per_row = max(1, min(n, (avail - lbl_w) // btn_w))
        key = (per_row, more_below)
        if key == self._sel_cols:
            return
        self._sel_cols = key
        rows = (n + per_row - 1) // per_row
        for i, b in enumerate(btns):
            b.grid(row=i // per_row, column=1 + i % per_row, sticky="w", padx=(0, 4) if i % per_row == 0 else 4,
                   pady=(0 if i < per_row else 6, 0))

    def _layout_finish_button(self):
        """ถ้าแถวล่างแคบจนปุ่ม 'จบงาน' โดนตัด ให้ย้ายลงไปอยู่อีกบรรทัด"""
        g2, b = self._g2, self.finish_btn
        avail = g2.winfo_width()
        if avail < 50:
            return
        need = sum(w.winfo_reqwidth() + 8 for w in g2.winfo_children() if w is not b)
        below = need + b.winfo_reqwidth() > avail
        if below == self._g2_finish_below:
            return
        self._g2_finish_below = below
        if below:
            b.grid_configure(row=1, column=0, columnspan=5, sticky="e", pady=(6, 0))
        else:
            b.grid_configure(row=0, column=4, columnspan=1, sticky="e", pady=0)

    def _build_footer(self):
        f = tk.Frame(self.root, bg=BG)
        f.pack(side="bottom", fill="x", padx=12, pady=(0, 6))
        top = tk.Frame(f, bg=BG)
        top.pack(fill="x")
        self.log_btn = ttk.Button(top, text="▸ บันทึกการทำงาน", style="TButton", command=self._toggle_log)
        self.log_btn.pack(side="left")
        self.last_log = tk.StringVar()
        ttk.Label(top, textvariable=self.last_log, foreground=MUTED).pack(side="left", padx=10)
        self.logbox = tk.Text(f, height=6, state="disabled", background=LOG_BG, foreground=LOG_FG, bd=0,
                              padx=8, pady=6, font=self.f_small)

    # ------------------------------------------------------------------ #
    #  ตัวช่วย
    # ------------------------------------------------------------------ #
    def _toggle_wifi(self):
        if self.wifi_box.winfo_ismapped():
            self.wifi_box.pack_forget()
            self.wifi_btn.configure(text="▸ กรอก IP")
        else:
            self.wifi_box.pack(fill="x", pady=(6, 0))
            self.wifi_btn.configure(text="▾ กรอก IP")

    def _toggle_log(self):
        if self.logbox.winfo_ismapped():
            self.logbox.pack_forget()
            self.log_btn.configure(text="▸ บันทึกการทำงาน")
        else:
            self.logbox.pack(fill="x", pady=(6, 0))
            self.log_btn.configure(text="▾ บันทึกการทำงาน")

    def _toggle_level(self, level):
        self.level_filter = None if self.level_filter == level else level
        if self.level_filter == LEVEL_OK:
            self.only_risky.set(False)
        self.fill_tree()

    def _refresh_shop_label(self):
        s = self.settings
        txt = " · ".join(x for x in (s.get("shop"), s.get("branch"), s.get("technician")) if x)
        self.shop_label.configure(text=txt or "ยังไม่ได้ตั้งค่าร้าน")

    def _set_text(self, widget, parts):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        for text, tag in parts:
            widget.insert("end", text, tag)
        widget.configure(state="disabled")

    def _show_placeholder(self):
        if self.result:
            parts = [("เลือกแอปในตาราง", "title"), ("\nเพื่อดูเหตุผลและจัดการแอปนั้น\n\n", "muted"),
                     ("กดการ์ดสีด้านบนเพื่อกรองตามระดับ\nดับเบิลคลิกแถว = ค้นชื่อแอปใน Google", "note")]
        else:
            parts = [("เริ่มต้นใช้งาน", "title"), ("\n\n", None),
                     ("1. ", "head"), ("เสียบสาย หรือกด จับคู่ด้วย QR / ค้นหาใน WiFi\n", None),
                     ("2. ", "head"), ("กด เริ่มสแกน (หรือปุ่ม F5)\n", None),
                     ("3. ", "head"), ("เลือกแอปที่เป็นสีแดง/ส้ม เพื่อดูเหตุผลและจัดการ\n", None),
                     ("4. ", "head"), ("ออกใบผลตรวจลูกค้า แล้วกด จบงาน\n\n", None),
                     ("ไม่รู้ต้องเริ่มตรงไหน? กด ขั้นตอนช่าง มุมขวาบน", "note")]
        self._set_text(self.detail, parts)

    def _update_state(self):
        has_device = bool(self.device_var.get().split("  ")[0].strip())
        has_result = self.result is not None
        has_app = has_result and bool(self.tree.selection())
        if not self.adb.path:
            if not self.adb_btn.winfo_ismapped():
                self.adb_btn.pack(fill="x", pady=(6, 0))
            self.dot.itemconfigure(self.dot_item, fill=DOT_WARN)
            self.conn_var.set("ยังไม่มี ADB — กดดาวน์โหลด ADB")
        elif has_device:
            self.adb_btn.pack_forget()
            self.dot.itemconfigure(self.dot_item, fill=DOT_OK)
            parts = self.device_var.get().split("]", 1)
            self.conn_var.set("เชื่อมต่อแล้ว " + (parts[1].strip() if len(parts) > 1 else ""))
        else:
            self.adb_btn.pack_forget()
            self.dot.itemconfigure(self.dot_item, fill=DOT_OFF)
            self.conn_var.set("ยังไม่ได้เชื่อมต่อ")
        for b in self.app_buttons:
            b.state(["!disabled"] if has_app and not self.busy else ["disabled"])
        self._update_selection_buttons(has_app and not self.busy)
        self._refresh_checks()
        for b in self.result_buttons:
            b.state(["!disabled"] if has_result and not self.busy else ["disabled"])
        self.scan_btn.state(["disabled"] if self.busy else ["!disabled"])
        if getattr(self, "live_btn", None) is not None:
            self.live_btn.state(["!disabled"] if (has_device and not self.busy) else ["disabled"])
        step = 0 if not has_device else (1 if not has_result else (3 if self.reported else 2))
        hints = ("เชื่อมต่อมือถือ แล้วกด รีเฟรช", "กด เริ่มสแกน", "เลือกแอปสีแดง/ส้ม แล้วจัดการ",
                 "กด จบงาน ก่อนคืนเครื่อง")
        self.hint_var.set("ถัดไป: " + (hints[step] if self.adb.path else "กด ดาวน์โหลด ADB (ครั้งแรกครั้งเดียว)"))
        for i, lbl in enumerate(self.step_labels):
            if i < step:
                lbl.configure(bg=BRAND_SOFT, fg=BRAND_DARK, text="  ✓  %s  " % STEPS[i])
            elif i == step:
                lbl.configure(bg=BRAND, fg=ACCENT_FG, text="  %d  %s  " % (i + 1, STEPS[i]))
            else:
                lbl.configure(bg=STEP_OFF, fg=STEP_OFF_FG, text="  %d  %s  " % (i + 1, STEPS[i]))
        self._sync_mirror()

    # ------------------------------------------------------------------ #
    def _stop_pump(self, event=None):
        if event is not None and event.widget is not self.root:
            return
        pump = getattr(self, "_pump_id", None)
        if pump is not None:
            try:
                self.root.after_cancel(pump)
            except tk.TclError:
                pass
            self._pump_id = None

    def _pump_ui(self):
        self._pump_id = None
        try:
            if not self.root.winfo_exists():
                return
        except tk.TclError:
            return
        while True:
            try:
                delay, fn = self._ui_jobs.get_nowait()
            except queue.Empty:
                break
            try:
                if delay:
                    self.root.after(delay, fn)
                else:
                    fn()
            except (tk.TclError, RuntimeError):
                pass
        try:
            self._pump_id = self.root.after(40, self._pump_ui)
        except (tk.TclError, RuntimeError):
            pass

    def call_soon(self, fn, delay=0):
        """สั่งให้รัน fn บนเธรดหลักของ Tk (เรียกจากเธรดไหนก็ได้โดยไม่แตะ Tk)"""
        if threading.get_ident() == self._ui_thread:
            try:
                self.root.after(delay, fn)
            except (tk.TclError, RuntimeError):
                pass
            return
        self._ui_jobs.put((delay, fn))

    def log(self, msg):
        def _do():
            try:
                if not self.root.winfo_exists():
                    return
                self.logbox.configure(state="normal")
                self.logbox.insert("end", time.strftime("%H:%M:%S  ") + str(msg) + "\n")
                self.logbox.see("end")
                self.logbox.configure(state="disabled")
                self.last_log.set(str(msg).splitlines()[0][:120])
            except tk.TclError:
                pass
        try:
            self.call_soon(_do)
        except tk.TclError:
            pass

    def run_bg(self, work, done=None, busy_text="กำลังทำงาน..."):
        if self.busy:
            messagebox.showinfo(APP_NAME, "รอให้งานก่อนหน้าเสร็จก่อน")
            return
        self.busy = True
        self.status_var.set(busy_text)
        self.root.configure(cursor="watch")
        self._update_state()

        def _thread():
            try:
                res, err = work(), None
            except Exception as e:  # noqa: BLE001
                res, err = None, e

            def _finish():
                try:
                    if not self.root.winfo_exists():
                        return
                except tk.TclError:
                    return
                self.busy = False
                self.status_var.set("พร้อม")
                self.root.configure(cursor="")
                self._update_state()
                if err:
                    msg = friendly_error(err)
                    self.log("ผิดพลาด: %s" % msg.splitlines()[0])
                    messagebox.showerror(APP_NAME, msg)
                elif done:
                    done(res)
                self._update_state()
            try:
                self.call_soon(_finish)
            except tk.TclError:
                pass
        threading.Thread(target=_thread, daemon=True).start()

    def info_window(self, title, text):
        w = tk.Toplevel(self.root)
        w.title(title)
        self._apply_icon(w)
        w.configure(bg=CARD)
        t = tk.Text(w, wrap="word", width=78, height=30, padx=16, pady=14, font=self.f_base, bd=0, bg=CARD, fg=INK,
                    spacing1=2, spacing3=2)
        t.insert("1.0", text)
        t.tag_add("first", "1.0", "1.end")
        t.tag_configure("first", font=self.f_h)
        t.configure(state="disabled")
        t.pack(fill="both", expand=True)
        bar = tk.Frame(w, bg=CARD)
        bar.pack(pady=10)
        if title == "วิธีเชื่อมต่อ":
            ttk.Button(bar, text="🛟 ดูวิธีเข้า Safe Mode", command=self.safemode_window).pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="ปิด", command=w.destroy, style="Accent.TButton").pack(side="left")

    def _connected_brand(self):
        d = (self.result.device if self.result else None) or {}
        return safemode.detect_brand(d.get("manufacturer", ""), d.get("model", ""), d.get("brand", ""))

    def safemode_window(self, brand_id=None):
        guides = safemode.load_safemode_guides()
        brands = guides["brands"]
        common = guides.get("common", {})
        detected = brand_id or self._connected_brand()
        w = tk.Toplevel(self.root)
        w.title("วิธีเข้า Safe Mode (แยกยี่ห้อ)")
        self._apply_icon(w)
        w.configure(bg=CARD)
        w.geometry("680x500")
        w.minsize(560, 400)
        body = tk.Frame(w, bg=CARD)
        body.pack(fill="both", expand=True, padx=12, pady=(12, 6))
        left = tk.Frame(body, bg=CARD)
        left.pack(side="left", fill="y", padx=(0, 10))
        ttk.Label(left, text="เลือกยี่ห้อ", style="Card.TLabel", font=self.f_bold).pack(anchor="w")
        lb = tk.Listbox(left, width=24, exportselection=False, font=self.f_base, activestyle="none",
                        bg=CARD, fg=INK, highlightthickness=1, relief="flat")
        lb.pack(fill="y", expand=True, pady=(4, 0))
        for b in brands:
            lb.insert("end", b.get("name", b.get("id", "")))
        right = tk.Frame(body, bg=CARD)
        right.pack(side="left", fill="both", expand=True)
        txt = tk.Text(right, wrap="word", bd=0, highlightthickness=1, bg=CARD, fg=INK, font=self.f_base,
                      padx=12, pady=8, spacing1=1, spacing3=3)
        sb = ttk.Scrollbar(right, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        txt.tag_configure("title", font=self.f_h, foreground=BRAND)
        txt.tag_configure("sub", foreground=MUTED, font=self.f_small)
        txt.tag_configure("head", font=self.f_bold, spacing1=8)
        txt.tag_configure("note", foreground=MUTED)
        state = {"guide": brands[0]}

        def show(idx):
            g = brands[idx]
            state["guide"] = g
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            txt.insert("end", g.get("name", "") + "\n", "title")
            sub = g.get("os", "")
            if detected and g.get("id") == detected:
                sub += "   • ยี่ห้อของมือถือที่ต่ออยู่"
            txt.insert("end", sub + "\n", "sub")
            for m in g.get("methods", []):
                txt.insert("end", m.get("title", "") + "\n", "head")
                for i, step in enumerate(m.get("steps", []), 1):
                    txt.insert("end", "  %d. %s\n" % (i, step))
            if g.get("alt"):
                txt.insert("end", "ถ้าปุ่มไม่ตรงกับรุ่นนี้\n", "head")
                txt.insert("end", "  " + g["alt"] + "\n")
            txt.insert("end", "จุดสังเกตเมื่อเข้าสำเร็จ\n", "head")
            txt.insert("end", "  " + common.get("success", "") + "\n")
            txt.insert("end", "วิธีออกกลับปกติ\n", "head")
            txt.insert("end", "  " + common.get("exit", "") + "\n")
            if common.get("shop_note"):
                txt.insert("end", "\n" + common["shop_note"] + "\n", "note")
            txt.configure(state="disabled")
            txt.yview_moveto(0)

        def on_select(_e=None):
            sel = lb.curselection()
            if sel:
                show(sel[0])
        lb.bind("<<ListboxSelect>>", on_select)
        idx = next((i for i, b in enumerate(brands) if b.get("id") == detected), 0)
        lb.selection_set(idx)
        lb.see(idx)
        show(idx)

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(safemode.guide_text(state["guide"], common))
            self.log("คัดลอกวิธีเข้า Safe Mode ของ %s แล้ว" % state["guide"].get("name", ""))
        bar = tk.Frame(w, bg=CARD)
        bar.pack(fill="x", padx=12, pady=(0, 10))
        ttk.Button(bar, text="📋 คัดลอกขั้นตอน", command=copy).pack(side="left")
        ttk.Button(bar, text="ปิด", command=w.destroy, style="Accent.TButton").pack(side="right")
        w.safemode_list = lb
        w.safemode_text = txt
        w.safemode_copy = copy
        self._safemode_win = w
        return w

    def device(self):
        if not self.adb.path:
            raise AdbError("ไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB' ก่อน")
        sel = self.device_var.get().split("  ")[0].strip()
        if not sel:
            raise AdbError("ยังไม่ได้เลือกมือถือ — เชื่อมต่อแล้วกด 'รีเฟรช'")
        self.adb.serial = sel
        return self.adb

    def result_device(self):
        """มือถือที่ต่ออยู่ — ต้องเป็นเครื่องเดียวกับผลสแกนในตาราง (กันถอนแอปผิดเครื่อง)"""
        return actions.ensure_same_phone(self.device(), self.result.device if self.result else {})

    def selected(self):
        sel = self._ordered_selection()
        if not sel or not self.result:
            messagebox.showinfo(APP_NAME, "เลือกแอปในตารางก่อน")
            return None
        focus = self.tree.focus()
        iid = focus if focus in sel else sel[0]
        return self.result.find(self.tree.item(iid, "values")[3].split("  ")[0])

    def _ordered_selection(self):
        chosen = set(self.tree.selection())
        return [iid for iid in self.tree.get_children() if iid in chosen]

    def selected_app(self):
        """แอปที่โฟกัส (หรือแถวแรกที่เลือก) — ไม่ขึ้นข้อความถ้ายังไม่ได้เลือก"""
        if not self.result:
            return None
        sel = self._ordered_selection()
        if not sel:
            return None
        focus = self.tree.focus()
        iid = focus if focus in sel else sel[0]
        return self.result.find(self.tree.item(iid, "values")[3].split("  ")[0])

    def _row_pkg(self, iid):
        vals = self.tree.item(iid, "values")
        return vals[3].split("  ")[0] if len(vals) > 3 else ""

    def visible_checked_apps(self):
        """แอปที่ติ๊ก ☑ และยังแสดงอยู่ในตารางตอนนี้ (แอปที่ถูกกรองซ่อนจะไม่ถูกนับ)"""
        if not self.result:
            return []
        out = []
        for iid in self.tree.get_children():
            pkg = self._row_pkg(iid)
            if pkg in self._checked:
                a = self.result.find(pkg)
                if a is not None and a not in out:
                    out.append(a)
        return out

    def checked_or_selected_apps(self):
        """แอปที่จะถอน: แอปที่ติ๊กและมองเห็นอยู่ ถ้าไม่มีติ๊ก ใช้แถวที่เลือก (คลิก / Ctrl / Shift)"""
        checked = self.visible_checked_apps()
        return checked if checked else self.selected_apps()

    def _refresh_checks(self):
        if not hasattr(self, "tree"):
            return
        rows = self.tree.get_children()
        for iid in rows:
            vals = list(self.tree.item(iid, "values"))
            mark = "☑" if self._row_pkg(iid) in self._checked else "☐"
            if vals and vals[0] != mark:
                vals[0] = mark
                self.tree.item(iid, values=vals)
        visible = [self._row_pkg(i) for i in rows]
        all_on = bool(visible) and all(p in self._checked for p in visible)
        self.tree.heading("sel", text="☑" if all_on else "☐")
        try:
            self.clear_check_btn.state(["!disabled"] if self._checked else ["disabled"])
        except (tk.TclError, AttributeError):
            pass

    def _set_checked(self, pkg, on):
        if on:
            self._checked.add(pkg)
        else:
            self._checked.discard(pkg)

    def _toggle_pkg(self, pkg):
        self._set_checked(pkg, pkg not in self._checked)
        self._refresh_checks()
        self._update_state()

    def _on_tree_click(self, event):
        if self.tree.identify_region(event.x, event.y) != "cell":
            return None
        if self.tree.identify_column(event.x) != "#1":
            return None
        iid = self.tree.identify_row(event.y)
        if iid:
            self.tree.focus(iid)
            self._toggle_pkg(self._row_pkg(iid))
        return "break"

    def _on_tree_space(self, _event=None):
        rows = self._ordered_selection()
        focus = self.tree.focus()
        if not rows and focus:
            rows = [focus]
        pkgs = [self._row_pkg(i) for i in rows]
        if pkgs:
            turn_on = not all(p in self._checked for p in pkgs)
            for p in pkgs:
                self._set_checked(p, turn_on)
            self._refresh_checks()
            self._update_state()
        return "break"

    def _check_all_visible(self):
        for iid in self.tree.get_children():
            self._checked.add(self._row_pkg(iid))
        self._refresh_checks()
        self._update_state()

    def _toggle_all_visible(self):
        visible = [self._row_pkg(i) for i in self.tree.get_children()]
        if visible and all(p in self._checked for p in visible):
            for p in visible:
                self._checked.discard(p)
        else:
            self._checked.update(visible)
        self._refresh_checks()
        self._update_state()

    def _clear_checks(self):
        self._checked = set()
        self._refresh_checks()
        self._update_state()

    def selected_apps(self):
        """แอปทั้งหมดที่เลือกในตาราง (Ctrl+คลิก / Shift+คลิก) เรียงตามลำดับในตาราง"""
        if not self.result:
            return []
        out = []
        for iid in self._ordered_selection():
            a = self.result.find(self.tree.item(iid, "values")[3].split("  ")[0])
            if a is not None and a not in out:
                out.append(a)
        return out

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
                    self.conn_var.set("รอกด 'อนุญาต' บนมือถือ")
                else:
                    self.log("ไม่พบมือถือ — ดู 'วิธีเชื่อมต่อ' (Samsung: ปิด Auto Blocker ก่อน)")
            self._update_state()
        self.run_bg(self.adb.devices, done, "กำลังค้นหามือถือ...")

    def get_adb(self):
        if not messagebox.askyesno(APP_NAME, "ดาวน์โหลด ADB (platform-tools) จาก Google ประมาณ 7–15 MB?"):
            return

        def done(path):
            self.adb = Adb(path)
            self.log("ติดตั้ง ADB แล้ว: " + path)
            self.refresh_devices()
        self.run_bg(lambda: download_platform_tools(lambda p: self.call_soon(lambda: self.progress_var.set(p))),
                    done, "กำลังดาวน์โหลด ADB...")

    def do_pair(self):
        addr, code = normalize_endpoint(self.pair_addr.get()), self.pair_code.get().strip()
        if not addr or not code:
            messagebox.showinfo(APP_NAME, "ใส่ IP:พอร์ต และรหัส 6 หลักจากหน้า 'จับคู่อุปกรณ์ด้วยรหัสจับคู่'")
            return

        def done(out):
            self.log(out)
            self.log("จับคู่แล้ว → ใส่ IP:พอร์ต ของหน้าหลักในช่อง 'เชื่อมต่อ'")
            host = addr.split("]:")[0].lstrip("[") if addr.startswith("[") else addr.rsplit(":", 1)[0]
            self.conn_addr.delete(0, "end")
            self.conn_addr.insert(0, host + ":")
            self.conn_addr.focus_set()
        self.run_bg(lambda: self.adb.pair(addr, code), done, "กำลังจับคู่...")

    def _on_close(self):
        screen = getattr(self, "screen", None)
        if screen is not None:
            screen.close()
        pump = getattr(self, "_pump_id", None)
        if pump is not None:
            try:
                self.root.after_cancel(pump)
            except tk.TclError:
                pass
            self._pump_id = None
        self.root.destroy()

    def _mirror_visibility(self, shown):
        if getattr(self, "mirror_col", None) is not None:
            self.mirror_col.configure(width=MIRROR_COL_W if shown else MIRROR_COL_HIDDEN)

    def _sync_mirror(self):
        """เริ่มภาพสดทันทีเมื่อมีมือถือที่อนุญาตแล้ว และหยุดเมื่อหลุดหรือยังไม่ได้เลือก"""
        screen = getattr(self, "screen", None)
        if screen is None:
            return
        if not self.adb.path:
            screen.follow_device(None, "")
            return
        serial = selected_ready_serial(self.device_var.get())
        if serial:
            self.adb.serial = serial
        screen.follow_device(self.adb, serial, self.device_var.get().strip())

    def do_connect(self):
        addr = normalize_endpoint(self.conn_addr.get())
        if not addr:
            messagebox.showinfo(APP_NAME, "ใส่ในรูปแบบ 192.168.1.50:41234")
            return
        self.run_bg(lambda: self.adb.connect(addr), lambda out: (self.log(out), self.refresh_devices()),
                    "กำลังเชื่อมต่อ...")

    def do_qr_pair(self):
        """เปิด QR ให้มือถือสแกน แล้วจับคู่และเชื่อมต่อให้เองในเธรดพื้นหลัง"""
        if not self.adb.path:
            messagebox.showinfo(APP_NAME, "ไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB' ก่อน")
            return
        if self._qr_win is not None and self._qr_win.winfo_exists():
            self._qr_win.lift()
            return
        service, password = new_pairing_credentials()
        matrix = encode_qr(pairing_payload(service, password)).matrix()
        win = tk.Toplevel(self.root)
        win.title("จับคู่ด้วย QR")
        self._apply_icon(win)
        win.configure(bg=CARD)
        win.resizable(False, False)
        try:
            win.attributes("-topmost", True)
        except tk.TclError:
            pass
        self._qr_win = win
        self._qr_phase = STATUS_WAIT
        cancel = threading.Event()
        self._qr_cancel = cancel
        status_var = tk.StringVar(value=STATUS_WAIT)
        self._qr_status_var = status_var
        ttk.Label(win, text="รอสแกน QR  →  กำลังจับคู่  →  กำลังเชื่อมต่อ  →  เชื่อมต่อสำเร็จ!",
                  style="Muted.TLabel").pack(anchor="w", padx=16, pady=(14, 4))
        status_lbl = tk.Label(win, textvariable=status_var, font=self.f_h, bg=CARD, fg=BRAND, wraplength=360,
                              justify="left")
        status_lbl.pack(anchor="w", padx=16, pady=(0, 8))
        holder = tk.Frame(win, bg=QR_LIGHT, padx=8, pady=8)
        holder.pack(padx=16)
        canvas = tk.Canvas(holder, bg=QR_LIGHT, highlightthickness=0)
        canvas.pack()
        paint_qr_canvas(canvas, matrix, QR_DARK, QR_LIGHT, 7)
        tk.Label(win, text="บนมือถือ: การแก้ไขข้อบกพร่องแบบไร้สาย → จับคู่อุปกรณ์ด้วยคิวอาร์โค้ด\n"
                 "แล้วส่องกล้องที่ QR นี้ (Android 11 ขึ้นไป, WiFi วงเดียวกับคอม)\n"
                 "ไม่ต้องพิมพ์ IP หรือรหัส", font=self.f_small, bg=CARD, fg=INK, justify="left").pack(
                     anchor="w", padx=16, pady=10)

        def close():
            if self._qr_phase == STATUS_WAIT:
                cancel.set()
            if win.winfo_exists():
                win.destroy()

        ttk.Button(win, text="ยกเลิก", command=close).pack(pady=(0, 14))
        win.protocol("WM_DELETE_WINDOW", close)
        win.bind("<Escape>", lambda _e: close())
        win.update_idletasks()
        win.geometry("+%d+%d" % (self.root.winfo_rootx() + 48, self.root.winfo_rooty() + 48))

        def on_status(text):
            self._qr_phase = text

            def _do(text=text):
                self.status_var.set(text)
                if text != STATUS_DONE:
                    self.log(text)
                if self._qr_status_var is not None:
                    try:
                        self._qr_status_var.set(text)
                    except tk.TclError:
                        pass
            self.call_soon(_do)

        def work():
            try:
                result = run_qr_pairing(self.adb, service, password, is_cancelled=cancel.is_set, on_status=on_status)
                err = None
            except PairingCancelled:
                return
            except Exception as exc:  # noqa: BLE001
                result, err = None, exc

            def finish():
                if err:
                    msg = friendly_error(err)
                    self.log("ผิดพลาด: %s" % msg.splitlines()[0])
                    self.status_var.set("พร้อม")
                    if win.winfo_exists():
                        status_lbl.configure(fg=DANGER_FG)
                        status_var.set(msg.splitlines()[0])
                        messagebox.showerror(APP_NAME, msg, parent=win)
                    return
                self.log("%s %s" % (STATUS_DONE, result["address"]))
                self.status_var.set(STATUS_DONE)
                if win.winfo_exists():
                    status_var.set(STATUS_DONE)
                    win.after(800, lambda: win.destroy() if win.winfo_exists() else None)
                self.refresh_devices()
            self.call_soon(finish)

        threading.Thread(target=work, daemon=True).start()

    def do_wifi_discover(self):
        """หาเครื่องที่เปิด Wireless debugging ในวงเดียวกัน เจอเครื่องเดียวเชื่อมให้เลย"""
        if not self.adb.path:
            messagebox.showinfo(APP_NAME, "ไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB' ก่อน")
            return
        if self._disc_win is not None and self._disc_win.winfo_exists():
            self._disc_win.lift()
            return
        win = tk.Toplevel(self.root)
        win.title("ค้นหาใน WiFi")
        self._apply_icon(win)
        win.configure(bg=CARD)
        win.resizable(False, False)
        self._disc_win = win
        cancel = threading.Event()
        status_var = tk.StringVar(value="กำลังค้นหาเครื่องในวง WiFi...")
        tk.Label(win, textvariable=status_var, font=self.f_h, bg=CARD, fg=BRAND, wraplength=420, justify="left").pack(
            anchor="w", padx=16, pady=(14, 8))
        body = tk.Frame(win, bg=CARD)
        body.pack(fill="x", padx=16)

        def close():
            cancel.set()
            if win.winfo_exists():
                win.destroy()

        ttk.Button(win, text="ปิด", command=close).pack(pady=12)
        win.protocol("WM_DELETE_WINDOW", close)
        win.update_idletasks()
        win.geometry("+%d+%d" % (self.root.winfo_rootx() + 60, self.root.winfo_rooty() + 80))

        def show_targets(targets):
            status_var.set("พบ %d เครื่อง — กดเชื่อมต่อ" % len(targets))
            for service in targets:
                row = tk.Frame(body, bg=CARD)
                row.pack(fill="x", pady=2)
                ttk.Label(row, text="%s\n%s" % (service.name, service.address), style="Card.TLabel").pack(side="left")

                def go(service=service):
                    if cancel.is_set():
                        return
                    status_var.set("กำลังเชื่อมต่อ %s ..." % service.address)

                    def work_one():
                        try:
                            msg, err = connect_target(self.adb, service), None
                        except Exception as exc:  # noqa: BLE001
                            msg, err = None, exc

                        def done_one():
                            if not win.winfo_exists():
                                if msg:
                                    self.log(msg)
                                    self.refresh_devices()
                                return
                            if err:
                                text = friendly_error(err)
                                status_var.set(text.splitlines()[0])
                                messagebox.showerror(APP_NAME, text, parent=win)
                                return
                            status_var.set(msg)
                            self.log(msg)
                            self.refresh_devices()
                        self.call_soon(done_one)
                    threading.Thread(target=work_one, daemon=True).start()

                ttk.Button(row, text="เชื่อมต่อ", command=go).pack(side="right")

        def work():
            try:
                targets = discover_connect_targets(self.adb)
                err = None
            except Exception as exc:  # noqa: BLE001
                targets, err = [], exc
            message = None
            if err is None and not targets:
                err = AdbError("ไม่พบมือถือที่เปิดการแก้ไขข้อบกพร่องแบบไร้สายในวง WiFi นี้\n"
                               "เปิดบนมือถือ หรือกรอก IP:พอร์ต เอง")
            if err is None and not cancel.is_set() and len(targets) == 1:
                try:
                    message = connect_target(self.adb, targets[0])
                except Exception as exc:  # noqa: BLE001
                    err = exc

            def finish():
                if err:
                    text = friendly_error(err)
                    self.log("ผิดพลาด: %s" % text.splitlines()[0])
                    if win.winfo_exists():
                        status_var.set(text.splitlines()[0])
                    return
                if message:
                    self.log(message)
                    self.refresh_devices()
                    if win.winfo_exists():
                        status_var.set(message)
                        win.after(800, lambda: win.destroy() if win.winfo_exists() else None)
                    return
                if not win.winfo_exists() or cancel.is_set():
                    return
                show_targets(targets)
            self.call_soon(finish)

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------ สแกน -------------------------------- #
    def do_scan(self):
        if self.busy:
            return
        deep = self.deep_var.get()

        def work():
            from .scanner import scan_device
            adb = self.device()
            if self.iocs is None:
                self.iocs = load_ioc(log=self.log)
            self.official = load_official()
            return scan_device(adb, self.iocs, self.official, deep=deep, log=self.log,
                               progress=lambda p, m: self.call_soon(lambda: (self.progress_var.set(p), self.status_var.set(m))))

        def done(res):
            # เก็บรายการที่ร้านลบ/ปิดไว้ เมื่อเป็นเครื่องเดิม (รวมเคสที่จับแอปเด้งแล้วลบก่อนกดสแกน) — ล้างเมื่อเปลี่ยนเครื่อง
            prev_dev = self.result.device if self.result else self._action_device
            if prev_dev and not actions.same_phone(prev_dev, res.device):
                self.log_actions = actions.ActionLog()
                self.reported = False
            elif not prev_dev:
                self.reported = False
            self._action_device = dict(res.device)
            self.result = res
            self._checked = set()
            self.level_filter = None
            d = res.device
            self.log("เครื่อง: %s %s · Android %s · แพตช์ %s" % (d["brand"], d["model"], d["android"], d["patch"]))
            self.fill_flags()
            self.fill_tree()
            self._show_placeholder()
            c = res.counts()
            self.log("สแกนเสร็จ: อันตราย %d · เสี่ยงสูง %d · น่าสงสัย %d · ปกติ %d" % tuple(c.values()))
            self.status_var.set("สแกนเสร็จ %s" % res.scanned_at)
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
        parts = []
        for f in self.result.flags:
            icon = FLAG_ICONS[f.severity]
            parts.append(("%s  %s\n" % (icon, f.text), f.severity))
        self._set_text(self.flagbox, parts)

    def _show_all_apps(self):
        self.only_risky.set(False)
        self.level_filter = None
        self.fill_tree()

    def fill_tree(self):
        self.tree.delete(*self.tree.get_children())
        counts = self.result.counts() if self.result else {}
        for level, (tile, num, soft, fg) in self.tiles.items():
            num.configure(text=str(counts.get(level, "–")) if self.result else "–")
            tile.configure(highlightbackground=fg if self.level_filter == level else soft)
        if not self.result:
            return
        q = self.search_var.get().strip().lower()
        apps = list(self.result.apps)
        if self._sort_col:
            col = self._sort_col

            def _key(a):
                if col == "ระดับ":
                    return (LEVEL_ORDER[a.level], -a.score, a.package)
                if col == "คะแนน":
                    return (a.score, -LEVEL_ORDER[a.level], a.package)
                if col == "แอป":
                    return a.package.lower()
                if col == "ประเภท":
                    return appkind.kind_of(a.package, hidden=a.has("hidden_icon"))[2]
                if col == "ติดตั้งเมื่อ":
                    return a.first_install or ""
                if col == "ติดตั้งจาก":
                    return a.installer_label.lower()
                if col == "เหตุผลหลัก":
                    main = [r for r in a.reasons if r.points] or a.reasons
                    return (max(main, key=lambda r: r.points).text if main else "").lower()
                return (LEVEL_ORDER[a.level], -a.score, a.package)

            apps.sort(key=_key, reverse=self._sort_desc)
        else:
            apps.sort(key=lambda a: (LEVEL_ORDER[a.level], -a.score, a.package))
        for c in getattr(self, "_tree_cols", ()):
            if c == "sel":
                continue
            mark = (" ▼" if self._sort_desc else " ▲") if c == self._sort_col else ""
            self.tree.heading(c, text=c + mark)
        shown = 0
        for a in apps:
            if self.level_filter and a.level != self.level_filter:
                continue
            if not self.level_filter and self.only_risky.get() and a.level == LEVEL_OK:
                continue
            if q and q not in a.package.lower() and q not in (a.official_name or "").lower():
                continue
            main = [r for r in a.reasons if r.points] or a.reasons
            short = max(main, key=lambda r: r.points).text if main else "-"
            name = a.package + (("  (%s)" % a.official_name) if a.official_name else "")
            k = appkind.kind_of(a.package, hidden=a.has("hidden_icon"))
            inst_date = (a.first_install or "-")[:16]
            self.tree.insert("", "end",
                             values=("☑" if a.package in self._checked else "☐", a.level, a.score, name, "%s %s" % (k[1], k[2]), inst_date, a.installer_label, short),
                             tags=(a.level,))
            shown += 1
        parts = []
        if self.level_filter:
            parts.append("กรอง: " + self.level_filter + " (กดการ์ดอีกครั้งเพื่อยกเลิก)")
        parts.append("แสดง %d จาก %d แอป" % (shown, len(self.result.apps)))
        self.filter_var.set("   ".join(parts))
        if hasattr(self, "filter_lbl"):
            self.root.after_idle(self._layout_filter_label)
        hidden_ok = sum(1 for a in self.result.apps if a.level == LEVEL_OK)
        if hasattr(self, "only_risky_cb"):
            if self.only_risky.get() and not self.level_filter and hidden_ok:
                self.only_risky_cb.configure(text="เฉพาะน่าสงสัย (ซ่อน %d)" % hidden_ok)
            else:
                self.only_risky_cb.configure(text="เฉพาะน่าสงสัย")
        self._update_state()

    def show_detail(self):
        sel = self.tree.selection()
        if not sel or not self.result:
            return
        a = self.result.find(self.tree.item(sel[0], "values")[3].split("  ")[0])
        if not a:
            return
        friendly = a.official_name or appkind.friendly(a.package)
        k = appkind.kind_of(a.package, hidden=a.has("hidden_icon"))
        parts = [(friendly or a.package, "title"), ("\n", None)]
        if friendly:
            parts.append((a.package + "\n", "muted"))
        parts.append(("%s %s\n" % (k[1], k[2]), "muted"))
        parts += [("  %s · %d คะแนน  " % (a.level, a.score), "lv_" + a.level), ("\n\n", None),
                  ("ติดตั้งจาก  ", "muted"), (a.installer_label + "\n", None),
                  ("เวอร์ชัน  ", "muted"), ((a.version or "-") + "\n", None),
                  ("ติดตั้งเมื่อ  ", "muted"), ((a.first_install or "-") + "\n", None),
                  ("เหตุผล\n", "head")]
        for r in sorted(a.reasons, key=lambda r: -r.points):
            parts.append((("+%d" % r.points).ljust(5) if r.points else " ·   ", "pts" if r.points else "note"))
            parts.append((r.text + "\n", "reason"))
        if not a.reasons:
            parts.append(("ไม่พบสิ่งผิดปกติ\n", "note"))
        prof = a.profile
        if prof:
            parts += [("วิธีจัดการ — เข้าข่าย%s\n" % prof["title"], "head")]
            parts += [("%d. %s\n" % (i, st), "reason") for i, st in enumerate(prof["steps"], 1)]
            parts.append(("ตัวอย่างตระกูลในกลุ่มนี้: %s (ไม่ได้ระบุว่าเป็นตระกูลใด)\n" % ", ".join(prof["examples"]), "note"))
        if a.deep.get("certs"):
            c = a.deep["certs"][0]
            parts += [("ตรวจเชิงลึก\n", "head"), ("ลายเซ็น %s\n" % "/".join(a.deep.get("schemes", [])), None),
                      ("ผู้เซ็น: %s\n" % (c["subject"] or "-"), "muted"), (c["sha256"] + "\n", "mono")]
        elif a.deep.get("error"):
            parts += [("ตรวจเชิงลึก\n", "head"), ("ตรวจไม่ได้: %s\n" % a.deep["error"], "note")]
        parts.append(("\nดับเบิลคลิกแถว = ค้นชื่อแอปใน Google", "note"))
        self._set_text(self.detail, parts)

    def _search_app(self):
        a = self.selected()
        if a:
            webbrowser.open("https://www.google.com/search?q=%22" + a.package + "%22")

    # ------------------------------ จัดการ ------------------------------ #
    def _update_selection_buttons(self, enabled):
        checked = self.visible_checked_apps()
        n = len(checked) if checked else (len(self.tree.selection()) if self.result else 0)
        try:
            self.uninstall_btn.configure(text="🗑 ถอนแอป (%d)" % n if n > 1 else "🗑 ถอนแอป")
        except (tk.TclError, AttributeError):
            return
        if n > 1 or len(checked) > 1 or (checked and len(self.selected_apps()) > 1):
            # ปุ่มที่ทำงานกับแอปเดียว — ปิดไว้เมื่อเลือกหลายแอป กันทำกับแถวผิดโดยไม่ตั้งใจ
            for b in self.app_buttons:
                if b is not self.uninstall_btn:
                    b.state(["disabled"])

    @staticmethod
    def _is_high_risk(a):
        return bool(a.ioc_name) or a.score >= 8 or a.level in (LEVEL_HIGH, LEVEL_DANGER) \
            or a.has("known_adware")

    @staticmethod
    def _looks_protected(a):
        low = a.package.lower()
        return low.startswith(("com.google.", "com.android.", "com.samsung.", "com.sec.", "com.coloros.",
                               "com.oplus.", "com.oneplus.", "com.heytap.", "com.miui.", "com.xiaomi.")) \
            or any(w in low for w in ("bank", "kplus", "kasikorn", "scb", "krungsri", "ktb", "gsb", "truemoney"))

    def act_launch(self):
        checked = self.visible_checked_apps()
        apps = self.selected_apps()
        if len(checked) > 1 or len(apps) > 1:
            messagebox.showinfo(APP_NAME, "เปิดได้ทีละ 1 แอป — เลือกแอปเดียวก่อน")
            return
        if checked and not apps:
            apps = checked
        elif checked and apps and checked[0] is not apps[0] and self.tree.focus() not in self._ordered_selection():
            apps = checked
        if not apps:
            messagebox.showinfo(APP_NAME, "เลือกแอปในตารางก่อน")
            return
        if len(apps) > 1:
            messagebox.showinfo(APP_NAME, "เปิดได้ทีละ 1 แอป — เลือกแอปเดียวก่อน")
            return
        a = apps[0]
        try:
            adb = self.result_device()
        except AdbError as e:
            messagebox.showerror(APP_NAME, friendly_error(e))
            return
        if self._is_high_risk(a) and not messagebox.askyesno(
                APP_NAME, "%s (%s)\n\nแอปนี้เสี่ยงสูง/อันตราย การเปิดแอปอาจทำให้มัลแวร์ทำงานหรือเด้งโฆษณา\n"
                "ต้องการเปิดเพื่อตรวจดูบนมือถือใช่ไหม?" % (a.display_name, a.level)):
            return
        pkg = a.package

        def work():
            return actions.launch_app(adb, pkg)

        def done(res):
            self.log(res["message"])
            self.log_actions.add("เปิดแอป", pkg, res["message"].splitlines()[0], ok=res["ok"])
            if res["ok"]:
                self.status_var.set(res["message"])
            elif res["hidden_or_no_launcher"]:
                if messagebox.askyesno(APP_NAME, res["message"] + "\n\nเปิดหน้าข้อมูลแอปในตั้งค่าตอนนี้ไหม?"):
                    self.run_bg(lambda: actions.open_app_info(adb, pkg), lambda m: self.log(m))
            else:
                messagebox.showwarning(APP_NAME, res["message"])
        self.run_bg(work, done, "กำลังเปิด %s บนมือถือ..." % pkg)

    def act_uninstall(self):
        apps = self.checked_or_selected_apps()
        if len(apps) > 1:
            self._batch_uninstall(apps)
            return
        self.app_action(actions.uninstall_app, "ถอนการติดตั้ง",
                        "ถอนการติดตั้ง %s ?\n\nถ้าลูกค้าจะแจ้งความ ให้ 'ดึง APK เก็บหลักฐาน' ก่อน", remove_row=True)

    def _batch_uninstall(self, apps):
        try:
            adb = self.result_device()
        except AdbError as e:
            messagebox.showerror(APP_NAME, friendly_error(e))
            return
        names = ["• %s" % (a.display_name if a.display_name == a.package else "%s (%s)" % (a.display_name, a.package))
                 for a in apps[:12]]
        if len(apps) > 12:
            names.append("... และอีก %d แอป" % (len(apps) - 12))
        warn = ""
        prot = [a.package for a in apps if self._looks_protected(a)]
        if prot:
            warn = "\n\n⚠ มีแอปที่อาจเป็นแอประบบ/แอปธนาคาร: " + ", ".join(prot[:5]) + "\nตรวจสอบให้แน่ใจก่อนถอน"
        risky = [a.package for a in apps if a.level == LEVEL_DANGER]
        if risky:
            warn += "\n\nมีแอประดับอันตราย %d แอป — ถ้าจะแจ้งความ ให้เก็บหลักฐานก่อน" % len(risky)
        if not messagebox.askyesno(APP_NAME, "ถอนแอปที่เลือก %d แอป?\n\n%s%s" % (len(apps), "\n".join(names), warn)):
            return
        pkgs = [a.package for a in apps]

        def work():
            results = []
            for i, pkg in enumerate(pkgs, 1):
                self.call_soon(lambda i=i, pkg=pkg: self.status_var.set("กำลังถอน %d/%d: %s" % (i, len(pkgs), pkg)))
                try:
                    results.append((pkg, True, actions.uninstall_app(adb, pkg)))
                except AdbError as e:
                    if "offline" in str(e).lower() or "no devices" in str(e).lower() or "unauthorized" in str(e).lower():
                        results.append((pkg, False, str(e)))
                        for rest in pkgs[i:]:
                            results.append((rest, False, "ไม่ได้ลอง — มือถือหลุดการเชื่อมต่อ"))
                        break
                    results.append((pkg, False, str(e)))
            return results

        def done(results):
            ok = [r for r in results if r[1]]
            bad = [r for r in results if not r[1]]
            for pkg, good, msg in results:
                self.log_actions.add("ถอนการติดตั้ง", pkg, msg.splitlines()[0] if msg else "", ok=good)
            gone = {pkg for pkg, good, _ in ok}
            self._checked -= gone
            self.result.apps = [x for x in self.result.apps if x.package not in gone]
            self.fill_tree()
            self._show_placeholder()
            lines = ["ถอนแอปที่เลือก %d แอป: สำเร็จ %d, ไม่สำเร็จ %d" % (len(results), len(ok), len(bad))]
            if ok:
                lines.append("\nสำเร็จ:\n" + "\n".join("✓ " + p for p, _, _ in ok))
            if bad:
                lines.append("\nไม่สำเร็จ:\n" + "\n".join("✗ %s — %s" % (p, m.replace("\n", " ")) for p, _, m in bad))
                text = " ".join(m for _, _, m in bad)
                if "ผู้ดูแล" in text or "admin" in text.lower():
                    lines.append("\n→ ถ้าแอปเป็นผู้ดูแลอุปกรณ์ ให้ปลดสิทธิ์ผู้ดูแลก่อนแล้วถอนอีกครั้ง")
                if "ติดตั้งกลับ" in text or "ตัวติดตั้ง" in text:
                    lines.append("\n→ ถ้าแอปถูกติดตั้งกลับ ให้ถอนแอปตัวติดตั้งก่อน")
            summary = "\n".join(lines)
            self.log(lines[0])
            (messagebox.showwarning if bad else messagebox.showinfo)(APP_NAME, summary)
        self.run_bg(work, done, "กำลังถอนแอปที่เลือก %d แอป..." % len(pkgs))

    def app_action(self, fn, log_label, confirm=None, remove_row=False):
        a = self.selected()
        if not a:
            return
        if (len(self.selected_apps()) > 1 or len(self.visible_checked_apps()) > 1) and log_label:
            messagebox.showinfo(APP_NAME, "เลือกหลายแอปอยู่ — คำสั่งนี้ทำได้ทีละ 1 แอป (ถอนแอปทำได้หลายแอปพร้อมกัน)")
            return
        if confirm and not messagebox.askyesno(APP_NAME, confirm % a.package):
            return

        def done(msg):
            self.log(msg)
            if log_label:
                self.log_actions.add(log_label, a.package, msg)
            if remove_row:
                self.result.apps = [x for x in self.result.apps if x.package != a.package]
                self._checked.discard(a.package)
                self.fill_tree()
                self._show_placeholder()
            messagebox.showinfo(APP_NAME, msg)

        def work():
            adb = self.result_device()
            try:
                return fn(adb, a.package)
            except AdbError as e:
                if log_label:
                    self.log_actions.add(log_label, a.package, str(e).splitlines()[0], ok=False)
                raise
        self.run_bg(work, done)

    def device_action(self, fn):
        self.run_bg(lambda: fn(self.device()), lambda m: (self.log(m), messagebox.showinfo(APP_NAME, m)))

    def act_disable(self):
        self.app_action(actions.disable_app, "ปิดใช้งาน", "ปิดใช้งาน %s ?")

    def act_revoke(self):
        a = self.selected()
        if a and messagebox.askyesno(APP_NAME, "ถอนสิทธิ์อันตรายของ %s ?" % a.package):
            self.run_bg(lambda: actions.revoke_risky(self.result_device(), a),
                        lambda m: (self.log(m), self.log_actions.add("ถอนสิทธิ์", a.package, m),
                                   messagebox.showinfo(APP_NAME, m)))

    def act_deep(self):
        a = self.selected()
        if not a:
            return

        def done(_):
            self.fill_tree()
            for iid in self.tree.get_children():
                if self.tree.item(iid, "values")[3].split("  ")[0] == a.package:
                    self.tree.selection_set(iid)
                    self.tree.see(iid)
            self.show_detail()
            self.log("ตรวจเชิงลึก %s แล้ว: %s (คะแนน %d)" % (a.package, a.level, a.score))
        self.run_bg(lambda: deep_check(self.result_device(), a, load_official(), self.log), done, "กำลังดึง APK มาตรวจ...")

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
            self.settings["vt_api_key"] = self.vt_key
            save_settings(self.settings)
        self.run_bg(lambda: actions.virustotal_check(self.result_device(), a.package, self.vt_key),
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
        self.run_bg(lambda: record_official(self.result_device(), a.package, name.strip()), done, "กำลังบันทึกลายเซ็น...")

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

    def act_popups(self):
        if not self.result:
            messagebox.showinfo(APP_NAME, "สแกนก่อน แล้วค่อยหาแอปที่เด้งโฆษณา")
            return
        secs = simpledialog.askinteger(
            APP_NAME, "เฝ้าดูหน้าจอกี่วินาที? (แนะนำ 120–300)\n\nวางมือถือไว้เฉยๆ อย่าแตะจนกว่าจะเสร็จ\n"
                      "ใส่ 0 = ดูครั้งเดียว + อ่านประวัติจากระบบ", initialvalue=120, minvalue=0, maxvalue=600,
            parent=self.root)
        if secs is None:
            return

        def work():
            return popups.watch(self.result_device(), secs, progress=lambda p, m: self.call_soon(lambda: (self.progress_var.set(p), self.status_var.set(m))))

        def done(ev):
            hits = popups.apply_evidence(self.result, ev)
            self.fill_tree()
            msg = ("พบแอปที่ขึ้นหน้าจอเอง %d แอป: %s\n\nดูหลักฐานได้ที่ช่องรายละเอียด (หัวข้อ 'เหตุผล')"
                   % (len(hits), ", ".join(a.package for a in hits))) if hits else \
                "ไม่พบแอปที่เด้งขึ้นหน้าจอเอง (เฝ้าดู %d รอบ)\nถ้าลูกค้ายังเจอโฆษณาเด้ง ลองเฝ้าดูนานขึ้น" % ev.samples
            self.log(msg.splitlines()[0])
            messagebox.showinfo(APP_NAME, msg)
        self.run_bg(work, done, "กำลังเฝ้าดูหน้าจอ — อย่าแตะมือถือ...")

    def _dialog(self, title, size="640x440"):
        w = tk.Toplevel(self.root)
        w.title(title)
        self._apply_icon(w)
        w.configure(bg=CARD)
        w.geometry(size)
        w.transient(self.root)
        return w

    def disabled_window(self):
        def work():
            return actions.list_disabled(self.device())

        def done(pkgs):
            w = self._dialog("แอปที่ปิดใช้งานอยู่", "520x380")
            box = tk.Frame(w, bg=CARD)
            box.pack(fill="both", expand=True, padx=16, pady=14)
            ttk.Label(box, text="แอปที่ปิดใช้งานอยู่ (%d แอป)" % len(pkgs), style="H.TLabel").pack(anchor="w")
            ttk.Label(box, text="เลือกแอปแล้วกด เปิดใช้งานคืน ถ้าปิดผิดตัว", style="Muted.TLabel").pack(anchor="w",
                                                                                                    pady=(0, 8))
            lb = tk.Listbox(box, font=self.f_base, bg=FIELD, fg=INK, selectbackground=SELECT, selectforeground=INK,
                            highlightthickness=1, highlightbackground=LINE, bd=0, activestyle="none")
            for p in pkgs:
                lb.insert("end", p)
            lb.pack(fill="both", expand=True)

            def enable():
                sel = lb.curselection()
                if not sel:
                    return
                pkg = lb.get(sel[0])

                def fin(m):
                    self.log(m)
                    self.log_actions.add("เปิดใช้งานคืน", pkg, m)
                    if lb.winfo_exists():          # ช่างอาจปิดหน้าต่างไปก่อนคำสั่งเสร็จ
                        lb.delete(sel[0])
                self.run_bg(lambda: actions.enable_app(self.device(), pkg), fin, "กำลังเปิดใช้งานคืน...")
            btns = tk.Frame(box, bg=CARD)
            btns.pack(fill="x", pady=(10, 0))
            ttk.Button(btns, text="ปิด", command=w.destroy).pack(side="right")
            ttk.Button(btns, text="✅ เปิดใช้งานคืน", command=enable, style="Accent.TButton").pack(side="right", padx=6)
        self.run_bg(work, done, "กำลังอ่านรายชื่อแอปที่ปิดใช้งาน...")

    def families_window(self):
        w = self._dialog("ฐานข้อมูลตระกูลมัลแวร์", "1000x600")
        top = tk.Frame(w, bg=CARD)
        top.pack(fill="x", padx=14, pady=(12, 6))
        ttk.Label(top, text="ค้นหา", style="Card.TLabel").pack(side="left")
        q = tk.StringVar()
        ttk.Entry(top, textvariable=q, width=36).pack(side="left", padx=8)
        ttk.Label(top, text="ข้อมูลอ้างอิงจาก NutScan ตัวเดิม — ✔ มีรายงานอ้างอิง · ? ความรู้เดิม ยังไม่ได้ตรวจซ้ำ",
                  style="Muted.TLabel").pack(side="left", padx=8)
        nb = ttk.Notebook(w)
        nb.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        tabs = {}
        for key, title, cols, widths in (
                ("fam", "ตระกูลมัลแวร์ (%d)" % families.count(), ("ชื่อ", "ประเภท", "ระดับ", "แพลตฟอร์ม", "ที่มา"),
                 (180, 200, 70, 90, 40)),
                ("rep", "ชื่อแอปบังหน้าที่ถูกรายงาน (%d)" % reported_apps.count(),
                 ("ชื่อที่เห็นบนมือถือ", "หมวด", "มัลแวร์ที่ปล่อย", "หมายเหตุ"), (240, 160, 120, 260))):
            pane = ttk.PanedWindow(nb, orient="horizontal")
            tf = tk.Frame(pane, bg=CARD)
            tv = ttk.Treeview(tf, columns=cols, show="headings", selectmode="browse")
            for c, wd in zip(cols, widths):
                tv.heading(c, text=c, anchor="w")
                tv.column(c, width=wd, anchor="w", stretch=True)
            sb = ttk.Scrollbar(tf, orient="vertical", command=tv.yview)
            tv.configure(yscrollcommand=sb.set)
            tv.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            txt = tk.Text(pane, wrap="word", width=40, bd=0, bg=CARD, fg=INK, padx=12, pady=10, font=self.f_base,
                          highlightthickness=0, spacing3=4)
            txt.tag_configure("title", font=self.f_h)
            txt.tag_configure("muted", foreground=MUTED, font=self.f_small)
            txt.tag_configure("head", font=self.f_bold, spacing1=8)
            pane.add(tf, weight=3)
            pane.add(txt, weight=2)
            nb.add(pane, text=title)
            tabs[key] = (tv, txt)

        def show_family(_e=None):
            tv, txt = tabs["fam"]
            sel = tv.selection()
            f = families.get(tv.item(sel[0], "values")[0]) if sel else None
            if f:
                parts = [(f["name"] + "\n", "title"), ("%s · ระดับ%s · %s\n" % (f["type"], f["severity"], f["platform"]),
                                                        "muted"),
                         ("ทำอะไร\n", "head"), (f["does"] + "\n", None), ("แพร่ทาง\n", "head"), (f["spread"] + "\n", None),
                         ("วิธีจัดการ\n", "head")] + [("%d. %s\n" % (i, st), None) for i, st in enumerate(f["steps"], 1)]
                if f["note"]:
                    parts += [("หมายเหตุ\n", "head"), (f["note"] + "\n", None)]
                parts.append(("\nที่มา: %s%s" % (f["source"], ("\n" + f["url"]) if f["url"] else ""), "muted"))
                self._set_text(txt, parts)

        def show_reported(_e=None):
            tv, txt = tabs["rep"]
            sel = tv.selection()
            if sel:
                v = tv.item(sel[0], "values")
                r = next((x for x in reported_apps.REPORTED if x["name"] == v[0]), None)
                if r:
                    grp = families.GROUP_TH.get(r["group"], "")
                    parts = [(r["name"] + "\n", "title"), ("%s · ปล่อย %s\n" % (r["kind"], r["family"]), "muted"),
                             ("ข้อควรระวัง\n", "head"), (reported_apps.CAUTION + "\n", None)]
                    if r["generic"]:
                        parts.append(("ชื่อนี้แอปสุจริตใช้ซ้ำได้มาก — ดูผู้พัฒนาและพฤติกรรมประกอบ\n", None))
                    if r["group"] in families.STEPS:
                        parts += [("วิธีจัดการ (%s)\n" % grp, "head")] + \
                            [("%d. %s\n" % (i, st), None) for i, st in enumerate(families.STEPS[r["group"]], 1)]
                    parts.append(("\nที่มา: " + reported_apps.SOURCE, "muted"))
                    self._set_text(txt, parts)

        def fill(*_a):
            tv, _t = tabs["fam"]
            tv.delete(*tv.get_children())
            for f in families.search(q.get()):
                tv.insert("", "end", values=(f["name"], f["type"], f["severity"], f["platform"],
                                             "✔" if f["verified"] else "?"))
            tv, _t = tabs["rep"]
            tv.delete(*tv.get_children())
            for r in reported_apps.search(q.get()):
                tv.insert("", "end", values=(r["name"], r["kind"], r["family"], r["note"] or "-"))
        tabs["fam"][0].bind("<<TreeviewSelect>>", show_family)
        tabs["rep"][0].bind("<<TreeviewSelect>>", show_reported)
        q.trace_add("write", fill)
        fill()
        kids = tabs["fam"][0].get_children()
        if kids:
            tabs["fam"][0].selection_set(kids[0])

    def _form(self, title, fields, button, values=None):
        """หน้าต่างกรอกข้อมูลแบบเรียบร้อย คืน dict หรือ None ถ้าปิด"""
        w = tk.Toplevel(self.root)
        w.title(title)
        self._apply_icon(w)
        w.configure(bg=CARD)
        w.resizable(False, False)
        box = tk.Frame(w, bg=CARD)
        box.pack(padx=20, pady=16)
        ttk.Label(box, text=title, style="H.TLabel").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        entries, result = {}, {}
        choices = {}
        for i, field in enumerate(fields, start=1):
            key, label = field[0], field[1]
            ttk.Label(box, text=label, style="Card.TLabel").grid(row=i, column=0, sticky="e", padx=(0, 10), pady=5)
            extra = field[2] if len(field) > 2 else None
            if isinstance(extra, dict):             # ตัวเลือก: {ค่า: ชื่อที่แสดง}
                choices[key] = extra
                e = ttk.Combobox(box, width=32, state="readonly", values=list(extra.values()))
                e.set(extra.get((values or {}).get(key, ""), list(extra.values())[0]))
            else:
                e = ttk.Entry(box, width=34, show="*" if extra == "secret" else "")
                e.insert(0, (values or {}).get(key, ""))
            e.grid(row=i, column=1, pady=5)
            entries[key] = e

        def ok(_e=None):
            for k, e in entries.items():
                v = e.get().strip()
                if k in choices:
                    v = next((code for code, label in choices[k].items() if label == v), v)
                result[k] = v
            w.destroy()
        btns = tk.Frame(box, bg=CARD)
        btns.grid(row=len(fields) + 1, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(btns, text="ยกเลิก", command=w.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text=button, command=ok, style="Accent.TButton").pack(side="right")
        w.bind("<Return>", ok)
        w.transient(self.root)
        w.grab_set()
        list(entries.values())[0].focus_set()
        self.root.wait_window(w)
        return result or None

    def act_customer_report(self):
        if not self.result:
            messagebox.showinfo(APP_NAME, "สแกนก่อน")
            return
        if not self.settings.get("shop"):
            self.edit_settings()
        cust = self._form("ใบผลตรวจลูกค้า", (("name", "ชื่อลูกค้า"), ("phone", "เบอร์โทร")), "ออกใบผลตรวจ")
        if cust is None:
            return
        path = export_customer(self.result, cust, self.settings, self.log_actions.items)
        self.log("ออกใบผลตรวจลูกค้า: " + path)
        self.reported = True
        self._update_state()
        webbrowser.open(Path(path).as_uri())

    def edit_settings(self):
        fields = (("shop", "ชื่อร้าน"), ("branch", "สาขา"), ("phone", "เบอร์ร้าน"), ("technician", "ชื่อช่าง"),
                  ("vt_api_key", "VirusTotal API Key (ถ้ามี)", "secret"), ("theme", "ธีมสี", THEME_NAMES))
        data = self._form("ตั้งค่าร้าน", fields, "บันทึก", self.settings)
        if data is None:
            return
        theme_changed = data.get("theme", "green") != self.settings.get("theme", "green")
        self.settings.update(data)
        self.vt_key = os.environ.get("VT_API_KEY") or self.settings.get("vt_api_key", "")
        save_settings(self.settings)
        self._refresh_shop_label()
        self.log("บันทึกการตั้งค่าร้านแล้ว")
        if theme_changed:
            messagebox.showinfo(APP_NAME, "เปลี่ยนเป็นธีม%s แล้ว\nปิดโปรแกรมแล้วเปิดใหม่เพื่อใช้ธีมใหม่"
                                % THEME_NAMES.get(data.get("theme"), ""))

    # ---------------- จับตัวการที่เด้งบนจอตอนนี้ (Live Culprit Catcher) ---------------- #
    def act_live_culprit(self):
        """กดทันทีตอนโฆษณาเด้งบนจอมือถือ — จับทั้งตัวบนจอ, Overlay, ตัวการใน Logcat และประวัติล่าสุด"""
        if self.busy:
            return

        def work():
            adb = self.device()
            snap = popups.capture_live_culprit(adb)
            # จำเครื่องที่จับไว้ ถ้าอ่าน ro.serialno ไม่ได้ให้ใช้ค่าที่หน้าต่างบันทึกไว้ไม่ได้ จึงอ่านตรงนี้
            if not snap.serial:
                snap.serial = adb.serial or ""
            return snap

        def done(snap):
            self._show_live_culprit_window(snap)

        self.run_bg(work, done, "กำลังจับตัวการที่เด้งบนหน้าจอ + อ่าน Logcat...")

    def _show_live_culprit_window(self, snap):
        w = self._dialog("🎯 จับแอปที่เด้งบนหน้าจอตอนนี้", "860x540")
        box = tk.Frame(w, bg=CARD)
        box.pack(fill="both", expand=True, padx=16, pady=14)

        banner_var = tk.StringVar()
        banner = tk.Label(box, textvariable=banner_var, font=self.f_h, bg=BRAND_SOFT, fg=SOFT_FG,
                          padx=12, pady=8, anchor="w", justify="left", wraplength=810)
        banner.pack(fill="x", pady=(0, 8))

        cols = ("บทบาท", "แพ็กเกจแอป", "ชนิด", "หลักฐานที่พบ")
        tv = ttk.Treeview(box, columns=cols, show="headings", selectmode="browse")
        for c, wd in zip(cols, (175, 225, 95, 320)):
            tv.heading(c, text=c, anchor="w")
            tv.column(c, width=wd, anchor="w", stretch=(c in ("แพ็กเกจแอป", "หลักฐานที่พบ")))
        sb = ttk.Scrollbar(box, orient="vertical", command=tv.yview)
        tv.configure(yscrollcommand=sb.set)
        tf = tk.Frame(box, bg=CARD)
        tf.pack(fill="both", expand=True)
        tv.pack(in_=tf, side="left", fill="both", expand=True)
        sb.pack(in_=tf, side="right", fill="y")

        def render(s):
            tv.delete(*tv.get_children())
            top_txt = s.top_pkg or "หน้าหลัก (Home)"
            extra = []
            if s.overlays:
                extra.append("พบ Overlay ทับหน้าจอ %d ตัว" % len(s.overlays))
            if s.browser_spam_count:
                extra.append("พบสแปมแจ้งเตือนจากเว็บในเบราว์เซอร์ %d รายการ" % s.browser_spam_count)
            msg = "หน้าจอที่แสดงอยู่ตอนนี้: %s" % top_txt
            if extra:
                msg += "  |  " + " · ".join(extra)
            banner_var.set(msg)
            banner.configure(
                bg=DANGER_BG if (s.overlays or s.browser_spam_count or any(c.priority <= 2 for c in s.candidates)) else BRAND_SOFT,
                fg=DANGER_FG if (s.overlays or s.browser_spam_count or any(c.priority <= 2 for c in s.candidates)) else SOFT_FG,
            )
            for c in s.candidates:
                kind_lbl = "แอปผู้ใช้" if c.is_user_app else "ระบบ/เบราว์เซอร์"
                tv.insert("", "end", values=(c.role, c.package, kind_lbl, c.detail))
            if not s.candidates:
                tv.insert("", "end", values=("ไม่พบแอปเด้ง", "-", "-",
                                             "หน้าจออยู่ที่หน้าหลัก — รอจังหวะโฆษณาเด้งขึ้นจอแล้วกด 'จับภาพใหม่อีกครั้ง'"))
            kids = tv.get_children()
            if kids and s.candidates:
                tv.selection_set(kids[0])

        render(snap)
        # เครื่องที่ภาพนี้มาจาก — ทุกปุ่มในหน้าต่างนี้ต้องทำกับเครื่องนี้เท่านั้น (เปลี่ยนได้เมื่อกด "จับใหม่อีกครั้ง" เท่านั้น)
        pinned = {"serial": snap.serial or "", "hwserial": snap.hwserial or ""}

        def pinned_device():
            """มือถือที่ต่ออยู่ ต้องเป็นเครื่องเดียวกับที่จับภาพไว้ ไม่งั้นยกข้อผิดพลาด (กันถอน/ปิดแอปผิดเครื่อง)"""
            adb = self.device()
            if not pinned["serial"] and not pinned["hwserial"]:
                raise AdbError("ไม่รู้ว่าภาพนี้จับมาจากมือถือเครื่องไหน\n→ กด 'จับใหม่อีกครั้ง' ก่อนจัดการแอป")
            try:
                return actions.ensure_same_phone(adb, pinned)
            except AdbError:
                raise AdbError("มือถือที่ต่ออยู่ตอนนี้ไม่ใช่เครื่องที่จับภาพไว้ (ภาพนี้เป็นของ %s)\n"
                               "→ ต่อเครื่องเดิมกลับมา หรือกด 'จับใหม่อีกครั้ง' กับเครื่องนี้ก่อนจัดการแอป"
                               % (pinned["serial"] or pinned["hwserial"]))

        def picked_pkg():
            sel = tv.selection()
            if not sel:
                messagebox.showinfo(APP_NAME, "เลือกแอปในรายการก่อน", parent=w)
                return None
            pkg = tv.item(sel[0], "values")[1]
            if not pkg or pkg == "-":
                return None
            return pkg

        def _record_live_action(action_label, pkg, msg, serial, hwserial=""):
            self._action_device = {"serial": serial, "hwserial": hwserial}
            self.log(msg)
            self.log_actions.add(action_label, pkg, msg)

        def do_uninstall():
            pkg = picked_pkg()
            if not pkg:
                return
            if not messagebox.askyesno(APP_NAME, "ถอนการติดตั้ง %s ทันที?" % pkg, parent=w):
                return

            def work_un():
                adb = pinned_device()
                hw = adb.prop("ro.serialno")
                return actions.uninstall_app(adb, pkg), adb.serial or "", hw

            def fin(res):
                m, ser, hw = res
                _record_live_action("ถอนการติดตั้ง", pkg, m, ser, hw)
                if self.result:
                    self.result.apps = [x for x in self.result.apps if x.package != pkg]
                    self.fill_tree()
                    self._show_placeholder()
                if w.winfo_exists():
                    for iid in tv.get_children():
                        if tv.item(iid, "values")[1] == pkg:
                            tv.delete(iid)
                    messagebox.showinfo(APP_NAME, m, parent=w)
            self.run_bg(work_un, fin, "กำลังถอน %s..." % pkg)

        def do_disable():
            pkg = picked_pkg()
            if not pkg:
                return
            if not messagebox.askyesno(APP_NAME, "ปิดใช้งาน %s ?" % pkg, parent=w):
                return

            def work_dis():
                adb = pinned_device()
                return actions.disable_app(adb, pkg), adb.serial or "", adb.prop("ro.serialno")

            def fin_dis(res):
                m, ser, hw = res
                _record_live_action("ปิดใช้งาน", pkg, m, ser, hw)
                if w.winfo_exists():
                    messagebox.showinfo(APP_NAME, m, parent=w)
            self.run_bg(work_dis, fin_dis, "กำลังปิดใช้งาน %s..." % pkg)

        def do_pull():
            pkg = picked_pkg()
            if not pkg:
                return

            def work_pull():
                adb = pinned_device()
                return actions.pull_evidence(adb, pkg), adb.serial or "", adb.prop("ro.serialno")

            def fin_pull(res):
                m, ser, hw = res
                _record_live_action("ดึง APK เป็นหลักฐาน", pkg, m, ser, hw)
                if w.winfo_exists():
                    messagebox.showinfo(APP_NAME, m, parent=w)
            self.run_bg(work_pull, fin_pull, "กำลังดึง APK หลักฐาน...")

        def do_recapture():
            def work_re():
                adb = self.device()
                s = popups.capture_live_culprit(adb)
                if not s.serial:
                    s.serial = adb.serial or ""
                return s

            def done_re(s):
                # กด "จับใหม่อีกครั้ง" เอง = ตั้งใจจับเครื่องที่เลือกอยู่ตอนนี้ จึงย้ายหมุดมาที่เครื่องนี้
                pinned["serial"] = s.serial or ""
                pinned["hwserial"] = s.hwserial or ""
                if w.winfo_exists():
                    render(s)
            self.run_bg(work_re, done_re, "กำลังจับตัวการบนหน้าจอใหม่...")

        def do_browser_spam():
            self.run_bg(lambda: actions.open_browser_notification_settings(pinned_device()),
                        lambda m: (self.log(m), messagebox.showinfo(APP_NAME, m, parent=w) if w.winfo_exists() else None),
                        "กำลังเปิดหน้าล้างสแปมเบราว์เซอร์...")

        btns = tk.Frame(box, bg=CARD)
        btns.pack(fill="x", pady=(10, 0))
        ttk.Button(btns, text="🗑 ถอนแอปที่เลือก", command=do_uninstall, style="Danger.TButton").pack(side="left")
        ttk.Button(btns, text="⏸ ปิดใช้งาน", command=do_disable).pack(side="left", padx=4)
        def do_app_info():
            pkg = picked_pkg()
            if not pkg:
                return

            def work_info():
                return actions.open_app_info(pinned_device(), pkg)
            self.run_bg(work_info, lambda m: self.log(m), "กำลังเปิดหน้าข้อมูลแอป...")

        ttk.Button(btns, text="💾 เก็บหลักฐาน", command=do_pull).pack(side="left", padx=4)
        ttk.Button(btns, text="ℹ ข้อมูลแอป", command=do_app_info, style="Soft.TButton").pack(side="left", padx=4)
        ttk.Button(btns, text="🌐 ล้างสแปมเบราว์เซอร์", command=do_browser_spam, style="Soft.TButton").pack(
            side="left", padx=4)
        ttk.Button(btns, text="ปิด", command=w.destroy).pack(side="right")
        ttk.Button(btns, text="🔄 จับใหม่อีกครั้ง", command=do_recapture, style="Accent.TButton").pack(
            side="right", padx=6)

    # ------------------------ เครื่องมือเสริม & ยูทิลิตี้ ------------------------ #
    def _apply_icon(self, win):
        """ตั้งไอคอนโล่ NutScan บนหน้าต่างหลักและหน้าต่างย่อย"""
        if IS_WINDOWS and ICON_ICO.is_file():
            try:
                win.iconbitmap(str(ICON_ICO))
                return
            except tk.TclError:
                pass
        if ICON_PNG.is_file():
            try:
                if self._icon_photo is None:
                    self._icon_photo = tk.PhotoImage(file=str(ICON_PNG))
                win.wm_iconphoto(True, self._icon_photo)
            except tk.TclError:
                pass

    def _open_folder(self, folder):
        Path(folder).mkdir(parents=True, exist_ok=True)
        try:
            if IS_WINDOWS:
                os.startfile(str(folder))
            else:
                webbrowser.open(Path(folder).as_uri())
        except OSError as e:
            messagebox.showerror(APP_NAME, "เปิดโฟลเดอร์ไม่ได้: %s" % e)

    def _sort_by(self, col):
        if self._sort_col == col:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col
            self._sort_desc = col in ("คะแนน", "ติดตั้งเมื่อ")
        self.fill_tree()

    def _copy_package(self):
        a = self.selected()
        if not a:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(a.package)
        self.log("คัดลอกชื่อแพ็กเกจแล้ว: " + a.package)

    def _tree_popup(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        if iid not in self.tree.selection():      # คลิกขวาบนแถวที่เลือกไว้หลายแถว = คงการเลือกหลายแอปไว้
            self.tree.selection_set(iid)
        self.tree.focus(iid)
        self.show_detail()
        self._update_state()
        menu = tk.Menu(self.root, tearoff=False, font=self.f_base)
        n_checked = len(self.visible_checked_apps())
        n_sel = n_checked or len(self.tree.selection())
        if n_sel <= 1:
            menu.add_command(label="▶ เปิดแอปบนมือถือ", command=self.act_launch)
        if n_checked:
            menu.add_command(label="🗑 ถอนแอปที่ติ๊กเลือก (%d)" % n_checked, command=self.act_uninstall)
        else:
            menu.add_command(label="🗑 ถอนแอปที่เลือก (%d)" % n_sel if n_sel > 1 else "🗑 ถอนแอป",
                             command=self.act_uninstall)
        menu.add_command(label="☑ ติ๊ก/ยกเลิกติ๊กแอปนี้", command=lambda iid=iid: self._toggle_pkg(self._row_pkg(iid)))
        state = "disabled" if n_sel > 1 else "normal"
        menu.add_command(label="⏸ ปิดใช้งาน", command=self.act_disable, state=state)
        menu.add_command(label="🔒 ถอนสิทธิ์", command=self.act_revoke, state=state)
        menu.add_command(label="🔬 ตรวจเชิงลึก (ดึง APK)", command=self.act_deep, state=state)
        menu.add_command(label="💾 เก็บหลักฐาน (APK)",
                         command=lambda: self.app_action(actions.pull_evidence, "ดึง APK เป็นหลักฐาน"), state=state)
        menu.add_command(label="🔎 ตรวจกับ VirusTotal", command=self.act_vt, state=state)
        menu.add_separator()
        menu.add_command(label="📱 เปิดหน้าข้อมูลแอปบนมือถือ",
                         command=lambda: self.app_action(actions.open_app_info, None), state=state)
        menu.add_command(label="📋 คัดลอกชื่อแพ็กเกจ", command=self._copy_package)
        menu.add_command(label="🌐 ค้นหาใน Google", command=self._search_app)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def act_restart_adb(self):
        if not self.adb.path:
            messagebox.showinfo(APP_NAME, "ไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB' ก่อน")
            return
        self.run_bg(self.adb.restart_server, lambda m: (self.log(m), self.refresh_devices()),
                    "กำลังรีสตาร์ตเซิร์ฟเวอร์ ADB...")

    def act_inspect_apk(self):
        path = filedialog.askopenfilename(
            parent=self.root,
            title="เลือกไฟล์ APK เพื่อตรวจสอบ",
            filetypes=(("ไฟล์ Android APK", "*.apk"), ("ทุกไฟล์", "*.*")),
        )
        if not path:
            return

        def work():
            info = apkinfo.analyze_apk(path)
            sha = actions.sha256_file(path)
            size_mb = Path(path).stat().st_size / (1024 * 1024)
            return info, sha, size_mb

        def done(res):
            info, sha, size_mb = res
            w = self._dialog("ผลวิเคราะห์ไฟล์ APK — %s" % Path(path).name, "700x520")
            box = tk.Frame(w, bg=CARD)
            box.pack(fill="both", expand=True, padx=16, pady=14)
            risk_flags = []
            if info.weak_keys:
                risk_flags.append(("high", "เซ็นด้วยคีย์ทดสอบสาธารณะ: %s" % ", ".join(info.weak_keys)))
            if info.hook_libs:
                risk_flags.append(("high", "พบไลบรารี hook/ดัดแปลงแอป: %s" % ", ".join(
                    sorted({p.rsplit("/", 1)[-1] for p in info.hook_libs}))))
            if any("ZIP" in e for e in info.errors):
                risk_flags.append(("high", "โครงสร้างไฟล์ APK ผิดปกติ (อาจถูกดัดแปลงเพื่อกันการวิเคราะห์)"))
            if not info.certs:
                risk_flags.append(("warn", "ไม่พบลายเซ็นดิจิทัลที่อ่านได้"))

            verdict_lv = LEVEL_DANGER if any(s == "high" for s, _ in risk_flags) else (
                LEVEL_SUSPECT if risk_flags else LEVEL_OK)
            verdict_txt = {
                LEVEL_DANGER: "⚠ พบความเสี่ยงสูงในไฟล์ APK นี้",
                LEVEL_SUSPECT: "! พบข้อสังเกต ควรตรวจสอบเพิ่มเติม",
                LEVEL_OK: "✓ ไม่พบคีย์ทดสอบหรือไลบรารี hook (คัดกรองเบื้องต้น)",
            }[verdict_lv]
            fg, soft, _ = LEVEL_STYLE[verdict_lv]
            tk.Label(box, text=verdict_txt, font=self.f_h, bg=soft, fg=fg, padx=12, pady=8, anchor="w").pack(
                fill="x", pady=(0, 10))

            txt = tk.Text(box, wrap="word", bd=0, highlightthickness=1, highlightbackground=LINE, bg=FIELD, fg=INK,
                          padx=12, pady=10, font=self.f_base, spacing3=3)
            txt.pack(fill="both", expand=True)
            txt.tag_configure("head", font=self.f_bold, spacing1=8)
            txt.tag_configure("mono", font=("Courier New", 9), foreground=MUTED)
            txt.tag_configure("danger", foreground=DANGER_FG, font=self.f_bold)
            parts = [
                ("ไฟล์: ", "head"), ("%s (%.2f MB)\n" % (Path(path).name, size_mb), None),
                ("ที่อยู่: ", "head"), (str(path) + "\n", "mono"),
                ("SHA-256: ", "head"), (sha + "\n", "mono"),
                ("รูปแบบลายเซ็น: ", "head"), (", ".join(info.schemes) or "ไม่พบ", None), ("\n", None),
                ("ไลบรารี Native (.so): ", "head"), ("%d ไฟล์\n" % len(info.native_libs), None),
            ]
            if risk_flags:
                parts.append(("\nสิ่งผิดปกติที่ตรวจพบ\n", "head"))
                for _, msg in risk_flags:
                    parts.append(("• %s\n" % msg, "danger"))
            if info.certs:
                parts.append(("\nใบรับรองลายเซ็น (%d รายการ)\n" % len(info.certs), "head"))
                for idx, c in enumerate(info.certs, 1):
                    parts.append(("%d) ผู้เซ็น: %s\n" % (idx, c.subject or "-"), None))
                    parts.append(("   SHA-256: %s\n" % c.sha256, "mono"))
                    if c.weak_key_label:
                        parts.append(("   ⚠ %s\n" % c.weak_key_label, "danger"))
            if info.errors:
                parts.append(("\nหมายเหตุการอ่านไฟล์\n", "head"))
                for e in info.errors:
                    parts.append(("• %s\n" % e, None))
            self._set_text(txt, parts)

            def copy_sha():
                self.root.clipboard_clear()
                self.root.clipboard_append(sha)
                self.log("คัดลอก SHA-256 ของไฟล์ APK แล้ว")

            def check_vt():
                if not self.vt_key:
                    key = simpledialog.askstring(
                        APP_NAME, "ใส่ VirusTotal API key (สมัครฟรีที่ virustotal.com)\n"
                        "ส่งไปแค่ค่า SHA-256 ไม่ได้อัปโหลดไฟล์", show="*", parent=w)
                    if not key:
                        return
                    self.vt_key = key.strip()
                    self.settings["vt_api_key"] = self.vt_key
                    save_settings(self.settings)
                self.run_bg(lambda: actions.virustotal_check_sha256(sha, self.vt_key),
                            lambda m: (self.log(m), messagebox.showinfo("VirusTotal", m, parent=w)),
                            "กำลังตรวจ SHA-256 กับ VirusTotal...")

            btns = tk.Frame(box, bg=CARD)
            btns.pack(fill="x", pady=(10, 0))
            ttk.Button(btns, text="📋 คัดลอก SHA-256", command=copy_sha).pack(side="left")
            ttk.Button(btns, text="🔎 ตรวจกับ VirusTotal", command=check_vt, style="Soft.TButton").pack(
                side="left", padx=6)
            ttk.Button(btns, text="ปิด", command=w.destroy, style="Accent.TButton").pack(side="right")

        self.run_bg(work, done, "กำลังวิเคราะห์ไฟล์ APK...")

    def about_window(self):
        ioc_count = len(self.iocs) if self.iocs is not None else len(load_ioc(auto_download=False, log=lambda *_: None))
        adb_status = self.adb.path if self.adb.path else "ยังไม่ได้ติดตั้ง (กด 'ดาวน์โหลด ADB')"
        info_txt = (
            "%s เวอร์ชัน %s\n\n"
            "เครื่องมือตรวจคัดกรองแอปดูดเงิน แอดแวร์เด้ง และแอปแอบติดตามบนมือถือ Android\n"
            "สำหรับช่างหน้าร้านและผู้ใช้งานทั่วไป\n\n"
            "ข้อมูลระบบ:\n"
            "• โฟลเดอร์เก็บข้อมูล: %s\n"
            "• ADB: %s\n"
            "• ฐานข้อมูล Stalkerware IOC: %d แพ็กเกจ\n"
            "• แอปทางการที่บันทึกไว้: %d แอป\n"
            "• ตระกูลมัลแวร์อ้างอิง: %d ตระกูล · ชื่อแอปบังหน้า: %d ชื่อ\n\n"
            "ปุ่มลัด:\n"
            "• F5 = เริ่มสแกน   • F6 = จับแอปที่เด้งบนจอตอนนี้\n"
            "• Ctrl+F = ค้นหาแอป   • Ctrl+R = รีเฟรชอุปกรณ์\n"
            "• คลิกหัวคอลัมน์ = เรียงลำดับ (รวม 'ติดตั้งเมื่อ')   • คลิกขวาแถวแอป = เมนูจัดการด่วน"
            % (APP_NAME, APP_VERSION, HOME_DIR, adb_status, ioc_count, len(self.official),
               families.count(), reported_apps.count())
        )
        w = self._dialog("เกี่ยวกับ %s" % APP_NAME, "620x420")
        box = tk.Frame(w, bg=CARD)
        box.pack(fill="both", expand=True, padx=18, pady=14)
        t = tk.Text(box, wrap="word", bd=0, highlightthickness=0, bg=CARD, fg=INK, font=self.f_base, spacing3=3)
        t.pack(fill="both", expand=True)
        t.tag_configure("first", font=self.f_h)
        self._set_text(t, [(info_txt.splitlines()[0] + "\n", "first"), ("\n".join(info_txt.splitlines()[1:]), None)])
        btns = tk.Frame(box, bg=CARD)
        btns.pack(fill="x", pady=(10, 0))
        ttk.Button(btns, text="📂 เปิดโฟลเดอร์ข้อมูล", command=lambda: self._open_folder(DATA_DIR)).pack(side="left")
        ttk.Button(btns, text="ปิด", command=w.destroy, style="Accent.TButton").pack(side="right")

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

        def done(m):
            self.log(m)
            self.device_cb.set("")
            self.result, self.reported, self.level_filter = None, False, None
            self._action_device = None
            self.log_actions = actions.ActionLog()
            self.fill_tree()
            self._set_text(self.flagbox, [("ยังไม่ได้สแกน", "info")])
            self._show_placeholder()
            self._update_state()
            messagebox.showinfo(APP_NAME, m + "\n\nพร้อมรับเครื่องถัดไป")
        self.run_bg(work, done)


def _enable_dpi_awareness():
    """ให้ตัวอักษรคมชัดบนจอความละเอียดสูง และแยกไอคอนบน Taskbar ของ Windows"""
    if IS_WINDOWS:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("NutScan.Antivirus.2.3")
        except Exception:  # noqa: BLE001
            pass


def run():
    _enable_dpi_awareness()
    apply_theme(load_settings().get("theme", "green"))
    root = tk.Tk()
    NutScanApp(root)
    root.mainloop()
