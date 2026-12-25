# -*- coding: utf-8 -*-
"""ดูหน้าจอมือถือสดผ่าน ADB (USB หรือ Wi-Fi) โดยไม่ใช้ไลบรารีภายนอก

จับภาพด้วย ``adb exec-out screencap -p`` ทีละภาพ ไม่ซ้อนคำสั่ง
แล้วส่งเข้าเธรดหลักของ Tkinter ด้วย ``after``. ถ้าเครื่องมี scrcpy
ให้เปิดทางนั้นเพิ่มได้ เพื่อภาพลื่นกว่า (30–60 ภาพต่อวินาที)
"""

import base64
import io
import queue
import shutil
import struct
import subprocess
import threading
import time
import zlib
from datetime import datetime
from pathlib import Path

from .adb import AdbError
from .config import EVIDENCE_DIR, ICON_ICO, IS_WINDOWS

try:
    from PIL import Image as _PilImage
    from PIL import ImageTk as _PilImageTk
except ImportError:
    _PilImage = None
    _PilImageTk = None

PNG_SIG = b"\x89PNG\r\n\x1a\n"
# adb shell บางรุ่นบน Windows แปลง LF เป็น CRLF จนลายเซ็นกลายเป็นแบบนี้
PNG_SIG_CRLF = b"\x89PNG\r\r\n\x1a\r\n"

INTERVALS = (("เร็ว", 0.25), ("ปกติ", 0.6), ("ประหยัด", 1.5))
DEFAULT_INTERVAL = 0.6
MAX_VIEW_W = 360
MAX_VIEW_H = 720
EMBED_VIEW_W = 220
EMBED_VIEW_H = 430
MIRROR_COL_W = 330
MIRROR_COL_HIDDEN = 78
PLACEHOLDER_TEXT = "เสียบสาย USB หรือเชื่อมต่อ Wi-Fi\nแล้วหน้าจอมือถือจะขึ้นที่นี่เอง\nไม่ต้องกดปุ่มเพิ่ม"

MSG_NO_ADB = "ไม่พบ ADB — กดปุ่ม 'ดาวน์โหลด ADB' ก่อน"
MSG_NO_DEVICE = "ยังไม่ได้เลือกมือถือ — เสียบสายหรือเชื่อมต่อ WiFi แล้วกดรีเฟรช"
MSG_TIMEOUT = "มือถือไม่ตอบตอนจับภาพหน้าจอ (หมดเวลา) — ตรวจสายหรือสัญญาณ WiFi"
MSG_DISCONNECT = "มือถือหลุดการเชื่อมต่อ — เสียบสายหรือเชื่อมต่อ WiFi ใหม่ แล้วเปิดหน้าจอสดอีกครั้ง"
MSG_EMPTY = "ไม่ได้ภาพจากมือถือ — หน้าล็อกหรือแอปธนาคารอาจห้ามถ่ายหน้าจอ (FLAG_SECURE)"
MSG_BAD = "ข้อมูลที่ได้ไม่ใช่ภาพหน้าจอ — ลองเปิดหน้าจอสดอีกครั้ง"
MSG_SECURE = "จอที่จับได้มืดทั้งภาพ — แอปธนาคาร หน้าล็อก หรือแอปที่ห้ามถ่ายหน้าจอ (FLAG_SECURE) อาจบังภาพ"
MSG_NO_SCRCPY = "ไม่พบโปรแกรม scrcpy ในเครื่อง — ใช้ภาพสดในหน้าต่างนี้แทน"


class PngError(ValueError):
    pass


class Shot:
    """ภาพหนึ่งเฟรม หรือข้อความผิดพลาดภาษาไทย"""

    def __init__(self, ok, png=b"", width=0, height=0, latency_ms=0, message="", fatal=False, skip=False):
        self.ok = ok
        self.png = png
        self.width = width
        self.height = height
        self.latency_ms = latency_ms
        self.message = message
        self.fatal = fatal
        self.skip = skip


def _popen_kwargs():
    return {"creationflags": 0x08000000} if IS_WINDOWS else {}


def normalize_screencap(data):
    """ซ่อมภาพที่ adb บน Windows แทรก CR หน้าทุก LF — ภาพที่ดีอยู่แล้วไม่ถูกแก้"""
    if data.startswith(PNG_SIG_CRLF):
        return data.replace(b"\r\n", b"\n")
    return data


def parse_png_size(data):
    """อ่านความกว้างและความสูงจาก PNG IHDR (ไบต์ 16..24)"""
    if not data or len(data) < 24 or not data.startswith(PNG_SIG):
        raise PngError(MSG_BAD if data else MSG_EMPTY)
    width, height = struct.unpack(">II", data[16:24])
    if width <= 0 or height <= 0 or width > 8192 or height > 8192:
        raise PngError(MSG_BAD)
    return width, height


def _chunks(data):
    i = 8
    while i + 12 <= len(data):
        length = struct.unpack(">I", data[i:i + 4])[0]
        tag = data[i + 4:i + 8]
        end = i + 8 + length
        if length < 0 or end + 4 > len(data):
            break
        yield tag, data[i + 8:end]
        i = end + 4


def looks_blank(data, width, height):
    """ตัวอย่างพิกเซลในภาพเป็นสีดำเกือบทั้งเฟรมหรือไม่ (จอที่ถูก FLAG_SECURE บัง)"""
    if len(data) < 29:
        return True
    bit_depth, color, interlace = data[24], data[25], data[28]
    channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(color)
    if interlace or bit_depth != 8 or not channels:
        return False
    raw_idat = b"".join(chunk for tag, chunk in _chunks(data) if tag == b"IDAT")
    if not raw_idat:
        return True
    try:
        raw = zlib.decompress(raw_idat)
    except zlib.error:
        return False
    stride = 1 + width * channels
    if height * stride > len(raw):
        return False
    step = max(1, (width * channels) // 24)
    for row in (0, height // 2, height - 1):
        pixels = raw[row * stride + 1:(row + 1) * stride]
        if any(b > 16 for b in pixels[::step]):
            return False
    return True


def inspect_png(data):
    """คืน (กว้าง, สูง, จอดำหรือไม่) หรือยก PngError"""
    width, height = parse_png_size(data)
    return width, height, looks_blank(data, width, height)


def subsample_factor(src_w, src_h, box_w, box_h):
    """ตัวหารจำนวนเต็มของ PhotoImage.subsample ให้ภาพพอดีกรอบโดยไม่ใช้ Pillow"""
    if src_w <= 0 or src_h <= 0 or box_w <= 0 or box_h <= 0:
        return 1
    return max(1, (src_w + box_w - 1) // box_w, (src_h + box_h - 1) // box_h)


def map_tap(click_x, click_y, view_w, view_h, phone_w, phone_h):
    """พิกัดบนภาพที่แสดง → พิกัดจริงบนจอมือถือ"""
    if view_w <= 0 or view_h <= 0 or phone_w <= 0 or phone_h <= 0:
        raise ValueError("ขนาดภาพไม่พอสำหรับคำนวณจุดแตะ")
    x = int(click_x * phone_w / view_w)
    y = int(click_y * phone_h / view_h)
    return max(0, min(phone_w - 1, x)), max(0, min(phone_h - 1, y))


def make_photo(png, factor, photo_cls, box=None):
    """สร้าง PhotoImage จากไบต์ PNG — ใช้ Pillow ย่อภาพคมชัดพอดีกรอบถ้ามี มิฉะนั้นใช้ subsample"""
    if box is not None and _PilImage is not None and _PilImageTk is not None:
        bw, bh = box
        if bw > 0 and bh > 0:
            try:
                im = _PilImage.open(io.BytesIO(png))
                im.thumbnail((bw, bh), _PilImage.Resampling.LANCZOS)
                return _PilImageTk.PhotoImage(im)
            except Exception:  # noqa: BLE001
                pass
    image = photo_cls(data=base64.b64encode(png).decode("ascii"))
    if factor > 1:
        image = image.subsample(factor, factor)
    return image


def _offline_text(text):
    low = (text or "").lower()
    return any(x in low for x in ("offline", "no devices", "not found", "unauthorized", "closed", "disconnected"))


def _killable_run(cmd, timeout, stop_event):
    """รันคำสั่งแล้วอ่าน stdout/stderr ไปเรื่อยๆ

    ห้าม poll() ก่อนดูดไปป์ — ภาพหน้าจอจริงใหญ่กว่าบัฟเฟอร์ 64 KB
    ถ้าไม่ดูด adb จะเขียนไม่ออกและค้างจนหมดเวลา
    """
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **_popen_kwargs())
    done = threading.Event()

    def watch_stop():
        if stop_event is None:
            return
        while not done.is_set():
            if stop_event.wait(0.05):
                if not done.is_set():
                    try:
                        proc.kill()
                    except OSError:
                        pass
                return

    watcher = threading.Thread(target=watch_stop, name="nutscan-screencap-watch", daemon=True)
    watcher.start()
    try:
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise subprocess.TimeoutExpired(cmd, timeout)
        if stop_event is not None and stop_event.is_set():
            return None
        return proc.returncode, out, err
    finally:
        done.set()
        watcher.join(timeout=1)


def capture_screencap(adb, timeout=8, stop_event=None, runner=None):
    """จับภาพหนึ่งเฟรม ห้ามเรียกซ้อน — ผู้เรียกต้องรอให้เฟรมนี้จบก่อนเริ่มเฟรมถัดไป"""
    started = time.monotonic()

    def elapsed():
        return int((time.monotonic() - started) * 1000)

    if not getattr(adb, "path", None):
        return Shot(False, message=MSG_NO_ADB, fatal=True, latency_ms=elapsed())
    serial = getattr(adb, "serial", None) or ""
    if not serial:
        return Shot(False, message=MSG_NO_DEVICE, fatal=True, latency_ms=elapsed())
    cmd = [adb.path] + list(getattr(adb, "prefix_args", ()) or ()) + ["-s", serial, "exec-out", "screencap", "-p"]
    run = runner or _killable_run
    try:
        result = run(cmd, timeout, stop_event)
    except subprocess.TimeoutExpired:
        return Shot(False, message=MSG_TIMEOUT, fatal=False, latency_ms=elapsed())
    except OSError as e:
        return Shot(False, message="เรียก ADB ไม่ได้: %s" % e, fatal=True, latency_ms=elapsed())
    if result is None:
        return Shot(False, message="", fatal=True, latency_ms=elapsed())
    code, out, err = result
    err_text = err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err or "")
    data = normalize_screencap(out or b"")
    if _offline_text(err_text) and not data.startswith(PNG_SIG):
        return Shot(False, message=MSG_DISCONNECT, fatal=True, latency_ms=elapsed())
    if not data:
        return Shot(False, message=MSG_EMPTY if code == 0 else (err_text.strip() or MSG_BAD),
                    fatal=False, latency_ms=elapsed())
    try:
        width, height, blank = inspect_png(data)
    except PngError as e:
        return Shot(False, message=str(e), fatal=False, latency_ms=elapsed())
    return Shot(True, png=data, width=width, height=height, latency_ms=elapsed(),
                message=MSG_SECURE if blank else "")


def selected_ready_serial(label):
    """ดึงซีเรียลจากข้อความในช่องเลือกเครื่อง เฉพาะสถานะ device (อนุญาตแล้ว)"""
    text = (label or "").strip()
    if "  [" not in text or "]" not in text:
        return ""
    serial, rest = text.split("  [", 1)
    state = rest.split("]", 1)[0].strip()
    if state != "device":
        return ""
    return serial.strip()


def connection_action(active_serial, selected_serial):
    """จะเริ่ม จับภาพต่อ สลับเครื่อง หรือหยุด — ใช้ตอนต่อ USB / Wi-Fi / เลือกเครื่องอื่น / หลุด"""
    active = active_serial or ""
    selected = selected_serial or ""
    if not selected:
        return "stop" if active else "idle"
    if selected == active:
        return "keep"
    return "switch" if active else "start"


class MirrorSession:
    """เจ้าของเธรดจับภาพหนึ่งเส้น เริ่มเองเมื่อมีเครื่อง และหยุดเมื่อเครื่องหาย"""

    def __init__(self, on_shot, capture_fn=None):
        self.on_shot = on_shot
        self.capture_fn = capture_fn
        self.serial = ""
        self.adb = None
        self.worker = None
        self.interval = DEFAULT_INTERVAL
        self.paused = False
        self.yield_for_adb = lambda: False
        self._lock = threading.Lock()

    def is_running(self):
        worker = self.worker
        thread = worker._thread if worker is not None else None
        return bool(thread and thread.is_alive() and not worker.stop_event.is_set())

    def follow(self, adb, serial):
        serial = serial or ""
        active = self.serial if self.is_running() else ""
        action = connection_action(active, serial)
        if action in ("idle", "keep"):
            if action == "keep" and adb is not None:
                self.adb = adb
            return action
        if action == "stop":
            self.stop()
            return action
        self._restart(adb, serial)
        return action

    def _restart(self, adb, serial):
        self.stop()
        self.adb = adb
        self.serial = serial
        if adb is not None:
            adb.serial = serial
        worker = MirrorWorker(self._capture, self.on_shot, self.interval)
        if self.paused:
            worker.set_paused(True)
        self.worker = worker
        worker.start()

    def _capture(self):
        if self.yield_for_adb():
            return Shot(False, skip=True)
        worker = self.worker
        with self._lock:
            if self.capture_fn is not None:
                return self.capture_fn(self.adb)
            return capture_screencap(self.adb, stop_event=None if worker is None else worker.stop_event)

    def set_interval(self, seconds):
        self.interval = max(0.05, float(seconds))
        if self.worker is not None:
            self.worker.set_interval(self.interval)

    def set_paused(self, paused):
        self.paused = bool(paused)
        if self.worker is not None:
            self.worker.set_paused(self.paused)

    def stop(self):
        worker = self.worker
        self.worker = None
        self.serial = ""
        self.adb = None
        if worker is not None:
            worker.stop()


def scrcpy_command(serial, which=shutil.which):
    """คำสั่งเปิด scrcpy หรือ None ถ้าไม่มีโปรแกรมหรือยังไม่เลือกมือถือ"""
    exe = which("scrcpy")
    if not exe or not serial:
        return None
    return [exe, "-s", serial]


def launch_scrcpy(serial, popen=subprocess.Popen, which=shutil.which):
    cmd = scrcpy_command(serial, which)
    if not cmd:
        return None, MSG_NO_SCRCPY if not which("scrcpy") else MSG_NO_DEVICE
    proc = popen(cmd, **_popen_kwargs())
    return proc, ""


class MirrorWorker:
    """เธรดจับภาพทีละเฟรม วัดเวลาเอง แล้วส่งผลเข้าเธรดหลักผ่าน schedule"""

    def __init__(self, capture, schedule, interval=DEFAULT_INTERVAL):
        self.capture = capture
        self.schedule = schedule
        self.interval = float(interval)
        self.stop_event = threading.Event()
        self._pause = threading.Event()
        self._lock = threading.Lock()
        self._thread = None

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self.stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="nutscan-screen", daemon=True)
        self._thread.start()

    def stop(self, timeout=3):
        self.stop_event.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)

    @property
    def paused(self):
        return self._pause.is_set()

    def set_paused(self, paused):
        if paused:
            self._pause.set()
        else:
            self._pause.clear()

    def set_interval(self, seconds):
        with self._lock:
            self.interval = max(0.05, float(seconds))

    def _interval(self):
        with self._lock:
            return self.interval

    def _loop(self):
        while not self.stop_event.is_set():
            if self._pause.is_set():
                self.stop_event.wait(0.1)
                continue
            started = time.monotonic()
            try:
                shot = self.capture()
            except Exception as e:  # noqa: BLE001 — เฟรมพังต้องไม่ทำให้เธรดตายเงียบ
                shot = Shot(False, message="จับภาพไม่ได้: %s" % e, fatal=False)
            if self.stop_event.is_set():
                break
            self.schedule(shot)
            if shot.fatal:
                self.stop_event.set()
                break
            remain = self._interval() - (time.monotonic() - started)
            if remain > 0:
                self.stop_event.wait(remain)




class LiveScreenPane:
    """คอลัมน์ภาพสดที่ฝังในหน้าต่างหลัก หรือใส่ในหน้าต่างขยาย"""

    def __init__(self, master, colors=None, view_box=None, compact=True, on_visibility=None, on_resume=None):
        import tkinter as tk
        from tkinter import filedialog, ttk

        self._tk = tk
        self._ttk = ttk
        self._filedialog = filedialog
        colors = colors or {}
        self.colors = colors
        self.bg = colors.get("bg", "white")
        self.card = colors.get("card", "white")
        self.ink = colors.get("ink", "black")
        self.muted = colors.get("muted", "gray")
        self.bezel = colors.get("bezel", "black")
        self.bezel_fg = colors.get("bezel_fg", "white")
        self.view_box = view_box or ((EMBED_VIEW_W, EMBED_VIEW_H) if compact else (MAX_VIEW_W, MAX_VIEW_H))
        self.compact = compact
        self.on_visibility = on_visibility
        self.on_resume = on_resume
        self._hidden = False
        self._alive = True
        self._photo = None
        self._image_id = None
        self._placeholder = []
        self._origin = (8, 8)
        self._view = (0, 0)
        self._phone = (0, 0)
        self._png = b""
        self._frame_times = []
        self._pop = None
        self._pump_id = None
        self._queue = queue.Queue()
        self.on_resume = on_resume
        self.device_label = ""
        self.session = MirrorSession(self._enqueue)
        box_w, box_h = self.view_box

        self.frame = tk.Frame(master, bg=self.bg)
        head = tk.Frame(self.frame, bg=self.bg)
        head.pack(fill="x", padx=6, pady=(6, 2))
        tk.Label(head, text="หน้าจอมือถือสด", bg=self.bg, fg=self.ink,
                 font=("TkDefaultFont", 11, "bold")).pack(side="left")
        self.fps_var = tk.StringVar(value="—")
        tk.Label(head, textvariable=self.fps_var, bg=self.bg, fg=self.muted).pack(side="left", padx=6)
        self.hide_btn = ttk.Button(head, text="ซ่อน", style="Mirror.TButton", command=self.toggle_hidden)
        self.hide_btn.pack(side="right")
        if compact:
            self.expand_btn = ttk.Button(head, text="ขยาย", style="Mirror.TButton", command=self.pop_out)
            self.expand_btn.pack(side="right", padx=(0, 4))

        self.body = tk.Frame(self.frame, bg=self.bg)
        self.body.pack(fill="both", expand=True)
        bar = ttk.Frame(self.body)
        bar.pack(fill="x", padx=6, pady=(0, 2))
        self.pause_btn = ttk.Button(bar, text="พัก", style="Mirror.TButton", command=self.toggle_pause)
        self.pause_btn.pack(side="left")
        self.rate_var = tk.StringVar(value="ปกติ")
        rate = ttk.Combobox(bar, textvariable=self.rate_var, state="readonly", width=7,
                            values=[name for name, _sec in INTERVALS])
        rate.pack(side="left", padx=4)
        rate.bind("<<ComboboxSelected>>", self._on_rate)
        ttk.Button(bar, text="บันทึกภาพ", style="Mirror.TButton", command=self.save_snapshot).pack(side="left")
        self.scrcpy_btn = ttk.Button(bar, text="scrcpy", width=7, command=self.open_scrcpy)

        ctl = ttk.Frame(self.body)
        ctl.pack(fill="x", padx=6, pady=(0, 2))
        self.control_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(ctl, text="ควบคุมหน้าจอ", variable=self.control_var,
                        command=self._toggle_keys).pack(side="left")
        self.key_bar = ttk.Frame(ctl)
        self.key_bar.pack(side="left", padx=2)
        for label, code in (("◀", 4), ("⌂", 3), ("▢", 187)):
            tip = {4: "ย้อนกลับ", 3: "หน้าแรก", 187: "ล่าสุด"}[code]
            btn = ttk.Button(self.key_bar, text=label, width=3, command=lambda c=code: self.send_key(c))
            btn.pack(side="left", padx=1)
            btn.tooltip_name = tip
        self._toggle_keys()

        self.canvas = tk.Canvas(self.body, bg=self.bezel, highlightthickness=0,
                                width=box_w + 16, height=box_h + 16)
        self.canvas.pack(fill="both", expand=True, padx=6, pady=(0, 4))
        self.canvas.bind("<Button-1>", self.on_click)
        self.status_var = tk.StringVar(value=PLACEHOLDER_TEXT.replace("\n", " "))
        tk.Label(self.body, textvariable=self.status_var, bg=self.bg, fg=self.muted, anchor="w",
                 justify="left", wraplength=box_w + 24).pack(fill="x", padx=6, pady=(0, 6))
        self.show_placeholder()
        self.frame.bind("<Destroy>", self._on_destroy, add="+")
        self._pump()

    def _on_destroy(self, event=None):
        if event is None or event.widget is self.frame:
            self._alive = False
            pump = self._pump_id
            self._pump_id = None
            if pump is not None:
                try:
                    self.frame.after_cancel(pump)
                except self._tk.TclError:
                    pass
            self.session.stop()

    def pack(self, **kwargs):
        self.frame.pack(**kwargs)

    def close(self):
        self._alive = False
        self.on_resume = None
        pump = self._pump_id
        self._pump_id = None
        if pump is not None:
            try:
                self.frame.after_cancel(pump)
            except self._tk.TclError:
                pass
        pop = self._pop
        self._pop = None
        if pop is not None:
            pop.close()
        self.session.stop()

    def _enqueue(self, shot):
        """เธรดจับภาพใส่คิวอย่างเดียว ห้ามแตะวิดเจ็ต Tk จากเธรดนี้"""
        if self._alive:
            self._queue.put(shot)

    def _pump(self):
        if not self._alive:
            return
        try:
            if not self.frame.winfo_exists():
                self._alive = False
                return
        except self._tk.TclError:
            self._alive = False
            return
        drained = 0
        while drained < 8:
            try:
                shot = self._queue.get_nowait()
            except queue.Empty:
                break
            self._apply(shot)
            drained += 1
        if not self._alive:
            return
        try:
            self._pump_id = self.frame.after(40, self._pump)
        except self._tk.TclError:
            self._alive = False

    def follow_device(self, adb, serial, label=""):
        """เริ่ม เปลี่ยนเครื่อง หรือหยุด ตามเครื่องที่เลือกอยู่ตอนนี้"""
        if self._pop is not None and self._pop.is_open():
            action = self._pop.pane.session.follow(adb, serial)
            self._pop.pane.note_device(label or serial)
            if not serial:
                self.show_placeholder()
            return action
        action = self.session.follow(adb, serial)
        self.note_device(label or serial)
        self._refresh_scrcpy(serial)
        if not serial:
            self.show_placeholder()
        elif action in ("start", "switch"):
            self.status_var.set("กำลังจับภาพ %s ..." % (label or serial))
            self.fps_var.set("…")
        return action

    def note_device(self, label):
        self.device_label = label or ""

    def _refresh_scrcpy(self, serial):
        if scrcpy_command(serial):
            if not self.scrcpy_btn.winfo_ismapped():
                self.scrcpy_btn.pack(side="left", padx=4)
        elif self.scrcpy_btn.winfo_ismapped():
            self.scrcpy_btn.pack_forget()

    def _canvas_message(self, text):
        """เขียนข้อความบอกสาเหตุลงบนจอสด แทนการปล่อยเป็นสีเทาเข้มเปล่า ๆ"""
        if self._image_id is not None:
            self.canvas.delete(self._image_id)
            self._image_id = None
        self._photo = None
        for item in self._placeholder:
            self.canvas.delete(item)
        self._placeholder = []
        self.canvas.update_idletasks()
        w = max(self.canvas.winfo_width(), self.view_box[0])
        h = max(self.canvas.winfo_height(), self.view_box[1])
        self._placeholder = [self.canvas.create_text(w // 2, h // 2, text=text, fill=self.bezel_fg,
                                                     width=max(80, w - 30), justify="center")]

    def show_placeholder(self, text=None):
        self._png = b""
        self._phone = (0, 0)
        self._view = (0, 0)
        if self._image_id is not None:
            self.canvas.delete(self._image_id)
            self._image_id = None
        self._photo = None
        for item in self._placeholder:
            self.canvas.delete(item)
        self.canvas.update_idletasks()
        w = max(self.canvas.winfo_width(), self.view_box[0])
        h = max(self.canvas.winfo_height(), self.view_box[1])
        m = 18
        self._placeholder = [
            self.canvas.create_rectangle(m, m, w - m, h - m, outline=self.bezel_fg, width=3),
            self.canvas.create_rectangle(m + 10, m + 28, w - m - 10, h - m - 36, fill=self.bezel, outline=""),
            self.canvas.create_text(w / 2, h / 2, text=text or PLACEHOLDER_TEXT, fill=self.bezel_fg,
                                    justify="center", width=max(80, w - 2 * m - 36)),
        ]
        if text is None:
            self.status_var.set("รอเชื่อมต่อมือถือ")
            self.fps_var.set("—")

    def toggle_hidden(self):
        self._hidden = not self._hidden
        if self._hidden:
            self.body.pack_forget()
            self.hide_btn.configure(text="แสดง")
        else:
            self.body.pack(fill="both", expand=True)
            self.hide_btn.configure(text="ซ่อน")
        if self.on_visibility:
            self.on_visibility(not self._hidden)

    def pop_out(self):
        if self._pop is not None and self._pop.is_open():
            self._pop.lift()
            return
        adb, serial = self.session.adb, self.session.serial
        if not serial or adb is None:
            self.status_var.set(MSG_NO_DEVICE)
            return
        self.session.stop()
        self.show_placeholder("กำลังแสดงในหน้าต่างขยาย")

        def back():
            self._pop = None
            if not self._alive:
                return
            if self.on_resume:
                self.on_resume()
            elif serial:
                self.session.follow(adb, serial)
                self.status_var.set("กำลังจับภาพ %s ..." % (self.device_label or serial))

        self._pop = MirrorWindow(self.frame.winfo_toplevel(), adb, self.device_label or serial,
                                 self.colors, on_close=back)

    def _schedule(self, shot):
        self._enqueue(shot)

    def _selected_interval(self):
        for name, seconds in INTERVALS:
            if name == self.rate_var.get():
                return seconds
        return DEFAULT_INTERVAL

    def _on_rate(self, _event=None):
        self.session.set_interval(self._selected_interval())

    def toggle_pause(self):
        self.session.set_paused(not self.session.paused)
        self.pause_btn.configure(text="เล่นต่อ" if self.session.paused else "พัก")
        if self.session.paused:
            self.status_var.set("พักภาพอยู่ — กดเล่นต่อเพื่อจับภาพอีกครั้ง")

    def _toggle_keys(self):
        state = "normal" if self.control_var.get() else "disabled"
        for child in self.key_bar.winfo_children():
            child.configure(state=state)

    def _apply(self, shot):
        if not self._alive or shot.skip:
            return
        if not shot.ok:
            if shot.message:
                self.status_var.set(shot.message)
            if shot.fatal:
                self.session.stop()
                self.show_placeholder()
                self.status_var.set(shot.message)
            return
        box_w, box_h = self.view_box
        factor = subsample_factor(shot.width, shot.height, box_w, box_h)
        try:
            photo = make_photo(shot.png, factor, self._tk.PhotoImage, box=(box_w, box_h))
        except Exception as e:  # noqa: BLE001 — ห้ามปล่อยให้จอมืดเงียบ ๆ โดยไม่บอกสาเหตุ
            self.status_var.set("แสดงภาพไม่ได้: %s" % e)
            self._canvas_message("แสดงภาพหน้าจอไม่ได้\n%s\nลองกด 'บันทึกภาพ' หรือเปิดใหม่" % e)
            return
        for item in self._placeholder:
            self.canvas.delete(item)
        self._placeholder = []
        self._photo = photo
        self._png = shot.png
        self._phone = (shot.width, shot.height)
        self._view = (max(1, photo.width()), max(1, photo.height()))
        self.canvas.update_idletasks()
        cw = max(self.canvas.winfo_width(), self._view[0] + 16)
        ch = max(self.canvas.winfo_height(), self._view[1] + 16)
        ox = max(8, (cw - self._view[0]) // 2)
        oy = max(8, (ch - self._view[1]) // 2)
        self._origin = (ox, oy)
        if self._image_id is None:
            self._image_id = self.canvas.create_image(ox, oy, image=self._photo, anchor="nw")
        else:
            self.canvas.coords(self._image_id, ox, oy)
            self.canvas.itemconfig(self._image_id, image=self._photo)
        now = time.monotonic()
        self._frame_times = [t for t in self._frame_times if now - t <= 1.0] + [now]
        fps = len(self._frame_times)
        self.fps_var.set("%d ภาพ/วิ" % fps)
        extra = (" — " + shot.message) if shot.message else ""
        self.status_var.set("%s · %d×%d · หน่วง %d ms%s" % (
            self.device_label or self.session.serial, shot.width, shot.height, shot.latency_ms, extra))
        for item in getattr(self, "_blank_items", []):
            self.canvas.delete(item)
        self._blank_items = []
        if shot.message:
            # จอดำ/ถูกแอปธนาคารบัง (FLAG_SECURE) — บอกบนภาพเลย ไม่ให้เห็นแค่จอเทาเข้ม
            self._blank_items = [self.canvas.create_text(ox + self._view[0] // 2, oy + self._view[1] // 2,
                                                         text=shot.message, fill="#f8fafc", justify="center",
                                                         width=max(80, self._view[0] - 24))]

    def on_click(self, event):
        if not self.control_var.get() or not self._phone[0]:
            return
        local_x = event.x - self._origin[0]
        local_y = event.y - self._origin[1]
        if not (0 <= local_x < self._view[0] and 0 <= local_y < self._view[1]):
            return
        try:
            x, y = map_tap(local_x, local_y, self._view[0], self._view[1], self._phone[0], self._phone[1])
        except ValueError:
            return
        self._input("input tap %d %d" % (x, y))

    def send_key(self, code):
        if not self.control_var.get():
            return
        self._input("input keyevent %d" % int(code))

    def _input(self, command):
        adb = self.session.adb
        if adb is None:
            return

        def work():
            if not self.session._lock.acquire(timeout=1):
                self._schedule(Shot(False, message="กำลังจับภาพอยู่ ลองแตะอีกครั้ง"))
                return
            try:
                adb.shell(command, timeout=8)
            except AdbError as e:
                self._schedule(Shot(False, message=str(e).splitlines()[0], fatal=_offline_text(str(e))))
            finally:
                self.session._lock.release()

        threading.Thread(target=work, name="nutscan-tap", daemon=True).start()

    def save_snapshot(self):
        if not self._png:
            self.status_var.set("ยังไม่มีภาพให้บันทึก")
            return
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        default = "screen-%s.png" % datetime.now().strftime("%Y%m%d-%H%M%S")
        path = self._filedialog.asksaveasfilename(
            parent=self.frame, title="บันทึกภาพหน้าจอ", initialdir=str(EVIDENCE_DIR),
            initialfile=default, defaultextension=".png",
            filetypes=(("ภาพ PNG", "*.png"), ("ทุกไฟล์", "*.*")))
        if not path:
            return
        Path(path).write_bytes(self._png)
        self.status_var.set("บันทึกภาพแล้ว: %s" % path)

    def open_scrcpy(self):
        serial = self.session.serial
        _proc, message = launch_scrcpy(serial)
        self.status_var.set(message or "เปิด scrcpy แล้ว — หน้าต่างนั้นลื่นกว่า ปิดได้เมื่อดูเสร็จ")


class MirrorWindow:
    """หน้าต่างขยาย ใช้ตัวจับภาพของตัวเอง และคืนภาพให้คอลัมน์หลักเมื่อปิด"""

    def __init__(self, master, adb, device_label, colors=None, on_close=None):
        import tkinter as tk

        self._tk = tk
        self._on_close_cb = on_close
        self._alive = True
        self.win = tk.Toplevel(master)
        self.win.title("หน้าจอมือถือสด — %s" % (device_label or adb.serial))
        if IS_WINDOWS and ICON_ICO.is_file():
            try:
                self.win.iconbitmap(str(ICON_ICO))
            except tk.TclError:
                pass
        self.win.configure(bg=(colors or {}).get("bg", "white"))
        self.win.geometry("440x800")
        self.win.minsize(320, 480)
        self.pane = LiveScreenPane(self.win, colors, view_box=(MAX_VIEW_W, MAX_VIEW_H), compact=False)
        self.pane.pack(fill="both", expand=True)
        self.pane.note_device(device_label or adb.serial or "")
        self.pane.session.follow(adb, adb.serial)
        self.win.protocol("WM_DELETE_WINDOW", self.close)

    def is_open(self):
        return self._alive

    def lift(self):
        try:
            self.win.lift()
            self.win.focus_force()
        except self._tk.TclError:
            pass

    def close(self):
        if not self._alive:
            return
        self._alive = False
        self.pane.session.stop()
        try:
            self.win.destroy()
        except self._tk.TclError:
            pass
        cb = self._on_close_cb
        self._on_close_cb = None
        if cb:
            cb()
