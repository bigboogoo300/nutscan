# -*- coding: utf-8 -*-
import sys


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        from .cli import main as cli_main
        sys.exit(cli_main(sys.argv[2:]))
    try:
        import tkinter  # noqa: F401
    except ImportError:
        _fatal("เครื่องนี้ไม่มี tkinter (หน้าจอโปรแกรม) — ใช้โหมดคำสั่งแทน:\n"
               "  python run_nutscan.py --cli --help\nLinux: sudo apt install python3-tk")
    try:
        from .gui import run
        run()
    except Exception:  # noqa: BLE001
        import traceback
        _fatal("NutScan เปิดไม่สำเร็จ\n\n" + traceback.format_exc(limit=3))


def _fatal(msg):
    """แสดงข้อผิดพลาดให้เห็นแม้เปิดผ่าน pythonw.exe (ไม่มีหน้าต่างดำ) และบันทึกลงไฟล์"""
    try:
        from .config import HOME_DIR
        (HOME_DIR / "nutscan-error.log").write_text(msg, encoding="utf-8")
    except OSError:
        pass
    if sys.stdout:
        print(msg)
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, msg + "\n\n(บันทึกไว้ในไฟล์ nutscan-error.log)", "NutScan", 0x10)
    sys.exit(1)


if __name__ == "__main__":
    main()
