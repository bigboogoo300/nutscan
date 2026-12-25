# -*- coding: utf-8 -*-
"""เทสต์ v2.3.6: คู่มือเข้า Safe Mode แยกยี่ห้อ"""
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from nutscan import safemode  # noqa: E402
from nutscan.config import APP_VERSION  # noqa: E402


class SafeModeDataTests(unittest.TestCase):
    def test_json_loads_and_has_fields(self):
        raw = json.loads((ROOT / "assets" / "safemode_guides.json").read_text(encoding="utf-8"))
        data = safemode.load_safemode_guides()
        self.assertEqual(len(raw["brands"]), len(data["brands"]))
        ids = {b["id"] for b in data["brands"]}
        for need in ("samsung", "oppo", "realme", "oneplus", "vivo", "xiaomi", "huawei", "transsion", "other"):
            self.assertIn(need, ids)
        for b in data["brands"]:
            for key in ("id", "name", "os", "methods", "match"):
                self.assertTrue(b.get(key), (b.get("id"), key))
            for m in b["methods"]:
                self.assertTrue(m.get("title"))
                self.assertTrue(m.get("steps"))
                self.assertTrue(all(isinstance(x, str) and x.strip() for x in m["steps"]))
        for key in ("success", "exit", "shop_note"):
            self.assertTrue(data["common"].get(key))
        self.assertEqual(APP_VERSION, "2.3.6")

    def test_missing_file_falls_back(self):
        orig = safemode.GUIDES_FILE
        safemode.GUIDES_FILE = ROOT / "assets" / "does_not_exist.json"
        try:
            data = safemode.load_safemode_guides()
            self.assertTrue(data["brands"])
        finally:
            safemode.GUIDES_FILE = orig

    def test_detect_brand(self):
        cases = [
            (("samsung", "SM-A156E"), "samsung"), (("", "SM-S911B"), "samsung"),
            (("OPPO", "CPH2251"), "oppo"), (("", "CPH2251"), "oppo"),
            (("realme", "RMX3085"), "realme"), (("OnePlus", "CPH2451"), "oneplus"),
            (("vivo", "V2145"), "vivo"), (("iQOO", ""), "vivo"),
            (("Xiaomi", "2201117TG"), "xiaomi"), (("Redmi", ""), "xiaomi"), (("POCO", ""), "xiaomi"),
            (("HUAWEI", "ANA-NX9"), "huawei"), (("HONOR", ""), "huawei"),
            (("INFINIX", ""), "transsion"), (("TECNO", ""), "transsion"), (("itel", ""), "transsion"),
            (("Google", "Pixel 7"), "other"), (("", ""), None), (("unknown", "XYZ"), None),
        ]
        for (man, model), want in cases:
            self.assertEqual(safemode.detect_brand(man, model), want, (man, model))

    def test_guide_text(self):
        data = safemode.load_safemode_guides()
        text = safemode.guide_text(data["brands"][0], data["common"])
        self.assertIn("Samsung", text)
        self.assertIn("1.", text)


class SafeModeGuiTests(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
            self.root = tk.Tk()
        except Exception:  # noqa: BLE001
            self.skipTest("ไม่มีจอ/Tk")
        self.root.geometry("1220x740+0+0")
        from nutscan import gui
        self.app = gui.NutScanApp(self.root)
        self.root.update()

    def tearDown(self):
        try:
            self.app._on_close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.root.destroy()
        except Exception:  # noqa: BLE001
            pass

    def test_menu_and_link_exist(self):
        labels = [self.app.more_menu.entrycget(i, "label") for i in range(self.app.more_menu.index("end") + 1)
                  if self.app.more_menu.type(i) == "command"]
        self.assertIn("🛟 วิธีเข้า Safe Mode (แยกยี่ห้อ)", labels)
        # ปุ่มในหน้าต่าง "วิธีเชื่อมต่อ"
        self.app.info_window("วิธีเชื่อมต่อ", "ทดสอบ")
        self.root.update()
        tops = [w for w in self.root.winfo_children() if w.winfo_class() == "Toplevel"]
        texts = []
        def walk(w):
            for c in w.winfo_children():
                try:
                    texts.append(str(c.cget("text")))
                except Exception:
                    pass
                walk(c)
        for t in tops:
            walk(t)
            t.destroy()
        self.assertIn("🛟 ดูวิธีเข้า Safe Mode", texts)

    def test_dialog_switch_copy_close_and_autodetect(self):
        from nutscan import scanner
        self.app.result = scanner.ScanResult(device={"manufacturer": "OPPO", "brand": "OPPO", "model": "CPH2251"},
                                             flags=[], apps=[], extra_system=[], has_baseline=False, deep_enabled=False)
        w = self.app.safemode_window()
        self.root.update()
        lb = w.safemode_list
        brands = safemode.load_safemode_guides()["brands"]
        sel = lb.curselection()[0]
        self.assertEqual(brands[sel]["id"], "oppo")
        self.assertIn("OPPO", w.safemode_text.get("1.0", "end"))
        sam = next(i for i, b in enumerate(brands) if b["id"] == "samsung")
        lb.selection_clear(0, "end")
        lb.selection_set(sam)
        lb.event_generate("<<ListboxSelect>>")
        self.root.update()
        self.assertIn("Samsung", w.safemode_text.get("1.0", "end"))
        w.safemode_copy()
        self.assertIn("Samsung", self.root.clipboard_get())
        w.destroy()
        self.root.update()
        self.assertFalse(w.winfo_exists())


if __name__ == "__main__":
    unittest.main()
