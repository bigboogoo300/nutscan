# -*- coding: utf-8 -*-
"""เทสต์ v2.3.4: เปิดแอปที่เลือกบนมือถือ + เลือกหลายแอปแล้วถอนพร้อมกัน"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from nutscan import actions  # noqa: E402
from nutscan.adb import AdbError  # noqa: E402
from test_nutscan import fake_adb, reset_fake_state  # noqa: E402


class StubAdb:
    def __init__(self, replies):
        self.replies = replies
        self.calls = []

    def shell(self, cmd, timeout=30):
        self.calls.append(cmd)
        for key, val in self.replies.items():
            if cmd.startswith(key):
                if isinstance(val, Exception):
                    raise val
                return val
        return ""


class LaunchAppTests(unittest.TestCase):
    def test_resolved_component_uses_am_start(self):
        adb = StubAdb({"cmd package resolve": "priority=0 preferredOrder=0 match=0x108000\ncom.foo.bar/.Main$Inner\n",
                       "am start": "Starting: Intent { cmp=com.foo.bar/.Main$Inner }\n"})
        res = actions.launch_app(adb, "com.foo.bar")
        self.assertTrue(res["ok"])
        self.assertEqual(res["component"], "com.foo.bar/.Main$Inner")
        self.assertEqual(res["method"], "am start")
        self.assertTrue(any(c.startswith("am start -n") and "com.foo.bar/.Main$Inner" in c for c in adb.calls))
        self.assertFalse(any(c.startswith("monkey") for c in adb.calls))

    def test_unsupported_resolve_falls_back_to_monkey(self):
        adb = StubAdb({"cmd package resolve": "Unknown command: resolve-activity\n",
                       "monkey": "args: [-p, com.foo.bar]\nEvents injected: 1\n"})
        res = actions.launch_app(adb, "com.foo.bar")
        self.assertTrue(res["ok"])
        self.assertEqual(res["method"], "monkey")

    def test_no_launcher_returns_hidden_without_crash(self):
        adb = StubAdb({"cmd package resolve": "No activity found\n"})
        res = actions.launch_app(adb, "com.foo.bar")
        self.assertFalse(res["ok"])
        self.assertTrue(res["hidden_or_no_launcher"])
        self.assertIn("ข้อมูลแอป", res["message"])
        adb = StubAdb({"cmd package resolve": "Unknown command\n",
                       "monkey": "** No activities found to run, monkey aborted.\n"})
        res = actions.launch_app(adb, "com.foo.bar")
        self.assertTrue(res["hidden_or_no_launcher"])

    def test_component_of_other_package_is_not_used(self):
        adb = StubAdb({"cmd package resolve": "com.android.settings/.FallbackHome\n",
                       "monkey": "** No activities found to run, monkey aborted.\n"})
        res = actions.launch_app(adb, "com.foo.bar")
        self.assertFalse(any(c.startswith("am start") for c in adb.calls))
        self.assertTrue(res["hidden_or_no_launcher"])

    def test_invalid_package_rejected(self):
        with self.assertRaises(AdbError):
            actions.launch_app(StubAdb({}), "com.foo; rm -rf /")

    def test_offline_and_unauthorized_propagate(self):
        for msg in ("error: device offline", "error: device unauthorized."):
            with self.assertRaises(AdbError):
                actions.launch_app(StubAdb({"cmd package resolve": AdbError(msg)}), "com.foo.bar")
            with self.assertRaises(AdbError):
                actions.launch_app(StubAdb({"cmd package resolve": "Unknown command\n",
                                            "monkey": AdbError(msg)}), "com.foo.bar")


def _pump(root, app, timeout=30):
    end = time.time() + timeout
    while app.busy and time.time() < end:
        root.update()
        time.sleep(0.02)
    for _ in range(5):
        root.update()


class GuiLaunchDeleteTests(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
            self.root = tk.Tk()
        except Exception:  # noqa: BLE001
            self.skipTest("ไม่มีจอ/Tk")
        self.root.geometry("1220x740+0+0")
        os.environ["FAKE_APK_DIR"] = tempfile.mkdtemp()
        os.environ["FAKE_3P_EXTRA"] = "com.junk.cleaner.a,com.junk.cleaner.b,com.junk.pdf.reader"
        from nutscan import gui, scanner
        from test_nutscan import IOCS
        self.gui = gui
        reset_fake_state("shop")
        self.app = gui.NutScanApp(self.root)
        self.app.adb = fake_adb("shop")
        self.app.device_var.set("R58W12ABCDE  [device] SM-A156E")
        self.app.result = scanner.scan_device(self.app.adb, IOCS, {}, deep=False, log=lambda *_: None)
        self.app.only_risky.set(False)
        self.app.fill_tree()
        self.dialogs = []
        self.answers = []
        self._orig = {n: getattr(gui.messagebox, n) for n in ("askyesno", "showinfo", "showwarning", "showerror")}
        for n in self._orig:
            setattr(gui.messagebox, n, self._recorder(n))

    def _recorder(self, name):
        def f(title, msg="", **kw):
            self.dialogs.append((name, msg))
            if name == "askyesno":
                return self.answers.pop(0) if self.answers else True
            return None
        return f

    def tearDown(self):
        if hasattr(self, "gui"):
            for n, f in self._orig.items():
                setattr(self.gui.messagebox, n, f)
            try:
                self.app._on_close()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.root.destroy()
            except Exception:  # noqa: BLE001
                pass
        os.environ.pop("FAKE_3P_EXTRA", None)

    def iid(self, pkg):
        for iid in self.app.tree.get_children():
            if self.app.tree.item(iid, "values")[3].split("  ")[0] == pkg:
                return iid
        raise AssertionError(pkg)

    def select(self, *pkgs):
        self.app.tree.selection_set([self.iid(p) for p in pkgs])
        self.app.tree.focus(self.iid(pkgs[0]))
        self.app._update_state()

    def test_extended_selection_and_buttons(self):
        self.assertEqual(str(self.app.tree.cget("selectmode")), "extended")
        self.app.tree.selection_set([])
        self.app._update_state()
        self.assertIn("disabled", self.app.launch_btn.state())
        self.assertIn("disabled", self.app.uninstall_btn.state())
        self.select("com.junk.cleaner.a")
        self.assertEqual([a.package for a in self.app.selected_apps()], ["com.junk.cleaner.a"])
        self.assertNotIn("disabled", self.app.launch_btn.state())
        self.assertEqual(self.app.uninstall_btn.cget("text"), "🗑 ถอนแอป")
        self.select("com.junk.cleaner.a", "com.junk.cleaner.b", "com.junk.pdf.reader")
        self.assertEqual(len(self.app.selected_apps()), 3)
        self.assertIn("disabled", self.app.launch_btn.state())
        self.assertNotIn("disabled", self.app.uninstall_btn.state())
        self.assertEqual(self.app.uninstall_btn.cget("text"), "🗑 ถอนแอป (3)")

    def test_right_click_keeps_multi_selection(self):
        self.select("com.junk.cleaner.a", "com.junk.cleaner.b")
        iid = self.iid("com.junk.cleaner.b")
        self.app.tree.see(iid)
        self.root.update()
        y = None
        for yy in range(0, self.app.tree.winfo_height()):
            if self.app.tree.identify_row(yy) == iid:
                y = yy
                break
        self.assertIsNotNone(y, "row not visible")

        class E:
            pass
        e = E()
        e.y, e.x_root, e.y_root = y, 0, 0
        import tkinter as tk
        orig = tk.Menu.tk_popup
        tk.Menu.tk_popup = lambda self, *a, **k: None
        try:
            self.app._tree_popup(e)
        finally:
            tk.Menu.tk_popup = orig
        self.assertEqual(len(self.app.tree.selection()), 2)

    def test_batch_uninstall_partial_failure(self):
        self.select("com.junk.cleaner.a", "com.junk.cleaner.b")
        real = actions.uninstall_app

        def fake(adb, pkg):
            if pkg == "com.junk.cleaner.b":
                raise AdbError("ถอนไม่สำเร็จ: แอปนี้เป็นผู้ดูแลอุปกรณ์")
            return real(adb, pkg)
        actions.uninstall_app = fake
        try:
            self.answers = [True]
            self.app.act_uninstall()
            _pump(self.root, self.app)
        finally:
            actions.uninstall_app = real
        self.assertIsNone(self.app.result.find("com.junk.cleaner.a"))
        self.assertIsNotNone(self.app.result.find("com.junk.cleaner.b"))
        summary = [m for n, m in self.dialogs if n == "showwarning"]
        self.assertTrue(summary)
        self.assertIn("สำเร็จ 1, ไม่สำเร็จ 1", summary[-1])
        self.assertIn("ผู้ดูแล", summary[-1])

    def test_launch_high_risk_asks_confirmation(self):
        self.select("com.junk.cleaner.a")
        a = self.app.selected_app()
        a.ioc_name = "TestStalker"
        calls = []
        real = actions.launch_app
        actions.launch_app = lambda adb, pkg: calls.append(pkg) or {
            "ok": True, "component": "", "method": "am start", "hidden_or_no_launcher": False, "message": "เปิดแล้ว"}
        try:
            self.answers = [False]
            self.app.act_launch()
            self.assertEqual(calls, [])
            self.assertTrue(any(n == "askyesno" and "เสี่ยงสูง" in m for n, m in self.dialogs))
            self.answers = [True]
            self.app.act_launch()
            _pump(self.root, self.app)
            self.assertEqual(calls, ["com.junk.cleaner.a"])
        finally:
            actions.launch_app = real

    def test_launch_low_risk_no_popup_and_offers_app_info(self):
        self.select("com.junk.cleaner.a")
        a = self.app.selected_app()
        a.ioc_name = ""
        for r in list(a.reasons):
            a.drop(r.key)
        real = actions.launch_app
        actions.launch_app = lambda adb, pkg: {
            "ok": False, "component": "", "method": "monkey", "hidden_or_no_launcher": True, "message": "ไม่มีไอคอน"}
        try:
            self.answers = [False]
            self.app.act_launch()
            _pump(self.root, self.app)
        finally:
            actions.launch_app = real
        asks = [m for n, m in self.dialogs if n == "askyesno"]
        self.assertEqual(len(asks), 1)
        self.assertIn("ข้อมูลแอป", asks[0])


if __name__ == "__main__":
    unittest.main()
