
# -*- coding: utf-8 -*-
"""เทสต์กันบั๊กที่แก้ใน v2.3.2 กลับมา"""
import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from nutscan import actions, popups, scanner  # noqa: E402
from nutscan.adb import Adb, AdbError  # noqa: E402
from test_nutscan import IOCS, fake_adb, reset_fake_state  # noqa: E402


def _keep():
    keep = set()
    for line in (ROOT / "launcher" / "stdlib_keep.txt").read_text(encoding="utf-8").splitlines():
        keep.update(line.split("#", 1)[0].split())
    return keep


class PortableBundleTests(unittest.TestCase):
    def test_heapq_kept_and_bundle_check_wired(self):
        keep = _keep()
        self.assertIn("heapq", keep)
        self.assertIn("queue", keep)
        self.assertTrue((ROOT / "launcher" / "check_bundle.py").is_file())
        sh = (ROOT / "launcher" / "build_portable.sh").read_text(encoding="utf-8")
        self.assertIn("check_bundle.py", sh)
        self.assertIn("[3c]", sh)

    def test_every_stdlib_import_is_kept(self):
        """ทุกโมดูลมาตรฐานที่ run_nutscan.py / nutscan ใช้ (รวม import ในฟังก์ชัน/try) ต้องอยู่ใน stdlib_keep.txt"""
        stdlib = set(getattr(sys, "stdlib_module_names", ())) - set(sys.builtin_module_names)
        if not stdlib:
            self.skipTest("ต้องใช้ Python 3.10+ เพื่อดูรายชื่อโมดูลมาตรฐาน")
        keep = _keep()
        files = [ROOT / "run_nutscan.py"] + sorted((ROOT / "nutscan").glob("*.py"))
        missing = {}
        for f in files:
            if not f.is_file():
                continue
            for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    names = [node.module.split(".")[0]]
                for n in names:
                    if n in stdlib and n not in keep and n not in ("nutscan",):
                        missing.setdefault(n, f.name)
        self.assertEqual(missing, {})


class _ShellAdb:
    def __init__(self, errors=None, serial="SER1", hw="HW1"):
        self.serial = serial
        self.hw = hw
        self.errors = errors or {}

    def shell(self, cmd, timeout=30):
        for key, err in self.errors.items():
            if cmd.startswith(key):
                raise AdbError(err)
        return ""

    def prop(self, name):
        return self.hw if name == "ro.serialno" else ""

    def setting(self, namespace, key):
        return ""


class LiveCaptureErrorTests(unittest.TestCase):
    def test_offline_is_raised_not_empty(self):
        for msg in ("error: device offline", "error: no devices/emulators found", "error: device unauthorized",
                    "ADB ไม่ตอบสนอง (หมดเวลา)"):
            adb = _ShellAdb(errors={"pm list packages -3": msg})
            with self.assertRaises(AdbError, msg=msg):
                popups.capture_live_culprit(adb)

    def test_optional_dump_failure_is_recorded(self):
        adb = _ShellAdb(errors={"dumpsys usagestats": "Unknown command: usagestats"})
        snap = popups.capture_live_culprit(adb)
        self.assertTrue(snap.failed_checks)
        self.assertEqual(snap.serial, "SER1")
        self.assertEqual(snap.hwserial, "HW1")

    def test_all_commands_failing_is_error(self):
        errs = {k: "Failure" for k in ("pm list packages", "dumpsys", "logcat")}
        with self.assertRaises(AdbError):
            popups.capture_live_culprit(_ShellAdb(errors=errs))


class BrowserSpamTests(unittest.TestCase):
    def test_plain_site_notification_not_spam(self):
        dump = """
    NotificationRecord(0x1: pkg=com.android.chrome user=UserHandle{0} id=7 tag=null):
      mChannel=NotificationChannel{mId='downloads', mName=Downloads}
      android.title=อ่านข่าว https://news.example.com/today
"""
        self.assertEqual(popups.parse_browser_notifications(dump), 0)

    def test_web_push_spam_detected(self):
        dump = """
    NotificationRecord(0x2: pkg=com.android.chrome user=UserHandle{0} id=1 tag=p#https://slot888.bad#1):
      mChannel=NotificationChannel{mId='sites_slot888', mName=slot888.bad}
    NotificationRecord(0x3: pkg=com.heytap.browser user=UserHandle{0} id=2):
      mChannel=NotificationChannel{mId='sites', mName=Websites}
"""
        self.assertGreaterEqual(popups.parse_browser_notifications(dump), 2)

    def test_oem_browsers_listed(self):
        for pkg in ("com.mi.globalbrowser", "com.heytap.browser", "com.vivo.browser", "com.huawei.browser"):
            self.assertTrue(popups._BROWSER_NOTIF_PKG.search("pkg=%s " % pkg), pkg)


class SecondaryUserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["FAKE_APK_DIR"] = self.tmp

    def tearDown(self):
        for k in ("FAKE_DUAL", "FAKE_SEC_FAIL", "FAKE_LIST_USERS_BAD"):
            os.environ.pop(k, None)

    def _scan(self):
        reset_fake_state("shop")
        return scanner.scan_device(fake_adb("shop"), IOCS, {}, deep=False, log=lambda *_: None)

    def test_secondary_listing_failure_marks_incomplete(self):
        os.environ["FAKE_DUAL"] = "com.ads.popper"
        os.environ["FAKE_SEC_FAIL"] = "1"
        res = self._scan()
        self.assertTrue(res.incomplete)
        self.assertTrue(any("ผู้ใช้" in f for f in res.failed_checks), res.failed_checks)

    def test_unknown_user_list_marks_incomplete(self):
        os.environ["FAKE_LIST_USERS_BAD"] = "1"
        res = self._scan()
        self.assertTrue(res.incomplete)

    def test_app_in_both_users_keeps_secondary_label(self):
        os.environ["FAKE_DUAL"] = "com.ads.popper"
        res = self._scan()
        app = next(a for a in res.apps if a.package == "com.ads.popper")
        blob = " ".join(r.text for r in app.reasons)
        self.assertIn("999", blob)


class DisableMultiUserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["FAKE_APK_DIR"] = self.tmp
        os.environ["FAKE_TRACE"] = os.path.join(self.tmp, "trace.txt")
        reset_fake_state("shop")

    def tearDown(self):
        for k in ("FAKE_DUAL", "FAKE_TRACE", "FAKE_LIST_USERS_BAD"):
            os.environ.pop(k, None)

    def test_disable_covers_secondary_user(self):
        os.environ["FAKE_DUAL"] = "com.ads.popper"
        msg = actions.disable_app(fake_adb("shop"), "com.ads.popper")
        self.assertIn("999", msg)
        self.assertIn("ผู้ใช้ 0", msg)

    def test_user_list_failure_raises(self):
        os.environ["FAKE_LIST_USERS_BAD"] = "1"
        with self.assertRaises(AdbError):
            actions.disable_app(fake_adb("shop"), "com.ads.popper")


class CulpritPinTests(unittest.TestCase):
    def test_pinned_phone_guard_present(self):
        src = (ROOT / "nutscan" / "gui.py").read_text(encoding="utf-8")
        self.assertIn("def pinned_device", src)
        self.assertGreaterEqual(src.count("pinned_device()"), 4)
        self.assertIn("ไม่ใช่เครื่องที่จับภาพไว้", src)


class TkThreadSafetyTests(unittest.TestCase):
    def test_no_direct_after_from_workers(self):
        src = (ROOT / "nutscan" / "gui.py").read_text(encoding="utf-8")
        self.assertNotIn("self.root.after(0,", src)
        self.assertIn("def call_soon", src)

    def test_background_callback_runs_on_main_thread(self):
        try:
            import tkinter as tk
            root = tk.Tk()
        except Exception:  # noqa: BLE001
            self.skipTest("ไม่มีจอ/Tk")
        import threading
        from nutscan import gui
        try:
            app = gui.NutScanApp(root)
            seen = []
            t = threading.Thread(target=lambda: app.call_soon(lambda: seen.append(threading.get_ident())))
            t.start()
            t.join()
            for _ in range(20):
                root.update()
                if seen:
                    break
                import time
                time.sleep(0.05)
            self.assertEqual(seen, [threading.get_ident()])
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
