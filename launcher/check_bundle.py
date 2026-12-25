#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ตรวจว่าแพ็กเกจ Windows (runtime ที่ตัดแล้ว) มีโมดูลมาตรฐานครบตามที่ nutscan/*.py ต้องใช้

ใช้:  python3 launcher/check_bundle.py <โฟลเดอร์ NutScan ที่ build แล้ว>
จบด้วย exit code 1 ถ้ามีโมดูลที่ import ตรง ๆ (ไม่อยู่ใน try/except หรือฟังก์ชัน) ขาดหาย
- เดินตาม import ทั้งโค้ด NutScan และไฟล์ stdlib ที่แพ็กไปด้วย (transitive)
- รายงานแยก: HARD (ต้องแก้) / SOFT (import ในฟังก์ชัน/try/เงื่อนไขแพลตฟอร์ม — ควรอ่านดู)
"""
import ast
import sys
from pathlib import Path

# โมดูล built-in ใน python312.dll บน Windows (PC/config.c) — ตรวจกับตัว DLL อีกชั้นหนึ่ง
BUILTIN = set("""
_abc _ast _bisect _blake2 _codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp _codecs_kr _codecs_tw
_collections _contextvars _csv _datetime _functools _heapq _imp _io _json _locale _lsprof _md5 _multibytecodec
_opcode _operator _pickle _random _sha1 _sha2 _sha3 _signal _sre _stat _statistics _string _struct _symtable
_thread _tokenize _tracemalloc _typing _warnings _weakref _winapi _xxsubinterpreters
array atexit binascii builtins cmath errno faulthandler gc itertools marshal math mmap msvcrt nt sys time
winreg xxsubtype zlib
""".split())
# โมดูลที่มีเฉพาะระบบอื่น (POSIX/macOS/…): ไม่นับว่าขาด
OTHER_OS = set("""
posix pwd grp fcntl termios resource syslog _posixsubprocess _posixshmem readline _curses _curses_panel curses
_scproxy _osx_support java vms_lib os2 os2emxpath riscos _gdbm _dbm _crypt crypt nis ossaudiodev spwd _bootsubprocess
_aix_support _frozen_importlib _frozen_importlib_external _imp sitecustomize usercustomize _testcapi _testinternalcapi
_distutils_system_site _sysconfigdata ntpath_ _pyrepl
""".split())
STDLIB_ROOT_SKIP = {"nutscan"}


def parse(path):
    try:
        return ast.parse(path.read_text(encoding="utf-8", errors="replace"), str(path))
    except SyntaxError as e:
        print("SYNTAX ERROR %s: %s" % (path, e))
        return None


def _handler_catches_import(h):
    if h.type is None:
        return True
    names = []
    for n in ast.walk(h.type):
        if isinstance(n, ast.Name):
            names.append(n.id)
    return any(x in ("ImportError", "ModuleNotFoundError", "Exception", "BaseException") for x in names)


def _mentions_platform(test):
    s = ast.dump(test)
    if "__name__" in s:  # if __name__ == "__main__": — ไม่รันตอน import
        return True
    return any(k in s for k in ("platform", "'name'", "_winreg", "'nt'", "'posix'", "'win32'", "'darwin'", "'cygwin'"))


def collect(tree):
    """คืน list ของ (ชื่อโมดูลสัมบูรณ์/สัมพัทธ์, level, [ชื่อที่ import จาก], hard)"""
    out = []

    def visit(node, hard):
        for ch in ast.iter_child_nodes(node):
            h = hard
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                h = False
            elif isinstance(ch, ast.Try):
                catches = any(_handler_catches_import(x) for x in ch.handlers)
                for sub in ch.body:
                    visit_stmt(sub, hard and not catches)
                for x in ch.handlers:
                    for sub in x.body:
                        visit_stmt(sub, False)
                for sub in ch.orelse + ch.finalbody:
                    visit_stmt(sub, hard)
                continue
            elif isinstance(ch, ast.If) and _mentions_platform(ch.test):
                h = False
            visit_stmt(ch, h)

    def visit_stmt(ch, h):
        if isinstance(ch, ast.Import):
            for a in ch.names:
                out.append((a.name, 0, [], h))
        elif isinstance(ch, ast.ImportFrom):
            out.append((ch.module or "", ch.level, [a.name for a in ch.names], h))
        else:
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                h = False
            elif isinstance(ch, ast.If) and _mentions_platform(ch.test):
                h = False
            if isinstance(ch, ast.Try):
                visit(ast.Module(body=[ch], type_ignores=[]), h)
                return
            visit(ch, h)

    visit(tree, True)
    return out


class Bundle:
    def __init__(self, root):
        self.root = Path(root)
        self.rt = self.root / "runtime"
        self.lib = self.rt / "Lib"
        self.dlls = self.rt / "DLLs"
        self.app = self.root / "app"
        self.roots = [self.app, self.lib, self.lib / "site-packages"]
        dll = self.rt / "python312.dll"
        if not dll.exists():
            cand = list(self.rt.glob("python3*.dll"))
            dll = [c for c in cand if c.name != "python3.dll"][0]
        data = dll.read_bytes()
        self.bad_builtin = sorted(n for n in BUILTIN if (n.encode() + b"\0") not in data)

    def find(self, name):
        """คืน (path | 'builtin' | None)"""
        parts = name.split(".")
        if name == "os.path":  # alias ของ posixpath/ntpath ใน sys.modules
            return "builtin"
        if len(parts) == 1 and name in BUILTIN:
            return "builtin"
        for base in self.roots:
            p = base.joinpath(*parts)
            if (p / "__init__.py").exists():
                return p / "__init__.py"
            if p.with_suffix(".py").exists():
                return p.with_suffix(".py")
        if len(parts) == 1:
            if list(self.dlls.glob(name + ".pyd")) or list(self.dlls.glob(name + ".*.pyd")):
                return "ext"
        return None


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    b = Bundle(argv[1])
    if b.bad_builtin:
        print("เตือน: โมดูล built-in ที่ไม่พบสตริงใน python312.dll:", b.bad_builtin)
    # โมดูลราก = ทุกไฟล์ใน app/nutscan + run_nutscan.py
    roots = sorted((b.app / "nutscan").rglob("*.py")) + [b.app / "run_nutscan.py"]
    # BFS สองรอบ: hard-only และ all
    results = {}
    for mode in ("hard", "all"):
        seen = {}
        missing = {}
        stack = [(p, None, True) for p in roots]
        visited_files = set()
        while stack:
            path, why, _ = stack.pop()
            if path in visited_files:
                continue
            visited_files.add(path)
            tree = parse(path)
            if tree is None:
                continue
            rel = path.relative_to(b.root)
            is_pkg = path.name == "__init__.py"
            # ชื่อแพ็กเกจของไฟล์นี้
            for base in b.roots:
                try:
                    modparts = list(path.relative_to(base).with_suffix("").parts)
                    break
                except ValueError:
                    continue
            else:
                modparts = [path.stem]
            pkg = modparts if is_pkg else modparts[:-1]
            if is_pkg:
                pkg = modparts[:-1]
            in_app = str(path).startswith(str(b.app))
            for name, level, names, hard in collect(tree):
                if mode == "hard" and not hard:
                    continue
                if level:
                    base_pkg = pkg[: len(pkg) - (level - 1)] if level > 1 else pkg
                    full = ".".join(base_pkg + ([name] if name else []))
                else:
                    full = name
                targets = []
                if full:
                    targets.append(full)
                for n in names:
                    if n != "*":
                        targets.append(full + "." + n if full else n)
                for t in targets:
                    top = t.split(".")[0]
                    is_from_attr = t != full and level == 0 and False
                    # ทุกระดับของ a.b.c ต้องมี
                    chain = [".".join(t.split(".")[: i + 1]) for i in range(len(t.split(".")))]
                    for i, c in enumerate(chain):
                        r = b.find(c)
                        is_last = i == len(chain) - 1
                        if r is None:
                            # ชื่อสุดท้ายของ "from x import y" อาจเป็นแอตทริบิวต์ ไม่ใช่โมดูล
                            if is_last and t != full:
                                continue
                            if top in STDLIB_ROOT_SKIP and in_app:
                                pass
                            if c.split(".")[0] in OTHER_OS:
                                continue
                            missing.setdefault(c, set()).add("%s:%s" % (rel, "hard" if hard else "soft"))
                        elif isinstance(r, Path):
                            stack.append((r, str(rel), hard))
        results[mode] = missing
    hard = results["hard"]
    soft = {k: v for k, v in results["all"].items() if k not in hard}
    if soft:
        print("SOFT (import ในฟังก์ชัน/try/เงื่อนไขแพลตฟอร์ม — ตรวจดู):")
        for k in sorted(soft):
            print("  %-28s <- %s" % (k, ", ".join(sorted(soft[k]))[:200]))
    if hard:
        print("HARD — โมดูลที่ขาดและจะทำให้โปรแกรมเปิดไม่ได้:")
        for k in sorted(hard):
            print("  %-28s <- %s" % (k, ", ".join(sorted(hard[k]))[:200]))
        print("แก้โดยเพิ่มชื่อโมดูลใน launcher/stdlib_keep.txt (ระดับบนสุดของ Lib/) หรือไม่ลบ .pyd ใน DLLs/")
        return 1
    print("OK: โมดูลที่ import ตรง ๆ ครบทุกตัว (%d ไฟล์ตรวจแล้ว)" % len(roots))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
