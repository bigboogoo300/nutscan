#!/usr/bin/env bash
# สร้าง NutScan แบบพกพาสำหรับ Windows บนเครื่อง Linux (ไม่ต้องใช้ Windows/Wine)
#   - Python 3.12 สำหรับ Windows จาก NuGet (แพ็กเกจทางการของ python.org)
#   - tkinter + Tcl/Tk 8.6 จาก conda-forge
#   - NutScan.exe คอมไพล์ด้วย MinGW-w64
# ต้องมี: curl unzip zstd makensis(nsis) x86_64-w64-mingw32-gcc x86_64-w64-mingw32-windres convert(ImageMagick) python3
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
WORK="${WORK:-$(mktemp -d)}"
OUT="${OUT:-$ROOT/dist}"
PY_NUGET="https://api.nuget.org/v3-flatcontainer/python/3.12.10/python.3.12.10.nupkg"
CONDA="https://conda.anaconda.org/conda-forge/win-64"
PY_CONDA="python-3.12.16-hb12b558_0_cpython.conda"
TK_CONDA="tk-8.6.13-h2c6b04d_3.conda"

cd "$WORK"
echo "[1/5] ดาวน์โหลด Python สำหรับ Windows และ Tcl/Tk"
[ -f py.nupkg ] || curl -fsSL -o py.nupkg "$PY_NUGET"
for f in "$PY_CONDA" "$TK_CONDA"; do [ -f "$f" ] || curl -fsSL -O "$CONDA/$f"; done
rm -rf py x && mkdir -p x/py x/tk && unzip -q py.nupkg -d py
for pair in "$PY_CONDA:x/py" "$TK_CONDA:x/tk"; do
  f="${pair%%:*}"; d="${pair##*:}"
  (cd "$d" && unzip -q -o "$WORK/$f" && for t in pkg-*.tar.zst; do zstd -dq --stdout "$t" | tar -x; done)
done

echo "[2/5] ประกอบ runtime (Python + tkinter)"
APP="$OUT/NutScan"
rm -rf "$APP" && mkdir -p "$APP"
cp -r py/tools "$APP/runtime"
rm -rf "$APP/runtime/include" "$APP/runtime/libs" "$APP/runtime/Lib/ensurepip" "$APP/runtime/Lib/lib2to3" \
       "$APP/runtime/Lib/venv" "$APP/runtime/Scripts" 2>/dev/null || true
T=x/tk/Library
cp x/py/DLLs/_tkinter.pyd "$T/bin/tcl86t.dll" "$T/bin/tk86t.dll" "$T/bin/zlib1.dll" "$APP/runtime/DLLs/"
cp -r x/py/Lib/tkinter "$APP/runtime/Lib/"
mkdir -p "$APP/runtime/tcl" && cp -r "$T/lib/tcl8.6" "$T/lib/tk8.6" "$APP/runtime/tcl/"
rm -rf "$APP/runtime/tcl/tk8.6/demos" "$APP/runtime/tcl/tk8.6/images"

echo "[3/5] คัดลอกโค้ด NutScan"
mkdir -p "$APP/app"
cp -r "$ROOT/nutscan" "$ROOT/run_nutscan.py" "$ROOT/assets" "$APP/app/"
find "$APP" -name __pycache__ -type d -prune -exec rm -rf {} +
cp "$ROOT/README.md" "$APP/README.md"
[ -f "$ROOT/วิธีใช้งาน.txt" ] && cp "$ROOT/วิธีใช้งาน.txt" "$APP/วิธีใช้งาน.txt"

echo "[3b] ตัดส่วนของ Python ที่โปรแกรมไม่ได้ใช้ (ตรวจด้วยการรันทุกฟีเจอร์แล้วบันทึกโมดูลที่โหลด)"
R="$APP/runtime"
rm -rf "$R/Lib/site-packages/"* "$R/python.cat" "$R/DLLs/python.cat"   # python.cat = แค็ตตาล็อกลายเซ็น ไม่ใช้ตอนรัน
for d in pydoc_data asyncio multiprocessing unittest xml sqlite3 idlelib turtledemo tomllib zoneinfo curses dbm \
         msilib wsgiref xmlrpc concurrent lib2to3 ensurepip venv; do rm -rf "$R/Lib/$d"; done
rm -f "$R/Lib/_pydecimal.py" "$R/Lib/decimal.py" "$R/Lib/pydoc.py" "$R/Lib/turtle.py" "$R/Lib/doctest.py" "$R/Lib/tkinter/tix.py"
for f in _sqlite3.pyd sqlite3.dll _decimal.pyd pyexpat.pyd _elementtree.pyd _msi.pyd _multiprocessing.pyd _overlapped.pyd \
         _asyncio.pyd _zoneinfo.pyd winsound.pyd _wmi.pyd _uuid.pyd _lzma.pyd _bz2.pyd; do rm -f "$R/DLLs/$f"; done
rm -rf "$R/tcl/tcl8.6/tzdata" "$R/tcl/tcl8.6/msgs" "$R/tcl/tk8.6/msgs" "$R/tcl/tcl8.6/opt0.4" "$R/tcl/tcl8.6/http1.0"
# เก็บเฉพาะไลบรารีมาตรฐานที่อยู่ใน stdlib_keep.txt
for e in "$R/Lib/"*; do
  b="$(basename "$e")"; b="${b%.py}"
  grep -v '^#' "$HERE/stdlib_keep.txt" | grep -qx "$b" || rm -rf "$e"
done
mkdir -p "$R/Lib/site-packages"
# Tcl encodings ภาษาจีน/ญี่ปุ่น/เกาหลี (ร้านในไทยไม่ใช้ — Tk ใช้ cp874/cp1252/utf-8)
(cd "$R/tcl/tcl8.6/encoding" && rm -f big5.enc gb*.enc euc-*.enc jis*.enc shiftjis.enc ksc5601.enc cp932.enc cp936.enc \
    cp949.enc cp950.enc macJapan.enc)

echo "[3c] ตรวจว่า runtime ที่ตัดแล้วมีโมดูลมาตรฐานครบตามที่โค้ดใช้ (ขาดตัวไหน = build ล้ม)"
python3 "$HERE/check_bundle.py" "$APP"

echo "[4/5] คอมไพล์ NutScan.exe"
convert -size 256x256 xc:none -fill '#0b6e4f' -draw 'roundrectangle 8,8 248,248 48,48' \
        -fill white -font DejaVu-Sans-Bold -pointsize 170 -gravity center -annotate +0+6 'N' \
        -define icon:auto-resize=256,64,48,32,16 "$WORK/nutscan.ico"
printf '1 ICON "%s"\n' "$WORK/nutscan.ico" > "$WORK/icon.rc"
x86_64-w64-mingw32-windres "$WORK/icon.rc" -O coff -o "$WORK/icon.o"
x86_64-w64-mingw32-gcc -municode -mwindows -O2 -Wall -Wextra "$HERE/launcher.c" "$WORK/icon.o" \
    -o "$APP/NutScan.exe" -lole32 -luuid -lshell32 -static-libgcc -s

echo "[5/5] ทำไฟล์ zip และตัวติดตั้ง NutScan-Setup.exe"
find "$APP" -name __pycache__ -type d -prune -exec rm -rf {} +
(cd "$OUT" && rm -f NutScan-Windows.zip && python3 -m zipfile -c NutScan-Windows.zip NutScan)
makensis -V2 -DAPPDIR="$APP" -DICON="$WORK/nutscan.ico" -DOUTFILE="$OUT/NutScan-Setup.exe" "$HERE/installer.nsi"
echo "เสร็จ: $OUT/NutScan-Setup.exe และ $OUT/NutScan-Windows.zip"
