@echo off
chcp 65001 >nul
title สร้างไฟล์ EXE และตัวติดตั้ง - NutScan v2.3.6
cd /d "%~dp0"

set "PYEXE="
where python >nul 2>nul && set "PYEXE=python"
if not defined PYEXE for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python*") do if exist "%%D\python.exe" set "PYEXE=%%D\python.exe"
if not defined PYEXE (
    echo [!] ไม่พบ Python - ดาวน์โหลดที่ https://www.python.org/downloads/
    pause & exit /b 1
)

echo [1/4] สร้างไอคอนและทดสอบโค้ด...
"%PYEXE%" -c "import PIL" >nul 2>nul
if errorlevel 1 (
    if exist "assets\nutscan.ico" (
        echo     ไม่มี Pillow - ใช้ไอคอน assets\nutscan.ico ที่มีอยู่แล้ว
    ) else (
        echo [!] ไม่มี Pillow และไม่พบ assets\nutscan.ico - ติดตั้งด้วย: pip install pillow
        pause ^& exit /b 1
    )
) else (
    "%PYEXE%" make_icon.py
)
"%PYEXE%" -m unittest discover -s tests -v
if errorlevel 1 ( echo [!] ทดสอบไม่ผ่าน & pause & exit /b 1 )

echo [2/4] สร้าง NutScan.exe ด้วย PyInstaller...
"%PYEXE%" -m PyInstaller --noconfirm --clean NutScan.spec
if errorlevel 1 ( echo [!] สร้าง EXE ไม่สำเร็จ & pause & exit /b 1 )

echo [3/4] คัดลอกคู่มือเข้าชุดพกพา...
copy /y "วิธีใช้งาน.txt" "dist\NutScan\วิธีใช้งาน.txt" >nul
copy /y "README.md" "dist\NutScan\README.md" >nul

echo [4/4] สร้างตัวติดตั้ง Inno Setup...
set "ISCC="
if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if defined ISCC ( "%ISCC%" installer.iss ) else echo     ข้าม - ไม่พบ Inno Setup 6

echo.
echo เสร็จเรียบร้อย:
echo   - พกพา     : dist\NutScan\NutScan.exe
echo   - ตัวติดตั้ง : installer_out\NutScan-Setup-v2.3.6.exe
pause
