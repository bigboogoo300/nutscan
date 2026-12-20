@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title NutScan - สร้างโปรแกรม .exe

echo ================================================
echo   สร้าง NutScan.exe และวางทางลัดบนหน้าจอหลัก
echo ================================================
echo.

rem ---- 1) หา Python ----
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (where python >nul 2>nul && set "PY=python")
if not defined PY (
  echo [!] ไม่พบ Python
  echo     ดาวน์โหลดที่ https://www.python.org/downloads/
  echo     ตอนติดตั้งให้ติ๊ก "Add python.exe to PATH" แล้วเปิดไฟล์นี้ใหม่
  pause
  exit /b 1
)
%PY% -c "import tkinter" 2>nul || (
  echo [!] Python นี้ไม่มี tkinter - ติดตั้ง Python ใหม่จาก python.org ^(ติ๊ก tcl/tk and IDLE^)
  pause
  exit /b 1
)

rem ---- 2) ติดตั้ง PyInstaller + Pillow และสร้างโปรแกรมจาก NutScan.spec ----
echo [1/3] ติดตั้ง PyInstaller และ Pillow ...
%PY% -m pip install --quiet --upgrade pyinstaller pillow || goto :err
echo [2/3] กำลังสร้าง NutScan.exe (1-3 นาที) ...
%PY% -m PyInstaller --noconfirm --clean NutScan.spec >build.log 2>&1 || goto :err

rem ---- 3) ติดตั้งไว้ที่ %USERPROFILE%\NutScan (ข้อมูลร้านในโฟลเดอร์ data ไม่ถูกลบเมื่ออัปเดต) ----
set "DEST=%USERPROFILE%\NutScan"
echo [3/3] ติดตั้งไว้ที่ %DEST% และสร้างทางลัดบนหน้าจอหลัก ...
robocopy "dist\NutScan" "%DEST%" /E /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 goto :err
if exist "%~dp0data" if not exist "%DEST%\data" robocopy "%~dp0data" "%DEST%\data" /E /NFL /NDL /NJH /NJS /NP >nul

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$d=[Environment]::GetFolderPath('Desktop');" ^
  "$s=(New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $d 'NutScan.lnk'));" ^
  "$s.TargetPath='%DEST%\NutScan.exe'; $s.WorkingDirectory='%DEST%';" ^
  "$s.Description='NutScan - ตรวจแอปดูดเงินบนมือถือ'; $s.Save()" || goto :err

echo.
echo เสร็จแล้ว! ดับเบิลคลิก "NutScan" บนหน้าจอหลักเพื่อเปิดโปรแกรม
echo (ตัวโปรแกรมอยู่ที่ %DEST%)
pause
exit /b 0

:err
echo.
echo [!] สร้างไม่สำเร็จ - ดูรายละเอียดในไฟล์ build.log แล้วส่งให้ผู้ช่วยดูได้
pause
exit /b 1
