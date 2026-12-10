/*
 * NutScan.exe — ตัวเปิดโปรแกรมแบบพกพาสำหรับ Windows
 *   - เปิด runtime\pythonw.exe app\run_nutscan.py (ไม่ต้องติดตั้ง Python)
 *   - เก็บข้อมูลร้าน/รายงานไว้ข้างไฟล์นี้ (ตั้ง NUTSCAN_HOME)
 *   - ครั้งแรกที่เปิด: สร้างไอคอน "NutScan" บนหน้าจอหลัก (Desktop)
 *
 * คอมไพล์ (บน Linux): x86_64-w64-mingw32-gcc -municode -mwindows -O2 launcher.c icon.o \
 *                      -o NutScan.exe -lole32 -luuid -lshell32
 */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <objbase.h>
#include <wchar.h>

static void fail(const wchar_t *msg) {
    MessageBoxW(NULL, msg, L"NutScan", MB_OK | MB_ICONERROR);
}

static int exists(const wchar_t *p) {
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

/* สร้างทางลัดบน Desktop ถ้ายังไม่มี */
static void ensure_desktop_shortcut(const wchar_t *exe, const wchar_t *dir) {
    PWSTR desktop = NULL;
    wchar_t lnk[MAX_PATH * 2];
    IShellLinkW *link = NULL;
    IPersistFile *file = NULL;

    wchar_t marker[MAX_PATH * 2];
    _snwprintf(marker, MAX_PATH * 2, L"%ls\\data\\.desktop_shortcut", dir);
    marker[MAX_PATH * 2 - 1] = 0;
    if (exists(marker)) return;   /* สร้างครั้งเดียว ถ้าผู้ใช้ลบเองจะไม่สร้างซ้ำ */

    if (FAILED(SHGetKnownFolderPath(&FOLDERID_Desktop, 0, NULL, &desktop))) return;
    _snwprintf(lnk, MAX_PATH * 2, L"%ls\\NutScan.lnk", desktop);
    lnk[MAX_PATH * 2 - 1] = 0;
    CoTaskMemFree(desktop);
    if (exists(lnk)) return;

    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) return;
    if (SUCCEEDED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&link))) {
        IShellLinkW_SetPath(link, exe);
        IShellLinkW_SetWorkingDirectory(link, dir);
        IShellLinkW_SetIconLocation(link, exe, 0);
        IShellLinkW_SetDescription(link, L"NutScan - ตรวจแอปดูดเงินบนมือถือ");
        if (SUCCEEDED(IShellLinkW_QueryInterface(link, &IID_IPersistFile, (void **)&file))) {
            if (SUCCEEDED(IPersistFile_Save(file, lnk, TRUE))) {
                wchar_t data[MAX_PATH * 2];
                HANDLE hf;
                _snwprintf(data, MAX_PATH * 2, L"%ls\\data", dir);
                data[MAX_PATH * 2 - 1] = 0;
                CreateDirectoryW(data, NULL);
                hf = CreateFileW(marker, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL);
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            }
            IPersistFile_Release(file);
        }
        IShellLinkW_Release(link);
    }
    CoUninitialize();
}

int WINAPI wWinMain(HINSTANCE h, HINSTANCE p, PWSTR args, int show) {
    wchar_t exe[MAX_PATH], dir[MAX_PATH], pyw[MAX_PATH * 2], script[MAX_PATH * 2], cmd[MAX_PATH * 5];
    wchar_t *slash;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    (void)h; (void)p; (void)args; (void)show;

    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) { fail(L"หาตำแหน่งโปรแกรมไม่ได้"); return 1; }
    wcscpy(dir, exe);
    slash = wcsrchr(dir, L'\\');
    if (slash) *slash = 0;

    _snwprintf(pyw, MAX_PATH * 2, L"%ls\\runtime\\pythonw.exe", dir);
    _snwprintf(script, MAX_PATH * 2, L"%ls\\app\\run_nutscan.py", dir);
    pyw[MAX_PATH * 2 - 1] = 0;
    script[MAX_PATH * 2 - 1] = 0;
    if (!exists(pyw) || !exists(script)) {
        fail(L"ไฟล์โปรแกรมไม่ครบ\n\nแตกไฟล์ zip ทั้งโฟลเดอร์ก่อน แล้วเปิด NutScan.exe จากในโฟลเดอร์นั้น\n"
             L"(ต้องมีโฟลเดอร์ runtime และ app อยู่ข้างไฟล์ NutScan.exe)");
        return 1;
    }

    SetEnvironmentVariableW(L"NUTSCAN_HOME", dir);
    SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
    SetEnvironmentVariableW(L"PYTHONNOUSERSITE", L"1");
    ensure_desktop_shortcut(exe, dir);

    _snwprintf(cmd, MAX_PATH * 5, L"\"%ls\" \"%ls\"", pyw, script);
    cmd[MAX_PATH * 5 - 1] = 0;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(pyw, cmd, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi)) {
        fail(L"เปิดโปรแกรมไม่สำเร็จ — โปรแกรมป้องกันไวรัสอาจบล็อกไว้\nลองคลิกขวา NutScan.exe > Run as administrator");
        return 1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
