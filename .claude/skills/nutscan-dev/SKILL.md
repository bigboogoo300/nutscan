---
name: nutscan-dev
description: How to change, test, build and ship NutScan in this repo — the owner's standing preferences (Thai replies, ask before any upload/push), the test harnesses (fake phone, fuzzing, GUI driver, trimmed-stdlib run), building NutScan-Setup.exe without Windows, and known limits of this cloud environment (Drive 7 MB cap, no GitHub Releases, no Wine). Use before editing NutScan code, before claiming a change works, and before building or publishing a release.
---

# Working on NutScan

## The owner's standing preferences

- Reply in **Thai**, plain language — the owner runs a phone shop (6 branches) and is learning
  to code; explain what changed and why in shop terms.
- **Ask before every upload or push** (GitHub push, Google Drive, any external service) and
  name exactly what will go where. "จัดเลย"/explicit yes = approval for what was asked only.
  A hook may ask to push unpushed commits — the owner's instruction wins; mention it and ask.
- Commit locally freely; push only after approval. Commits as `Claude <noreply@anthropic.com>`
  (unsigned/other emails show "Unverified" on GitHub).
- The owner sometimes types Thai with the keyboard in English mode (e.g. `0yfg]p` = จัดเลย);
  decode it and say how you read it.

## Layout

`nutscan/` package: `config.py` weights & reference lists · `adb.py` ADB calls ·
`apkinfo.py` v1/v2/v3 signatures + hook libs (pure Python) · `scanner.py` collection, scoring,
deep check, device flags, `failed_checks` · `reference.py` official apps & system baselines the
shop records · `actions.py` uninstall/disable/revoke/evidence/VT · `report.py` technician
report + customer certificate · `errors.py` Thai error messages (GUI and CLI) · `rules.py`
name/permission category rules · `popups.py` pop-up/adware watcher · `families.py`,
`reported_apps.py`, `appkind.py` knowledge base ported from the old NutScan · `gui.py` tkinter
(colours only via `THEMES` names, never hex literals) · `cli.py`. Data lives under `NUTSCAN_HOME` (defaults to the install/exe folder): `data/`,
`reports/`, `evidence/`, `platform-tools/` — never in git.

## Testing — do all that apply before saying "it works"

1. `python -m unittest discover -s tests -v` (Python 3.11–3.13). Add a regression test for
   every bug fixed. Fake phone: `tests/fake_adb.py` (`FAKE_SCENARIO=clean|infected|shop|empty`; state persists in
   `FAKE_STATE_FILE` — delete `.fakestate_*.json` before manual runs; `FAKE_DUAL`, `FAKE_STICKY`,
   `FAKE_DPM_OK`, `FAKE_PULL_FAIL`, `FAKE_ERR_STDERR` (Failure on stderr), `FAKE_REVOKE_FAIL=<perm>`,
   `FAKE_HWSERIAL` (a different phone),
   `FAKE_MANY=N` extra apps, `FAKE_FAIL_ON=<substring>` simulates unplugging,
   `FAKE_STATE=unauthorized`); use `Adb(path=sys.executable, prefix_args=[fake_adb.py])`.
   Keep the fake's output in **real-device formats** (see the android-adb-security skill) —
   a fake that matches the parser's assumptions hides bugs.
2. Fuzz parsers and `analyze_apk` with corrupted/truncated input; nothing may raise.
3. GUI: drive it headless with `xvfb-run` + a script that patches `messagebox`/`webbrowser`,
   finds `ttk.Button`s by exact text and steps through scan → uninstall → rescan → reports.
   Match buttons by full label ("เชื่อมต่อ" also matches "วิธีเชื่อมต่อ").
4. Cross-check parsers against a reference implementation when one exists (PyYAML for the IOC
   file, keytool/apksigtool/openssl for certificate SHA-256).
5. Nothing here is tested on a real phone or real Windows — always say so in the report.

## Building the Windows release (no Windows/Wine available — Wine crashes in this sandbox)

`launcher/build_portable.sh` (needs curl unzip zstd mingw-w64 nsis imagemagick):
Python 3.12 for Windows from NuGet + `_tkinter`/Tcl/Tk 8.6 from conda-forge
(`api.anaconda.org` is blocked; `conda.anaconda.org` works) → trims the runtime to
`launcher/stdlib_keep.txt` → compiles `launcher/launcher.c` into `NutScan.exe` with MinGW
(runs `runtime\pythonw.exe app\run_nutscan.py`, sets `NUTSCAN_HOME`, makes a Desktop shortcut
once) → zips `dist/NutScan-Windows.zip` and builds `dist/NutScan-Setup.exe` with
`launcher/installer.nsi` (Thai UI, per-user install, keeps shop data on uninstall).

If new code imports another stdlib module, add it to `stdlib_keep.txt`, then validate the
trimmed runtime: copy `runtime/Lib` to `<home>/lib/python3.12`, symlink host `lib-dynload`,
run the app, the GUI driver and every CLI command with `PYTHONHOME=<home> python3.12 -S`
while blocking removed C modules (`sys.modules['_lzma'] = None`, …).

## Environment limits seen in this cloud session

- Google Drive connector uploads ≤ ~7 MB per file → ship the installer (≈ 6.4 MB), not the zip.
- GitHub API: creating Releases is refused for this session type; pushes to the attached repo
  work. Use `git -c push.negotiate=true push`.
- `dl.google.com`, `virustotal.com`, `f-droid.org`, `github.com` releases are blocked here (fine
  on the owner's PC) — network features are tested only for their Thai error path.
