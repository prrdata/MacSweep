# MacSweep — Manual Verification Checklist (Local Debug Build)

Launch the local debug artifact (not installed in `/Applications`):

```bash
open ./build/Debug/MacSweep.app
```

## Part A — Safe Demo Sandbox Verification (Zero Impact on Real `~/`)
- [ ] Confirm Dashboard shows **DRY-RUN BY DEFAULT**, **TRASH-ONLY (NO RM -RF)**, and **TOCTOU + SYMLINK GUARD** badges, and Xcode opt-ins default to **OFF**.
- [ ] Click **Launch Safe Demo Sandbox** and confirm the sidebar badge shows `Safe Demo Sandbox (Temp Dir)`.
- [ ] Open **System Junk**: verify every item shows **exact path**, **category**, **risk badge** (`Safe` / `Review` / `Protected`), **size**, and **reason**.
- [ ] Confirm `com.apple.bird` and `blocked-escape-link` are marked **`Protected`** with disabled checkboxes.
- [ ] Enable **Include Xcode DerivedData (Opt-In)** on Dashboard, click **Run Scan**, and verify `DemoProject-123` appears as `Review`.
- [ ] Open **App Uninstaller**, select `DemoTool`, and confirm bundle + associated Library files all start unchecked.
- [ ] Open **Large & Old Files**, verify `old-demo-archive.dmg` appears strictly **Read-Only** with **Reveal** only (no Trash/delete controls).
- [ ] Select `com.demo.staleapp` in System Junk, click **Dry-Run Preview...**, verify **Zero Mutations Made** diff view, check the confirmation toggle, and click **Move 1 Item(s) to Trash**.
- [ ] Open **Activity & Undo Log**, verify SHA-256 / manifest digest and Trash path are recorded, click **Undo Restore**, and verify restoration succeeds cleanly.

## Part B — Live Home Read-Only Verification (Optional)
- [ ] Click **Return to Live Home** and run **Start Read-Only Scan**.
- [ ] Confirm zero `sudo` prompts, clean TCC degradation, and running/Apple apps locked as **`Protected`**.
- [ ] Preview one item in **Dry-Run Preview...** and click **Cancel**; verify `~/.Trash` was not modified.

## Re-Running Automated Tests & Rebuild (Zero `sudo`)
```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test
./Scripts/bundle_debug_app.sh
```
