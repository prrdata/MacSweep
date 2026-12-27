# MacSweep v4.3 — Manual Verification Checklist

Build and launch a local bundle (never installed into `/Applications` automatically, zero `sudo`):

```bash
./Scripts/bundle_debug_app.sh debug
open ./build/Debug/MacSweep.app
```

*(For a Release bundle, pass `release` and open `./build/Release/MacSweep.app`. Optional Developer ID signing is supported via `CODESIGN_IDENTITY="Developer ID Application: ..." ./Scripts/bundle_debug_app.sh release`.)*

---

## Part A — Demo Sandbox Verification (Zero Impact on Real `~/`)
- [ ] Confirm Dashboard shows the safety summary (`Dry-Run first · Trash only · Signed audit log`) and **Smart Scan** / **Full Scan** actions, and verify Xcode opt-ins default to **OFF** in **Settings (`Cmd+,`)**.
- [ ] Click **Launch Demo Sandbox** on the Dashboard and confirm the workspace switches to `Safe Demo Sandbox (Temp Dir)`.
- [ ] Run **Smart Scan** or **Full Scan** and open **System Junk**: verify every item shows **exact path**, **category**, **risk badge** (`Safe` / `Review` / `Protected`), **size**, and **reason**.
- [ ] Confirm `com.apple.bird` and `blocked-escape-link` are marked **`Protected`** with disabled checkboxes.
- [ ] Open **Settings (`Cmd+,`)**, enable **Include Xcode DerivedData**, re-run **Full Scan** (or refresh System Junk), and verify `DemoProject-123` appears as `Review`.
- [ ] Open **App Uninstaller**, select `DemoTool`, and confirm bundle + associated Library files all start unchecked.
- [ ] Open **Large & Old Files**, verify `old-demo-installer.dmg` appears strictly **Read-Only** with **Reveal** only (no Trash/delete controls).
- [ ] Select `com.demo.staleapp` in System Junk, click **Dry-Run Preview...**, verify the **Dry-Run Preview Diff** makes zero filesystem mutations, check the confirmation toggle, and click **Move 1 Item(s) to Trash**.
- [ ] Open **Activity & Undo Log**, verify SHA-256 / manifest digest and Trash path are recorded, click **Undo Restore** (or **Undo Entire Latest Session**), and verify restoration succeeds cleanly.

---

## Part B — Keep-One Guardrail (Exact Duplicates & Similar Photos)
- [ ] In Demo Sandbox, open **Exact Duplicates** (`presentation-final.pdf` and `presentation-final (copy).pdf`) and click **Select Extra Copies (Keep Oldest)** — verify exactly one copy remains unselected.
- [ ] Attempt to manually check the last remaining copy in the group; confirm the **Keep-One Guardrail** warning banner blocks selecting all copies so at least one copy is always preserved.
- [ ] Open **Similar Photos**, run **Scan Photos**, verify `beach_sunset_original.png` and `beach_sunset_burst2.png` cluster together with a Best Shot tag, click **Select Non-Best Shots**, and confirm attempting to also select the Best Shot triggers the **Keep-One Guardrail** block.

---

## Part C — Security & Persistence Auditor
- [ ] Open **Security & Persistence Audit** and click **Run Security Audit**.
- [ ] Cycle the filters (**All Persistence**, **Unsigned / Review**, **Orphaned**, **Browser Extensions**) and confirm `com.deleted.LegacyUpdater` is flagged as orphaned/missing binary, `Demo Broad Extension` flags broad `<all_urls>` permissions, and read-only system daemons (`com.apple.demo.ReadOnlySystemDaemon`) remain locked/`Protected`.
- [ ] Select an eligible user LaunchAgent and verify cleanup routes through **Dry-Run Preview...** rather than immediate deletion.

---

## Part D — Password Vault, Watchtower & RSA-4096 Recovery
- [ ] Open **Password Vault** and click **Create Encrypted Vault** with a strong Master Password; confirm the generated 128-bit Secret Key banner appears with **Copy Secret Key** and **Export RSA-4096 Kit** actions.
- [ ] From the **Vault** menu, choose **Load Sample Demo Logins** (or **Import CSV…**) and verify Watchtower offline badges (**Reused**, **Weak**, **HTTP**, **No 2FA**, **Healthy**) populate without making any network requests.
- [ ] Open **Settings (`Cmd+,`)** and confirm **Watchtower Network Privacy** (opt-in HIBP k-Anonymity breach checks) is **OFF** by default; if explicitly enabled, verify only 5-char SHA-1 prefixes are checked and compromised alerts surface properly.
- [ ] Copy a login password and verify the clipboard uses concealed metadata and auto-clears after 30 seconds; test **Guided Rotation** (CSPRNG password generation + password history update) and editing/deleting a login (confirming destructive confirmation dialog).
- [ ] Click **Export RSA-4096 Recovery Kit…** (saving a `.msrecovery` envelope + storing the Private Key PEM separately in a temp location, never inside the repo), click **Lock** (`Cmd+Shift+L`), and verify **Recover with RSA-4096 Key…** restores access cleanly.

---

## Part E — Opt-In External Drives
- [ ] Connect a removable USB/Thunderbolt/SD drive (or test volume) and confirm the Dashboard displays an **External Drives (`Opt-In Only`)** card without auto-scanning the drive.
- [ ] Open **Space Lens**, **Exact Duplicates**, **Similar Photos**, and **Large & Old Files**, and switch the **Location:** picker from the home directory to the connected external volume.
- [ ] Confirm metadata and system paths on the drive (`.Spotlight-V100`, `.Trashes`, `.fseventsd`, `Backups.backupdb`, `EFI`) are never offered for deletion.
- [ ] If testing a Time Machine volume, read-only drive, or mounted network share, confirm MacSweep enforces **Read-Only** mode with zero Trash actions permitted.
- [ ] Eject the drive and confirm the **Location:** picker and Dashboard cards update cleanly without errors.

---

## Part F — Live Home Read-Only Verification (Optional)
- [ ] Click **Return to Live Home** on the Dashboard and run **Smart Scan** or **Full Scan**.
- [ ] Confirm zero `sudo` prompts, clean macOS TCC degradation (inspect **Scan Diagnostics** if any folders were denied), and running/Apple apps locked as **`Protected`**.
- [ ] Preview one item in **Dry-Run Preview...** and click **Cancel**; verify `~/.Trash` was not modified.

---

## Re-Running Automated Tests & Rebuild (Zero `sudo`)
```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test
./Scripts/bundle_debug_app.sh release
```
