# MacSweep

A local-first, zero-telemetry, zero-`sudo` macOS 14+ cleanup, storage analysis, and persistence security utility written in **Swift 6** and **SwiftUI** — built around non-negotiable filesystem safety invariants.

---

## Core Safety Invariants

- **Dry-Run by Default:** Every cleanup flow runs a zero-mutation Dry-Run Preview diff before any item can be moved to Trash.
- **Trash-Only Execution (No `rm -rf`):** Items are moved via `FileManager.trashItem(at:resultingItemURL:)`; there is no permanent delete code path.
- **Hard Blocklist & Session-Auth Protection:** Unconditionally blocks `/System`, `/usr`, `/bin`, `/sbin`, `/private/var/db`, SIP (`SF_RESTRICTED` / `com.apple.rootless`), immutable files (`uchg`/`schg`), Keychains, SSH/AWS/GPG keys, browser/Electron session stores (`Cookies`, `Local Storage`, `Session Storage`, `IndexedDB`, `Login Data`, `key4.db`, `logins.json`), developer credentials (`.npmrc`, `credentials.toml`, `gradle.properties`), running apps, code-signed `.app` `.lproj` resources, and MacSweep's own bundle/audit log.
- **`O_NOFOLLOW` Symlink Escape Guard & TOCTOU Re-Validation:** Walks parent directories with `openat(..., O_NOFOLLOW | O_DIRECTORY)` and verifies `(st_dev, st_ino, entryType, size, mtime)` via `fstatat(..., AT_SYMLINK_NOFOLLOW)` right before every Trash move.
- **Tamper-Evident Hash-Chained Audit Log & Verified Undo:** Runs an atomic pre-flight audit writability check (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`) before moving any file to Trash (failing closed if Undo metadata cannot be persisted), writes atomic (`fsync` + `rename`) JSONL audit records with SHA-256 / directory-manifest digests, surfaces any audit write warnings in the UI, and supports single-item or full-session Undo (refusing silent overwrites or tampered Trash files).
- **Offline-First (Zero Telemetry; Opt-In HIBP k-Anonymity Only) & Zero Third-Party Dependencies:** Pure Apple frameworks (`Foundation`, `SwiftUI`, `AppKit`, `CryptoKit`, `LocalAuthentication`, `CommonCrypto`, `Observation`, `Vision`, `Security`, `ImageIO`, `IOKit`, `Darwin`).

---

## v4.3 Bank-Grade Security & QA Hardening

- **Hardened macOS Compliance & Packaging:** Explicit TCC usage descriptions (`Desktop`, `Documents`, `Downloads`, `Removable Volumes`, `Network Volumes`), strict App Transport Security (`NSAllowsArbitraryLoads = false`, `NSAllowsLocalNetworking = false`), and locked-down Hardened Runtime entitlements (explicitly disabling JIT, unsigned executable memory, library validation bypass, DYLD environment variables, and executable page protection).
- **Deterministic Zero-`sudo` Bundling:** `Scripts/bundle_debug_app.sh` validates both `Info.plist` and `SafeClean.entitlements` via `plutil -lint`, enforces path-prefix and non-symlink guards before assembly, automatically refreshes `AppIcon.icns` when the icon script changes, and supports optional `CODESIGN_IDENTITY` signing with `--timestamp` while preserving zero-`sudo` ad-hoc defaults.
- **Secret & Export Leak Prevention:** `.gitignore` blocks accidental staging of `.msvault`, `.msrecovery`, `*.pem`, `*.key`, `*.csv`, `*.jsonl`, and keychain/certificate artifacts; Vault recovery keys, concealed clipboard timers, and encrypted storage remain strictly local.
- **End-to-End Safety Verification:** Expanded automated test coverage and updated manual QA checklists spanning Password Vault/Watchtower/RSA-4096 recovery, Keep-One Guardrails, Security & Persistence Auditing, and Opt-In External Drives.

---

## Features (v4.3)

| Module | Capabilities |
| :--- | :--- |
| **Opt-In External Drive Scanning** | Live USB/Thunderbolt/SD mount & eject detection (`NSWorkspace`), clean Location picker across **Space Lens**, **Exact Duplicates**, **Similar Photos**, and **Large & Old Files**, conditional Dashboard **External Drives** quick-access cards, automatic hard-blocking of `.Spotlight-V100` / `.Trashes` / `.fseventsd` / `Backups.backupdb` / `EFI`, and fail-closed read-only enforcement on Time Machine backups, read-only drives, and network shares |
| **Encrypted Password Vault & Watchtower** | 1Password-grade Two-Secret Key Derivation (Master Password + 128-bit Secret Key, 600k-round `PBKDF2-HMAC-SHA512` + `HKDF-SHA256`), `AES-256-GCM` with per-item AAD, `RSA-4096-OAEP-SHA256` hybrid recovery kits with `.msrecovery` file export/import, Master Password re-keying, full login edit/delete confirmation, Touch ID & `ThisDeviceOnly` Keychain, `memset_s` memory wiping, concealed 30s auto-clearing clipboard, explicit CSV import (Chrome, Apple Passwords, 1Password, Bitwarden), offline + opt-in k-Anonymity breach checks (5-char SHA-1 prefix + `Add-Padding: true`), and guided password rotation (`/.well-known/change-password`, CSPRNG generator, encrypted password history) |
| **Minimalist Apple-Native UI & Reliability** | Clean macOS Sequoia / iOS HIG design system (`CalmTheme`) using SF Pro & SF Pro Rounded typography, light/dark grouped surfaces, low-glare semantic colors, persistent `UserDefaults` preferences + native `Settings` (`Cmd+,`), `MacSweep` menu bar keyboard shortcuts (`Cmd+R`, `Cmd+Shift+L`, `Cmd+Shift+D`, `Cmd+1..5`), **Scan Diagnostics** inspector surfacing macOS TCC / permission-denied paths, background ImageIO thumbnail decoding & CSV parsing, VoiceOver accessibility, and graceful app termination cleanup |
| **Smart Care & Telemetry** | Fast streaming Smart Care scan, independent per-module scanning, live APFS disk/purgeable, RAM, CPU/Thermal, and Battery telemetry |
| **Kernel-Speed APFS Engine** | Uses macOS `getattrlistbulk(2)` for fast non-following directory traversal without downloading dataless iCloud placeholders |
| **System Junk** | User caches, in-root broken symlinks, rotated logs, unsigned unused `.lproj`, and strictly opt-in Xcode DerivedData / Archives |
| **Curated Dev & App Caches** | Homebrew, npm, pnpm, Yarn, pip, uv, SwiftPM, CocoaPods, Cargo, Gradle, Go, CoreSimulator, opt-in Xcode DeviceSupport; surgical Chrome, Brave, Edge, Firefox, Arc, Slack, Discord, VS Code, Cursor, Spotify, Figma, Notion sub-caches (preserving login sessions) |
| **Heavy Storage** | iOS/iPadOS local backups, Docker/OrbStack/Colima VM disk images, Mail Downloads, forgotten `.dmg`/`.pkg`/`Install macOS` installers, Simulator devices, and local Time Machine APFS snapshots |
| **App Uninstaller & App Reset** | Discovers `.app` bundles + associated `~/Library` files with real macOS icons, graceful **Quit App to Unlock**, and **App Reset** (clear app state while keeping the `.app`) |
| **Orphaned Leftovers** | Conservative 30+ day reverse-DNS heuristic detecting stale `~/Library` remnants of uninstalled apps |
| **Space Lens (Read-Only)** | Interactive proportional treemap with breadcrumb drill-down and ranked folder breakdown |
| **Exact Duplicates** | 3-stage deduplication (size → 64 KB head/tail SHA-256 → full streaming SHA-256) with a hard **Keep-One Guardrail** |
| **Similar Photos (Vision)** | On-device Apple Silicon Neural Engine clustering (`VNGenerateImageFeaturePrintRequest`), Best Shot ranking, thumbnails, and Keep-One Guardrail |
| **Security & Persistence Auditor** | Verifies LaunchAgents/LaunchDaemons with Apple `SecStaticCodeCheckValidity`, inspects browser extension permissions, shell hooks, and crontabs |
| **Maintenance Toolkit** | User-space tasks with live stdout/stderr console (LaunchServices rebuild, QuickLook reset, unavailable Simulator purge, Homebrew dry-run, APFS snapshot audit) + copyable admin commands |
| **Menu Bar Companion & Trash Watcher** | Native `MenuBarExtra` health monitor + opt-in `~/.Trash` watcher detecting newly trashed `.app` bundles |

---

## Building & Testing

Requires **macOS 14+** and **Xcode 16+ (Swift 6)**.

### Run the Automated Test Suite (Zero `~/` Writes)
All tests execute exclusively inside isolated `NSTemporaryDirectory()` synthetic fixtures with a `SyntheticTrashMover` and in-memory Keychain/Biometrics mocks:

```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test
```

### Build a Local `.app` Bundle (`./build/`)
```bash
# Release bundle (generates AppIcon.icns automatically, ad-hoc signed, zero sudo)
./Scripts/bundle_debug_app.sh release

# Launch locally without installing to /Applications
open ./build/Release/MacSweep.app
```

For zero-risk manual testing inside the app, click **Launch Demo Sandbox** on the Dashboard to spin up an isolated temporary fixture tree.

---

## Architecture

- `Sources/SafetyCore` — Zero-UI safety engine (`FastDirectoryWalker`, `POSIXInspector`, `SymlinkGuard`, `HardBlocklist`, `TOCTOUValidator`, `ContentHasher`, `AuditLogger`, `UndoService`, `SafetyEngine`).
- `Sources/ScannerCore` — Headless scanners and services (`SystemJunkScanner`, `DeveloperCacheScanner`, `AppCacheProfileScanner`, `HeavyStorageScanner`, `OrphanedLeftoversScanner`, `AppUninstallerScanner`, `SpaceLensAnalyzer`, `DuplicateFileFinder`, `SimilarPhotoFinder`, `LargeOldFilesIndexer`, `LoginItemsInspector`, `PersistenceSecurityAuditor`, `MaintenanceService`, `ExternalVolumeInspector`, `SystemHealthInspector`, `ScanCoordinator`).
- `Sources/VaultCore` — Encrypted Password Vault & Watchtower engine (`SecureBytes`, `VaultCryptoEngine`, `BiometricAndKeychain`, `EncryptedVaultStore`, `PasswordCSVImporter`, `HIBPKAnonymityClient`, `PasswordStrengthAnalyzer`, `WatchtowerAuditor`, `PasswordGenerator`, `PasswordRotationAdvisor`).
- `Sources/SafeCleanApp` — Native macOS 14+ SwiftUI application and `MenuBarExtra` companion.
- `Tests/` — Hermetic `TestSupport` fixture builder + `SafetyCoreTests` + `ScannerCoreTests` + `VaultCoreTests`.

See [PLAN.md](PLAN.md) for the security architecture baseline, [AUDIT_AND_QA_SIGNOFF.md](AUDIT_AND_QA_SIGNOFF.md) for the v4.3 bank-grade audit remediation & 10-engineer QA signoff matrix, and [MANUAL_VERIFICATION_CHECKLIST.md](MANUAL_VERIFICATION_CHECKLIST.md) for the manual QA walkthrough.

## License

MIT License — see [LICENSE](LICENSE).
