# MacSweep — Archival Phase 0 Baseline & Foundational Safety Architecture

> [!NOTE]
> **Archival Baseline (Superseded by MacSweep v4.3):** This document preserves the original Phase 0 safety architecture and threat model that guided MacSweep's design. Implementation is complete and has evolved to **v4.3** across `SafetyCore`, `ScannerCore`, `VaultCore`, and `SafeCleanApp` — adding the encrypted Password Vault & Watchtower (with opt-in HIBP k-Anonymity breach checks), Security & Persistence Auditor, Space Lens, Duplicates/Similar Photos with Keep-One Guardrails, and Opt-In External Drives. See [README.md](README.md) for current v4.3 capabilities and [MANUAL_VERIFICATION_CHECKLIST.md](MANUAL_VERIFICATION_CHECKLIST.md) for the current QA checklist.

---

## 1. Objective & Non-Negotiable Safety Invariants

Build a **local-first, zero-network, modular macOS 14+ utility** in Swift 6 / SwiftUI with CleanMyMac-style workflows and verifiable filesystem safety guarantees:

1. **Dry-Run by Default:** Every cleanup execution defaults to `ExecutionMode.dryRun`. Zero filesystem mutations occur until the user explicitly switches to Trash execution after inspecting a Dry-Run Preview diff.
2. **Trash-Only Execution (No Permanent Delete):** Cleanup actions move items to Trash (`FileManager.trashItem(at:resultingItemURL:)` in production; an isolated fixture Trash directory in tests). There is **no `rm -rf` or permanent unlink path** in the MVP.
3. **Fail-Closed Safety Engine:** Any ambiguity (unresolved symlink, canonicalization failure, `lstat` error, permission error, TOCTOU drift, running app match, SIP flag) fails closed and blocks mutation for that item.
4. **Hard Blocklist Enforcement:** System directories, SIP-protected items, active login/keychain/credential stores, running app bundles, root directories (`/` and `~` and `~/Library`), the app's own bundle/audit log, and symlink escapes outside declared scan roots are unconditionally blocked (`RiskBadge.protected`, `isSelectable = false`).
5. **Pre-Trash TOCTOU Re-Validation:** Every item is fingerprinted at scan time (`dev`, `ino`, `fileType`, `size`, `mtime`, canonical path) and re-verified right before Trash move using `O_NOFOLLOW` parent checks and `lstat` identity matching.
6. **Verifiable Audit Trail & Safe Undo:** Every dry-run, Trash move, block, failure, and restore appends a structured JSON record with original path, resulting Trash path, size, SHA-256 (or deterministic directory manifest digest), and timestamp. Undo refuses to overwrite existing files at the original path.
7. **Complete Item Transparency:** Every `ScanItem` displays:
   - Exact path
   - Category
   - Risk badge (`Safe` / `Review` / `Protected`)
   - Size (bytes + human-readable)
   - Reason (why it matched and why it has that risk level)
8. **Zero Real-Home Contamination in Tests:** All Phase 1–2 tests run exclusively inside ephemeral `FileManager.default.temporaryDirectory` synthetic fixture trees with an injected `SyntheticTrashMover` and `MockProcessInspector`.

---

## 2. Target Environment & Toolchain Requirements

| Check | Requirement / Target | Architectural Impact |
| :--- | :--- | :--- |
| macOS Target | `macOS 14+` (`arm64` / `x86_64`) | Supports deployment target `.macOS(.v14)` cleanly |
| Swift Toolchain | `Swift 6.0+` | Uses `swift-tools-version: 6.0` with Swift 6 strict concurrency |
| Xcode / CLI | Xcode 16+ (or CommandLineTools for headless tests) | Accessible without `sudo` via `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer` when needed |
| Packaging Tools | `/usr/bin/codesign`, `/usr/bin/plutil`, `/usr/bin/sips`, `/usr/bin/iconutil` | Pure SwiftPM build + deterministic `.app` bundler script, zero `sudo` |
| Workspace Dir | `./MacSweep` | Self-contained SwiftPM repository |

---

## 3. System Architecture

### 3.1 Modular Target Graph

The codebase is structured as a single Swift Package (`Package.swift`) with strict one-way dependencies so the entire safety and scanning core is headless, deterministic, and testable with `swift test` without launching UI or touching `~/`:

```mermaid
flowchart TD
    UI["SafeCleanApp (SwiftUI macOS 14+ Executable)"]
    SC["ScannerCore (Library: Junk, Uninstaller, Large/Old Indexer)"]
    SAFE["SafetyCore (Library: Policy, SymlinkGuard, TOCTOU, Trash, Audit/Undo)"]
    TEST["SafetyCoreTests & ScannerCoreTests (Swift Testing + Synthetic Fixtures)"]

    UI --> SC
    UI --> SAFE
    SC --> SAFE
    TEST --> SC
    TEST --> SAFE
```

### 3.2 Cleanup & Safety Pipeline (Defense in Depth)

```mermaid
sequenceDiagram
    participant User
    participant UI as SwiftUI Shell
    participant Coord as ScanCoordinator
    participant Safety as SafetyEngine
    participant FS as Filesystem / TrashMover
    participant Audit as JSON AuditLog

    User->>UI: Start Scan (configured roots & opt-ins)
    UI->>Coord: scan(config)
    Coord->>Safety: classify & fingerprint each candidate
    Safety-->>Coord: ScanItem (path, category, riskBadge, size, reason, snapshot)
    Coord-->>UI: Structured ScanResults (Protected items locked)

    User->>UI: Select items (explicit checkboxes)
    UI->>Safety: execute(items, mode: .dryRun)
    Safety->>Audit: append(dryRunPreview entries)
    Safety-->>UI: DryRunPreviewDiff (zero mutations)

    User->>UI: Confirm Move to Trash
    UI->>Safety: execute(items, mode: .trash)
    loop Per selected item
        Safety->>Safety: Re-check blocklist, SIP flags, running apps
        Safety->>Safety: Re-walk parent chain (O_NOFOLLOW) & verify root containment
        Safety->>Safety: TOCTOU lstat check (dev, ino, type, size, mtime)
        Safety->>Safety: Compute SHA-256 / directory manifest digest
        Safety->>FS: trashItem(at: original) -> resultingTrashURL
        Safety->>Audit: append(movedToTrash with undo metadata)
    end
    Safety-->>UI: ExecutionReport (succeeded, blocked, failed)
```

### 3.3 Core Module Designs

#### A. `SafetyCore` (Non-Negotiable Guardrails)

All host interactions sit behind protocols (`FileSystemProvider`, `ProcessInspector`, `TrashMover`, `ClockProvider`) so production uses real macOS APIs while tests run hermetically on temp fixtures.

1. **`PathCanonicalizer` & `SymlinkGuard`**
   - Handles macOS root-level system symlinks (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`) by normalizing declared **allowed root prefixes** once at root registration time.
   - Walks every path component strictly beneath an allowed root using POSIX `lstat` and `open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW)` on parent components.
   - **Rule 1 (Intermediate Symlink Escape):** If any parent component between the allowed root and the target is a symlink, the item is **HARD BLOCKED** (`SafetyBlockReason.symlinkEscape`).
   - **Rule 2 (Target Symlink Escape):** If the target itself is a symlink:
     - If its resolved target exists and lies **outside** the allowed root (or resolves into a blocklisted prefix), it is **HARD BLOCKED** (`SafetyBlockReason.symlinkEscape`).
     - If its target does **not** exist (**broken/dangling symlink**) AND the symlink entry itself is a direct child inside an allowed System Junk root (never traversing through another symlink), it may be classified as `brokenSymlink` (`Review`) and—only when explicitly selected—the symlink entry itself is moved to Trash without dereferencing its target. If its lexical `readlink` target attempts traversal or is outside scope in non-broken-symlink scanners, it is blocked.
   - **Rule 3 (Root Protection):** An item equal to an allowed root itself (e.g., `~/Library/Caches` directory itself, `~`, `~/Library`, `/`) is **HARD BLOCKED**; only children beneath safe roots are actionable.

2. **`HardBlocklist` & `SIPAndImmutableInspector`**
   - **Static Canonical Prefix Blocklist:**
     - `/System`, `/usr`, `/bin`, `/sbin`, `/private/var/db`, `/private/etc`, `/private/var/root`, `/Library/Apple`, `/cores`, `/dev`, `/System/Volumes`
     - Exact root paths: `/`, `/Applications`, `/Library`, `/Users`, home root (`~`), `~/Library`, `~/Desktop`, `~/Documents`, `~/Downloads` (root folders themselves)
   - **Active Login / Keychain / Credential Blocklist:**
     - `/Library/Keychains`, `/System/Library/Keychains`, `~/Library/Keychains`, any `*.keychain` or `*.keychain-db`
     - `~/Library/Accounts`, `~/Library/Security`, `~/Library/IdentityServices`, `~/Library/Cookies`, `~/Library/Group Containers/group.com.apple.notes`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`
   - **Dynamic SIP & Immutability Check (`lstat` + `getxattr`):**
     - Checks `st_flags & UInt32(SF_RESTRICTED)` (SIP), `SF_IMMUTABLE`, `UF_IMMUTABLE`, `SF_NOUNLINK`, `UF_NOUNLINK`, and `com.apple.rootless` extended attribute.
     - Note: Test fixtures can inject a mock `SIPInspector` (or use `chflags uchg` in temp dirs where permitted) to deterministically test immutable/SIP blocks without touching `/System`.
   - **Running App & Self-Protection Check:**
     - Production `WorkspaceProcessInspector` queries `NSWorkspace.shared.runningApplications` for active `bundleURL`, `executableURL`, and `bundleIdentifier`.
     - Blocks any `.app` bundle that is currently running, any item inside a running `.app` bundle, any app data matching a currently running `bundleIdentifier` (for App Uninstaller), and **always** blocks the utility's own bundle path and audit-log directory.

3. **`TOCTOUValidator` & Atomic Pre-Trash Checks**
   - **Scan Snapshot (`ItemFingerprint`):** Recorded at discovery time:
     - `canonicalPath: String`
     - `deviceID: UInt64` (`st_dev`)
     - `inode: UInt64` (`st_ino`)
     - `fileType: FileEntryType` (`regularFile`, `directory`, `symlink`)
     - `sizeBytes: UInt64`
     - `modifiedAt: TimeInterval` (seconds + nanoseconds from `st_mtimespec`)
   - **Pre-Trash Re-Validation (immediately before `trashItem`):**
     1. Re-verify `HardBlocklist`, `SIPInspector`, `ProcessInspector`, and `SymlinkGuard` (parent directory opened with `O_NOFOLLOW | O_DIRECTORY`).
     2. `lstat` target path via parent fd (`fstatat(parentFD, basename, &st, AT_SYMLINK_NOFOLLOW)`) — eliminates path-rebind races on the final component!
     3. Compare `(st_dev, st_ino, fileType, size, mtime)` against scan snapshot. Any mismatch -> fail closed with `SafetyError.toctouMismatch(expected:actual:)`.
     4. Verify writability / delete permission on parent directory and item (`access` / `faccessat`) to produce a clean `SafetyError.permissionDenied` before attempting Trash move.
     5. Compute undo integrity hash (`SHA-256` via `CryptoKit.SHA256`) before invoking `TrashMover`.

4. **`TrashMover` Abstraction**
   - `SystemTrashMover` (production): Calls `FileManager.default.trashItem(at: url, resultingItemURL: &resultingURL)` and validates `resultingURL != nil`.
   - `SyntheticTrashMover` (tests & sandboxed preview): Moves items into `<fixtureRoot>/.SyntheticTrash/<uuid>-<filename>` via `FileManager.moveItem`, guaranteeing **zero writes to `~/.Trash`**.

5. **`AuditLogger` & `UndoService`**
   - **Storage:** JSON Lines (`.jsonl`) or atomic session JSON files inside `~/Library/Application Support/MacSweep/audit-logs/` (production) or injected `<fixtureRoot>/.audit/` (tests). Writes use write-to-temp + `fsync` + atomic `rename` to prevent truncated/corrupted logs on interruption.
   - **Record Schema (`AuditRecord: Codable, Sendable`):**
     ```json
     {
       "id": "UUID",
       "sessionID": "UUID",
       "timestamp": "2026-12-26T17:49:00Z",
       "mode": "dryRun | trash | undo",
       "outcome": "previewed | movedToTrash | restored | blocked | skipped | failed",
       "originalPath": "/abs/path/to/item",
       "trashPath": "/abs/path/in/Trash/item",
       "entryType": "regularFile | directory | symlink",
       "sizeBytes": 1048576,
       "hashAlgorithm": "sha256 | sha256-directory-manifest | sha256-symlink-target | sha256-sampled",
       "sha256": "hex-digest",
       "deviceID": 16777234,
       "inode": 98765432,
       "category": "userCache",
       "riskBadge": "safe",
       "reason": "Application cache older than 7 days",
       "errorCode": null,
       "errorMessage": null
     }
     ```
   - **Undo Restore Protocol (`UndoService.restore(recordID:)`):**
     1. Locate `AuditRecord` with `outcome == .movedToTrash` and non-nil `trashPath`.
     2. Confirm it has not already been restored.
     3. Validate `trashPath` exists and recompute its `SHA-256` / directory manifest digest; abort with `UndoError.checksumMismatch` if tampered/altered.
     4. Validate `originalPath` does **not** already exist (refuse silent overwrite -> `UndoError.destinationAlreadyExists`).
     5. Validate `originalPath` is still within an allowed root, not on the hard blocklist, and its parent chain has no symlink escapes.
     6. Atomically move `trashPath` -> `originalPath` (`FileManager.moveItem`).
     7. Append a new `AuditRecord` with `mode: .undo, outcome: .restored`.

---

#### B. `ScannerCore` (Modular Scanners)

Every scanner accepts an explicit `ScanEnvironment` (injectable root directories, exclusions, age/size thresholds, opt-in flags) so tests point exclusively at synthetic temp directories while the app points at user directories.

1. **`SystemJunkScanner`**
   - **User Caches:** Enumerates children of `<home>/Library/Caches`.
     - Skips Apple critical / protected identifiers (`com.apple.bird`, `com.apple.CloudKit`, `com.apple.TCC`, `CloudKit`, `GeoServices`, etc. -> marked `Protected` or excluded).
     - Checks if owning bundle ID is currently running -> marks `Protected` (`Reason: "App is currently running"`).
     - Eligible stale caches -> `Safe` (or `Review` if modified within last 24 hours).
   - **Broken Symlinks:** Scans configured safe roots using non-following traversal (`lstat`); flags symlinks whose target does not exist (`stat` fails with `ENOENT`) as `Review` (`Reason: "Broken symlink pointing to missing target: <rawTarget>"`). Never follows symlinks into external directories.
   - **Xcode DerivedData & Archives (Opt-In Only):**
     - Defaults: `includeXcodeDerivedData = false`, `includeXcodeArchives = false`.
     - When opted in: scans `<home>/Library/Developer/Xcode/DerivedData/*` (older than configurable days, default 14d -> `Review`; `Protected` if Xcode is running) and `<home>/Library/Developer/Xcode/Archives/*` (`Review`, warning that dSYMs/crash symbolication archives may be needed).
   - **Unused Language (`.lproj`) & Log Files (Where Safe):**
     - **Logs:** Scans `<home>/Library/Logs` for rotated/old `.log`, `.log.gz`, `.crash`/`.ips` files older than configurable threshold (default 14 days) -> `Safe` / `Review`. Active lockfiles or currently-open logs avoided/flagged `Review`.
     - **Unused `.lproj` Files:** **macOS Code Signature Guard:** Removing `.lproj` directories inside signed `.app` bundles breaks macOS code signatures and violates AMFI/Gatekeeper. Therefore, the scanner checks whether a `.lproj` resides inside a code-signed bundle (`SecStaticCode` / `_CodeSignature/CodeResources`): if signed, it is marked **`Protected`** (`Reason: "Inside code-signed bundle; removing would break app signature"`). Only standalone/unsigned user-owned `.lproj` resources outside active user locales (`Locale.preferredLanguages`) are eligible (`Review`). *(See Open Question #3.)*

2. **`AppUninstallerScanner`**
   - Discovers `.app` bundles in configured application roots (default: `/Applications`, `~/Applications`; synthetic root in tests).
   - Reads `Info.plist` (`CFBundleIdentifier`, `CFBundleName`, `CFBundleDisplayName`, `CFBundleShortVersionString`).
   - Hard-blocks Apple/system bundles (`com.apple.*`, `/System/Applications/*`, SIP-protected bundles) and running apps (`Protected`, non-selectable).
   - For each eligible app, locates associated artifacts across `<home>/Library`:
     - `Application Support/<BundleID>` or `<AppName>` (`Review`)
     - `Caches/<BundleID>` (`Safe`)
     - `Preferences/<BundleID>.plist` & `Preferences/ByHost/<BundleID>.*.plist` (`Review`)
     - `Containers/<BundleID>` (`Review`)
     - `Group Containers/*<BundleID>*` (`Review`, explicitly annotated as potentially shared with companion apps)
     - `Saved Application State/<BundleID>.savedState` (`Safe`)
     - `HTTPStorages/<BundleID>`, `WebKit/<BundleID>` (`Safe`)
     - `Logs/<AppName or BundleID>` (`Safe`)
     - `Application Scripts/<BundleID>`, `LaunchAgents/<BundleID>*.plist` (`Review`)
   - **Explicit User Selection Required:** Zero items are pre-selected. The user selects an app and toggles individual associated artifacts before previewing Dry-Run.

3. **`LargeOldFilesIndexer` (Read-Only)**
   - Traverses configured user roots (default: `~/Downloads`, `~/Desktop`, `~/Documents`, `~/Movies`, or user-specified directories) strictly **read-only**.
   - Default exclusions: `.git`, `.svn`, `node_modules`, `.Trash`, `~/Library`, `*.photoslibrary`, `*.musiclibrary`, `~/Library/CloudStorage`, `~/Library/Mobile Documents` (iCloud Drive), plus user-configured path exclusions.
   - **APFS & iCloud Safety:** Uses `URLResourceValues` (`fileSize`, `fileAllocatedSize`, `contentModificationDate`, `contentAccessDate`, `isUbiquitousItem`, `ubiquitousItemDownloadingStatus`) and **never opens dataless iCloud files** (avoids triggering unwanted cloud downloads). Skips/tags cloud-only placeholders safely.
   - Filters by configurable thresholds (e.g., `minSizeBytes >= 100 MB` OR `olderThanDays >= 90`) and produces sorted read-only index items with `RiskBadge.review` (or `Protected` if excluded/locked) and exact size/age reason.

---

#### C. `SafeCleanApp` (SwiftUI macOS 14+ Shell — Phase 3)

- **NavigationSplitView** with 4 primary sidebar sections:
  1. **Dashboard:** Safety posture banner (`DRY-RUN DEFAULT` badge, Trash-only guarantee, Full Disk Access read-only status indicator, quick scan summary metrics, last audit summary).
  2. **Scan Results (System Junk / App Uninstaller / Large & Old Files):**
     - Opt-in toggles (Xcode DerivedData, Xcode Archives, path exclusions, size/age thresholds).
     - Table/list showing **Checkbox** (disabled for `Protected`), **Risk Badge** (color + icon + text: `Safe`, `Review`, `Protected`), **Category**, **Exact Path** (monospaced, copyable, Reveal in Finder), **Size**, and **Reason**.
     - Footer bar with selected item count, total reclaimable bytes, and primary CTA: **"Preview Dry-Run..."** (never direct one-click delete).
  3. **Dry-Run Preview Diff Sheet/View:**
     - Executes `SafetyEngine.execute(selected, mode: .dryRun)` first.
     - Displays grouped before/after diff: items that **Will Move to Trash**, items **Blocked by Safety Engine** (with exact block reason), and total size.
     - Explicit confirmation button ("Move N Items to Trash") required to run `ExecutionMode.trash`, showing per-item progress and non-fatal error reporting.
  4. **Activity & Undo Log:**
     - Live view backed by `AuditLogger` JSON records.
     - Filter by mode (`Dry-Run`, `Trashed`, `Restored`, `Blocked`, `Failed`), inspect SHA-256/original path/Trash path/timestamp, and one-click **"Undo Restore"** for trashed items (running `UndoService` integrity & collision checks).

---

## 4. Permissions, Entitlements & TCC Strategy

### 4.1 Entitlements (`Config/SafeClean.entitlements`)

Recommended configuration: **Hardened Runtime, Non-Sandboxed (Local-First Utility)** with minimal attack surface:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <false/>
    <key>com.apple.security.cs.allow-jit</key>
    <false/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <false/>
    <key>com.apple.security.cs.disable-library-validation</key>
    <false/>
</dict>
</plist>
```

- **Zero network entitlements**, zero camera/microphone/contacts/location entitlements.
- **Zero privileged helper tools**, zero `SMAppService` root daemons, zero `sudo` usage during build, test, or runtime.
- **Phase 4 Local Signing:** Ad-hoc signature via `codesign --force --sign - --entitlements Config/SafeClean.entitlements --options runtime ./build/Debug/MacSweep.app` (falls back gracefully without `--options runtime` only if ad-hoc runtime flags warn; verified in Phase 4).

### 4.2 TCC (Full Disk Access) Graceful Degradation Matrix

| Target Area | Without Full Disk Access | With Optional Full Disk Access | Behavior on `EACCES` / `EPERM` |
| :--- | :--- | :--- | :--- |
| Synthetic Temp Fixtures (Tests) | Full access | Full access | N/A |
| `~/Library/Caches` (most user apps) | Readable & Trashable | Full access | Non-fatal item error (`permissionDenied`) |
| `~/Library/Developer/Xcode/*` | Readable & Trashable | Full access | Non-fatal item error (`permissionDenied`) |
| `~/Library/Logs` | Readable & Trashable | Full access | Non-fatal item error (`permissionDenied`) |
| TCC-gated folders (`~/Library/Safari`, `~/Library/Mail`, `~/Library/Messages`, some `Containers`) | Denied by macOS TCC | Readable (still subject to blocklist) | Gracefully skipped/reported as `Protected / Permission Denied`; never crashes or prompts for `sudo` |
| `/Applications` (admin-owned apps) | Read-only (Trash may fail if non-owner) | Same (POSIX perms apply) | Clean `permissionDenied` error if user lacks write permission |

---

## 5. Threat Model & Adversarial Edge Cases

| # | Threat / Failure Mode | Attack Vector / Trigger | Mitigation in `SafetyCore` | Automated Test in Phase 2 |
| :-: | :--- | :--- | :--- | :--- |
| T1 | **Symlink Escape (Direct or Parent)** | Attacker or rogue cache puts symlink `Caches/evil -> /System` or `Caches/dir -> /etc` and asks to trash `Caches/dir/passwd` | Component-by-component `O_NOFOLLOW` traversal from normalized allowed root; any intermediate symlink or target escaping root -> `SafetyBlockReason.symlinkEscape` | `testSymlinkEscapeDirectTargetBlocked`, `testSymlinkEscapeIntermediateDirBlocked`, `testRelativeDotDotSymlinkEscapeBlocked` |
| T2 | **TOCTOU Race / File Swap** | Safe file scanned, then swapped with a symlink to `/etc/hosts` or modified before Trash move | Scan-time `ItemFingerprint` (`dev`, `ino`, `type`, `size`, `mtime`) re-validated via `fstatat(..., AT_SYMLINK_NOFOLLOW)` right before `trashItem`; mismatch aborts with zero mutation | `testTOCTOUSwapFileToSymlinkAborted`, `testTOCTOUModifiedContentAborted` |
| T3 | **Protected / OS / SIP Path Targeting** | Direct or canonicalized path in `/System`, `/usr`, `/bin`, `/sbin`, `/private/var/db`, SIP `SF_RESTRICTED`, or root dirs (`/`, `~`, `~/Library`) | Static canonical prefix blocklist + root-equality guard + `lstat` `SF_RESTRICTED`/immutable flags + `com.apple.rootless` xattr check | `testHardBlocklistPathsBlocked`, `testSIPAndImmutableFlagBlocked`, `testRootDirectoriesBlocked` |
| T4 | **Keychain & Credential Destruction** | Scan encounters `~/Library/Keychains/login.keychain-db`, `~/.ssh`, `~/Library/Accounts` | Dedicated credential/keychain blocklist checked regardless of root configuration | `testKeychainAndCredentialStoresBlocked` |
| T5 | **Running App & Self-Deletion** | Uninstalling or clearing cache of an active app, or targeting MacSweep itself | `ProcessInspector` checked at scan time AND again during TOCTOU pre-Trash gate; self-bundle & audit dir unconditionally blocked | `testRunningAppBundleBlocked`, `testSelfAndAuditLogProtected` |
| T6 | **Dry-Run Mutation Leak** | Bug executes `trashItem` or modifies mtime/files during `.dryRun` mode | `SafetyEngine` structurally branches before invoking `TrashMover` in `.dryRun`; test hashes entire fixture tree before & after | `testDryRunZeroMutationInvariant` |
| T7 | **Broken Symlink Mishandling** | Removing a broken symlink mistakenly follows target or deletes sibling files | Validated via `lstat` (`S_IFLNK`) + parent `O_NOFOLLOW`; moves symlink entry itself without dereferencing | `testBrokenSymlinkDetectedAndTrashedSafely` |
| T8 | **Code Signature Breakage (`.lproj`)** | Stripping `.lproj` from signed `.app` breaks Gatekeeper/AMFI | Code-signed bundle detection marks internal `.lproj` as `Protected` (non-selectable) | `testSignedBundleLprojMarkedProtected` |
| T9 | **Undo Overwrite / Corrupted Restore** | New file created at original path after Trash move, or trashed file mutated before Undo | `UndoService` refuses overwrite if destination exists, verifies SHA-256/manifest digest before move, validates parent chain for symlink escapes | `testTrashAndUndoRestoreRoundTrip`, `testUndoRefusesOverwriteExistingFile`, `testUndoDetectsTamperedTrashFile` |
| T10 | **Interrupted / Missing-File / Permission-Denied** | File vanished mid-batch, `Task` cancelled mid-run, or `chmod 000` unreadable/unwritable dir | Per-item isolation (one failure never aborts safe audit logging); cooperative `Task.checkCancellation()` stops cleanly while recording completed items; structured `fileNotFound` and `permissionDenied` outcomes | `testMissingFileMidExecutionHandled`, `testCancelledExecutionPreservesAuditIntegrity`, `testPermissionDeniedErrorHandledGracefully` |
| T11 | **iCloud Dataless File Download / Deletion** | Large file scanner reads iCloud placeholder, triggering massive downloads or cloud deletion | `LargeOldFilesIndexer` inspects metadata keys only, never opens file descriptors on ubiquitous/dataless items, excludes `Mobile Documents` & `CloudStorage` by default | `testLargeOldIndexerRespectsExclusionsAndReadOnly` |
| T12 | **Test Suite Contaminating Real `~/`** | Buggy test calls real `FileManager.trashItem` or scans real `~/` | Tests construct `ScanEnvironment` + `SyntheticTrashMover` exclusively under `NSTemporaryDirectory()/MacSweepTests-<UUID>` and assert no paths outside temp root are touched | Enforced across all test harnesses |

---

## 6. Proposed Repository & File Map

Proposed workspace root: `./MacSweep`

```text
MacSweep/
├── PLAN.md                                    # Approved architecture & threat model
├── Package.swift                              # swift-tools-version: 6.0, macOS 14+
├── Config/
│   ├── Info.plist                             # Bundle metadata (LSMinimumSystemVersion 14.0)
│   └── SafeClean.entitlements                 # Hardened Runtime, non-sandboxed, zero network
├── Scripts/
│   └── bundle_debug_app.sh                    # Phase 4: builds SwiftPM debug binary -> ./build/Debug/MacSweep.app
├── Sources/
│   ├── SafetyCore/
│   │   ├── Models/
│   │   │   ├── ScanItem.swift                 # ScanItem, ScanCategory, RiskBadge, ItemFingerprint
│   │   │   ├── SafetyTypes.swift              # ExecutionMode, SafetyBlockReason, SafetyError, ExecutionReport
│   │   │   └── AuditRecord.swift              # Codable JSON audit & undo schema
│   │   ├── System/
│   │   │   ├── POSIXInspector.swift           # lstat, fstatat(AT_SYMLINK_NOFOLLOW), O_NOFOLLOW, st_flags, getxattr
│   │   │   ├── ProcessInspector.swift         # Protocol + WorkspaceProcessInspector
│   │   │   └── TrashMover.swift               # Protocol + SystemTrashMover + SyntheticTrashMover
│   │   ├── Guardrails/
│   │   │   ├── PathCanonicalizer.swift        # Root normalization & lexical/canonical resolution
│   │   │   ├── SymlinkGuard.swift             # Component walk + escape detection
│   │   │   ├── HardBlocklist.swift            # OS, SIP, Keychain, root, running-app, self-protection rules
│   │   │   └── TOCTOUValidator.swift          # Scan-vs-execute identity & parent-fd verification
│   │   ├── Hashing/
│   │   │   └── ContentHasher.swift            # Streaming SHA-256, symlink target hash, deterministic dir manifest hash
│   │   └── Engine/
│   │       ├── AuditLogger.swift              # Atomic JSONL audit persistence & querying
│   │       ├── UndoService.swift              # Verified restore from Trash with collision & checksum checks
│   │       └── SafetyEngine.swift             # Orchestrates classify, dry-run preview, validated Trash move
│   ├── ScannerCore/
│   │   ├── ScanEnvironment.swift              # Injectable roots, exclusions, thresholds, opt-ins
│   │   ├── SystemJunkScanner.swift            # Caches, broken symlinks, opt-in Xcode, safe logs/.lproj
│   │   ├── AppUninstallerScanner.swift        # .app discovery + associated Library artifacts
│   │   ├── LargeOldFilesIndexer.swift         # Read-only size/age index with exclusions
│   │   └── ScanCoordinator.swift              # Parallel async scan orchestration + cancellation
│   └── SafeCleanApp/
│       ├── MacSweepApp.swift                  # @main SwiftUI App entry point
│       ├── State/
│       │   └── AppViewModel.swift             # @Observable @MainActor state driving scans, preview, audit
│       └── Views/
│           ├── ContentView.swift              # NavigationSplitView shell
│           ├── DashboardView.swift            # Safety invariants banner, FDA status, summary cards
│           ├── ScanResultsView.swift          # Reusable table: checkboxes, risk badges, path, size, reason
│           ├── AppUninstallerView.swift       # App selector + explicit per-artifact checkboxes
│           ├── LargeOldFilesView.swift        # Read-only index with filters & Reveal in Finder
│           ├── DryRunPreviewSheet.swift       # Dry-run diff modal + explicit Trash confirmation
│           └── ActivityLogView.swift          # Audit JSON viewer + verified Undo Restore controls
├── Tests/
│   ├── TestSupport/
│   │   └── SyntheticFixtureBuilder.swift      # Builds isolated temp-dir macOS home/app/symlink/permission trees
│   ├── SafetyCoreTests/
│   │   ├── SymlinkEscapeTests.swift           # Escape attempts, intermediate symlinks, broken symlinks
│   │   ├── ProtectedPathBlocklistTests.swift  # OS prefixes, SIP/immutable, keychains, roots, running apps
│   │   ├── DryRunAndTOCTOUTests.swift         # Zero-mutation invariant, TOCTOU file swap & modification
│   │   ├── TrashAndUndoTests.swift            # Trash move, audit JSON verification, undo restore, collision/tamper
│   │   └── EdgeCaseResilienceTests.swift      # Missing files mid-run, cancellation, permission-denied (chmod 000)
│   └── ScannerCoreTests/
│       ├── SystemJunkScannerTests.swift       # Caches, broken symlinks, opt-in Xcode, safe logs/.lproj
│       ├── AppUninstallerScannerTests.swift   # App bundle + associated files, running app block, explicit selection
│       └── LargeOldFilesIndexerTests.swift    # Read-only indexing, thresholds, exclusions
└── build/                                     # Phase 4 local artifact output only (gitignored)
    └── Debug/
        └── MacSweep.app/
```

---

## 7. Phased Execution Plan & Verification Gates

| Phase | Scope | Exit Gate / Artifact |
| :--- | :--- | :--- |
| **Phase 0 (Archival Baseline)** | Plan only (`PLAN.md`), toolchain probe, open questions | Completed — superseded by v4.3 implementation |
| **Phase 1** | Scaffold SwiftPM project, implement `SafetyCore`, `ScannerCore`, and `SyntheticFixtureBuilder` (zero `~/` writes) | Clean `swift build` with Swift 6 strict concurrency; diff summary + commands run |
| **Phase 2** | Implement full automated test suite in `SafetyCoreTests` and `ScannerCoreTests`; run `swift test` covering every threat T1–T12 | 100% passing `swift test` output artifact covering symlink escapes, blocklist, dry-run zero-mutation, Trash + undo, TOCTOU, missing/interrupted, and permission-denied |
| **Phase 3** | Build `SafeCleanApp` SwiftUI shell (Dashboard, Scan Results w/ checkboxes & badges, Dry-Run Preview diff, Activity/Undo Log) wired to `SafetyCore` + `ScannerCore` | Clean `swift build` + `swift test` regression green; diff summary |
| **Phase 4** | Create `Scripts/bundle_debug_app.sh` to assemble ad-hoc signed `./build/Debug/MacSweep.app` (no `/Applications` copy, no `sudo`), verify bundle structure & `codesign --verify`, and produce a manual verification checklist | Verified `./build/Debug/MacSweep.app` + `codesign` & `plutil` check output + manual QA checklist artifact |

---

## 8. Phase 0 Historical Deliverable Summary

> [!NOTE]
> The snapshot below records the initial Phase 0 planning gate prior to Phase 1 scaffolding and is retained for historical traceability. For the current v4.3 implementation (`SafetyCore`, `ScannerCore`, `VaultCore`, `SafeCleanApp`), see [README.md](README.md).

### Exact Commands Run (Read-Only)
1. `sw_vers; swift --version; xcode-select -p; xcodebuild -version`
2. `ls -d /Applications/Xcode*.app; xcrun --show-sdk-path; xcrun --show-sdk-version; which swift codesign plutil sips iconutil`
3. `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcodebuild -version; DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift --version`

### Diff Summary
- Created Phase 0 plan artifact: `PLAN.md`
- Application code written: **0 files**
- Writes to real `~/` or `/Applications`: **None**

### Assumptions & Unknowns (Confirmed Before Phase 1)
1. **Workspace Path & App Name:** Create the project at `./MacSweep` (App Name: `MacSweep`, Bundle ID: `com.local.macsweep`)?
2. **Entitlements Mode:** Proceed with **Non-Sandboxed + Hardened Runtime** (recommended so the utility can scan standard user `~/Library/*` paths without repetitive `NSOpenPanel` prompts while gracefully handling TCC-protected items as `permissionDenied`), or do you want strict **App Sandbox** with manual folder selection?
3. **Unused `.lproj` Policy:** Confirm that `.lproj` folders inside code-signed `.app` bundles are always marked **`Protected`** (read-only/non-deletable) so we never break macOS app code signatures, and only standalone/unsigned user-owned `.lproj` resources are eligible for cleanup?
4. **Large & Old Files Finder Actions:** Should Large & Old Files stay **strictly read-only** (index, filter, sort, copy path, Reveal in Finder — no Trash button), or also allow opt-in handoff into the Safety Engine's Dry-Run/Trash queue?
5. **Audit Log Hashing for Large Files & Directories:** Confirm full streaming `SHA-256` for regular files up to `256 MB`, a deterministic manifest digest (`sha256-directory-manifest` over sorted relative paths, types, sizes, and mtimes) for directories, and a metadata/sampled `SHA-256` (explicitly tagged in `hashAlgorithm`) for files exceeding `256 MB` so UI/tests stay responsive — or should regular files of any size always compute full streaming `SHA-256`?
6. **Test Framework:** Confirm **Swift Testing** (`import Testing`), which runs natively via plain `swift test` under the current CommandLineTools setup without requiring `DEVELOPER_DIR` overrides.
