import Foundation
import SafetyCore

/// Read-only record of a local Time Machine APFS snapshot on the boot volume.
public struct APFSSnapshotInfo: Identifiable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let timestampLabel: String

    public init(name: String, timestampLabel: String) {
        self.id = name
        self.name = name
        self.timestampLabel = timestampLabel
    }
}

public struct HeavyStorageScanResult: Sendable, Equatable {
    public let items: [ScanItem]
    public let localSnapshots: [APFSSnapshotInfo]
    public let diagnostics: [ScanDiagnostic]

    public var totalSelectableBytes: UInt64 {
        items.filter(\.isSelectableForTrash).reduce(0) { $0 + $1.sizeBytes }
    }

    public init(items: [ScanItem], localSnapshots: [APFSSnapshotInfo], diagnostics: [ScanDiagnostic]) {
        self.items = items
        self.localSnapshots = localSnapshots
        self.diagnostics = diagnostics
    }
}

/// Discovers the largest real-world macOS disk hogs:
/// - iOS / iPadOS device backups (with device name & iOS version parsed from Info.plist)
/// - Docker / OrbStack / Colima VM disk images (always Review, locked while VM engine runs)
/// - Mail attachment download caches
/// - Forgotten `.dmg` / `.pkg` / `Install macOS *.app` installers
/// - Heavy CoreSimulator device directories
/// - Local Time Machine APFS snapshots (read-only audit via `tmutil listlocalsnapshots /`)
public struct HeavyStorageScanner: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    public static let installerExtensions: Set<String> = ["dmg", "pkg", "mpkg", "iso", "ipsw"]

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    public func scan() async throws -> HeavyStorageScanResult {
        var items: [ScanItem] = []
        var diagnostics: [ScanDiagnostic] = []
        var seen: Set<String> = []

        try Task.checkCancellation()
        scanIOSBackups(into: &items, diagnostics: &diagnostics, seen: &seen)

        try Task.checkCancellation()
        scanContainerAndVMDiskImages(into: &items, diagnostics: &diagnostics, seen: &seen)

        try Task.checkCancellation()
        scanMailDownloads(into: &items, diagnostics: &diagnostics, seen: &seen)

        try Task.checkCancellation()
        scanForgottenInstallers(into: &items, diagnostics: &diagnostics, seen: &seen)

        try Task.checkCancellation()
        scanCoreSimulatorDevices(into: &items, diagnostics: &diagnostics, seen: &seen)

        try Task.checkCancellation()
        let snapshots = environment.queryLiveSystemCommands ? await queryLocalTimeMachineSnapshots() : []

        items.sort { $0.sizeBytes > $1.sizeBytes }
        return HeavyStorageScanResult(items: items, localSnapshots: snapshots, diagnostics: diagnostics)
    }

    // MARK: - iOS / iPadOS Backups

    private func scanIOSBackups(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seen: inout Set<String>
    ) {
        let appSupportRoot: String
        switch environment.safeSubdirectoryPath(relativeToHome: "Library/Application Support") {
        case .directory(let verified):
            appSupportRoot = verified
        case .symlinkBlocked(let blockedPath, let rawTarget):
            diagnostics.append(
                ScanDiagnostic(
                    path: blockedPath,
                    severity: .warning,
                    message: "Refused to traverse symlinked Application Support directory (target: '\(rawTarget ?? "unknown")')"
                )
            )
            return
        case .missing, .notADirectory, .permissionDenied:
            return
        }

        let backupRoot: String
        switch environment.safeSubdirectoryPath(relativeToHome: "Library/Application Support/MobileSync/Backup") {
        case .directory(let verified):
            backupRoot = verified
        case .symlinkBlocked(let blockedPath, let rawTarget):
            diagnostics.append(
                ScanDiagnostic(
                    path: blockedPath,
                    severity: .warning,
                    message: "Refused to traverse symlinked MobileSync/Backup directory (target: '\(rawTarget ?? "unknown")')"
                )
            )
            return
        case .permissionDenied(let deniedPath, let detail):
            diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
            return
        case .missing, .notADirectory:
            return
        }

        guard case .success(let entries) = FastDirectoryWalker.listDirectory(at: backupRoot) else {
            diagnostics.append(ScanDiagnostic(path: backupRoot, severity: .permissionDenied, message: "Cannot read MobileSync/Backup"))
            return
        }

        for entry in entries where entry.entryType == .directory && !entry.name.hasPrefix(".") {
            let path = backupRoot + "/" + entry.name
            guard seen.insert(path).inserted else { continue }
            let info = readIOSBackupMetadata(at: path)
            let label = info ?? "iOS/iPadOS Device Backup (\(entry.name.prefix(12))...)"
            let item = safetyEngine.classifyCandidate(
                path: path,
                allowedRoot: appSupportRoot,
                category: .iosDeviceBackup,
                defaultRisk: .review,
                reason: "\(label) — verify you have a newer iCloud or local backup before moving to Trash"
            )
            items.append(item)
        }
    }

    private func readIOSBackupMetadata(at backupPath: String) -> String? {
        let infoPath = backupPath + "/Info.plist"
        guard let data = SafeFileReader.readRegularFile(at: infoPath),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else {
            return nil
        }
        let deviceName = (dict["Device Name"] as? String) ?? (dict["Display Name"] as? String) ?? "iOS Device"
        let productVer = (dict["Product Version"] as? String).map { " (iOS \($0))" } ?? ""
        if let lastDate = dict["Last Backup Date"] as? Date {
            let fmt = lastDate.formatted(date: .abbreviated, time: .omitted)
            return "\(deviceName)\(productVer) backup from \(fmt)"
        }
        return "\(deviceName)\(productVer) local backup"
    }

    // MARK: - Docker / OrbStack / Colima VM Disk Images

    private func scanContainerAndVMDiskImages(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seen: inout Set<String>
    ) {
        struct VMTarget {
            let label: String
            let relRoot: String
            let relParent: String
            let leafName: String
            let bundleIDs: [String]
            let isColima: Bool
            let warning: String
        }

        let targets: [VMTarget] = [
            VMTarget(
                label: "Docker Desktop Virtual Disk (Docker.raw)",
                relRoot: "Library/Containers",
                relParent: "Library/Containers/com.docker.docker/Data/vms/0/data",
                leafName: "Docker.raw",
                bundleIDs: ["com.docker.docker"],
                isColima: false,
                warning: "Contains all local Docker images, containers, and volumes; prefer `docker system prune` first unless resetting Docker completely"
            ),
            VMTarget(
                label: "OrbStack Linux/Container Disk Image",
                relRoot: ".orbstack/data",
                relParent: ".orbstack/data",
                leafName: "data.img",
                bundleIDs: ["dev.orbstack.OrbStack"],
                isColima: false,
                warning: "Contains OrbStack containers & Linux machines; quit OrbStack and verify backups before removing"
            ),
            VMTarget(
                label: "Colima VM Disk Data",
                relRoot: ".colima",
                relParent: ".colima",
                leafName: "_lima",
                bundleIDs: ["com.docker.docker"],
                isColima: true,
                warning: "Colima Lima VM images; stop Colima (`colima stop`) and check `limactl list` before removing — verify container volumes first"
            ),
        ]

        let isColimaOrLimaRunning: Bool = safetyEngine.blocklist.processInspector.runningApplications().contains { app in
            if let execPath = app.executablePath?.lowercased() {
                if execPath.hasSuffix("/limactl")
                    || execPath.hasSuffix("/colima")
                    || execPath.contains("/.colima/")
                    || execPath.contains("/lima/")
                {
                    return true
                }
            }
            if let name = app.localizedName?.lowercased(), name == "colima" || name == "limactl" {
                return true
            }
            return false
        }

        for target in targets {
            let normRoot: String
            switch environment.safeSubdirectoryPath(relativeToHome: target.relRoot) {
            case .directory(let verified):
                normRoot = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked VM storage root '\(target.relRoot)' (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .missing, .notADirectory, .permissionDenied:
                continue
            }

            let normParent: String
            switch environment.safeSubdirectoryPath(relativeToHome: target.relParent) {
            case .directory(let verified):
                normParent = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked VM storage path '\(target.relParent)' (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .missing, .notADirectory, .permissionDenied:
                continue
            }

            let candidatePath = normParent + "/" + target.leafName
            guard case .success = POSIXInspector.lstatPath(candidatePath) else { continue }
            guard seen.insert(candidatePath).inserted else { continue }

            if target.isColima && isColimaOrLimaRunning {
                let size = ContentHasher.measureSizeNoFollow(at: candidatePath)
                items.append(
                    ScanItem(
                        path: candidatePath,
                        allowedRoot: normRoot,
                        category: .vmDiskImage,
                        riskBadge: .protected,
                        sizeBytes: size,
                        reason: "[\(target.label)] Blocked: Colima / limactl VM process is currently running — run `colima stop` before removing",
                        fingerprint: nil,
                        associatedBundleIDs: target.bundleIDs,
                        blockReason: .runningApplication(bundleOrPath: "colima / limactl")
                    )
                )
                continue
            }

            let item = safetyEngine.classifyCandidate(
                path: candidatePath,
                allowedRoot: normRoot,
                category: .vmDiskImage,
                defaultRisk: .review,
                reason: "[\(target.label)] \(target.warning)",
                associatedBundleIDs: target.bundleIDs
            )
            items.append(item)
        }
    }

    // MARK: - Mail Attachment Download Caches

    private func scanMailDownloads(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seen: inout Set<String>
    ) {
        let mailRoots: [(rootRel: String, targetRel: String)] = [
            ("Library/Containers", "Library/Containers/com.apple.mail/Data/Library/Mail Downloads"),
            ("Library/Mail Downloads", "Library/Mail Downloads"),
        ]

        for pair in mailRoots {
            let normRoot: String
            switch environment.safeSubdirectoryPath(relativeToHome: pair.rootRel) {
            case .directory(let verified):
                normRoot = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked Mail root '\(pair.rootRel)' (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .missing, .notADirectory, .permissionDenied:
                continue
            }

            let normTarget: String
            switch environment.safeSubdirectoryPath(relativeToHome: pair.targetRel) {
            case .directory(let verified):
                normTarget = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked Mail Downloads directory (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            switch FastDirectoryWalker.listDirectory(at: normTarget) {
            case .failure(let err):
                diagnostics.append(
                    ScanDiagnostic(
                        path: normTarget,
                        severity: err.isPermissionDenied ? .permissionDenied : .warning,
                        message: "Cannot inspect Mail Downloads: \(err.description)"
                    )
                )
            case .success(let entries):
                for entry in entries where !entry.name.hasPrefix(".") && entry.entryType != .symlink {
                    let childPath = normTarget + "/" + entry.name
                    guard seen.insert(childPath).inserted else { continue }
                    let item = safetyEngine.classifyCandidate(
                        path: childPath,
                        allowedRoot: normRoot,
                        category: .mailDownload,
                        defaultRisk: .review,
                        reason: "Cached Apple Mail attachment download (originals remain on your mail server/mailbox)",
                        associatedBundleIDs: ["com.apple.mail"]
                    )
                    if item.sizeBytes > 0 || item.riskBadge == .protected {
                        items.append(item)
                    }
                }
            }
        }
    }

    // MARK: - Forgotten Installers (.dmg, .pkg, Install macOS *.app)

    private func scanForgottenInstallers(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seen: inout Set<String>
    ) {
        let normHome = PathCanonicalizer.normalizeExistingRoot(environment.homeDirectory.path)

        for rootURL in environment.installerScanRoots {
            let normRoot: String
            switch ScanEnvironment.verifyDirectoryRootNoSymlink(at: rootURL.path, relativeTo: normHome) {
            case .directory(let verified):
                normRoot = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to scan symlinked installer root (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            switch FastDirectoryWalker.listDirectory(at: normRoot) {
            case .failure(let err):
                diagnostics.append(
                    ScanDiagnostic(
                        path: normRoot,
                        severity: err.isPermissionDenied ? .permissionDenied : .warning,
                        message: err.description
                    )
                )
            case .success(let entries):
                for entry in entries where entry.entryType == .regularFile && !entry.isDataless {
                    let ext = URL(fileURLWithPath: entry.name).pathExtension.lowercased()
                    guard Self.installerExtensions.contains(ext) else { continue }

                    let ageDays = max(0, Int(environment.referenceDate.timeIntervalSince(entry.modifiedDate) / 86_400.0))
                    guard ageDays >= environment.installerMinAgeDays else { continue }

                    let fullPath = normRoot + "/" + entry.name
                    guard seen.insert(fullPath).inserted else { continue }

                    let reason: String
                    if ext == "dmg" || ext == "iso" {
                        reason = "Old .\(ext) disk image in \(rootURL.lastPathComponent) (unmodified for \(ageDays) days) — verify this is an installer and NOT an encrypted personal disk image or archive before trashing"
                    } else {
                        reason = "Old .\(ext) installer archive in \(rootURL.lastPathComponent) (unmodified for \(ageDays) days)"
                    }

                    let item = safetyEngine.classifyCandidate(
                        path: fullPath,
                        allowedRoot: normRoot,
                        category: .forgottenInstaller,
                        defaultRisk: .review,
                        reason: reason
                    )
                    items.append(item)
                }
            }
        }

        // Also detect large `Install macOS *.app` installers in application directories.
        for appDir in environment.applicationDirectories {
            let normAppDir: String
            switch ScanEnvironment.verifyDirectoryRootNoSymlink(at: appDir.path, relativeTo: normHome) {
            case .directory(let verified):
                normAppDir = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to scan symlinked Applications directory (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .missing, .notADirectory, .permissionDenied:
                continue
            }

            guard case .success(let entries) = FastDirectoryWalker.listDirectory(at: normAppDir) else { continue }
            for entry in entries where entry.entryType == .directory
                && entry.name.hasPrefix("Install macOS")
                && entry.name.hasSuffix(".app")
            {
                let fullPath = normAppDir + "/" + entry.name
                guard seen.insert(fullPath).inserted else { continue }
                let item = safetyEngine.classifyCandidate(
                    path: fullPath,
                    allowedRoot: normAppDir,
                    category: .forgottenInstaller,
                    defaultRisk: .review,
                    reason: "Full macOS installer bundle (\(entry.name)) — safe to remove after macOS upgrade completes"
                )
                items.append(item)
            }
        }
    }

    // MARK: - CoreSimulator Devices

    private func scanCoreSimulatorDevices(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seen: inout Set<String>
    ) {
        let simRoot: String
        switch environment.safeSubdirectoryPath(relativeToHome: "Library/Developer/CoreSimulator") {
        case .directory(let verified):
            simRoot = verified
        case .symlinkBlocked(let blockedPath, let rawTarget):
            diagnostics.append(
                ScanDiagnostic(
                    path: blockedPath,
                    severity: .warning,
                    message: "Refused to traverse symlinked CoreSimulator directory (target: '\(rawTarget ?? "unknown")')"
                )
            )
            return
        case .missing, .notADirectory, .permissionDenied:
            return
        }

        let devicesDir: String
        switch environment.safeSubdirectoryPath(relativeToHome: "Library/Developer/CoreSimulator/Devices") {
        case .directory(let verified):
            devicesDir = verified
        case .symlinkBlocked(let blockedPath, let rawTarget):
            diagnostics.append(
                ScanDiagnostic(
                    path: blockedPath,
                    severity: .warning,
                    message: "Refused to traverse symlinked CoreSimulator/Devices directory (target: '\(rawTarget ?? "unknown")')"
                )
            )
            return
        case .permissionDenied(let deniedPath, let detail):
            diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
            return
        case .missing, .notADirectory:
            return
        }

        guard case .success(let entries) = FastDirectoryWalker.listDirectory(at: devicesDir) else {
            diagnostics.append(ScanDiagnostic(path: devicesDir, severity: .permissionDenied, message: "Cannot inspect CoreSimulator/Devices"))
            return
        }

        for entry in entries where entry.entryType == .directory && !entry.name.hasPrefix(".") {
            let devPath = devicesDir + "/" + entry.name
            guard seen.insert(devPath).inserted else { continue }
            let meta = readSimulatorDeviceLabel(at: devPath)
            let item = safetyEngine.classifyCandidate(
                path: devPath,
                allowedRoot: simRoot,
                category: .simulatorRuntime,
                defaultRisk: .review,
                reason: "Xcode Simulator device \(meta) — prefer Maintenance > Purge Unavailable Simulators or review before trashing",
                associatedBundleIDs: ["com.apple.dt.Xcode", "com.apple.iphonesimulator"]
            )
            if item.sizeBytes > 0 || item.riskBadge == .protected {
                items.append(item)
            }
        }
    }

    private func readSimulatorDeviceLabel(at devicePath: String) -> String {
        let plistPath = devicePath + "/device.plist"
        guard let data = SafeFileReader.readRegularFile(at: plistPath),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else {
            return "(\(URL(fileURLWithPath: devicePath).lastPathComponent.prefix(8))...)"
        }
        let name = (dict["name"] as? String) ?? "Simulator"
        let runtime = (dict["runtime"] as? String)?.components(separatedBy: ".").last ?? ""
        return runtime.isEmpty ? "'\(name)'" : "'\(name)' [\(runtime)]"
    }

    // MARK: - Time Machine Local APFS Snapshots (Read-Only)

    private func queryLocalTimeMachineSnapshots() async -> [APFSSnapshotInfo] {
        let result = await SafeSubprocessRunner.run(
            executablePath: "/usr/bin/tmutil",
            arguments: ["listlocalsnapshots", "/"],
            timeoutSeconds: 10
        )
        guard result.succeeded else { return [] }

        var snapshots: [APFSSnapshotInfo] = []
        for line in result.stdout.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("com.apple.TimeMachine.") {
                let parts = trimmed.components(separatedBy: ".")
                let stamp = parts.count >= 4 ? parts[3] : trimmed
                snapshots.append(APFSSnapshotInfo(name: trimmed, timestampLabel: stamp))
            }
        }
        return snapshots
    }
}
