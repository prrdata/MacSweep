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
        scanContainerAndVMDiskImages(into: &items, seen: &seen)

        try Task.checkCancellation()
        scanMailDownloads(into: &items, diagnostics: &diagnostics, seen: &seen)

        try Task.checkCancellation()
        scanForgottenInstallers(into: &items, diagnostics: &diagnostics, seen: &seen)

        try Task.checkCancellation()
        scanCoreSimulatorDevices(into: &items, diagnostics: &diagnostics, seen: &seen)

        try Task.checkCancellation()
        let snapshots = environment.queryLiveSystemCommands ? queryLocalTimeMachineSnapshots() : []

        items.sort { $0.sizeBytes > $1.sizeBytes }
        return HeavyStorageScanResult(items: items, localSnapshots: snapshots, diagnostics: diagnostics)
    }

    // MARK: - iOS / iPadOS Backups

    private func scanIOSBackups(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seen: inout Set<String>
    ) {
        let appSupportRoot = PathCanonicalizer.normalizeExistingRoot(
            environment.userLibraryDirectory.appendingPathComponent("Application Support").path
        )
        let backupRoot = appSupportRoot + "/MobileSync/Backup"
        guard FileManager.default.fileExists(atPath: backupRoot) else { return }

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
        guard let data = FileManager.default.contents(atPath: infoPath),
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
        seen: inout Set<String>
    ) {
        struct VMTarget {
            let label: String
            let relRoot: String
            let relPath: String
            let bundleIDs: [String]
            let warning: String
        }

        let targets: [VMTarget] = [
            VMTarget(
                label: "Docker Desktop Virtual Disk (Docker.raw)",
                relRoot: "Library/Containers",
                relPath: "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw",
                bundleIDs: ["com.docker.docker"],
                warning: "Contains all local Docker images, containers, and volumes; prefer `docker system prune` first unless resetting Docker completely"
            ),
            VMTarget(
                label: "OrbStack Linux/Container Disk Image",
                relRoot: ".orbstack/data",
                relPath: ".orbstack/data/data.img",
                bundleIDs: ["dev.orbstack.OrbStack"],
                warning: "Contains OrbStack containers & Linux machines; quit OrbStack and verify backups before removing"
            ),
            VMTarget(
                label: "Colima VM Disk Data",
                relRoot: ".colima",
                relPath: ".colima/_lima",
                bundleIDs: ["com.docker.docker"],
                warning: "Colima Lima VM images; stop Colima (`colima stop`) and verify container volumes before removing"
            ),
        ]

        for target in targets {
            let fullPath = environment.homeDirectory.appendingPathComponent(target.relPath).path
            guard FileManager.default.fileExists(atPath: fullPath) else { continue }
            let normPath = PathCanonicalizer.normalizeSystemPrefix(fullPath)
            guard seen.insert(normPath).inserted else { continue }
            let normRoot = PathCanonicalizer.normalizeExistingRoot(
                environment.homeDirectory.appendingPathComponent(target.relRoot).path
            )

            let item = safetyEngine.classifyCandidate(
                path: normPath,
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
            let targetURL = environment.homeDirectory.appendingPathComponent(pair.targetRel)
            guard FileManager.default.fileExists(atPath: targetURL.path) else { continue }
            let normTarget = PathCanonicalizer.normalizeExistingRoot(targetURL.path)
            let normRoot = PathCanonicalizer.normalizeExistingRoot(
                environment.homeDirectory.appendingPathComponent(pair.rootRel).path
            )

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
        for rootURL in environment.installerScanRoots {
            guard FileManager.default.fileExists(atPath: rootURL.path) else { continue }
            let normRoot = PathCanonicalizer.normalizeExistingRoot(rootURL.path)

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

                    let item = safetyEngine.classifyCandidate(
                        path: fullPath,
                        allowedRoot: normRoot,
                        category: .forgottenInstaller,
                        defaultRisk: .review,
                        reason: "Old .\(ext) installer archive in \(rootURL.lastPathComponent) (unmodified for \(ageDays) days)"
                    )
                    items.append(item)
                }
            }
        }

        // Also detect large `Install macOS *.app` installers in application directories.
        for appDir in environment.applicationDirectories {
            guard FileManager.default.fileExists(atPath: appDir.path) else { continue }
            let normAppDir = PathCanonicalizer.normalizeExistingRoot(appDir.path)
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
        let simRoot = PathCanonicalizer.normalizeExistingRoot(
            environment.userLibraryDirectory.appendingPathComponent("Developer/CoreSimulator").path
        )
        let devicesDir = simRoot + "/Devices"
        guard FileManager.default.fileExists(atPath: devicesDir) else { return }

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
        guard let data = FileManager.default.contents(atPath: plistPath),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else {
            return "(\(URL(fileURLWithPath: devicePath).lastPathComponent.prefix(8))...)"
        }
        let name = (dict["name"] as? String) ?? "Simulator"
        let runtime = (dict["runtime"] as? String)?.components(separatedBy: ".").last ?? ""
        return runtime.isEmpty ? "'\(name)'" : "'\(name)' [\(runtime)]"
    }

    // MARK: - Time Machine Local APFS Snapshots (Read-Only)

    private func queryLocalTimeMachineSnapshots() -> [APFSSnapshotInfo] {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/tmutil")
        proc.arguments = ["listlocalsnapshots", "/"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = Pipe()

        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            return []
        }

        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let output = String(data: data, encoding: .utf8) else { return [] }

        var snapshots: [APFSSnapshotInfo] = []
        for line in output.split(separator: "\n") {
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
