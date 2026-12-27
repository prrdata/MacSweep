import Foundation
import SafetyCore

/// Metadata and safety posture for a mounted external or secondary macOS volume under `/Volumes/...`.
/// External volumes are strictly opt-in and never scanned automatically without explicit user selection.
public struct ExternalVolume: Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let name: String
    public let mountURL: URL
    public let totalCapacityBytes: UInt64
    public let availableCapacityBytes: UInt64
    public let fileSystemType: String
    public let isRemovable: Bool
    public let isEjectable: Bool
    public let isReadOnly: Bool
    public let isLocal: Bool
    public let isTimeMachineBackup: Bool

    public var usedCapacityBytes: UInt64 {
        totalCapacityBytes >= availableCapacityBytes ? (totalCapacityBytes - availableCapacityBytes) : 0
    }

    public var usedFraction: Double {
        guard totalCapacityBytes > 0 else { return 0 }
        return min(1.0, max(0.0, Double(usedCapacityBytes) / Double(totalCapacityBytes)))
    }

    /// Trash cleanup is ONLY permitted on local, writable, non-Time-Machine external volumes.
    /// Read-only drives, network shares, and Time Machine backup volumes remain strictly read-only.
    public var canSafelyMoveToTrash: Bool {
        isLocal && !isReadOnly && !isTimeMachineBackup
    }

    public var safetyBadgeText: String? {
        if isTimeMachineBackup { return "Time Machine · Read-Only" }
        if !isLocal { return "Network · Read-Only" }
        if isReadOnly { return "Read-Only" }
        return nil
    }

    public var safetyNote: String {
        if isTimeMachineBackup {
            return "Time Machine backup volume detected — read-only inspection only to protect backups."
        }
        if !isLocal {
            return "Network share — read-only inspection only (Trash moves disabled for network volumes)."
        }
        if isReadOnly {
            return "Volume is mounted read-only — Space Lens and Large & Old Files inspection only."
        }
        return "Local writable external drive — Dry-Run preview, Trash move, and verified Undo supported."
    }

    public var symbolName: String {
        if isTimeMachineBackup { return "externaldrive.badge.timemachine" }
        if !isLocal { return "externaldrive.connected.to.line.below" }
        return "externaldrive"
    }

    public var formattedCapacitySummary: String {
        let avail = ByteCountFormatter.string(
            fromByteCount: Int64(min(availableCapacityBytes, UInt64(Int64.max))),
            countStyle: .file
        )
        let total = ByteCountFormatter.string(
            fromByteCount: Int64(min(totalCapacityBytes, UInt64(Int64.max))),
            countStyle: .file
        )
        return "\(avail) free of \(total)"
    }

    public init(
        name: String,
        mountURL: URL,
        totalCapacityBytes: UInt64,
        availableCapacityBytes: UInt64,
        fileSystemType: String,
        isRemovable: Bool,
        isEjectable: Bool,
        isReadOnly: Bool,
        isLocal: Bool,
        isTimeMachineBackup: Bool
    ) {
        let canonicalPath = PathCanonicalizer.normalizeExistingRoot(mountURL.path)
        self.id = canonicalPath
        self.name = name
        self.mountURL = URL(fileURLWithPath: canonicalPath, isDirectory: true)
        self.totalCapacityBytes = totalCapacityBytes
        self.availableCapacityBytes = availableCapacityBytes
        self.fileSystemType = fileSystemType
        self.isRemovable = isRemovable
        self.isEjectable = isEjectable
        self.isReadOnly = isReadOnly
        self.isLocal = isLocal
        self.isTimeMachineBackup = isTimeMachineBackup
    }
}

/// Read-only inspector that discovers mounted external / secondary volumes and evaluates
/// their filesystem, writability, locality, and Time Machine backup status.
public enum ExternalVolumeInspector {
    private static let volumeKeys: Set<URLResourceKey> = [
        .volumeNameKey,
        .volumeLocalizedNameKey,
        .volumeTotalCapacityKey,
        .volumeAvailableCapacityKey,
        .volumeAvailableCapacityForImportantUsageKey,
        .volumeLocalizedFormatDescriptionKey,
        .volumeIsRootFileSystemKey,
        .volumeIsInternalKey,
        .volumeIsRemovableKey,
        .volumeIsEjectableKey,
        .volumeIsReadOnlyKey,
        .volumeIsLocalKey,
        .volumeIsBrowsableKey,
    ]

    /// Lists currently mounted browsable external or secondary volumes (excluding the boot root `/` and `/System/Volumes/*`).
    public static func discoverMountedVolumes() -> [ExternalVolume] {
        guard let urls = FileManager.default.mountedVolumeURLs(
            includingResourceValuesForKeys: Array(volumeKeys),
            options: [.skipHiddenVolumes]
        ) else {
            return []
        }

        var volumes: [ExternalVolume] = []
        for url in urls {
            guard let volume = inspectVolume(at: url, requireNonRoot: true) else { continue }
            volumes.append(volume)
        }

        return volumes.sorted { lhs, rhs in
            if lhs.isLocal != rhs.isLocal { return lhs.isLocal && !rhs.isLocal }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
    }

    /// Inspects a specific volume mount URL (also usable with synthetic temp-directory fixtures in tests).
    public static func inspectVolume(at url: URL, requireNonRoot: Bool = false) -> ExternalVolume? {
        let canonical = PathCanonicalizer.normalizeExistingRoot(url.path)
        if requireNonRoot {
            if canonical == "/" || canonical.hasPrefix("/System/Volumes") || canonical == "/dev" {
                return nil
            }
        }

        let values = try? url.resourceValues(forKeys: volumeKeys)
        if requireNonRoot {
            if values?.volumeIsRootFileSystem == true {
                return nil
            }
            if values?.volumeIsBrowsable == false {
                return nil
            }
            // Skip internal non-removable system partitions unless explicitly mounted under `/Volumes/`.
            let isUnderVolumes = PathCanonicalizer.isEqualOrInside(path: canonical, prefix: "/Volumes")
            let isInternal = values?.volumeIsInternal ?? false
            let isRemovable = values?.volumeIsRemovable ?? false
            if isInternal && !isRemovable && !isUnderVolumes {
                return nil
            }
        }

        let displayName = values?.volumeLocalizedName
            ?? values?.volumeName
            ?? url.lastPathComponent
        let totalBytes = UInt64(max(0, values?.volumeTotalCapacity ?? 0))
        let importantAvail = values?.volumeAvailableCapacityForImportantUsage.map { UInt64(max(0, $0)) }
        let fallbackAvail = UInt64(max(0, values?.volumeAvailableCapacity ?? 0))
        let availBytes = importantAvail ?? fallbackAvail
        let fsType = values?.volumeLocalizedFormatDescription ?? "External"
        let isRemovable = values?.volumeIsRemovable ?? false
        let isEjectable = values?.volumeIsEjectable ?? false

        // Fail closed when volume resource metadata is unavailable.
        var isReadOnly = values?.volumeIsReadOnly ?? true
        let isLocal = values?.volumeIsLocal ?? false

        // Fail closed to read-only if the volume root cannot be enumerated (e.g. EACCES on a protected Time Machine volume).
        if (try? FileManager.default.contentsOfDirectory(atPath: canonical)) == nil {
            isReadOnly = true
        }

        // Treat any secondary bootable macOS volume as strictly read-only.
        let secondaryBootMarker = canonical + "/System/Library/CoreServices/SystemVersion.plist"
        if FileManager.default.fileExists(atPath: secondaryBootMarker) {
            isReadOnly = true
        }

        let isTM = detectTimeMachineBackup(at: URL(fileURLWithPath: canonical, isDirectory: true))

        return ExternalVolume(
            name: displayName,
            mountURL: URL(fileURLWithPath: canonical, isDirectory: true),
            totalCapacityBytes: totalBytes,
            availableCapacityBytes: availBytes,
            fileSystemType: fsType,
            isRemovable: isRemovable,
            isEjectable: isEjectable,
            isReadOnly: isReadOnly,
            isLocal: isLocal,
            isTimeMachineBackup: isTM
        )
    }

    /// Detects whether a mounted volume is a macOS Time Machine backup destination (HFS+ or APFS)
    /// so MacSweep can enforce strict read-only inspection and never touch backup history.
    public static func detectTimeMachineBackup(at mountURL: URL) -> Bool {
        let fm = FileManager.default
        let classicMarkers = [
            "Backups.backupdb",
            "backup_manifest.plist",
            ".com.apple.timemachine.donotpresent",
            ".com.apple.timemachine.supported",
            ".MobileBackups",
        ]
        for marker in classicMarkers {
            if fm.fileExists(atPath: mountURL.appendingPathComponent(marker).path) {
                return true
            }
        }

        // APFS and network/bundle Time Machine volumes carry dated backup directories or sparsebundles at root.
        if let entries = try? fm.contentsOfDirectory(atPath: mountURL.path) {
            for entry in entries {
                let lower = entry.lowercased()
                if lower == ".com.apple.timemachine.donotpresent"
                    || lower == ".com.apple.timemachine.supported"
                    || lower == ".mobilebackups"
                    || lower.hasSuffix(".backup")
                    || lower.hasSuffix(".previous")
                    || lower.hasSuffix(".interrupted")
                    || lower.hasSuffix(".backupbundle")
                    || lower.hasSuffix(".inprogress")
                    || lower.hasSuffix(".sparsebundle")
                {
                    return true
                }
            }
        }

        return false
    }
}
