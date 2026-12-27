import Foundation

/// High-level functional module or junk category for a discovered filesystem entry.
public enum ScanCategory: String, Codable, Sendable, CaseIterable, Identifiable {
    case userCache = "user_cache"
    case brokenSymlink = "broken_symlink"
    case xcodeDerivedData = "xcode_derived_data"
    case xcodeArchive = "xcode_archive"
    case unusedLanguage = "unused_language"
    case logFile = "log_file"
    case appBundle = "app_bundle"
    case appSupport = "app_support"
    case appPreferences = "app_preferences"
    case appContainer = "app_container"
    case appGroupContainer = "app_group_container"
    case appSavedState = "app_saved_state"
    case appWebData = "app_web_data"
    case appLaunchAgent = "app_launch_agent"
    case largeOrOldFile = "large_or_old_file"
    case developerCache = "developer_cache"
    case appSafeCache = "app_safe_cache"
    case orphanedLeftover = "orphaned_leftover"
    case duplicateFile = "duplicate_file"
    case loginItem = "login_item"
    case xcodeDeviceSupport = "xcode_device_support"
    case iosDeviceBackup = "ios_device_backup"
    case vmDiskImage = "vm_disk_image"
    case mailDownload = "mail_download"
    case forgottenInstaller = "forgotten_installer"
    case simulatorRuntime = "simulator_runtime"
    case similarPhoto = "similar_photo"
    case persistenceSecurity = "persistence_security"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .userCache: return "User Cache"
        case .brokenSymlink: return "Broken Symlink"
        case .xcodeDerivedData: return "Xcode DerivedData"
        case .xcodeArchive: return "Xcode Archive"
        case .unusedLanguage: return "Unused Language"
        case .logFile: return "Log File"
        case .appBundle: return "Application Bundle"
        case .appSupport: return "Application Support"
        case .appPreferences: return "App Preferences"
        case .appContainer: return "App Container"
        case .appGroupContainer: return "Group Container"
        case .appSavedState: return "Saved State"
        case .appWebData: return "Web / HTTP Storage"
        case .appLaunchAgent: return "Launch Agent"
        case .largeOrOldFile: return "Large / Old File"
        case .developerCache: return "Developer Cache"
        case .appSafeCache: return "App / Browser Cache"
        case .orphanedLeftover: return "Orphaned Leftover"
        case .duplicateFile: return "Exact Duplicate"
        case .loginItem: return "Login / Launch Item"
        case .xcodeDeviceSupport: return "Xcode DeviceSupport"
        case .iosDeviceBackup: return "iOS Device Backup"
        case .vmDiskImage: return "VM / Container Disk"
        case .mailDownload: return "Mail Attachment Cache"
        case .forgottenInstaller: return "Old Installer (.dmg/.pkg)"
        case .simulatorRuntime: return "Simulator Device"
        case .similarPhoto: return "Similar Photo"
        case .persistenceSecurity: return "Persistence Item"
        }
    }
}

/// Risk classification surfaced on every scan item in the UI and audit log.
public enum RiskBadge: String, Codable, Sendable, CaseIterable, Comparable {
    case safe = "Safe"
    case review = "Review"
    case protected = "Protected"

    private var sortOrder: Int {
        switch self {
        case .safe: return 0
        case .review: return 1
        case .protected: return 2
        }
    }

    public static func < (lhs: RiskBadge, rhs: RiskBadge) -> Bool {
        lhs.sortOrder < rhs.sortOrder
    }
}

/// Low-level POSIX file type captured via `lstat` (never dereferencing symlinks).
public enum FileEntryType: String, Codable, Sendable, Equatable {
    case regularFile = "regular_file"
    case directory = "directory"
    case symlink = "symlink"
    case other = "other"
}

/// Immutable identity fingerprint recorded at scan time for TOCTOU re-validation before Trash move.
public struct ItemFingerprint: Codable, Sendable, Equatable {
    public let canonicalPath: String
    public let deviceID: UInt64
    public let inode: UInt64
    public let entryType: FileEntryType
    public let statSizeBytes: UInt64
    public let mtimeSeconds: Int64
    public let mtimeNanoseconds: Int64
    public let ctimeSeconds: Int64?
    public let ctimeNanoseconds: Int64?

    public init(
        canonicalPath: String,
        deviceID: UInt64,
        inode: UInt64,
        entryType: FileEntryType,
        statSizeBytes: UInt64,
        mtimeSeconds: Int64,
        mtimeNanoseconds: Int64,
        ctimeSeconds: Int64? = nil,
        ctimeNanoseconds: Int64? = nil
    ) {
        self.canonicalPath = canonicalPath
        self.deviceID = deviceID
        self.inode = inode
        self.entryType = entryType
        self.statSizeBytes = statSizeBytes
        self.mtimeSeconds = mtimeSeconds
        self.mtimeNanoseconds = mtimeNanoseconds
        self.ctimeSeconds = ctimeSeconds
        self.ctimeNanoseconds = ctimeNanoseconds
    }
}

/// A single item discovered by any scanner, carrying all mandatory transparency fields.
public struct ScanItem: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    /// Exact absolute path of the item.
    public let path: String
    /// The declared allowed scan root under which this item was discovered (used for containment checks).
    public let allowedRoot: String
    /// Classification category.
    public let category: ScanCategory
    /// Risk badge (`Safe`, `Review`, `Protected`).
    public let riskBadge: RiskBadge
    /// Logical size in bytes (recursively summed for directories without following symlinks).
    public let sizeBytes: UInt64
    /// Human-readable explanation of why this item was flagged and assigned its risk badge.
    public let reason: String
    /// Scan-time POSIX identity used for TOCTOU verification prior to mutation.
    public let fingerprint: ItemFingerprint?
    /// Optional owning bundle identifier (e.g. for App Uninstaller or app caches).
    public let associatedBundleID: String?
    /// Optional list of all owning bundle IDs guarded against running-app conflicts.
    public let associatedBundleIDs: [String]
    /// Last modification date, when available.
    public let modifiedAt: Date?
    /// Machine-readable block reason when `riskBadge == .protected`.
    public let blockReason: SafetyBlockReason?
    /// Whether this item is strictly read-only (e.g., Large & Old Files Finder index).
    public let isReadOnlyIndex: Bool

    /// Only non-protected, non-read-only items with a valid scan fingerprint may be selected for Trash.
    public var isSelectableForTrash: Bool {
        riskBadge != .protected && blockReason == nil && !isReadOnlyIndex && fingerprint != nil
    }

    public var displayName: String {
        URL(fileURLWithPath: path).lastPathComponent
    }

    public var formattedSize: String {
        ByteCountFormatter.string(fromByteCount: Int64(min(sizeBytes, UInt64(Int64.max))), countStyle: .file)
    }

    public init(
        id: UUID = UUID(),
        path: String,
        allowedRoot: String,
        category: ScanCategory,
        riskBadge: RiskBadge,
        sizeBytes: UInt64,
        reason: String,
        fingerprint: ItemFingerprint?,
        associatedBundleID: String? = nil,
        associatedBundleIDs: [String] = [],
        modifiedAt: Date? = nil,
        blockReason: SafetyBlockReason? = nil,
        isReadOnlyIndex: Bool = false
    ) {
        self.id = id
        self.path = path
        self.allowedRoot = allowedRoot
        self.category = category
        self.riskBadge = riskBadge
        self.sizeBytes = sizeBytes
        self.reason = reason
        self.fingerprint = fingerprint
        self.associatedBundleID = associatedBundleID ?? associatedBundleIDs.first
        var merged = associatedBundleIDs
        if let primary = associatedBundleID, !merged.contains(primary) {
            merged.insert(primary, at: 0)
        }
        self.associatedBundleIDs = merged
        self.modifiedAt = modifiedAt
        self.blockReason = blockReason
        self.isReadOnlyIndex = isReadOnlyIndex
    }
}
