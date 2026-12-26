import Foundation
import SafetyCore

/// Non-fatal diagnostic message emitted during scanning (e.g., permission-denied folder, skipped iCloud placeholder).
public struct ScanDiagnostic: Identifiable, Sendable, Equatable {
    public enum Severity: String, Sendable, Equatable {
        case info
        case warning
        case permissionDenied
    }

    public let id: UUID
    public let path: String
    public let severity: Severity
    public let message: String

    public init(id: UUID = UUID(), path: String, severity: Severity, message: String) {
        self.id = id
        self.path = path
        self.severity = severity
        self.message = message
    }
}

/// Configuration & root-directory environment injected into every scanner.
/// Production uses `ScanEnvironment.liveDefault()`; tests use `ScanEnvironment.synthetic(root:...)`
/// so real user directories are never read or mutated during automated testing.
public struct ScanEnvironment: Sendable, Equatable {
    public let homeDirectory: URL
    public let applicationDirectories: [URL]
    public let largeFileRoots: [URL]
    public let languageScanRoots: [URL]
    public let auditLogDirectory: URL

    /// Opt-in flags for Xcode caches & archives (strictly disabled by default).
    public var includeXcodeDerivedData: Bool
    public var includeXcodeArchives: Bool
    public var includeXcodeDeviceSupport: Bool

    /// Age & size thresholds.
    public var staleCacheAgeDays: Int
    public var staleLogAgeDays: Int
    public var xcodeStaleAgeDays: Int
    public var largeFileMinSizeBytes: UInt64
    public var oldFileMinAgeDays: Int
    public var duplicateMinSizeBytes: UInt64
    public var orphanMinAgeDays: Int

    /// Directories scanned for exact duplicates, similar photos, and Space Lens analysis.
    public var duplicateScanRoots: [URL]
    public var photoScanRoots: [URL]
    public var installerScanRoots: [URL]
    public var spaceLensRoot: URL
    public var systemLaunchDirectories: [URL]
    public var similarPhotoMaxDistance: Float
    public var installerMinAgeDays: Int
    public var queryLiveSystemCommands: Bool

    /// Path component or suffix exclusions for Large & Old Files Finder.
    public var excludedPathPatterns: [String]
    /// Preferred language codes preserved when scanning `.lproj` directories.
    public var preferredLanguages: [String]
    /// Reference timestamp used for deterministic age calculations.
    public var referenceDate: Date

    public static let defaultExcludedPatterns: [String] = [
        ".git",
        ".svn",
        ".hg",
        "node_modules",
        ".Trash",
        "Library",
        ".photoslibrary",
        ".musiclibrary",
        "CloudStorage",
        "Mobile Documents",
    ]

    public init(
        homeDirectory: URL,
        applicationDirectories: [URL],
        largeFileRoots: [URL],
        languageScanRoots: [URL],
        auditLogDirectory: URL,
        includeXcodeDerivedData: Bool = false,
        includeXcodeArchives: Bool = false,
        includeXcodeDeviceSupport: Bool = false,
        staleCacheAgeDays: Int = 7,
        staleLogAgeDays: Int = 14,
        xcodeStaleAgeDays: Int = 14,
        largeFileMinSizeBytes: UInt64 = 100 * 1024 * 1024,
        oldFileMinAgeDays: Int = 90,
        duplicateMinSizeBytes: UInt64 = 1 * 1024 * 1024,
        orphanMinAgeDays: Int = 30,
        duplicateScanRoots: [URL]? = nil,
        photoScanRoots: [URL]? = nil,
        installerScanRoots: [URL]? = nil,
        spaceLensRoot: URL? = nil,
        systemLaunchDirectories: [URL] = [
            URL(fileURLWithPath: "/Library/LaunchAgents"),
            URL(fileURLWithPath: "/Library/LaunchDaemons"),
        ],
        similarPhotoMaxDistance: Float = 0.45,
        installerMinAgeDays: Int = 7,
        queryLiveSystemCommands: Bool = true,
        excludedPathPatterns: [String] = ScanEnvironment.defaultExcludedPatterns,
        preferredLanguages: [String] = Locale.preferredLanguages,
        referenceDate: Date = Date()
    ) {
        self.homeDirectory = homeDirectory
        self.applicationDirectories = applicationDirectories
        self.largeFileRoots = largeFileRoots
        self.languageScanRoots = languageScanRoots
        self.auditLogDirectory = auditLogDirectory
        self.includeXcodeDerivedData = includeXcodeDerivedData
        self.includeXcodeArchives = includeXcodeArchives
        self.includeXcodeDeviceSupport = includeXcodeDeviceSupport
        self.staleCacheAgeDays = staleCacheAgeDays
        self.staleLogAgeDays = staleLogAgeDays
        self.xcodeStaleAgeDays = xcodeStaleAgeDays
        self.largeFileMinSizeBytes = largeFileMinSizeBytes
        self.oldFileMinAgeDays = oldFileMinAgeDays
        self.duplicateMinSizeBytes = duplicateMinSizeBytes
        self.orphanMinAgeDays = orphanMinAgeDays
        self.duplicateScanRoots = duplicateScanRoots ?? largeFileRoots
        self.photoScanRoots = photoScanRoots ?? [
            homeDirectory.appendingPathComponent("Pictures"),
            homeDirectory.appendingPathComponent("Downloads"),
            homeDirectory.appendingPathComponent("Desktop"),
        ]
        self.installerScanRoots = installerScanRoots ?? [
            homeDirectory.appendingPathComponent("Downloads"),
            homeDirectory.appendingPathComponent("Desktop"),
        ]
        self.spaceLensRoot = spaceLensRoot ?? homeDirectory
        self.systemLaunchDirectories = systemLaunchDirectories
        self.similarPhotoMaxDistance = similarPhotoMaxDistance
        self.installerMinAgeDays = installerMinAgeDays
        self.queryLiveSystemCommands = queryLiveSystemCommands
        self.excludedPathPatterns = excludedPathPatterns
        self.preferredLanguages = preferredLanguages
        self.referenceDate = referenceDate
    }

    public var userCachesDirectory: URL {
        homeDirectory.appendingPathComponent("Library/Caches")
    }

    public var userLogsDirectory: URL {
        homeDirectory.appendingPathComponent("Library/Logs")
    }

    public var xcodeDerivedDataDirectory: URL {
        homeDirectory.appendingPathComponent("Library/Developer/Xcode/DerivedData")
    }

    public var xcodeArchivesDirectory: URL {
        homeDirectory.appendingPathComponent("Library/Developer/Xcode/Archives")
    }

    public var userLibraryDirectory: URL {
        homeDirectory.appendingPathComponent("Library")
    }

    /// All explicitly allowed cleanup root directories derived from this environment.
    /// Never includes `/` or `~` itself; only specific cache/data subdirectories.
    public var allowedTrashRoots: [String] {
        var roots: [URL] = [
            userCachesDirectory,
            userLogsDirectory,
            xcodeDerivedDataDirectory,
            xcodeArchivesDirectory,
            userLibraryDirectory.appendingPathComponent("Developer/Xcode"),
            userLibraryDirectory.appendingPathComponent("Developer/CoreSimulator"),
            userLibraryDirectory.appendingPathComponent("Application Support"),
            userLibraryDirectory.appendingPathComponent("Preferences"),
            userLibraryDirectory.appendingPathComponent("Containers"),
            userLibraryDirectory.appendingPathComponent("Group Containers"),
            userLibraryDirectory.appendingPathComponent("Saved Application State"),
            userLibraryDirectory.appendingPathComponent("HTTPStorages"),
            userLibraryDirectory.appendingPathComponent("WebKit"),
            userLibraryDirectory.appendingPathComponent("Application Scripts"),
            userLibraryDirectory.appendingPathComponent("LaunchAgents"),
            userLibraryDirectory.appendingPathComponent("Mail Downloads"),
            userLibraryDirectory.appendingPathComponent("pnpm"),
            homeDirectory.appendingPathComponent(".npm"),
            homeDirectory.appendingPathComponent(".pnpm-store"),
            homeDirectory.appendingPathComponent(".cargo/registry"),
            homeDirectory.appendingPathComponent(".cargo/git"),
            homeDirectory.appendingPathComponent(".gradle/caches"),
            homeDirectory.appendingPathComponent("go/pkg/mod"),
            homeDirectory.appendingPathComponent(".orbstack/data"),
            homeDirectory.appendingPathComponent(".colima"),
        ]
        roots.append(contentsOf: applicationDirectories)
        roots.append(contentsOf: languageScanRoots)
        roots.append(contentsOf: duplicateScanRoots)
        roots.append(contentsOf: photoScanRoots)
        roots.append(contentsOf: installerScanRoots)
        return roots.map { PathCanonicalizer.normalizeExistingRoot($0.path) }
    }

    public func makeHardBlocklist(
        sipProvider: any SIPStatusProvider = POSIXSIPStatusProvider(),
        processInspector: any ProcessInspector = WorkspaceProcessInspector(),
        selfBundlePath: String? = Bundle.main.bundleURL.pathExtension == "app" ? Bundle.main.bundlePath : nil
    ) -> HardBlocklist {
        HardBlocklist(
            homeDirectory: homeDirectory.path,
            allowedRoots: allowedTrashRoots,
            auditLogDirectory: auditLogDirectory.path,
            selfBundlePath: selfBundlePath,
            sipProvider: sipProvider,
            processInspector: processInspector
        )
    }

    /// Default live macOS user environment (read-only until user confirms Trash after Dry-Run).
    public static func liveDefault(
        includeXcodeDerivedData: Bool = false,
        includeXcodeArchives: Bool = false
    ) -> ScanEnvironment {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let appSupportAudit = home
            .appendingPathComponent("Library/Application Support/MacSweep/audit-logs")

        return ScanEnvironment(
            homeDirectory: home,
            applicationDirectories: [
                URL(fileURLWithPath: "/Applications"),
                home.appendingPathComponent("Applications"),
            ],
            largeFileRoots: [
                home.appendingPathComponent("Downloads"),
                home.appendingPathComponent("Desktop"),
                home.appendingPathComponent("Documents"),
                home.appendingPathComponent("Movies"),
            ],
            languageScanRoots: [
                home.appendingPathComponent("Library/Application Support"),
            ],
            auditLogDirectory: appSupportAudit,
            includeXcodeDerivedData: includeXcodeDerivedData,
            includeXcodeArchives: includeXcodeArchives
        )
    }

    /// Isolated synthetic environment rooted entirely inside a temporary directory (zero access to real `~/`).
    public static func synthetic(
        root: URL,
        includeXcodeDerivedData: Bool = false,
        includeXcodeArchives: Bool = false,
        includeXcodeDeviceSupport: Bool = false,
        largeFileMinSizeBytes: UInt64 = 1024 * 1024,
        oldFileMinAgeDays: Int = 90,
        duplicateMinSizeBytes: UInt64 = 64,
        orphanMinAgeDays: Int = 30,
        preferredLanguages: [String] = ["en-US", "en"],
        referenceDate: Date = Date()
    ) -> ScanEnvironment {
        let home = root.appendingPathComponent("Home")
        let apps = root.appendingPathComponent("Applications")
        let userApps = home.appendingPathComponent("Applications")
        let audit = root.appendingPathComponent(".audit")

        return ScanEnvironment(
            homeDirectory: home,
            applicationDirectories: [apps, userApps],
            largeFileRoots: [
                home.appendingPathComponent("Downloads"),
                home.appendingPathComponent("Documents"),
            ],
            languageScanRoots: [
                home.appendingPathComponent("Library/Application Support"),
                apps,
            ],
            auditLogDirectory: audit,
            includeXcodeDerivedData: includeXcodeDerivedData,
            includeXcodeArchives: includeXcodeArchives,
            includeXcodeDeviceSupport: includeXcodeDeviceSupport,
            staleCacheAgeDays: 7,
            staleLogAgeDays: 14,
            xcodeStaleAgeDays: 14,
            largeFileMinSizeBytes: largeFileMinSizeBytes,
            oldFileMinAgeDays: oldFileMinAgeDays,
            duplicateMinSizeBytes: duplicateMinSizeBytes,
            orphanMinAgeDays: orphanMinAgeDays,
            duplicateScanRoots: [
                home.appendingPathComponent("Downloads"),
                home.appendingPathComponent("Documents"),
            ],
            photoScanRoots: [
                home.appendingPathComponent("Pictures"),
                home.appendingPathComponent("Downloads"),
            ],
            installerScanRoots: [
                home.appendingPathComponent("Downloads"),
            ],
            spaceLensRoot: home,
            systemLaunchDirectories: [
                root.appendingPathComponent("SystemLaunchAgents"),
                root.appendingPathComponent("SystemLaunchDaemons"),
            ],
            queryLiveSystemCommands: false,
            preferredLanguages: preferredLanguages,
            referenceDate: referenceDate
        )
    }
}
