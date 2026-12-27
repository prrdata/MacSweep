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
    public var largeFileRoots: [URL]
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
    /// Strictly opt-in local writable external volume roots authorized by the user for storage/media scanning.
    /// Empty by default — external volumes are never included unless explicitly selected.
    public var authorizedExternalTrashRoots: [URL]
    /// External volumes restricted to read-only inspection (Time Machine backups, read-only filesystems, network shares).
    public var readOnlyExternalRoots: [URL]
    /// Reference timestamp used for deterministic age calculations.
    public var referenceDate: Date

    /// Opaque macOS bundle and package extensions whose interiors must never be walked by
    /// duplicate, photo, or large/old file scanners (mutating interiors corrupts libraries or signatures).
    public static let opaquePackageExtensions: Set<String> = [
        "app",
        "photoslibrary",
        "musiclibrary",
        "fcpbundle",
        "logicx",
        "band",
        "imovielibrary",
        "lrlibrary",
        "photolibrary",
        "cocatalog",
        "vmwarevm",
        "pvm",
        "utm",
        "sparsebundle",
        "sparseimage",
        "rtfd",
        "scriv",
        "xcodeproj",
        "xcworkspace",
        "xcassets",
        "framework",
        "bundle",
        "plugin",
        "kext",
        "appex",
    ]

    /// Returns `true` when `name` has an opaque macOS package/bundle extension.
    public static func isOpaquePackageDirectory(name: String) -> Bool {
        let ext = (name as NSString).pathExtension.lowercased()
        return !ext.isEmpty && opaquePackageExtensions.contains(ext)
    }

    /// Result of verifying a subdirectory path component-by-component without following symlinks (`lstat`).
    public enum SafeSubdirectoryResult: Sendable, Equatable {
        case directory(String)
        case missing
        case symlinkBlocked(path: String, rawTarget: String?)
        case notADirectory(path: String)
        case permissionDenied(path: String, detail: String)
    }

    /// Verifies every component from `homeDirectory` down through `relativeToHome` via `POSIXInspector.lstatPath`
    /// without dereferencing symlinks. If any intermediate or leaf component is a symlink, returns `.symlinkBlocked`.
    public func safeSubdirectoryPath(relativeToHome relativePath: String) -> SafeSubdirectoryResult {
        let normHome = PathCanonicalizer.normalizeExistingRoot(homeDirectory.path)
        let components = relativePath.split(separator: "/").map(String.init)
        guard !components.isEmpty else {
            return Self.verifyDirectoryRootNoSymlink(at: normHome)
        }
        for comp in components {
            if comp.isEmpty || comp == "." || comp == ".." || comp.contains("\0") {
                return .notADirectory(path: normHome + "/" + relativePath)
            }
        }

        var current = normHome
        for comp in components {
            current += "/" + comp
            switch POSIXInspector.lstatPath(current) {
            case .failure(let err):
                if err.isNotFound { return .missing }
                if err.isPermissionDenied { return .permissionDenied(path: current, detail: err.description) }
                return .notADirectory(path: current)
            case .success(let st):
                if st.entryType == .symlink {
                    let target = try? POSIXInspector.readlinkPath(current).get()
                    return .symlinkBlocked(path: current, rawTarget: target)
                }
                if st.entryType != .directory {
                    return .notADirectory(path: current)
                }
            }
        }
        return .directory(current)
    }

    /// Verifies that an absolute directory root `rawPath` is a real directory and NOT a symlink.
    /// When `anchor` is supplied and `rawPath` lies inside `anchor`, every intermediate component below `anchor`
    /// is checked with `lstatPath` as well.
    public static func verifyDirectoryRootNoSymlink(at rawPath: String, relativeTo anchor: String? = nil) -> SafeSubdirectoryResult {
        let normPath = PathCanonicalizer.normalizeSystemPrefix(rawPath)
        if let anchor {
            let normAnchor = PathCanonicalizer.normalizeExistingRoot(anchor)
            if PathCanonicalizer.isStrictlyInside(path: normPath, root: normAnchor) {
                let anchorParts = normAnchor.split(separator: "/").map(String.init)
                let pathParts = normPath.split(separator: "/").map(String.init)
                var current = normAnchor
                for comp in pathParts.dropFirst(anchorParts.count) {
                    current += "/" + comp
                    switch POSIXInspector.lstatPath(current) {
                    case .failure(let err):
                        if err.isNotFound { return .missing }
                        if err.isPermissionDenied { return .permissionDenied(path: current, detail: err.description) }
                        return .notADirectory(path: current)
                    case .success(let st):
                        if st.entryType == .symlink {
                            let target = try? POSIXInspector.readlinkPath(current).get()
                            return .symlinkBlocked(path: current, rawTarget: target)
                        }
                        if st.entryType != .directory {
                            return .notADirectory(path: current)
                        }
                    }
                }
                return .directory(current)
            }
        }

        switch POSIXInspector.lstatPath(normPath) {
        case .failure(let err):
            if err.isNotFound { return .missing }
            if err.isPermissionDenied { return .permissionDenied(path: normPath, detail: err.description) }
            return .notADirectory(path: normPath)
        case .success(let st):
            if st.entryType == .symlink {
                let target = try? POSIXInspector.readlinkPath(normPath).get()
                return .symlinkBlocked(path: normPath, rawTarget: target)
            }
            if st.entryType != .directory {
                return .notADirectory(path: normPath)
            }
            return .directory(PathCanonicalizer.normalizeExistingRoot(normPath))
        }
    }

    /// Evaluates `excludedPathPatterns` consistently across scanners.
    /// Supports exact names, `.ext` suffixes, `/absolute/prefix` paths (via `PathCanonicalizer.isEqualOrInside`),
    /// and `/segment/` path-segment matches (case-insensitive for APFS semantics).
    public func isPathExcluded(name: String, fullPath: String) -> Bool {
        let lowerName = name.precomposedStringWithCanonicalMapping.lowercased()
        let fullKey = PathCanonicalizer.canonicalCompareKey(fullPath)

        for pattern in excludedPathPatterns {
            let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let lowerPattern = trimmed.precomposedStringWithCanonicalMapping.lowercased()

            // 1. `/segment/` match anywhere in canonical path (or terminal segment).
            if trimmed.hasPrefix("/") && trimmed.hasSuffix("/") && trimmed.count > 2 {
                let withoutTrailing = String(lowerPattern.dropLast())
                if fullKey.contains(lowerPattern) || fullKey.hasSuffix(withoutTrailing) {
                    return true
                }
                continue
            }

            // 2. `/absolute/prefix` match using canonical containment.
            if trimmed.hasPrefix("/") {
                if PathCanonicalizer.isEqualOrInside(path: fullPath, prefix: trimmed) {
                    return true
                }
                continue
            }

            // 3. Exact directory/file name match (case-insensitive).
            if lowerName == lowerPattern {
                return true
            }

            // 4. `.ext` suffix match (e.g. `.photoslibrary`, `.musiclibrary`, `.tmp`).
            if lowerPattern.hasPrefix(".") && lowerName.hasSuffix(lowerPattern) {
                return true
            }

            // 5. Embedded relative segment match (`foo` or `foo/bar`).
            let cleanRel = lowerPattern.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !cleanRel.isEmpty {
                if fullKey.contains("/" + cleanRel + "/") || fullKey.hasSuffix("/" + cleanRel) {
                    return true
                }
            }
        }
        return false
    }

    public static let defaultExcludedPatterns: [String] = [
        ".git",
        ".svn",
        ".hg",
        "node_modules",
        ".Trash",
        ".Trashes",
        ".Spotlight-V100",
        ".fseventsd",
        ".DocumentRevisions-V100",
        ".TemporaryItems",
        "Backups.backupdb",
        "EFI",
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
        authorizedExternalTrashRoots: [URL] = [],
        readOnlyExternalRoots: [URL] = [],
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
        self.authorizedExternalTrashRoots = authorizedExternalTrashRoots
        self.readOnlyExternalRoots = readOnlyExternalRoots
        self.referenceDate = referenceDate
    }

    /// Returns a copy of this environment scoped specifically to an explicitly chosen external volume
    /// for Space Lens, Large & Old Files, Exact Duplicates, and Similar Photos.
    /// Read-only, network, and Time Machine volumes are enforced as strictly non-trashable.
    public func scopedToExternalVolume(_ volume: ExternalVolume) -> ScanEnvironment {
        var copy = self
        copy.spaceLensRoot = volume.mountURL
        copy.largeFileRoots = [volume.mountURL]
        copy.duplicateScanRoots = [volume.mountURL]
        copy.photoScanRoots = [volume.mountURL]
        if volume.canSafelyMoveToTrash {
            copy.authorizedExternalTrashRoots = [volume.mountURL]
            copy.readOnlyExternalRoots = readOnlyExternalRoots.filter {
                PathCanonicalizer.normalizeExistingRoot($0.path) != volume.id
            }
        } else {
            copy.authorizedExternalTrashRoots = []
            var blocked = readOnlyExternalRoots
            if !blocked.contains(where: { PathCanonicalizer.normalizeExistingRoot($0.path) == volume.id }) {
                blocked.append(volume.mountURL)
            }
            copy.readOnlyExternalRoots = blocked
        }
        return copy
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
    /// Never `realpath`-dereferences symlinked subdirectories inside `homeDirectory`.
    public var allowedTrashRoots: [String] {
        let normHome = PathCanonicalizer.normalizeExistingRoot(homeDirectory.path)
        let relativeHomeRoots: [String] = [
            "Library/Caches",
            "Library/Logs",
            "Library/Developer/Xcode/DerivedData",
            "Library/Developer/Xcode/Archives",
            "Library/Developer/Xcode",
            "Library/Developer/CoreSimulator",
            "Library/Application Support",
            "Library/Preferences",
            "Library/Containers",
            "Library/Group Containers",
            "Library/Saved Application State",
            "Library/HTTPStorages",
            "Library/WebKit",
            "Library/Application Scripts",
            "Library/LaunchAgents",
            "Library/Mail Downloads",
            "Library/pnpm",
            ".npm",
            ".pnpm-store",
            ".cargo/registry",
            ".cargo/git",
            ".gradle/caches",
            "go/pkg/mod",
            ".orbstack/data",
            ".colima",
        ]

        var resolvedRoots: [String] = []
        for rel in relativeHomeRoots {
            switch safeSubdirectoryPath(relativeToHome: rel) {
            case .directory(let verified):
                resolvedRoots.append(verified)
            case .missing:
                resolvedRoots.append(PathCanonicalizer.normalizeSystemPrefix(normHome + "/" + rel))
            case .symlinkBlocked, .notADirectory, .permissionDenied:
                // Never dereference a symlinked home subdirectory into the cleanup allowlist.
                continue
            }
        }

        var externalOrConfigured: [URL] = []
        externalOrConfigured.append(contentsOf: applicationDirectories)
        externalOrConfigured.append(contentsOf: languageScanRoots)
        externalOrConfigured.append(contentsOf: duplicateScanRoots)
        externalOrConfigured.append(contentsOf: photoScanRoots)
        externalOrConfigured.append(contentsOf: installerScanRoots)
        externalOrConfigured.append(contentsOf: authorizedExternalTrashRoots)

        for url in externalOrConfigured {
            switch Self.verifyDirectoryRootNoSymlink(at: url.path, relativeTo: normHome) {
            case .directory(let verified):
                resolvedRoots.append(verified)
            case .missing:
                resolvedRoots.append(PathCanonicalizer.normalizeSystemPrefix(url.path))
            case .symlinkBlocked, .notADirectory, .permissionDenied:
                continue
            }
        }

        let blockedReadOnly = readOnlyExternalRoots.map { PathCanonicalizer.normalizeExistingRoot($0.path) }
        return resolvedRoots.filter { candidate in
            !blockedReadOnly.contains(where: { PathCanonicalizer.isEqualOrInside(path: candidate, prefix: $0) })
        }
    }

    public func makeHardBlocklist(
        sipProvider: any SIPStatusProvider = POSIXSIPStatusProvider(),
        processInspector: any ProcessInspector = WorkspaceProcessInspector(),
        selfBundlePath: String? = Bundle.main.bundleURL.pathExtension == "app" ? Bundle.main.bundlePath : nil
    ) -> HardBlocklist {
        HardBlocklist(
            homeDirectory: homeDirectory.path,
            allowedRoots: allowedTrashRoots,
            readOnlyBlockedRoots: readOnlyExternalRoots.map { PathCanonicalizer.normalizeExistingRoot($0.path) },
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
