import Foundation
import SafetyCore

/// Real-time scan progress event emitted as each module completes so the UI streams live updates.
public struct ScanProgressUpdate: Sendable, Equatable {
    public let moduleName: String
    public let completedModules: Int
    public let totalModules: Int
    public let discoveredBytes: UInt64

    public var fraction: Double {
        guard totalModules > 0 else { return 0 }
        return min(1.0, max(0.0, Double(completedModules) / Double(totalModules)))
    }

    public init(moduleName: String, completedModules: Int, totalModules: Int, discoveredBytes: UInt64) {
        self.moduleName = moduleName
        self.completedModules = completedModules
        self.totalModules = totalModules
        self.discoveredBytes = discoveredBytes
    }
}

/// Aggregated snapshot produced by smart, full, or independent per-module scans.
public struct FullScanSnapshot: Sendable, Equatable {
    public var scannedAt: Date
    public var systemJunk: SystemJunkScanResult
    public var developerCaches: DeveloperCacheScanResult
    public var appSafeCaches: AppSafeCacheScanResult
    public var heavyStorage: HeavyStorageScanResult
    public var orphanedLeftovers: OrphanedLeftoversScanResult
    public var appUninstaller: AppUninstallerScanResult
    public var largeOldFiles: LargeOldIndexResult
    public var duplicates: DuplicateScanResult
    public var similarPhotos: SimilarPhotoScanResult
    public var spaceLens: SpaceLensResult
    public var loginItems: LoginItemsScanResult
    public var securityAudit: PersistenceSecurityAuditResult

    public var allDiagnostics: [ScanDiagnostic] {
        systemJunk.diagnostics
            + developerCaches.diagnostics
            + appSafeCaches.diagnostics
            + heavyStorage.diagnostics
            + orphanedLeftovers.diagnostics
            + appUninstaller.diagnostics
            + largeOldFiles.diagnostics
            + duplicates.diagnostics
            + similarPhotos.diagnostics
            + spaceLens.diagnostics
            + loginItems.diagnostics
            + securityAudit.diagnostics
    }

    /// Total selectable junk bytes across cleanup modules with overlapping/ancestor paths deduplicated
    /// so shared roots (e.g. `Library/Caches/Homebrew` or `Library/Caches/Google` + sub-caches) are never double-counted.
    public var selectableJunkBytes: UInt64 {
        let candidates: [ScanItem] = (
            systemJunk.items
            + developerCaches.items
            + appSafeCaches.items
            + heavyStorage.items
            + orphanedLeftovers.items
        ).filter(\.isSelectableForTrash)

        var maxSizeByKey: [String: UInt64] = [:]
        for item in candidates {
            let key = PathCanonicalizer.canonicalCompareKey(item.path)
            if let existing = maxSizeByKey[key] {
                if item.sizeBytes > existing {
                    maxSizeByKey[key] = item.sizeBytes
                }
            } else {
                maxSizeByKey[key] = item.sizeBytes
            }
        }

        // Sort shortest canonical paths first so ancestor directories always precede descendants.
        let ordered = maxSizeByKey.sorted { lhs, rhs in
            if lhs.key.count != rhs.key.count { return lhs.key.count < rhs.key.count }
            return lhs.key < rhs.key
        }

        var acceptedAncestors: [String] = []
        var total: UInt64 = 0
        for (key, size) in ordered {
            let coveredByAncestor = acceptedAncestors.contains { ancestor in
                key == ancestor || key.hasPrefix(ancestor + "/")
            }
            if coveredByAncestor { continue }
            acceptedAncestors.append(key)
            let (sum, overflow) = total.addingReportingOverflow(size)
            total = overflow ? UInt64.max : sum
        }
        return total
    }

    public var totalReclaimableEstimateBytes: UInt64 {
        let (a, overflow1) = selectableJunkBytes.addingReportingOverflow(duplicates.totalReclaimableBytes)
        let first = overflow1 ? UInt64.max : a
        let (b, overflow2) = first.addingReportingOverflow(similarPhotos.totalReclaimableBytes)
        return overflow2 ? UInt64.max : b
    }

    public var protectedItemCount: Int {
        let collections: [[ScanItem]] = [
            systemJunk.items,
            developerCaches.items,
            appSafeCaches.items,
            heavyStorage.items,
            orphanedLeftovers.items,
            appUninstaller.apps.flatMap(\.allItems),
            largeOldFiles.items,
            duplicates.groups.flatMap(\.items),
            similarPhotos.groups.flatMap { $0.photos.map(\.scanItem) },
            loginItems.entries.map(\.scanItem),
        ]
        return collections.flatMap { $0 }.filter { $0.riskBadge == .protected }.count
    }

    public static var empty: FullScanSnapshot {
        FullScanSnapshot(
            systemJunk: SystemJunkScanResult(items: [], diagnostics: []),
            appUninstaller: AppUninstallerScanResult(apps: [], diagnostics: []),
            largeOldFiles: LargeOldIndexResult(items: [], diagnostics: [], scannedFileCount: 0, excludedCount: 0)
        )
    }

    public init(
        scannedAt: Date = Date(),
        systemJunk: SystemJunkScanResult,
        developerCaches: DeveloperCacheScanResult = DeveloperCacheScanResult(items: [], diagnostics: []),
        appSafeCaches: AppSafeCacheScanResult = AppSafeCacheScanResult(items: [], diagnostics: []),
        heavyStorage: HeavyStorageScanResult = HeavyStorageScanResult(items: [], localSnapshots: [], diagnostics: []),
        orphanedLeftovers: OrphanedLeftoversScanResult = OrphanedLeftoversScanResult(items: [], diagnostics: []),
        appUninstaller: AppUninstallerScanResult,
        largeOldFiles: LargeOldIndexResult,
        duplicates: DuplicateScanResult = DuplicateScanResult(groups: [], diagnostics: [], scannedFileCount: 0),
        similarPhotos: SimilarPhotoScanResult = SimilarPhotoScanResult(groups: [], diagnostics: [], analyzedImageCount: 0),
        spaceLens: SpaceLensResult = SpaceLensResult(rootNode: nil, diagnostics: []),
        loginItems: LoginItemsScanResult = LoginItemsScanResult(entries: [], diagnostics: []),
        securityAudit: PersistenceSecurityAuditResult = PersistenceSecurityAuditResult(items: [], diagnostics: [])
    ) {
        self.scannedAt = scannedAt
        self.systemJunk = systemJunk
        self.developerCaches = developerCaches
        self.appSafeCaches = appSafeCaches
        self.heavyStorage = heavyStorage
        self.orphanedLeftovers = orphanedLeftovers
        self.appUninstaller = appUninstaller
        self.largeOldFiles = largeOldFiles
        self.duplicates = duplicates
        self.similarPhotos = similarPhotos
        self.spaceLens = spaceLens
        self.loginItems = loginItems
        self.securityAudit = securityAudit
    }

    /// Returns a patched snapshot with trashed paths (and any children inside trashed directories)
    /// removed immediately using canonical containment (no expensive full-disk rescan needed).
    public func removingTrashedPaths(_ trashedPaths: Set<String>) -> FullScanSnapshot {
        guard !trashedPaths.isEmpty else { return self }
        var copy = self

        let trashedList = Array(trashedPaths).filter { !$0.isEmpty }
        func isTrashed(_ path: String) -> Bool {
            trashedList.contains { trashed in
                PathCanonicalizer.isEqualOrInside(path: path, prefix: trashed)
            }
        }

        copy.systemJunk = SystemJunkScanResult(
            items: systemJunk.items.filter { !isTrashed($0.path) },
            diagnostics: systemJunk.diagnostics
        )
        copy.developerCaches = DeveloperCacheScanResult(
            items: developerCaches.items.filter { !isTrashed($0.path) },
            diagnostics: developerCaches.diagnostics
        )
        copy.appSafeCaches = AppSafeCacheScanResult(
            items: appSafeCaches.items.filter { !isTrashed($0.path) },
            diagnostics: appSafeCaches.diagnostics
        )
        copy.heavyStorage = HeavyStorageScanResult(
            items: heavyStorage.items.filter { !isTrashed($0.path) },
            localSnapshots: heavyStorage.localSnapshots,
            diagnostics: heavyStorage.diagnostics
        )
        copy.orphanedLeftovers = OrphanedLeftoversScanResult(
            items: orphanedLeftovers.items.filter { !isTrashed($0.path) },
            diagnostics: orphanedLeftovers.diagnostics
        )
        copy.appUninstaller = AppUninstallerScanResult(
            apps: appUninstaller.apps.compactMap { group in
                if isTrashed(group.appItem.path) {
                    return nil
                }
                let remainingAssoc = group.associatedItems.filter { !isTrashed($0.path) }
                return InstalledAppGroup(
                    displayName: group.displayName,
                    bundleIdentifier: group.bundleIdentifier,
                    version: group.version,
                    isRunning: group.isRunning,
                    isSystemApp: group.isSystemApp,
                    appItem: group.appItem,
                    associatedItems: remainingAssoc
                )
            },
            diagnostics: appUninstaller.diagnostics
        )
        copy.largeOldFiles = LargeOldIndexResult(
            items: largeOldFiles.items.filter { !isTrashed($0.path) },
            diagnostics: largeOldFiles.diagnostics,
            scannedFileCount: largeOldFiles.scannedFileCount,
            excludedCount: largeOldFiles.excludedCount
        )
        copy.duplicates = DuplicateScanResult(
            groups: duplicates.groups.compactMap { group in
                let remaining = group.items.filter { !isTrashed($0.path) }
                guard remaining.count >= 2 else { return nil }
                return DuplicateGroup(sha256: group.sha256, fileSizeBytes: group.fileSizeBytes, items: remaining)
            },
            diagnostics: duplicates.diagnostics,
            scannedFileCount: duplicates.scannedFileCount
        )
        copy.similarPhotos = SimilarPhotoScanResult(
            groups: similarPhotos.groups.compactMap { group in
                var remaining = group.photos.filter { !isTrashed($0.scanItem.path) }
                guard remaining.count >= 2 else { return nil }
                // If the suggested Best Shot was trashed, promote the new highest-ranked remaining photo.
                if !remaining.contains(where: \.isSuggestedBest), let first = remaining.first {
                    remaining[0] = SimilarPhotoItem(
                        scanItem: first.scanItem,
                        pixelWidth: first.pixelWidth,
                        pixelHeight: first.pixelHeight,
                        similarityPercent: 100,
                        isSuggestedBest: true
                    )
                }
                return SimilarPhotoGroup(
                    id: remaining[0].scanItem.path,
                    photos: remaining,
                    averageSimilarityPercent: group.averageSimilarityPercent
                )
            },
            diagnostics: similarPhotos.diagnostics,
            analyzedImageCount: similarPhotos.analyzedImageCount
        )
        copy.loginItems = LoginItemsScanResult(
            entries: loginItems.entries.filter { !isTrashed($0.scanItem.path) },
            diagnostics: loginItems.diagnostics
        )
        copy.securityAudit = PersistenceSecurityAuditResult(
            items: securityAudit.items.filter { item in
                if let scanPath = item.scanItem?.path, isTrashed(scanPath) {
                    return false
                }
                if item.sourcePath.hasPrefix("/"), isTrashed(item.sourcePath) {
                    return false
                }
                return true
            },
            diagnostics: securityAudit.diagnostics
        )
        return copy
    }
}

/// Orchestrates fast Smart Care scans, independent per-module scans, and full sweeps with live streaming progress.
public struct ScanCoordinator: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    // MARK: - Independent Per-Module Scans

    public func scanSystemJunk() async throws -> SystemJunkScanResult {
        try await SystemJunkScanner(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanDeveloperCaches() async throws -> DeveloperCacheScanResult {
        try await DeveloperCacheScanner(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanAppSafeCaches() async throws -> AppSafeCacheScanResult {
        try await AppCacheProfileScanner(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanHeavyStorage() async throws -> HeavyStorageScanResult {
        try await HeavyStorageScanner(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanOrphanedLeftovers() async throws -> OrphanedLeftoversScanResult {
        try await OrphanedLeftoversScanner(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanApplications() async throws -> AppUninstallerScanResult {
        try await AppUninstallerScanner(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanLargeOldFiles() async throws -> LargeOldIndexResult {
        try await LargeOldFilesIndexer(environment: environment, blocklist: safetyEngine.blocklist).index()
    }

    public func scanDuplicates() async throws -> DuplicateScanResult {
        try await DuplicateFileFinder(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanSimilarPhotos() async throws -> SimilarPhotoScanResult {
        try await SimilarPhotoFinder(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanSpaceLens(rootOverride: URL? = nil) async throws -> SpaceLensResult {
        try await SpaceLensAnalyzer(environment: environment).analyze(rootOverride: rootOverride)
    }

    public func scanLoginItems() async throws -> LoginItemsScanResult {
        try await LoginItemsInspector(environment: environment, safetyEngine: safetyEngine).scan()
    }

    public func scanSecurityAudit() async throws -> PersistenceSecurityAuditResult {
        try await PersistenceSecurityAuditor(environment: environment, safetyEngine: safetyEngine).audit()
    }

    // MARK: - Fast Smart Care Scan (Streams Per-Module Progress)

    /// Fast Smart Care sweep covering System Junk, Dev & App Caches, Heavy Storage, Orphans,
    /// Login Items, and Security Persistence Audit without blocking on full-home Space Lens or Vision photo clustering.
    public func runSmartScan(
        existing: FullScanSnapshot = .empty,
        onProgress: @Sendable (ScanProgressUpdate) -> Void = { _ in }
    ) async throws -> FullScanSnapshot {
        var snap = existing
        let total = 7
        var completed = 0

        try Task.checkCancellation()
        snap.systemJunk = try await scanSystemJunk()
        completed += 1
        onProgress(ScanProgressUpdate(moduleName: "System Junk", completedModules: completed, totalModules: total, discoveredBytes: snap.selectableJunkBytes))

        try Task.checkCancellation()
        snap.developerCaches = try await scanDeveloperCaches()
        completed += 1
        onProgress(ScanProgressUpdate(moduleName: "Developer Caches", completedModules: completed, totalModules: total, discoveredBytes: snap.selectableJunkBytes))

        try Task.checkCancellation()
        snap.appSafeCaches = try await scanAppSafeCaches()
        completed += 1
        onProgress(ScanProgressUpdate(moduleName: "Browser & App Caches", completedModules: completed, totalModules: total, discoveredBytes: snap.selectableJunkBytes))

        try Task.checkCancellation()
        snap.heavyStorage = try await scanHeavyStorage()
        completed += 1
        onProgress(ScanProgressUpdate(moduleName: "Heavy Storage & Backups", completedModules: completed, totalModules: total, discoveredBytes: snap.selectableJunkBytes))

        try Task.checkCancellation()
        snap.orphanedLeftovers = try await scanOrphanedLeftovers()
        completed += 1
        onProgress(ScanProgressUpdate(moduleName: "Orphaned Leftovers", completedModules: completed, totalModules: total, discoveredBytes: snap.selectableJunkBytes))

        try Task.checkCancellation()
        snap.loginItems = try await scanLoginItems()
        completed += 1
        onProgress(ScanProgressUpdate(moduleName: "Login & Launch Items", completedModules: completed, totalModules: total, discoveredBytes: snap.selectableJunkBytes))

        try Task.checkCancellation()
        snap.securityAudit = try await scanSecurityAudit()
        completed += 1
        onProgress(ScanProgressUpdate(moduleName: "Persistence Security Audit", completedModules: completed, totalModules: total, discoveredBytes: snap.selectableJunkBytes))

        snap.scannedAt = Date()
        return snap
    }

    /// Complete all-module sweep (used by automated tests & Demo Sandbox).
    public func runFullScan(
        onProgress: @Sendable (ScanProgressUpdate) -> Void = { _ in }
    ) async throws -> FullScanSnapshot {
        var snap = try await runSmartScan(onProgress: { update in
            onProgress(ScanProgressUpdate(
                moduleName: update.moduleName,
                completedModules: update.completedModules,
                totalModules: 12,
                discoveredBytes: update.discoveredBytes
            ))
        })

        var bytes = snap.selectableJunkBytes

        snap.appUninstaller = try await scanApplications()
        onProgress(ScanProgressUpdate(moduleName: "Applications", completedModules: 8, totalModules: 12, discoveredBytes: bytes))

        snap.largeOldFiles = try await scanLargeOldFiles()
        onProgress(ScanProgressUpdate(moduleName: "Large & Old Files", completedModules: 9, totalModules: 12, discoveredBytes: bytes))

        snap.duplicates = try await scanDuplicates()
        bytes += snap.duplicates.totalReclaimableBytes
        onProgress(ScanProgressUpdate(moduleName: "Exact Duplicates", completedModules: 10, totalModules: 12, discoveredBytes: bytes))

        snap.similarPhotos = try await scanSimilarPhotos()
        bytes += snap.similarPhotos.totalReclaimableBytes
        onProgress(ScanProgressUpdate(moduleName: "Similar Photos (Neural Engine)", completedModules: 11, totalModules: 12, discoveredBytes: bytes))

        snap.spaceLens = try await scanSpaceLens()
        onProgress(ScanProgressUpdate(moduleName: "Space Lens", completedModules: 12, totalModules: 12, discoveredBytes: bytes))

        snap.scannedAt = Date()
        return snap
    }
}
