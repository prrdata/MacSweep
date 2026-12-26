import Foundation
import SafetyCore

/// Represents an installed macOS application bundle and its discovered associated Library artifacts.
/// Nothing is pre-selected for removal — explicit user selection is required for every item.
public struct InstalledAppGroup: Identifiable, Sendable, Equatable {
    public let id: String
    public let displayName: String
    public let bundleIdentifier: String
    public let version: String?
    public let isRunning: Bool
    public let isSystemApp: Bool
    public let appItem: ScanItem
    public let associatedItems: [ScanItem]

    public var allItems: [ScanItem] {
        [appItem] + associatedItems
    }

    public var totalSizeBytes: UInt64 {
        allItems.reduce(0) { $0 + $1.sizeBytes }
    }

    public var formattedTotalSize: String {
        ByteCountFormatter.string(fromByteCount: Int64(min(totalSizeBytes, UInt64(Int64.max))), countStyle: .file)
    }

    public init(
        displayName: String,
        bundleIdentifier: String,
        version: String?,
        isRunning: Bool,
        isSystemApp: Bool,
        appItem: ScanItem,
        associatedItems: [ScanItem]
    ) {
        self.id = "\(bundleIdentifier)::\(appItem.path)"
        self.displayName = displayName
        self.bundleIdentifier = bundleIdentifier
        self.version = version
        self.isRunning = isRunning
        self.isSystemApp = isSystemApp
        self.appItem = appItem
        self.associatedItems = associatedItems
    }
}

public struct AppUninstallerScanResult: Sendable, Equatable {
    public let apps: [InstalledAppGroup]
    public let diagnostics: [ScanDiagnostic]

    public init(apps: [InstalledAppGroup], diagnostics: [ScanDiagnostic]) {
        self.apps = apps
        self.diagnostics = diagnostics
    }
}

/// Discovers `.app` bundles and maps their associated support, cache, preference, container,
/// saved-state, web storage, log, and LaunchAgent files.
public struct AppUninstallerScanner: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    public func scan() async throws -> AppUninstallerScanResult {
        var groups: [InstalledAppGroup] = []
        var diagnostics: [ScanDiagnostic] = []

        let runningApps = safetyEngine.blocklist.processInspector.runningApplications()
        let runningBundleIDs = Set(runningApps.compactMap { $0.bundleIdentifier?.lowercased() })
        let runningBundlePaths = Set(runningApps.compactMap { $0.bundlePath.map { PathCanonicalizer.normalizeExistingRoot($0) } })

        for appDir in environment.applicationDirectories {
            try Task.checkCancellation()
            guard FileManager.default.fileExists(atPath: appDir.path) else { continue }

            let normAppDir = PathCanonicalizer.normalizeExistingRoot(appDir.path)
            let entries: [String]
            do {
                entries = try FileManager.default.contentsOfDirectory(atPath: normAppDir).sorted()
            } catch let err as NSError {
                let severity: ScanDiagnostic.Severity =
                    (err.domain == NSCocoaErrorDomain && err.code == NSFileReadNoPermissionError)
                    ? .permissionDenied
                    : .warning
                diagnostics.append(ScanDiagnostic(path: normAppDir, severity: severity, message: err.localizedDescription))
                continue
            }

            for entry in entries where entry.hasSuffix(".app") {
                try Task.checkCancellation()
                let bundlePath = normAppDir + "/" + entry
                guard case .success(let st) = POSIXInspector.lstatPath(bundlePath), st.entryType == .directory else {
                    continue
                }

                let metadata = readBundleMetadata(at: bundlePath)
                let fallbackName = String(entry.dropLast(".app".count))
                let displayName = metadata.displayName ?? fallbackName
                let bundleID = metadata.bundleIdentifier ?? "unknown.\(fallbackName.lowercased())"
                let isSystemApp = bundleID.lowercased().hasPrefix("com.apple.")
                    || bundlePath.hasPrefix("/System/")
                let isRunning = runningBundleIDs.contains(bundleID.lowercased())
                    || runningBundlePaths.contains(bundlePath)

                let appItem: ScanItem
                if isSystemApp {
                    let size = ContentHasher.measureSizeNoFollow(at: bundlePath)
                    appItem = ScanItem(
                        path: bundlePath,
                        allowedRoot: normAppDir,
                        category: .appBundle,
                        riskBadge: .protected,
                        sizeBytes: size,
                        reason: "Apple system application (\(bundleID)) is protected",
                        fingerprint: nil,
                        associatedBundleID: bundleID,
                        modifiedAt: st.modifiedDate,
                        blockReason: .protectedSystemPath(prefix: "Apple system application (\(bundleID))")
                    )
                } else {
                    let versionNote = metadata.version.map { " v\($0)" } ?? ""
                    appItem = safetyEngine.classifyCandidate(
                        path: bundlePath,
                        allowedRoot: normAppDir,
                        category: .appBundle,
                        defaultRisk: .review,
                        reason: "Application bundle (\(displayName)\(versionNote)) — requires explicit user selection",
                        associatedBundleID: bundleID
                    )
                }

                let associated = discoverAssociatedFiles(
                    bundleID: bundleID,
                    appName: displayName,
                    fallbackFolderName: fallbackName,
                    isSystemApp: isSystemApp,
                    diagnostics: &diagnostics
                )

                groups.append(
                    InstalledAppGroup(
                        displayName: displayName,
                        bundleIdentifier: bundleID,
                        version: metadata.version,
                        isRunning: isRunning,
                        isSystemApp: isSystemApp,
                        appItem: appItem,
                        associatedItems: associated
                    )
                )
            }
        }

        groups.sort { $0.totalSizeBytes > $1.totalSizeBytes }
        return AppUninstallerScanResult(apps: groups, diagnostics: diagnostics)
    }

    private struct BundleMetadata {
        let bundleIdentifier: String?
        let displayName: String?
        let version: String?
    }

    private func readBundleMetadata(at bundlePath: String) -> BundleMetadata {
        let infoPlistPath = bundlePath + "/Contents/Info.plist"
        guard let data = FileManager.default.contents(atPath: infoPlistPath),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else {
            return BundleMetadata(bundleIdentifier: nil, displayName: nil, version: nil)
        }

        let bundleID = plist["CFBundleIdentifier"] as? String
        let displayName = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String)
        let version = (plist["CFBundleShortVersionString"] as? String) ?? (plist["CFBundleVersion"] as? String)
        return BundleMetadata(bundleIdentifier: bundleID, displayName: displayName, version: version)
    }

    private func discoverAssociatedFiles(
        bundleID: String,
        appName: String,
        fallbackFolderName: String,
        isSystemApp: Bool,
        diagnostics: inout [ScanDiagnostic]
    ) -> [ScanItem] {
        let lib = environment.userLibraryDirectory
        var items: [ScanItem] = []
        var seen: Set<String> = []

        func addIfPresent(
            rootSubpath: String,
            itemName: String,
            category: ScanCategory,
            defaultRisk: RiskBadge,
            reason: String
        ) {
            let rootURL = lib.appendingPathComponent(rootSubpath)
            let normRoot = PathCanonicalizer.normalizeExistingRoot(rootURL.path)
            let candidatePath = normRoot + "/" + itemName
            guard seen.insert(candidatePath).inserted else { return }
            guard case .success = POSIXInspector.lstatPath(candidatePath) else { return }

            if isSystemApp {
                let size = ContentHasher.measureSizeNoFollow(at: candidatePath)
                items.append(
                    ScanItem(
                        path: candidatePath,
                        allowedRoot: normRoot,
                        category: category,
                        riskBadge: .protected,
                        sizeBytes: size,
                        reason: "Associated data of protected Apple system application (\(bundleID))",
                        fingerprint: nil,
                        associatedBundleID: bundleID,
                        blockReason: .protectedSystemPath(prefix: "Apple system app data (\(bundleID))")
                    )
                )
                return
            }

            let classified = safetyEngine.classifyCandidate(
                path: candidatePath,
                allowedRoot: normRoot,
                category: category,
                defaultRisk: defaultRisk,
                reason: reason,
                associatedBundleID: bundleID
            )
            items.append(classified)
        }

        let candidateNames = Array(Set([bundleID, appName, fallbackFolderName])).filter { !$0.isEmpty }.sorted()

        for name in candidateNames {
            addIfPresent(
                rootSubpath: "Application Support",
                itemName: name,
                category: .appSupport,
                defaultRisk: .review,
                reason: "Application Support directory matched to \(bundleID)"
            )
            addIfPresent(
                rootSubpath: "Caches",
                itemName: name,
                category: .userCache,
                defaultRisk: .safe,
                reason: "Cache directory matched to \(bundleID)"
            )
            addIfPresent(
                rootSubpath: "Logs",
                itemName: name,
                category: .logFile,
                defaultRisk: .safe,
                reason: "Log directory matched to \(bundleID)"
            )
        }

        addIfPresent(
            rootSubpath: "Preferences",
            itemName: "\(bundleID).plist",
            category: .appPreferences,
            defaultRisk: .review,
            reason: "Preferences plist for \(bundleID)"
        )
        addIfPresent(
            rootSubpath: "Containers",
            itemName: bundleID,
            category: .appContainer,
            defaultRisk: .review,
            reason: "Sandbox container for \(bundleID); contains app data and settings"
        )
        addIfPresent(
            rootSubpath: "Saved Application State",
            itemName: "\(bundleID).savedState",
            category: .appSavedState,
            defaultRisk: .safe,
            reason: "Saved window state for \(bundleID)"
        )
        addIfPresent(
            rootSubpath: "HTTPStorages",
            itemName: bundleID,
            category: .appWebData,
            defaultRisk: .safe,
            reason: "HTTP storage for \(bundleID)"
        )
        addIfPresent(
            rootSubpath: "WebKit",
            itemName: bundleID,
            category: .appWebData,
            defaultRisk: .safe,
            reason: "WebKit cache/storage for \(bundleID)"
        )
        addIfPresent(
            rootSubpath: "Application Scripts",
            itemName: bundleID,
            category: .appSupport,
            defaultRisk: .review,
            reason: "Application Scripts folder for \(bundleID)"
        )

        // Pattern-matched Preferences/ByHost, Group Containers, and LaunchAgents.
        scanMatchingEntries(
            in: lib.appendingPathComponent("Preferences/ByHost"),
            allowedRoot: lib.appendingPathComponent("Preferences").path,
            predicate: { $0.hasPrefix(bundleID + ".") && $0.hasSuffix(".plist") },
            category: .appPreferences,
            defaultRisk: .review,
            reason: "Host-specific preference plist for \(bundleID)",
            bundleID: bundleID,
            isSystemApp: isSystemApp,
            into: &items,
            seen: &seen,
            diagnostics: &diagnostics
        )

        scanMatchingEntries(
            in: lib.appendingPathComponent("Group Containers"),
            allowedRoot: lib.appendingPathComponent("Group Containers").path,
            predicate: { $0.localizedCaseInsensitiveContains(bundleID) },
            category: .appGroupContainer,
            defaultRisk: .review,
            reason: "Shared Group Container matching \(bundleID); verify no companion apps share this data",
            bundleID: bundleID,
            isSystemApp: isSystemApp,
            into: &items,
            seen: &seen,
            diagnostics: &diagnostics
        )

        scanMatchingEntries(
            in: lib.appendingPathComponent("LaunchAgents"),
            allowedRoot: lib.appendingPathComponent("LaunchAgents").path,
            predicate: { $0.hasPrefix(bundleID) && $0.hasSuffix(".plist") },
            category: .appLaunchAgent,
            defaultRisk: .review,
            reason: "User LaunchAgent plist matching \(bundleID); review background job before removing",
            bundleID: bundleID,
            isSystemApp: isSystemApp,
            into: &items,
            seen: &seen,
            diagnostics: &diagnostics
        )

        items.sort { $0.sizeBytes > $1.sizeBytes }
        return items
    }

    private func scanMatchingEntries(
        in directory: URL,
        allowedRoot: String,
        predicate: (String) -> Bool,
        category: ScanCategory,
        defaultRisk: RiskBadge,
        reason: String,
        bundleID: String,
        isSystemApp: Bool,
        into items: inout [ScanItem],
        seen: inout Set<String>,
        diagnostics: inout [ScanDiagnostic]
    ) {
        guard FileManager.default.fileExists(atPath: directory.path) else { return }
        let normDir = PathCanonicalizer.normalizeExistingRoot(directory.path)
        let normRoot = PathCanonicalizer.normalizeExistingRoot(allowedRoot)
        let names: [String]
        do {
            names = try FileManager.default.contentsOfDirectory(atPath: normDir).sorted()
        } catch let err as NSError {
            diagnostics.append(
                ScanDiagnostic(
                    path: normDir,
                    severity: (err.domain == NSCocoaErrorDomain && err.code == NSFileReadNoPermissionError) ? .permissionDenied : .warning,
                    message: err.localizedDescription
                )
            )
            return
        }

        for name in names where predicate(name) {
            let fullPath = normDir + "/" + name
            guard seen.insert(fullPath).inserted else { continue }

            if isSystemApp {
                let size = ContentHasher.measureSizeNoFollow(at: fullPath)
                items.append(
                    ScanItem(
                        path: fullPath,
                        allowedRoot: normRoot,
                        category: category,
                        riskBadge: .protected,
                        sizeBytes: size,
                        reason: "Associated data of protected Apple system application (\(bundleID))",
                        fingerprint: nil,
                        associatedBundleID: bundleID,
                        blockReason: .protectedSystemPath(prefix: "Apple system app data (\(bundleID))")
                    )
                )
            } else {
                let classified = safetyEngine.classifyCandidate(
                    path: fullPath,
                    allowedRoot: normRoot,
                    category: category,
                    defaultRisk: defaultRisk,
                    reason: reason,
                    associatedBundleID: bundleID
                )
                items.append(classified)
            }
        }
    }
}
