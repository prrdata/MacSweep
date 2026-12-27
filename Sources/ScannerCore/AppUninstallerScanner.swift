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

    /// Protected or overly generic folder names that MUST NEVER be matched by `appName`/`fallbackFolderName` heuristics.
    public static let forbiddenAssociationNames: Set<String> = [
        "macsweep",
        "apple",
        "mobilesync",
        "addressbook",
        "clouddocs",
        "crashreporter",
        "mail",
        "notes",
        "calendar",
        "safari",
        "dock",
        "knowledge",
        "google",
        "adobe",
        "microsoft",
        "1password",
        "bitwarden",
    ]

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    /// Strictly validates a `CFBundleIdentifier` before allowing it to drive `~/Library` associations.
    /// Rejects empty, whitespace, `< 6` chars, `< 3` dot segments, `/`, `..`, NUL, or any non-`[A-Za-z0-9._-]` character.
    public static func isValidBundleIdentifier(_ raw: String) -> Bool {
        guard raw.count >= 6 else { return false }
        guard !raw.contains("/"), !raw.contains(".."), !raw.contains("\0") else { return false }
        for scalar in raw.unicodeScalars {
            let v = scalar.value
            let isAlphaNum = (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x5A) || (v >= 0x61 && v <= 0x7A)
            let isAllowedPunct = (v == 0x2E) || (v == 0x5F) || (v == 0x2D) // '.', '_', '-'
            if !isAlphaNum && !isAllowedPunct {
                return false
            }
        }
        let segments = raw.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count >= 3 else { return false }
        return segments.allSatisfy { !$0.isEmpty }
    }

    /// Strictly validates an app display name or folder name before allowing `~/Library/<Dir>/<name>` lookups.
    public static func isSafeAssociationFolderName(_ raw: String) -> Bool {
        guard raw.count >= 3 else { return false }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed == raw else { return false }
        guard raw != ".", raw != "..", !raw.hasPrefix(".") else { return false }
        guard !raw.contains("/"), !raw.contains("\0"), !raw.contains("..") else { return false }
        let lower = raw.lowercased()
        if forbiddenAssociationNames.contains(lower) { return false }
        if lower.hasPrefix("com.apple.") || lower.hasPrefix("group.com.apple.") { return false }
        return true
    }

    public func scan() async throws -> AppUninstallerScanResult {
        var groups: [InstalledAppGroup] = []
        var diagnostics: [ScanDiagnostic] = []

        let runningApps = safetyEngine.blocklist.processInspector.runningApplications()
        let runningBundleIDs = Set(runningApps.compactMap { $0.bundleIdentifier?.lowercased() })
        let normHome = PathCanonicalizer.normalizeExistingRoot(environment.homeDirectory.path)

        for appDir in environment.applicationDirectories {
            try Task.checkCancellation()

            let normAppDir: String
            switch ScanEnvironment.verifyDirectoryRootNoSymlink(at: appDir.path, relativeTo: normHome) {
            case .directory(let verified):
                normAppDir = verified
            case .missing:
                continue
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to scan symlinked Applications directory (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .notADirectory:
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            }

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

                let validatedBundleID: String? = metadata.bundleIdentifier.flatMap {
                    Self.isValidBundleIdentifier($0) ? $0 : nil
                }
                let displayBundleID = validatedBundleID ?? "unknown.\(fallbackName.lowercased())"

                let isInSystemLocation = PathCanonicalizer.isEqualOrInside(path: bundlePath, prefix: "/System")
                    || PathCanonicalizer.isEqualOrInside(path: bundlePath, prefix: "/System/Applications")
                let hasAppleBundleID = (metadata.bundleIdentifier?.lowercased().hasPrefix("com.apple.") ?? false)
                let isAppleSignedUnreadable: Bool = {
                    guard metadata.bundleIdentifier == nil else { return false }
                    let bundleURL = URL(fileURLWithPath: bundlePath)
                    guard HardBlocklist.isBundleCodeSigned(at: bundleURL) else { return false }
                    if case .appleSigned = PersistenceSecurityAuditor.verifyBinarySignature(at: bundlePath) {
                        return true
                    }
                    return false
                }()
                let isSystemApp = isInSystemLocation || hasAppleBundleID || isAppleSignedUnreadable

                // Detect running main app OR any running nested helper / executable inside the `.app` bundle.
                var matchingRunningBundleIDs: [String] = []
                if let validID = validatedBundleID, runningBundleIDs.contains(validID.lowercased()) {
                    matchingRunningBundleIDs.append(validID)
                }
                var isRunningByProcessPath = false
                for runningApp in runningApps {
                    var matchedPath = false
                    if let bp = runningApp.bundlePath, !bp.isEmpty {
                        let normBP = PathCanonicalizer.normalizeExistingRoot(bp)
                        if PathCanonicalizer.isEqualOrInside(path: normBP, prefix: bundlePath) {
                            matchedPath = true
                        }
                    }
                    if !matchedPath, let ep = runningApp.executablePath, !ep.isEmpty {
                        let normEP = PathCanonicalizer.normalizeExistingRoot(ep)
                        if PathCanonicalizer.isEqualOrInside(path: normEP, prefix: bundlePath) {
                            matchedPath = true
                        }
                    }
                    if matchedPath {
                        isRunningByProcessPath = true
                        if let rid = runningApp.bundleIdentifier, !rid.isEmpty,
                           !matchingRunningBundleIDs.contains(where: { $0.caseInsensitiveCompare(rid) == .orderedSame })
                        {
                            matchingRunningBundleIDs.append(rid)
                        }
                    }
                }
                let isRunning = !matchingRunningBundleIDs.isEmpty || isRunningByProcessPath
                var guardedBundleIDs = matchingRunningBundleIDs
                if let validID = validatedBundleID,
                   !guardedBundleIDs.contains(where: { $0.caseInsensitiveCompare(validID) == .orderedSame })
                {
                    guardedBundleIDs.insert(validID, at: 0)
                }

                let appItem: ScanItem
                if isSystemApp {
                    let size = ContentHasher.measureSizeNoFollow(at: bundlePath)
                    appItem = ScanItem(
                        path: bundlePath,
                        allowedRoot: normAppDir,
                        category: .appBundle,
                        riskBadge: .protected,
                        sizeBytes: size,
                        reason: "Apple system application (\(displayBundleID)) is protected",
                        fingerprint: nil,
                        associatedBundleID: displayBundleID,
                        modifiedAt: st.modifiedDate,
                        blockReason: .protectedSystemPath(prefix: "Apple system application (\(displayBundleID))")
                    )
                } else {
                    let versionNote = metadata.version.map { " v\($0)" } ?? ""
                    let classified = safetyEngine.classifyCandidate(
                        path: bundlePath,
                        allowedRoot: normAppDir,
                        category: .appBundle,
                        defaultRisk: .review,
                        reason: "Application bundle (\(displayName)\(versionNote)) — requires explicit user selection",
                        associatedBundleID: validatedBundleID,
                        associatedBundleIDs: guardedBundleIDs
                    )
                    if isRunning && classified.riskBadge != .protected {
                        appItem = ScanItem(
                            path: classified.path,
                            allowedRoot: classified.allowedRoot,
                            category: .appBundle,
                            riskBadge: .protected,
                            sizeBytes: classified.sizeBytes,
                            reason: SafetyBlockReason.runningApplication(bundleOrPath: displayBundleID).description,
                            fingerprint: nil,
                            associatedBundleID: validatedBundleID,
                            associatedBundleIDs: guardedBundleIDs,
                            modifiedAt: classified.modifiedAt,
                            blockReason: .runningApplication(bundleOrPath: displayBundleID)
                        )
                    } else {
                        appItem = classified
                    }
                }

                let associated = discoverAssociatedFiles(
                    validatedBundleID: validatedBundleID,
                    displayBundleID: displayBundleID,
                    appName: displayName,
                    fallbackFolderName: fallbackName,
                    isSystemApp: isSystemApp,
                    isRunning: isRunning,
                    guardedBundleIDs: guardedBundleIDs,
                    diagnostics: &diagnostics
                )

                groups.append(
                    InstalledAppGroup(
                        displayName: displayName,
                        bundleIdentifier: displayBundleID,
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
        guard let data = SafeFileReader.readRegularFile(at: infoPlistPath),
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
        validatedBundleID: String?,
        displayBundleID: String,
        appName: String,
        fallbackFolderName: String,
        isSystemApp: Bool,
        isRunning: Bool,
        guardedBundleIDs: [String],
        diagnostics: inout [ScanDiagnostic]
    ) -> [ScanItem] {
        var items: [ScanItem] = []
        var seen: Set<String> = []

        func isAppleProtectedTargetName(_ name: String) -> Bool {
            let lower = name.lowercased()
            return lower.hasPrefix("com.apple.") || lower.hasPrefix("group.com.apple.")
        }

        func resolveSafeLibrarySubdir(_ subpath: String) -> String? {
            switch environment.safeSubdirectoryPath(relativeToHome: "Library/" + subpath) {
            case .directory(let verified):
                return verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked Library/\(subpath) directory (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                return nil
            case .missing, .notADirectory, .permissionDenied:
                return nil
            }
        }

        func classifyAssociatedItem(
            candidatePath: String,
            normRoot: String,
            category: ScanCategory,
            defaultRisk: RiskBadge,
            reason: String
        ) -> ScanItem {
            if isSystemApp {
                let size = ContentHasher.measureSizeNoFollow(at: candidatePath)
                return ScanItem(
                    path: candidatePath,
                    allowedRoot: normRoot,
                    category: category,
                    riskBadge: .protected,
                    sizeBytes: size,
                    reason: "Associated data of protected Apple system application (\(displayBundleID))",
                    fingerprint: nil,
                    associatedBundleID: displayBundleID,
                    blockReason: .protectedSystemPath(prefix: "Apple system app data (\(displayBundleID))")
                )
            }

            if isRunning {
                let size = ContentHasher.measureSizeNoFollow(at: candidatePath)
                return ScanItem(
                    path: candidatePath,
                    allowedRoot: normRoot,
                    category: category,
                    riskBadge: .protected,
                    sizeBytes: size,
                    reason: SafetyBlockReason.runningApplication(bundleOrPath: displayBundleID).description,
                    fingerprint: nil,
                    associatedBundleID: validatedBundleID,
                    associatedBundleIDs: guardedBundleIDs,
                    blockReason: .runningApplication(bundleOrPath: displayBundleID)
                )
            }

            return safetyEngine.classifyCandidate(
                path: candidatePath,
                allowedRoot: normRoot,
                category: category,
                defaultRisk: defaultRisk,
                reason: reason,
                associatedBundleID: validatedBundleID,
                associatedBundleIDs: guardedBundleIDs
            )
        }

        func addIfPresent(
            rootSubpath: String,
            itemName: String,
            category: ScanCategory,
            defaultRisk: RiskBadge,
            reason: String
        ) {
            guard !itemName.isEmpty,
                  itemName != ".",
                  itemName != "..",
                  !itemName.contains("/"),
                  !itemName.contains("\0"),
                  !itemName.contains("..")
            else { return }
            if !isSystemApp && isAppleProtectedTargetName(itemName) { return }

            guard let normRoot = resolveSafeLibrarySubdir(rootSubpath) else { return }
            let candidatePath = normRoot + "/" + itemName
            let compareKey = PathCanonicalizer.canonicalCompareKey(candidatePath)
            guard seen.insert(compareKey).inserted else { return }
            guard case .success = POSIXInspector.lstatPath(candidatePath) else { return }

            items.append(
                classifyAssociatedItem(
                    candidatePath: candidatePath,
                    normRoot: normRoot,
                    category: category,
                    defaultRisk: defaultRisk,
                    reason: reason
                )
            )
        }

        // Build strictly validated folder match candidates.
        var candidateFolderNames: [String] = []
        if let validID = validatedBundleID {
            candidateFolderNames.append(validID)
        }
        if Self.isSafeAssociationFolderName(appName), !candidateFolderNames.contains(appName) {
            candidateFolderNames.append(appName)
        }
        if Self.isSafeAssociationFolderName(fallbackFolderName), !candidateFolderNames.contains(fallbackFolderName) {
            candidateFolderNames.append(fallbackFolderName)
        }
        candidateFolderNames.sort()

        for name in candidateFolderNames {
            addIfPresent(
                rootSubpath: "Application Support",
                itemName: name,
                category: .appSupport,
                defaultRisk: .review,
                reason: "Application Support directory matched to \(displayBundleID)"
            )
            addIfPresent(
                rootSubpath: "Caches",
                itemName: name,
                category: .userCache,
                defaultRisk: .safe,
                reason: "Cache directory matched to \(displayBundleID)"
            )
            addIfPresent(
                rootSubpath: "Logs",
                itemName: name,
                category: .logFile,
                defaultRisk: .safe,
                reason: "Log directory matched to \(displayBundleID)"
            )
        }

        // Bundle-ID-scoped lookups require a strictly validated CFBundleIdentifier.
        if let bundleID = validatedBundleID {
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
            let lowerBundleID = bundleID.lowercased()

            scanMatchingEntries(
                relativeDirSubpath: "Preferences/ByHost",
                relativeAllowedRootSubpath: "Preferences",
                predicate: { name in
                    let lower = name.lowercased()
                    if !isSystemApp && isAppleProtectedTargetName(name) { return false }
                    return lower.hasPrefix(lowerBundleID + ".") && lower.hasSuffix(".plist")
                },
                category: .appPreferences,
                defaultRisk: .review,
                reason: "Host-specific preference plist for \(bundleID)",
                classify: classifyAssociatedItem,
                into: &items,
                seen: &seen,
                diagnostics: &diagnostics
            )

            scanMatchingEntries(
                relativeDirSubpath: "Group Containers",
                relativeAllowedRootSubpath: "Group Containers",
                predicate: { entry in
                    let lower = entry.lowercased()
                    if !isSystemApp && isAppleProtectedTargetName(entry) { return false }
                    return lower == "group.\(lowerBundleID)"
                        || lower == lowerBundleID
                        || lower.hasSuffix(".\(lowerBundleID)")
                        || lower.contains(".\(lowerBundleID).")
                },
                category: .appGroupContainer,
                defaultRisk: .review,
                reason: "Shared Group Container matching \(bundleID); verify no companion apps share this data",
                classify: classifyAssociatedItem,
                into: &items,
                seen: &seen,
                diagnostics: &diagnostics
            )

            scanMatchingEntries(
                relativeDirSubpath: "LaunchAgents",
                relativeAllowedRootSubpath: "LaunchAgents",
                predicate: { name in
                    let lower = name.lowercased()
                    if !isSystemApp && isAppleProtectedTargetName(name) { return false }
                    return lower == "\(lowerBundleID).plist"
                        || (lower.hasPrefix("\(lowerBundleID).") && lower.hasSuffix(".plist"))
                },
                category: .appLaunchAgent,
                defaultRisk: .review,
                reason: "User LaunchAgent plist matching \(bundleID); review background job before removing",
                classify: classifyAssociatedItem,
                into: &items,
                seen: &seen,
                diagnostics: &diagnostics
            )
        }

        items.sort { $0.sizeBytes > $1.sizeBytes }
        return items
    }

    private func scanMatchingEntries(
        relativeDirSubpath: String,
        relativeAllowedRootSubpath: String,
        predicate: (String) -> Bool,
        category: ScanCategory,
        defaultRisk: RiskBadge,
        reason: String,
        classify: (String, String, ScanCategory, RiskBadge, String) -> ScanItem,
        into items: inout [ScanItem],
        seen: inout Set<String>,
        diagnostics: inout [ScanDiagnostic]
    ) {
        let normDir: String
        switch environment.safeSubdirectoryPath(relativeToHome: "Library/" + relativeDirSubpath) {
        case .directory(let verified):
            normDir = verified
        case .symlinkBlocked(let blockedPath, let rawTarget):
            diagnostics.append(
                ScanDiagnostic(
                    path: blockedPath,
                    severity: .warning,
                    message: "Refused to traverse symlinked Library/\(relativeDirSubpath) (target: '\(rawTarget ?? "unknown")')"
                )
            )
            return
        case .missing, .notADirectory:
            return
        case .permissionDenied(let deniedPath, let detail):
            diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
            return
        }

        let normRoot: String
        switch environment.safeSubdirectoryPath(relativeToHome: "Library/" + relativeAllowedRootSubpath) {
        case .directory(let verified):
            normRoot = verified
        default:
            return
        }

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
            let compareKey = PathCanonicalizer.canonicalCompareKey(fullPath)
            guard seen.insert(compareKey).inserted else { continue }
            items.append(classify(fullPath, normRoot, category, defaultRisk, reason))
        }
    }
}
