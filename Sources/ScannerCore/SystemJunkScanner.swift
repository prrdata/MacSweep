import Foundation
import SafetyCore

/// Result of a System Junk scan, pairing discovered items with non-fatal diagnostics.
public struct SystemJunkScanResult: Sendable, Equatable {
    public let items: [ScanItem]
    public let diagnostics: [ScanDiagnostic]

    public init(items: [ScanItem], diagnostics: [ScanDiagnostic]) {
        self.items = items
        self.diagnostics = diagnostics
    }
}

/// Scans user caches, broken symlinks, opt-in Xcode DerivedData/Archives, safe log files,
/// and unused `.lproj` localization directories (protecting code-signed bundles).
public struct SystemJunkScanner: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    /// Apple system cache entries kept protected by default to avoid disrupting macOS services.
    public static let protectedAppleCacheNames: Set<String> = [
        "com.apple.bird",
        "com.apple.CloudKit",
        "com.apple.TCC",
        "com.apple.nsurlsessiond",
        "com.apple.Safari",
        "CloudKit",
        "GeoServices",
        "FamilyCircle",
        "PassKit",
    ]

    public static let logExtensions: Set<String> = [
        "log", "gz", "ips", "crash", "diag", "txt",
    ]

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    public func scan() async throws -> SystemJunkScanResult {
        var items: [ScanItem] = []
        var diagnostics: [ScanDiagnostic] = []
        var seenPaths: Set<String> = []

        try Task.checkCancellation()
        scanUserCaches(into: &items, diagnostics: &diagnostics, seenPaths: &seenPaths)

        try Task.checkCancellation()
        scanBrokenSymlinks(
            in: environment.userCachesDirectory,
            allowedRoot: environment.userCachesDirectory.path,
            maxDepth: 4,
            into: &items,
            diagnostics: &diagnostics,
            seenPaths: &seenPaths
        )
        scanBrokenSymlinks(
            in: environment.userLogsDirectory,
            allowedRoot: environment.userLogsDirectory.path,
            maxDepth: 4,
            into: &items,
            diagnostics: &diagnostics,
            seenPaths: &seenPaths
        )

        try Task.checkCancellation()
        if environment.includeXcodeDerivedData {
            scanXcodeDirectory(
                directory: environment.xcodeDerivedDataDirectory,
                category: .xcodeDerivedData,
                label: "Xcode DerivedData build cache (opt-in; regenerated on next build)",
                into: &items,
                diagnostics: &diagnostics,
                seenPaths: &seenPaths
            )
        } else {
            diagnostics.append(
                ScanDiagnostic(
                    path: environment.xcodeDerivedDataDirectory.path,
                    severity: .info,
                    message: "Skipped Xcode DerivedData (opt-in disabled by default)"
                )
            )
        }

        try Task.checkCancellation()
        if environment.includeXcodeArchives {
            scanXcodeDirectory(
                directory: environment.xcodeArchivesDirectory,
                category: .xcodeArchive,
                label: "Xcode Archive containing .xcarchive/dSYMs (opt-in; verify symbolication backups first)",
                into: &items,
                diagnostics: &diagnostics,
                seenPaths: &seenPaths
            )
        } else {
            diagnostics.append(
                ScanDiagnostic(
                    path: environment.xcodeArchivesDirectory.path,
                    severity: .info,
                    message: "Skipped Xcode Archives (opt-in disabled by default)"
                )
            )
        }

        try Task.checkCancellation()
        scanLogFiles(into: &items, diagnostics: &diagnostics, seenPaths: &seenPaths)

        try Task.checkCancellation()
        scanUnusedLanguages(into: &items, diagnostics: &diagnostics, seenPaths: &seenPaths)

        items.sort { lhs, rhs in
            if lhs.riskBadge != rhs.riskBadge { return lhs.riskBadge < rhs.riskBadge }
            if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
            return lhs.path < rhs.path
        }

        return SystemJunkScanResult(items: items, diagnostics: diagnostics)
    }

    // MARK: - User Caches

    private func scanUserCaches(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seenPaths: inout Set<String>
    ) {
        let cachesURL = environment.userCachesDirectory
        guard let children = listDirectory(at: cachesURL, diagnostics: &diagnostics) else { return }

        let normRoot = PathCanonicalizer.normalizeExistingRoot(cachesURL.path)

        for name in children {
            if name == ".DS_Store" { continue }
            let childPath = normRoot + "/" + name
            guard seenPaths.insert(childPath).inserted else { continue }

            guard case .success(let st) = POSIXInspector.lstatPath(childPath) else {
                diagnostics.append(
                    ScanDiagnostic(path: childPath, severity: .permissionDenied, message: "Cannot stat cache entry")
                )
                continue
            }

            // Handle symlinks cleanly via SafetyEngine (flags broken in-root symlinks or blocks escapes).
            if st.entryType == .symlink {
                let rawTarget = (try? POSIXInspector.readlinkPath(childPath).get()) ?? "<unreadable>"
                let item = safetyEngine.classifyCandidate(
                    path: childPath,
                    allowedRoot: normRoot,
                    category: .brokenSymlink,
                    defaultRisk: .review,
                    reason: "Symlink inside Library/Caches pointing to '\(rawTarget)'"
                )
                items.append(item)
                continue
            }

            if Self.protectedAppleCacheNames.contains(name) || name.hasPrefix("com.apple.") {
                let size = ContentHasher.measureSizeNoFollow(at: childPath)
                items.append(
                    ScanItem(
                        path: childPath,
                        allowedRoot: normRoot,
                        category: .userCache,
                        riskBadge: .protected,
                        sizeBytes: size,
                        reason: "Protected Apple system service cache (\(name))",
                        fingerprint: nil,
                        associatedBundleID: name.contains(".") ? name : nil,
                        modifiedAt: st.modifiedDate,
                        blockReason: .protectedSystemPath(prefix: "Apple system cache (\(name))")
                    )
                )
                continue
            }

            let inferredBundleID: String? = name.contains(".") ? name : nil
            let latestMod = latestModifiedDate(at: childPath, stat: st)
            let ageDays = daysBetween(latestMod, and: environment.referenceDate)
            let isRecent = ageDays < 1
            let risk: RiskBadge = isRecent ? .review : .safe
            let reason = isRecent
                ? "Recently modified user cache (< 24 hours old); review before moving to Trash"
                : "Stale user application cache in Library/Caches (last modified \(max(0, ageDays)) days ago)"

            let item = safetyEngine.classifyCandidate(
                path: childPath,
                allowedRoot: normRoot,
                category: .userCache,
                defaultRisk: risk,
                reason: reason,
                associatedBundleID: inferredBundleID
            )
            items.append(item)
        }
    }

    // MARK: - Broken Symlinks (Non-Following Walk)

    private func scanBrokenSymlinks(
        in directory: URL,
        allowedRoot: String,
        maxDepth: Int,
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seenPaths: inout Set<String>
    ) {
        let normRoot = PathCanonicalizer.normalizeExistingRoot(allowedRoot)
        walkForSymlinks(
            currentPath: PathCanonicalizer.normalizeExistingRoot(directory.path),
            allowedRoot: normRoot,
            depth: 0,
            maxDepth: maxDepth,
            into: &items,
            diagnostics: &diagnostics,
            seenPaths: &seenPaths
        )
    }

    private func walkForSymlinks(
        currentPath: String,
        allowedRoot: String,
        depth: Int,
        maxDepth: Int,
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seenPaths: inout Set<String>
    ) {
        guard depth <= maxDepth else { return }
        guard let children = listDirectory(at: URL(fileURLWithPath: currentPath), diagnostics: &diagnostics) else {
            return
        }

        for name in children {
            let childPath = currentPath + "/" + name
            guard case .success(let st) = POSIXInspector.lstatPath(childPath) else { continue }

            if st.entryType == .symlink {
                guard seenPaths.insert(childPath).inserted else { continue }
                let rawTarget = (try? POSIXInspector.readlinkPath(childPath).get()) ?? "<unreadable>"
                let followResult = POSIXInspector.statFollowPath(childPath)

                if case .failure(let err) = followResult, err.isNotFound {
                    let item = safetyEngine.classifyCandidate(
                        path: childPath,
                        allowedRoot: allowedRoot,
                        category: .brokenSymlink,
                        defaultRisk: .review,
                        reason: "Broken symlink pointing to missing target '\(rawTarget)'"
                    )
                    items.append(item)
                } else {
                    // Check whether a live or looping symlink escapes the root and surface as Protected if unsafe.
                    let validation = safetyEngine.symlinkGuard.validate(
                        path: childPath,
                        allowedRoot: allowedRoot,
                        allowBrokenSymlink: false
                    )
                    if case .blocked(let blockReason) = validation {
                        items.append(
                            ScanItem(
                                path: childPath,
                                allowedRoot: allowedRoot,
                                category: .brokenSymlink,
                                riskBadge: .protected,
                                sizeBytes: st.sizeBytes,
                                reason: blockReason.description,
                                fingerprint: nil,
                                modifiedAt: st.modifiedDate,
                                blockReason: blockReason
                            )
                        )
                    }
                }
            } else if st.entryType == .directory {
                walkForSymlinks(
                    currentPath: childPath,
                    allowedRoot: allowedRoot,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    into: &items,
                    diagnostics: &diagnostics,
                    seenPaths: &seenPaths
                )
            }
        }
    }

    // MARK: - Opt-In Xcode DerivedData / Archives

    private func scanXcodeDirectory(
        directory: URL,
        category: ScanCategory,
        label: String,
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seenPaths: inout Set<String>
    ) {
        guard let children = listDirectory(at: directory, diagnostics: &diagnostics) else { return }
        let normRoot = PathCanonicalizer.normalizeExistingRoot(directory.path)

        for name in children {
            if name == ".DS_Store" || name == "ModuleCache.noindex" { continue }
            let childPath = normRoot + "/" + name
            guard seenPaths.insert(childPath).inserted else { continue }

            let ageDays: Int
            if case .success(let st) = POSIXInspector.lstatPath(childPath) {
                ageDays = daysBetween(st.modifiedDate, and: environment.referenceDate)
            } else {
                ageDays = 0
            }

            let item = safetyEngine.classifyCandidate(
                path: childPath,
                allowedRoot: normRoot,
                category: category,
                defaultRisk: .review,
                reason: "\(label) — last modified \(max(0, ageDays)) days ago",
                associatedBundleID: "com.apple.dt.Xcode"
            )
            items.append(item)
        }
    }

    // MARK: - Safe Log Files

    private func scanLogFiles(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seenPaths: inout Set<String>
    ) {
        let logsURL = environment.userLogsDirectory
        let normRoot = PathCanonicalizer.normalizeExistingRoot(logsURL.path)
        walkLogs(
            currentPath: normRoot,
            allowedRoot: normRoot,
            depth: 0,
            maxDepth: 4,
            into: &items,
            diagnostics: &diagnostics,
            seenPaths: &seenPaths
        )
    }

    private func walkLogs(
        currentPath: String,
        allowedRoot: String,
        depth: Int,
        maxDepth: Int,
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seenPaths: inout Set<String>
    ) {
        guard depth <= maxDepth else { return }
        guard let children = listDirectory(at: URL(fileURLWithPath: currentPath), diagnostics: &diagnostics) else {
            return
        }

        for name in children {
            let childPath = currentPath + "/" + name
            guard case .success(let st) = POSIXInspector.lstatPath(childPath) else { continue }

            if st.entryType == .directory {
                walkLogs(
                    currentPath: childPath,
                    allowedRoot: allowedRoot,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    into: &items,
                    diagnostics: &diagnostics,
                    seenPaths: &seenPaths
                )
            } else if st.entryType == .regularFile {
                let ext = URL(fileURLWithPath: childPath).pathExtension.lowercased()
                guard Self.logExtensions.contains(ext) else { continue }
                guard seenPaths.insert(childPath).inserted else { continue }

                let ageDays = daysBetween(st.modifiedDate, and: environment.referenceDate)
                let isOld = ageDays >= environment.staleLogAgeDays
                let risk: RiskBadge = isOld ? .safe : .review
                let reason = isOld
                    ? "Rotated/old log file in Library/Logs (modified \(ageDays) days ago)"
                    : "Recent log file in Library/Logs (modified \(max(0, ageDays)) days ago); review before removing"

                let item = safetyEngine.classifyCandidate(
                    path: childPath,
                    allowedRoot: allowedRoot,
                    category: .logFile,
                    defaultRisk: risk,
                    reason: reason
                )
                items.append(item)
            }
        }
    }

    // MARK: - Unused Language (.lproj) Files (Code-Signature Safe)

    private func scanUnusedLanguages(
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seenPaths: inout Set<String>
    ) {
        let keptCodes = normalizedPreferredLanguageCodes()

        for rootURL in environment.languageScanRoots {
            let normRoot = PathCanonicalizer.normalizeExistingRoot(rootURL.path)
            walkLanguages(
                currentPath: normRoot,
                allowedRoot: normRoot,
                keptCodes: keptCodes,
                depth: 0,
                maxDepth: 5,
                into: &items,
                diagnostics: &diagnostics,
                seenPaths: &seenPaths
            )
        }
    }

    private func walkLanguages(
        currentPath: String,
        allowedRoot: String,
        keptCodes: Set<String>,
        depth: Int,
        maxDepth: Int,
        into items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        seenPaths: inout Set<String>
    ) {
        guard depth <= maxDepth else { return }
        guard let children = listDirectory(at: URL(fileURLWithPath: currentPath), diagnostics: &diagnostics) else {
            return
        }

        for name in children {
            let childPath = currentPath + "/" + name
            guard case .success(let st) = POSIXInspector.lstatPath(childPath) else { continue }
            guard st.entryType == .directory else { continue }

            if name.lowercased().hasSuffix(".lproj") {
                let langRaw = String(name.dropLast(".lproj".count)).lowercased()
                let primaryCode = langRaw.split(whereSeparator: { $0 == "-" || $0 == "_" }).first.map(String.init) ?? langRaw
                if langRaw == "base" || langRaw == "en" || langRaw == "english" || keptCodes.contains(langRaw) || keptCodes.contains(primaryCode) {
                    continue
                }

                guard seenPaths.insert(childPath).inserted else { continue }

                // macOS code-signature safety: never mutate .lproj inside signed bundles.
                if let signedBundle = HardBlocklist.enclosingSignedBundlePath(for: childPath) {
                    let size = ContentHasher.measureSizeNoFollow(at: childPath)
                    items.append(
                        ScanItem(
                            path: childPath,
                            allowedRoot: allowedRoot,
                            category: .unusedLanguage,
                            riskBadge: .protected,
                            sizeBytes: size,
                            reason: "Inside code-signed bundle (\(URL(fileURLWithPath: signedBundle).lastPathComponent)); removing would invalidate macOS code signature",
                            fingerprint: nil,
                            modifiedAt: st.modifiedDate,
                            blockReason: .codeSignedBundleResource(detail: signedBundle)
                        )
                    )
                } else {
                    let item = safetyEngine.classifyCandidate(
                        path: childPath,
                        allowedRoot: allowedRoot,
                        category: .unusedLanguage,
                        defaultRisk: .review,
                        reason: "Unused standalone localization directory (\(name)) outside preferred languages"
                    )
                    items.append(item)
                }
            } else {
                walkLanguages(
                    currentPath: childPath,
                    allowedRoot: allowedRoot,
                    keptCodes: keptCodes,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    into: &items,
                    diagnostics: &diagnostics,
                    seenPaths: &seenPaths
                )
            }
        }
    }

    private func normalizedPreferredLanguageCodes() -> Set<String> {
        var codes: Set<String> = ["en", "base", "english"]
        for pref in environment.preferredLanguages {
            let lower = pref.lowercased()
            codes.insert(lower)
            if let primary = lower.split(whereSeparator: { $0 == "-" || $0 == "_" }).first {
                codes.insert(String(primary))
            }
        }
        return codes
    }

    // MARK: - Helpers

    private func listDirectory(at url: URL, diagnostics: inout [ScanDiagnostic]) -> [String]? {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return nil }
        do {
            return try fm.contentsOfDirectory(atPath: url.path).sorted()
        } catch let err as NSError {
            let severity: ScanDiagnostic.Severity =
                (err.domain == NSCocoaErrorDomain && err.code == NSFileReadNoPermissionError)
                ? .permissionDenied
                : .warning
            diagnostics.append(
                ScanDiagnostic(path: url.path, severity: severity, message: err.localizedDescription)
            )
            return nil
        }
    }

    private func daysBetween(_ older: Date, and reference: Date) -> Int {
        Int(reference.timeIntervalSince(older) / 86_400.0)
    }

    private func latestModifiedDate(at path: String, stat: POSIXStatInfo) -> Date {
        var latest = stat.modifiedDate
        guard stat.entryType == .directory,
              let children = try? FileManager.default.contentsOfDirectory(atPath: path)
        else {
            return latest
        }
        for name in children.prefix(64) {
            if case .success(let childStat) = POSIXInspector.lstatPath(path + "/" + name) {
                if childStat.modifiedDate > latest {
                    latest = childStat.modifiedDate
                }
            }
        }
        return latest
    }
}
