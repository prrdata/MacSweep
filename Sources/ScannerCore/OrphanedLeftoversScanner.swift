import Foundation
import SafetyCore
#if canImport(AppKit)
import AppKit
#endif

public struct OrphanedLeftoversScanResult: Sendable, Equatable {
    public let items: [ScanItem]
    public let diagnostics: [ScanDiagnostic]

    public var totalSelectableBytes: UInt64 {
        items.filter(\.isSelectableForTrash).reduce(0) { $0 + $1.sizeBytes }
    }

    public init(items: [ScanItem], diagnostics: [ScanDiagnostic]) {
        self.items = items
        self.diagnostics = diagnostics
    }
}

/// Conservatively discovers orphaned Library leftovers belonging to previously uninstalled apps
/// by comparing reverse-DNS entries in `~/Library` against currently installed `.app` bundles.
/// Always marks findings as `Review` (never auto-selected) and protects Apple, running, and vendor system folders.
public struct OrphanedLeftoversScanner: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    /// Well-known system, runtime, and cross-app vendor prefixes excluded from orphan heuristics to prevent false positives.
    public static let excludedVendorPrefixes: [String] = [
        "com.apple.",
        "group.com.apple.",
        "apple.",
        "com.local.macsweep",
        "org.swift.",
        "com.google.keystone",
        "com.microsoft.autoupdate",
    ]

    public static let excludedExactNames: Set<String> = [
        "apple", "cloudkit", "clouddocs", "crashreporter", "geoservices",
        "homebrew", "macsweep", "mobilesync", "syncservices", "addressbook",
        "dock", "knowledge", "metadata", "pip", "uv", "yarn", "cocoapods",
    ]

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    public func scan() async throws -> OrphanedLeftoversScanResult {
        var items: [ScanItem] = []
        var diagnostics: [ScanDiagnostic] = []
        var seen: Set<String> = []

        let installedIdentifiers = collectInstalledAppIdentifiers()
        let runningIDs = Set(
            safetyEngine.blocklist.processInspector.runningApplications()
                .compactMap { $0.bundleIdentifier?.lowercased() }
        )

        let searchTargets: [(subpath: String, stripSuffix: String?)] = [
            ("Application Support", nil),
            ("Caches", nil),
            ("Containers", nil),
            ("Saved Application State", ".savedState"),
            ("Preferences", ".plist"),
        ]

        for target in searchTargets {
            try Task.checkCancellation()
            let normRoot: String
            switch environment.safeSubdirectoryPath(relativeToHome: "Library/" + target.subpath) {
            case .directory(let verified):
                normRoot = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked Library/\(target.subpath) (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            let entries: [String]
            do {
                entries = try FileManager.default.contentsOfDirectory(atPath: normRoot).sorted()
            } catch let err as NSError {
                diagnostics.append(
                    ScanDiagnostic(
                        path: normRoot,
                        severity: (err.domain == NSCocoaErrorDomain && err.code == NSFileReadNoPermissionError) ? .permissionDenied : .warning,
                        message: err.localizedDescription
                    )
                )
                continue
            }

            for entry in entries {
                if entry.hasPrefix(".") { continue }
                let candidateBundleID: String
                if let suffix = target.stripSuffix {
                    guard entry.hasSuffix(suffix) else { continue }
                    candidateBundleID = String(entry.dropLast(suffix.count))
                } else {
                    candidateBundleID = entry
                }

                // Conservative heuristic: only consider well-formed reverse-DNS identifiers (at least 3 dot segments, e.g. com.vendor.app)
                // to avoid false positives on generic folders or CLI tools.
                guard isReverseDNSBundleID(candidateBundleID) else { continue }

                let lowerID = candidateBundleID.lowercased()
                if Self.excludedExactNames.contains(lowerID) { continue }
                if Self.excludedVendorPrefixes.contains(where: { lowerID.hasPrefix($0) }) { continue }
                if installedIdentifiers.contains(lowerID) { continue }
                if runningIDs.contains(lowerID) { continue }

                // Also skip if any installed app shares this exact bundle prefix (e.g., helper/extension of an installed app).
                if installedIdentifiers.contains(where: { lowerID.hasPrefix($0 + ".") || $0.hasPrefix(lowerID + ".") }) {
                    continue
                }

                #if canImport(AppKit)
                // On live macOS scans, verify with LaunchServices so apps installed in non-standard
                // locations (e.g. Homebrew Caskroom, ~/Desktop, external volumes) are never misclassified as orphaned.
                if environment.queryLiveSystemCommands,
                   NSWorkspace.shared.urlForApplication(withBundleIdentifier: candidateBundleID) != nil
                {
                    continue
                }
                #endif

                let fullPath = normRoot + "/" + entry
                guard seen.insert(fullPath).inserted else { continue }
                guard case .success(let st) = POSIXInspector.lstatPath(fullPath) else { continue }

                let latestMod = latestModifiedDateForCandidate(
                    at: fullPath,
                    stat: st,
                    isContainer: target.subpath == "Containers"
                )
                let ageDays = max(0, Int(environment.referenceDate.timeIntervalSince(latestMod) / 86_400.0))
                guard ageDays >= environment.orphanMinAgeDays else { continue }

                let item = safetyEngine.classifyCandidate(
                    path: fullPath,
                    allowedRoot: normRoot,
                    category: .orphanedLeftover,
                    defaultRisk: .review,
                    reason: "No installed .app matches '\(candidateBundleID)' (unmodified for \(ageDays) days in Library/\(target.subpath)); review before removing",
                    associatedBundleID: candidateBundleID
                )
                items.append(item)
            }
        }

        items.sort { $0.sizeBytes > $1.sizeBytes }
        return OrphanedLeftoversScanResult(items: items, diagnostics: diagnostics)
    }

    private func collectInstalledAppIdentifiers() -> Set<String> {
        var ids: Set<String> = []
        let isLiveApps = environment.applicationDirectories.contains(where: { $0.path == "/Applications" })

        var appRoots = environment.applicationDirectories
        if isLiveApps {
            appRoots.append(URL(fileURLWithPath: "/System/Applications"))
        }

        for dir in appRoots {
            collectBundleIDsRecursively(in: dir.path, depth: 0, maxDepth: 3, into: &ids)
        }

        // Also inspect PreferencePanes (`~/Library/PreferencePanes` and live `/Library/PreferencePanes`).
        var prefPaneDirs: [String] = [
            environment.userLibraryDirectory.appendingPathComponent("PreferencePanes").path,
        ]
        if isLiveApps {
            prefPaneDirs.append("/Library/PreferencePanes")
        }
        for paneDir in prefPaneDirs {
            guard case .success(let entries) = FastDirectoryWalker.listDirectory(at: paneDir) else { continue }
            for entry in entries where entry.entryType == .directory && entry.name.lowercased().hasSuffix(".prefpane") {
                if let bid = readBundleIdentifier(at: paneDir + "/" + entry.name) {
                    ids.insert(bid)
                }
            }
        }

        return ids
    }

    /// Walks application roots up to `maxDepth` (catching `/Applications/Utilities`, JetBrains, Setapp, Adobe subfolders)
    /// without following symlinks, and extracts bundle IDs from both top-level `.app` bundles and embedded helpers.
    private func collectBundleIDsRecursively(
        in dirPath: String,
        depth: Int,
        maxDepth: Int,
        into ids: inout Set<String>
    ) {
        guard depth < maxDepth else { return }
        guard case .success(let entries) = FastDirectoryWalker.listDirectory(at: dirPath) else { return }

        for entry in entries where entry.entryType == .directory && !entry.name.hasPrefix(".") {
            let childPath = dirPath + "/" + entry.name
            if entry.name.hasSuffix(".app") {
                if let bid = readBundleIdentifier(at: childPath) {
                    ids.insert(bid)
                }
                collectEmbeddedBundleIDs(inAppBundle: childPath, into: &ids)
            } else {
                collectBundleIDsRecursively(in: childPath, depth: depth + 1, maxDepth: maxDepth, into: &ids)
            }
        }
    }

    private func collectEmbeddedBundleIDs(inAppBundle appPath: String, into ids: inout Set<String>) {
        let embeddedContainers: [(relDir: String, suffix: String)] = [
            ("Contents/Library/LoginItems", ".app"),
            ("Contents/Applications", ".app"),
            ("Contents/PlugIns", ".appex"),
            ("Contents/XPCServices", ".xpc"),
        ]
        for container in embeddedContainers {
            let containerPath = appPath + "/" + container.relDir
            guard case .success(let entries) = FastDirectoryWalker.listDirectory(at: containerPath) else { continue }
            for entry in entries where entry.entryType == .directory && entry.name.lowercased().hasSuffix(container.suffix) {
                if let bid = readBundleIdentifier(at: containerPath + "/" + entry.name) {
                    ids.insert(bid)
                }
            }
        }
    }

    private func readBundleIdentifier(at bundlePath: String) -> String? {
        let infoPath = bundlePath + "/Contents/Info.plist"
        guard let data = SafeFileReader.readRegularFile(at: infoPath),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let bid = plist["CFBundleIdentifier"] as? String,
              !bid.isEmpty
        else {
            return nil
        }
        return bid.lowercased()
    }

    /// Computes latest modification timestamp for a leftover candidate, inspecting deeper inside
    /// `Containers/<id>/Data` (up to depth 2) so active sandboxed apps are never misclassified as stale.
    private func latestModifiedDateForCandidate(
        at path: String,
        stat: POSIXStatInfo,
        isContainer: Bool
    ) -> Date {
        var latest = stat.modifiedDate
        guard stat.entryType == .directory else { return latest }

        if case .success(let topEntries) = FastDirectoryWalker.listDirectory(at: path) {
            for entry in topEntries.prefix(64) {
                if entry.modifiedDate > latest {
                    latest = entry.modifiedDate
                }
            }
        }

        if isContainer {
            let dataPath = path + "/Data"
            if case .success(let dataStat) = POSIXInspector.lstatPath(dataPath),
               dataStat.entryType == .directory
            {
                if dataStat.modifiedDate > latest {
                    latest = dataStat.modifiedDate
                }
                scanDirectoryMtime(at: dataPath, depth: 0, maxDepth: 2, latest: &latest)
            }
        }

        return latest
    }

    private func scanDirectoryMtime(at dirPath: String, depth: Int, maxDepth: Int, latest: inout Date) {
        guard depth < maxDepth else { return }
        guard case .success(let entries) = FastDirectoryWalker.listDirectory(at: dirPath) else { return }
        for entry in entries.prefix(48) {
            if entry.modifiedDate > latest {
                latest = entry.modifiedDate
            }
            if entry.entryType == .directory && !entry.name.hasPrefix(".") {
                scanDirectoryMtime(
                    at: dirPath + "/" + entry.name,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    latest: &latest
                )
            }
        }
    }

    private func isReverseDNSBundleID(_ value: String) -> Bool {
        let parts = value.split(separator: ".")
        guard parts.count >= 3 else { return false }
        let knownTLDs: Set<String> = ["com", "org", "io", "net", "app", "dev", "co", "ai", "me", "ch", "de", "uk", "edu", "gov"]
        guard let first = parts.first, knownTLDs.contains(first.lowercased()) else { return false }
        return parts.allSatisfy { !$0.isEmpty && !$0.contains(" ") }
    }
}
