import Foundation
import SafetyCore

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
            let dirURL = environment.userLibraryDirectory.appendingPathComponent(target.subpath)
            guard FileManager.default.fileExists(atPath: dirURL.path) else { continue }
            let normRoot = PathCanonicalizer.normalizeExistingRoot(dirURL.path)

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

                let fullPath = normRoot + "/" + entry
                guard seen.insert(fullPath).inserted else { continue }
                guard case .success(let st) = POSIXInspector.lstatPath(fullPath) else { continue }

                let ageDays = max(0, Int(environment.referenceDate.timeIntervalSince(st.modifiedDate) / 86_400.0))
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
        var dirs = environment.applicationDirectories
        let sysApps = URL(fileURLWithPath: "/System/Applications")
        // Only check /System/Applications when scanning a real live environment (not synthetic temp roots).
        if environment.applicationDirectories.contains(where: { $0.path == "/Applications" }) {
            dirs.append(sysApps)
        }

        for dir in dirs {
            guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { continue }
            for name in names where name.hasSuffix(".app") {
                let infoPath = dir.appendingPathComponent(name).appendingPathComponent("Contents/Info.plist").path
                if let data = FileManager.default.contents(atPath: infoPath),
                   let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                   let bid = plist["CFBundleIdentifier"] as? String {
                    ids.insert(bid.lowercased())
                }
            }
        }
        return ids
    }

    private func isReverseDNSBundleID(_ value: String) -> Bool {
        let parts = value.split(separator: ".")
        guard parts.count >= 3 else { return false }
        let knownTLDs: Set<String> = ["com", "org", "io", "net", "app", "dev", "co", "ai", "me", "ch", "de", "uk", "edu", "gov"]
        guard let first = parts.first, knownTLDs.contains(first.lowercased()) else { return false }
        return parts.allSatisfy { !$0.isEmpty && !$0.contains(" ") }
    }
}
