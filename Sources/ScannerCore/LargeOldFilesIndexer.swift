import Foundation
import SafetyCore

public struct LargeOldIndexResult: Sendable, Equatable {
    public let items: [ScanItem]
    public let diagnostics: [ScanDiagnostic]
    public let scannedFileCount: Int
    public let excludedCount: Int

    public init(items: [ScanItem], diagnostics: [ScanDiagnostic], scannedFileCount: Int, excludedCount: Int) {
        self.items = items
        self.diagnostics = diagnostics
        self.scannedFileCount = scannedFileCount
        self.excludedCount = excludedCount
    }
}

/// Strictly READ-ONLY size and age indexer with path exclusions and iCloud dataless file protection.
/// Never opens file contents and produces `isReadOnlyIndex = true` items that cannot be trashed directly.
public struct LargeOldFilesIndexer: Sendable {
    public let environment: ScanEnvironment
    public let blocklist: HardBlocklist

    public static let maxTraversalDepth: Int = 32
    public static let maxIndexedItems: Int = 2_000

    public init(environment: ScanEnvironment, blocklist: HardBlocklist) {
        self.environment = environment
        self.blocklist = blocklist
    }

    public func index() async throws -> LargeOldIndexResult {
        var items: [ScanItem] = []
        var diagnostics: [ScanDiagnostic] = []
        var seenPaths: Set<String> = []
        var scannedFileCount = 0
        var excludedCount = 0
        var skippedDatalessCount = 0
        var totalMatchedCount = 0

        let normHome = PathCanonicalizer.normalizeExistingRoot(environment.homeDirectory.path)
        // Enforce a minimum size floor on old files so live scans never flood memory with 0-byte or tiny dotfiles,
        // while keeping synthetic test fixtures with smaller old files deterministic.
        let minOldFileSizeBytes: UInt64 = environment.queryLiveSystemCommands
            ? max(1, min(environment.largeFileMinSizeBytes, 1_048_576))
            : 1

        for rootURL in environment.largeFileRoots {
            try Task.checkCancellation()

            let normRoot: String
            switch ScanEnvironment.verifyDirectoryRootNoSymlink(at: rootURL.path, relativeTo: normHome) {
            case .directory(let verified):
                normRoot = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to index symlinked root directory (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            try walkReadOnly(
                currentPath: normRoot,
                allowedRoot: normRoot,
                depth: 0,
                minOldFileSizeBytes: minOldFileSizeBytes,
                items: &items,
                seenPaths: &seenPaths,
                diagnostics: &diagnostics,
                scannedFileCount: &scannedFileCount,
                excludedCount: &excludedCount,
                skippedDatalessCount: &skippedDatalessCount,
                totalMatchedCount: &totalMatchedCount
            )
        }

        items.sort { lhs, rhs in
            if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
            return lhs.path < rhs.path
        }
        if items.count > Self.maxIndexedItems {
            items = Array(items.prefix(Self.maxIndexedItems))
        }

        if totalMatchedCount > Self.maxIndexedItems {
            diagnostics.append(
                ScanDiagnostic(
                    path: environment.largeFileRoots.first?.path ?? "",
                    severity: .info,
                    message: "Retained top \(Self.maxIndexedItems) largest matching files out of \(totalMatchedCount) total matches"
                )
            )
        }

        if skippedDatalessCount > 0 {
            diagnostics.append(
                ScanDiagnostic(
                    path: environment.largeFileRoots.first?.path ?? "",
                    severity: .info,
                    message: "Skipped \(skippedDatalessCount) iCloud/dataless file placeholder(s) without triggering downloads"
                )
            )
        }

        return LargeOldIndexResult(
            items: items,
            diagnostics: diagnostics,
            scannedFileCount: scannedFileCount,
            excludedCount: excludedCount
        )
    }

    private func walkReadOnly(
        currentPath: String,
        allowedRoot: String,
        depth: Int,
        minOldFileSizeBytes: UInt64,
        items: inout [ScanItem],
        seenPaths: inout Set<String>,
        diagnostics: inout [ScanDiagnostic],
        scannedFileCount: inout Int,
        excludedCount: inout Int,
        skippedDatalessCount: inout Int,
        totalMatchedCount: inout Int
    ) throws {
        try Task.checkCancellation()
        guard depth <= Self.maxTraversalDepth else { return }

        let entries: [BulkDirEntry]
        switch FastDirectoryWalker.listDirectory(at: currentPath) {
        case .success(let list):
            entries = list
        case .failure(let err):
            let severity: ScanDiagnostic.Severity = err.isPermissionDenied ? .permissionDenied : .warning
            diagnostics.append(ScanDiagnostic(path: currentPath, severity: severity, message: err.description))
            return
        }

        for entry in entries {
            try Task.checkCancellation()
            let name = entry.name
            let childPath = currentPath + "/" + name

            if environment.isPathExcluded(name: name, fullPath: childPath) {
                excludedCount += 1
                continue
            }

            // Never follow symlinks during read-only indexing.
            if entry.entryType == .symlink {
                excludedCount += 1
                continue
            }

            // Never touch or trigger downloads on iCloud / dataless placeholders (aggregated into one diagnostic).
            if entry.isDataless {
                excludedCount += 1
                skippedDatalessCount += 1
                continue
            }

            if entry.entryType == .directory {
                if ScanEnvironment.isOpaquePackageDirectory(name: name) {
                    excludedCount += 1
                    continue
                }
                try walkReadOnly(
                    currentPath: childPath,
                    allowedRoot: allowedRoot,
                    depth: depth + 1,
                    minOldFileSizeBytes: minOldFileSizeBytes,
                    items: &items,
                    seenPaths: &seenPaths,
                    diagnostics: &diagnostics,
                    scannedFileCount: &scannedFileCount,
                    excludedCount: &excludedCount,
                    skippedDatalessCount: &skippedDatalessCount,
                    totalMatchedCount: &totalMatchedCount
                )
                continue
            }

            guard entry.entryType == .regularFile else { continue }
            let compareKey = PathCanonicalizer.canonicalCompareKey(childPath)
            guard seenPaths.insert(compareKey).inserted else { continue }

            scannedFileCount += 1
            guard entry.sizeBytes > 0 else { continue }

            let ageDays = max(0, Int(environment.referenceDate.timeIntervalSince(entry.modifiedDate) / 86_400.0))
            let isLarge = entry.sizeBytes >= environment.largeFileMinSizeBytes
            let isOld = ageDays >= environment.oldFileMinAgeDays && entry.sizeBytes >= minOldFileSizeBytes
            guard isLarge || isOld else { continue }

            totalMatchedCount += 1

            let formattedSize = ByteCountFormatter.string(
                fromByteCount: Int64(min(entry.sizeBytes, UInt64(Int64.max))),
                countStyle: .file
            )

            let matchTag: String
            switch (isLarge, isOld) {
            case (true, true):
                matchTag = "Large (\(formattedSize)) & old (\(ageDays) days since modified)"
            case (true, false):
                matchTag = "Large file (\(formattedSize), modified \(ageDays) days ago)"
            case (false, true):
                matchTag = "Old file (\(formattedSize), unmodified for \(ageDays) days)"
            case (false, false):
                continue
            }

            let statForBlock = POSIXStatInfo(
                deviceID: 0,
                inode: 0,
                entryType: .regularFile,
                sizeBytes: entry.sizeBytes,
                mtimeSeconds: entry.mtimeSeconds,
                mtimeNanoseconds: entry.mtimeNanoseconds,
                flags: entry.flags
            )
            let block = blocklist.evaluate(path: childPath, stat: statForBlock, associatedBundleID: nil)
            items.append(
                ScanItem(
                    path: childPath,
                    allowedRoot: allowedRoot,
                    category: .largeOrOldFile,
                    riskBadge: block == nil ? .review : .protected,
                    sizeBytes: entry.sizeBytes,
                    reason: block?.description ?? "\(matchTag) — read-only index (inspect or Reveal in Finder)",
                    fingerprint: nil,
                    associatedBundleID: nil,
                    modifiedAt: entry.modifiedDate,
                    blockReason: block,
                    isReadOnlyIndex: true
                )
            )

            // Periodically trim to top 2,000 largest items so memory remains strictly bounded on huge volumes.
            if items.count >= Self.maxIndexedItems * 2 {
                items.sort { lhs, rhs in
                    if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
                    return lhs.path < rhs.path
                }
                items = Array(items.prefix(Self.maxIndexedItems))
            }
        }
    }
}
