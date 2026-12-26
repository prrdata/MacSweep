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

    public init(environment: ScanEnvironment, blocklist: HardBlocklist) {
        self.environment = environment
        self.blocklist = blocklist
    }

    public func index() async throws -> LargeOldIndexResult {
        var items: [ScanItem] = []
        var diagnostics: [ScanDiagnostic] = []
        var scannedFileCount = 0
        var excludedCount = 0

        for rootURL in environment.largeFileRoots {
            try Task.checkCancellation()
            guard FileManager.default.fileExists(atPath: rootURL.path) else { continue }
            let normRoot = PathCanonicalizer.normalizeExistingRoot(rootURL.path)

            try walkReadOnly(
                currentPath: normRoot,
                allowedRoot: normRoot,
                items: &items,
                diagnostics: &diagnostics,
                scannedFileCount: &scannedFileCount,
                excludedCount: &excludedCount
            )
        }

        items.sort { lhs, rhs in
            if lhs.sizeBytes != rhs.sizeBytes { return lhs.sizeBytes > rhs.sizeBytes }
            return lhs.path < rhs.path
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
        items: inout [ScanItem],
        diagnostics: inout [ScanDiagnostic],
        scannedFileCount: inout Int,
        excludedCount: inout Int
    ) throws {
        try Task.checkCancellation()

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

            if isExcluded(name: name, fullPath: childPath) {
                excludedCount += 1
                continue
            }

            // Never follow symlinks during read-only indexing.
            if entry.entryType == .symlink {
                excludedCount += 1
                continue
            }

            // Never touch or trigger downloads on iCloud / dataless placeholders.
            if entry.isDataless {
                excludedCount += 1
                diagnostics.append(
                    ScanDiagnostic(path: childPath, severity: .info, message: "Skipped iCloud/dataless file placeholder without downloading")
                )
                continue
            }

            if entry.entryType == .directory {
                if name.hasSuffix(".app") || name.hasSuffix(".photoslibrary") || name.hasSuffix(".musiclibrary") {
                    excludedCount += 1
                    continue
                }
                try walkReadOnly(
                    currentPath: childPath,
                    allowedRoot: allowedRoot,
                    items: &items,
                    diagnostics: &diagnostics,
                    scannedFileCount: &scannedFileCount,
                    excludedCount: &excludedCount
                )
                continue
            }

            guard entry.entryType == .regularFile else { continue }
            scannedFileCount += 1

            let ageDays = max(0, Int(environment.referenceDate.timeIntervalSince(entry.modifiedDate) / 86_400.0))
            let isLarge = entry.sizeBytes >= environment.largeFileMinSizeBytes
            let isOld = ageDays >= environment.oldFileMinAgeDays
            guard isLarge || isOld else { continue }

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
        }
    }

    private func isExcluded(name: String, fullPath: String) -> Bool {
        for pattern in environment.excludedPathPatterns {
            let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if name == trimmed { return true }
            if trimmed.hasPrefix(".") && name.lowercased().hasSuffix(trimmed.lowercased()) {
                return true
            }
            if trimmed.hasPrefix("/") && PathCanonicalizer.isEqualOrInside(path: fullPath, prefix: trimmed) {
                return true
            }
            if fullPath.contains("/" + trimmed + "/") || fullPath.hasSuffix("/" + trimmed) {
                return true
            }
        }
        return false
    }
}
