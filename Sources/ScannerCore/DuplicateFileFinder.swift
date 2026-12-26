import Foundation
import SafetyCore

/// Group of 2 or more byte-identical files verified via full SHA-256.
public struct DuplicateGroup: Identifiable, Sendable, Equatable {
    public let id: String
    public let sha256: String
    public let fileSizeBytes: UInt64
    /// Sorted oldest-first so `items.first` is the suggested original copy to keep.
    public let items: [ScanItem]

    public var reclaimableBytes: UInt64 {
        guard items.count > 1 else { return 0 }
        return fileSizeBytes * UInt64(items.count - 1)
    }

    public var formattedFileSize: String {
        ByteCountFormatter.string(fromByteCount: Int64(min(fileSizeBytes, UInt64(Int64.max))), countStyle: .file)
    }

    public var formattedReclaimable: String {
        ByteCountFormatter.string(fromByteCount: Int64(min(reclaimableBytes, UInt64(Int64.max))), countStyle: .file)
    }

    public init(sha256: String, fileSizeBytes: UInt64, items: [ScanItem]) {
        self.id = sha256
        self.sha256 = sha256
        self.fileSizeBytes = fileSizeBytes
        self.items = items
    }
}

public struct DuplicateScanResult: Sendable, Equatable {
    public let groups: [DuplicateGroup]
    public let diagnostics: [ScanDiagnostic]
    public let scannedFileCount: Int

    public var totalReclaimableBytes: UInt64 {
        groups.reduce(0) { $0 + $1.reclaimableBytes }
    }

    public init(groups: [DuplicateGroup], diagnostics: [ScanDiagnostic], scannedFileCount: Int) {
        self.groups = groups
        self.diagnostics = diagnostics
        self.scannedFileCount = scannedFileCount
    }
}

/// 3-stage exact cryptographic duplicate finder:
/// 1. Exact size grouping (zero file reads for unique sizes)
/// 2. Fast 64 KB head+tail partial SHA-256 (`O_NOFOLLOW`)
/// 3. Full streaming SHA-256 confirmation (`O_NOFOLLOW`, zero false positives)
public struct DuplicateFileFinder: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    private struct FileCandidate {
        let path: String
        let allowedRoot: String
        let sizeBytes: UInt64
        let modifiedDate: Date
    }

    public func scan() async throws -> DuplicateScanResult {
        var diagnostics: [ScanDiagnostic] = []
        var bySize: [UInt64: [FileCandidate]] = [:]
        var scannedCount = 0

        // Stage 1: Collect regular files >= threshold, never following symlinks or iCloud placeholders.
        for rootURL in environment.duplicateScanRoots {
            try Task.checkCancellation()
            guard FileManager.default.fileExists(atPath: rootURL.path) else { continue }
            let normRoot = PathCanonicalizer.normalizeExistingRoot(rootURL.path)

            try collectCandidates(
                currentPath: normRoot,
                allowedRoot: normRoot,
                bySize: &bySize,
                diagnostics: &diagnostics,
                scannedCount: &scannedCount
            )
        }

        // Stage 2: Fast partial SHA-256 pre-filter on size-colliding files.
        let hasher = ContentHasher(maxFullHashBytes: UInt64.max)
        var byPartial: [String: [FileCandidate]] = [:]

        for (size, candidates) in bySize where candidates.count >= 2 {
            try Task.checkCancellation()
            for candidate in candidates {
                do {
                    let partial = try hasher.computeFastPartialSHA256(at: candidate.path, expectedSize: size)
                    let key = "\(size):\(partial)"
                    byPartial[key, default: []].append(candidate)
                } catch let err as SafetyError {
                    if case .permissionDenied(let p, let detail) = err {
                        diagnostics.append(ScanDiagnostic(path: p, severity: .permissionDenied, message: detail))
                    }
                } catch {
                    diagnostics.append(ScanDiagnostic(path: candidate.path, severity: .warning, message: error.localizedDescription))
                }
            }
        }

        // Stage 3: Full streaming SHA-256 verification for exact byte-identical confirmation.
        var byFullHash: [String: (size: UInt64, candidates: [FileCandidate])] = [:]

        for (_, candidates) in byPartial where candidates.count >= 2 {
            try Task.checkCancellation()
            for candidate in candidates {
                do {
                    let digest = try hasher.computeDigest(at: candidate.path)
                    guard digest.algorithm == .sha256 else { continue }
                    if var existing = byFullHash[digest.hexDigest] {
                        existing.candidates.append(candidate)
                        byFullHash[digest.hexDigest] = existing
                    } else {
                        byFullHash[digest.hexDigest] = (size: candidate.sizeBytes, candidates: [candidate])
                    }
                } catch let err as SafetyError {
                    if case .permissionDenied(let p, let detail) = err {
                        diagnostics.append(ScanDiagnostic(path: p, severity: .permissionDenied, message: detail))
                    }
                } catch {
                    diagnostics.append(ScanDiagnostic(path: candidate.path, severity: .warning, message: error.localizedDescription))
                }
            }
        }

        // Construct classified ScanItems sorted oldest-first (keep original first).
        var groups: [DuplicateGroup] = []
        for (fullHash, bucket) in byFullHash where bucket.candidates.count >= 2 {
            let sortedCandidates = bucket.candidates.sorted { lhs, rhs in
                if lhs.modifiedDate != rhs.modifiedDate { return lhs.modifiedDate < rhs.modifiedDate }
                return lhs.path < rhs.path
            }

            let shortHash = String(fullHash.prefix(12))
            let scanItems: [ScanItem] = sortedCandidates.enumerated().map { idx, cand in
                let roleNote = idx == 0
                    ? "Oldest copy (suggested to keep) — exact SHA-256 \(shortHash)... (\(sortedCandidates.count) copies)"
                    : "Byte-identical duplicate copy #\(idx + 1) — exact SHA-256 \(shortHash)... (\(sortedCandidates.count) copies)"
                return safetyEngine.classifyCandidate(
                    path: cand.path,
                    allowedRoot: cand.allowedRoot,
                    category: .duplicateFile,
                    defaultRisk: .review,
                    reason: roleNote
                )
            }

            groups.append(
                DuplicateGroup(
                    sha256: fullHash,
                    fileSizeBytes: bucket.size,
                    items: scanItems
                )
            )
        }

        groups.sort { $0.reclaimableBytes > $1.reclaimableBytes }
        return DuplicateScanResult(groups: groups, diagnostics: diagnostics, scannedFileCount: scannedCount)
    }

    /// Safety guardrail: returns any duplicate group where ALL copies were selected for removal,
    /// preventing accidental deletion of the last remaining copy.
    public static func groupsViolatingKeepOneInvariant(
        selectedIDs: Set<UUID>,
        groups: [DuplicateGroup]
    ) -> [DuplicateGroup] {
        groups.filter { group in
            let groupIDs = Set(group.items.map(\.id))
            return !groupIDs.isEmpty && groupIDs.isSubset(of: selectedIDs)
        }
    }

    private func collectCandidates(
        currentPath: String,
        allowedRoot: String,
        bySize: inout [UInt64: [FileCandidate]],
        diagnostics: inout [ScanDiagnostic],
        scannedCount: inout Int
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
            if isExcluded(name: name, fullPath: childPath) { continue }
            if entry.entryType == .symlink || entry.isDataless { continue }

            if entry.entryType == .directory {
                if name.hasSuffix(".app") || name.hasSuffix(".photoslibrary") || name.hasSuffix(".musiclibrary") {
                    continue
                }
                try collectCandidates(
                    currentPath: childPath,
                    allowedRoot: allowedRoot,
                    bySize: &bySize,
                    diagnostics: &diagnostics,
                    scannedCount: &scannedCount
                )
            } else if entry.entryType == .regularFile {
                scannedCount += 1
                guard entry.sizeBytes >= environment.duplicateMinSizeBytes else { continue }
                bySize[entry.sizeBytes, default: []].append(
                    FileCandidate(
                        path: childPath,
                        allowedRoot: allowedRoot,
                        sizeBytes: entry.sizeBytes,
                        modifiedDate: entry.modifiedDate
                    )
                )
            }
        }
    }

    private func isExcluded(name: String, fullPath: String) -> Bool {
        for pattern in environment.excludedPathPatterns {
            let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if name == trimmed { return true }
            if trimmed.hasPrefix(".") && name.lowercased().hasSuffix(trimmed.lowercased()) { return true }
            if fullPath.contains("/" + trimmed + "/") || fullPath.hasSuffix("/" + trimmed) { return true }
        }
        return false
    }
}
