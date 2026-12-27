import Foundation
import SafetyCore

/// Hierarchical directory/file node for interactive Space Lens treemap and drill-down exploration.
public struct SpaceNode: Identifiable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let path: String
    public let isDirectory: Bool
    public let sizeBytes: UInt64
    public let fileCount: Int
    public let children: [SpaceNode]

    public var formattedSize: String {
        ByteCountFormatter.string(fromByteCount: Int64(min(sizeBytes, UInt64(Int64.max))), countStyle: .file)
    }

    public init(
        name: String,
        path: String,
        isDirectory: Bool,
        sizeBytes: UInt64,
        fileCount: Int,
        children: [SpaceNode] = []
    ) {
        self.id = path
        self.name = name
        self.path = path
        self.isDirectory = isDirectory
        self.sizeBytes = sizeBytes
        self.fileCount = fileCount
        self.children = children
    }
}

public struct SpaceLensResult: Sendable, Equatable {
    public let rootNode: SpaceNode?
    public let diagnostics: [ScanDiagnostic]

    public init(rootNode: SpaceNode?, diagnostics: [ScanDiagnostic]) {
        self.rootNode = rootNode
        self.diagnostics = diagnostics
    }
}

/// Strictly READ-ONLY disk space tree analyzer (non-following symlinks, skips dataless iCloud placeholders).
public struct SpaceLensAnalyzer: Sendable {
    public let environment: ScanEnvironment
    /// Maximum depth at which individual child nodes are retained in memory (sizes deeper than this are still summed).
    public let maxRetainedDepth: Int
    /// Maximum hard traversal depth to protect against pathological directory trees.
    public let maxTraversalDepth: Int

    public static let alwaysSkippedNames: Set<String> = [
        ".Trash",
        ".Trashes",
        ".Spotlight-V100",
        ".fseventsd",
        ".DocumentRevisions-V100",
        ".TemporaryItems",
        "Backups.backupdb",
        "EFI",
        "CloudStorage",
        "Mobile Documents",
    ]

    public init(
        environment: ScanEnvironment,
        maxRetainedDepth: Int = 3,
        maxTraversalDepth: Int = 12
    ) {
        self.environment = environment
        self.maxRetainedDepth = maxRetainedDepth
        self.maxTraversalDepth = maxTraversalDepth
    }

    public func analyze(rootOverride: URL? = nil) async throws -> SpaceLensResult {
        let targetURL = rootOverride ?? environment.spaceLensRoot
        var diagnostics: [ScanDiagnostic] = []

        let normRoot: String
        switch ScanEnvironment.verifyDirectoryRootNoSymlink(at: targetURL.path) {
        case .directory(let verified):
            normRoot = verified
        case .symlinkBlocked(let blockedPath, let rawTarget):
            diagnostics.append(
                ScanDiagnostic(
                    path: blockedPath,
                    severity: .warning,
                    message: "Refused to traverse symlinked Space Lens root (target: '\(rawTarget ?? "unknown")')"
                )
            )
            return SpaceLensResult(rootNode: nil, diagnostics: diagnostics)
        case .permissionDenied(let deniedPath, let detail):
            diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
            return SpaceLensResult(rootNode: nil, diagnostics: diagnostics)
        case .missing, .notADirectory:
            return SpaceLensResult(rootNode: nil, diagnostics: [])
        }

        guard case .success(let rootStat) = POSIXInspector.lstatPath(normRoot) else {
            return SpaceLensResult(rootNode: nil, diagnostics: diagnostics)
        }

        let node = try buildNode(
            path: normRoot,
            name: URL(fileURLWithPath: normRoot).lastPathComponent,
            depth: 0,
            rootDeviceID: rootStat.deviceID,
            diagnostics: &diagnostics
        )
        return SpaceLensResult(rootNode: node, diagnostics: diagnostics)
    }

    private static func saturatingAdd(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
        let (sum, overflow) = lhs.addingReportingOverflow(rhs)
        return overflow ? UInt64.max : sum
    }

    private func buildNode(
        path: String,
        name: String,
        depth: Int,
        rootDeviceID: UInt64,
        diagnostics: inout [ScanDiagnostic]
    ) throws -> SpaceNode? {
        try Task.checkCancellation()

        guard case .success(let st) = POSIXInspector.lstatPath(path) else {
            diagnostics.append(ScanDiagnostic(path: path, severity: .permissionDenied, message: "Cannot stat path during Space Lens analysis"))
            return nil
        }

        // Stay strictly within the root volume's st_dev (do not cross nested mount points).
        if st.deviceID != rootDeviceID {
            return nil
        }

        // Never follow symlinks, APFS firmlinks, or trigger iCloud downloads.
        if st.entryType == .symlink || st.isDataless || st.isFirmlink {
            return nil
        }

        if st.entryType == .regularFile {
            return SpaceNode(
                name: name,
                path: path,
                isDirectory: false,
                sizeBytes: st.sizeBytes,
                fileCount: 1,
                children: []
            )
        }

        guard st.entryType == .directory else { return nil }

        if depth >= maxTraversalDepth {
            return SpaceNode(name: name, path: path, isDirectory: true, sizeBytes: st.sizeBytes, fileCount: 0)
        }

        let bulkEntries: [BulkDirEntry]
        switch FastDirectoryWalker.listDirectory(at: path) {
        case .success(let list):
            bulkEntries = list
        case .failure(let err):
            let severity: ScanDiagnostic.Severity = err.isPermissionDenied ? .permissionDenied : .warning
            diagnostics.append(ScanDiagnostic(path: path, severity: severity, message: err.description))
            return nil
        }

        let maxRetainedChildren = 60
        let trimWatermark = 120

        var totalBytes: UInt64 = 0
        var totalFiles = 0
        var childNodes: [SpaceNode] = []
        var otherEntryCount = 0
        var otherBytes: UInt64 = 0
        var otherFileCount = 0

        func foldExcessChildren() {
            guard childNodes.count > maxRetainedChildren else { return }
            childNodes.sort { $0.sizeBytes > $1.sizeBytes }
            let rest = childNodes.dropFirst(maxRetainedChildren)
            for node in rest {
                otherEntryCount += 1
                otherBytes = Self.saturatingAdd(otherBytes, node.sizeBytes)
                otherFileCount += node.fileCount
            }
            childNodes = Array(childNodes.prefix(maxRetainedChildren))
        }

        for entry in bulkEntries {
            if Self.alwaysSkippedNames.contains(entry.name) { continue }
            if entry.entryType == .symlink || entry.isDataless || entry.isFirmlink { continue }
            let childPath = path + "/" + entry.name

            if entry.entryType == .regularFile {
                totalBytes = Self.saturatingAdd(totalBytes, entry.sizeBytes)
                totalFiles += 1
                if depth < maxRetainedDepth {
                    childNodes.append(
                        SpaceNode(
                            name: entry.name,
                            path: childPath,
                            isDirectory: false,
                            sizeBytes: entry.sizeBytes,
                            fileCount: 1
                        )
                    )
                    if childNodes.count >= trimWatermark {
                        foldExcessChildren()
                    }
                }
            } else if entry.entryType == .directory {
                if let child = try buildNode(
                    path: childPath,
                    name: entry.name,
                    depth: depth + 1,
                    rootDeviceID: rootDeviceID,
                    diagnostics: &diagnostics
                ) {
                    totalBytes = Self.saturatingAdd(totalBytes, child.sizeBytes)
                    totalFiles += child.fileCount
                    if depth < maxRetainedDepth {
                        childNodes.append(child)
                        if childNodes.count >= trimWatermark {
                            foldExcessChildren()
                        }
                    }
                }
            }
        }

        childNodes.sort { $0.sizeBytes > $1.sizeBytes }
        foldExcessChildren()

        if otherEntryCount > 0 {
            childNodes.append(
                SpaceNode(
                    name: "Other (\(otherEntryCount) smaller items)",
                    path: path + "/__macsweep_other__",
                    isDirectory: false,
                    sizeBytes: otherBytes,
                    fileCount: otherFileCount
                )
            )
        }

        return SpaceNode(
            name: name,
            path: path,
            isDirectory: true,
            sizeBytes: totalBytes,
            fileCount: totalFiles,
            children: childNodes
        )
    }
}
