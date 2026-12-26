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
        guard FileManager.default.fileExists(atPath: targetURL.path) else {
            return SpaceLensResult(rootNode: nil, diagnostics: [])
        }
        let normRoot = PathCanonicalizer.normalizeExistingRoot(targetURL.path)
        var diagnostics: [ScanDiagnostic] = []
        let node = try buildNode(
            path: normRoot,
            name: URL(fileURLWithPath: normRoot).lastPathComponent,
            depth: 0,
            diagnostics: &diagnostics
        )
        return SpaceLensResult(rootNode: node, diagnostics: diagnostics)
    }

    private func buildNode(
        path: String,
        name: String,
        depth: Int,
        diagnostics: inout [ScanDiagnostic]
    ) throws -> SpaceNode? {
        try Task.checkCancellation()

        guard case .success(let st) = POSIXInspector.lstatPath(path) else {
            diagnostics.append(ScanDiagnostic(path: path, severity: .permissionDenied, message: "Cannot stat path during Space Lens analysis"))
            return nil
        }

        // Never follow symlinks or trigger iCloud downloads.
        if st.entryType == .symlink || st.isDataless {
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

        var totalBytes: UInt64 = 0
        var totalFiles = 0
        var childNodes: [SpaceNode] = []

        for entry in bulkEntries {
            if Self.alwaysSkippedNames.contains(entry.name) { continue }
            if entry.entryType == .symlink || entry.isDataless { continue }
            let childPath = path + "/" + entry.name

            if entry.entryType == .regularFile {
                totalBytes &+= entry.sizeBytes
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
                }
            } else if entry.entryType == .directory {
                if let child = try buildNode(path: childPath, name: entry.name, depth: depth + 1, diagnostics: &diagnostics) {
                    totalBytes &+= child.sizeBytes
                    totalFiles += child.fileCount
                    if depth < maxRetainedDepth {
                        childNodes.append(child)
                    }
                }
            }
        }

        childNodes.sort { $0.sizeBytes > $1.sizeBytes }
        // Retain top 60 largest direct children per directory to keep SwiftUI rendering crisp.
        if childNodes.count > 60 {
            let top = Array(childNodes.prefix(60))
            let rest = childNodes.dropFirst(60)
            let otherBytes = rest.reduce(0) { $0 + $1.sizeBytes }
            let otherCount = rest.reduce(0) { $0 + $1.fileCount }
            childNodes = top + [
                SpaceNode(
                    name: "Other (\(rest.count) smaller items)",
                    path: path + "/__macsweep_other__",
                    isDirectory: false,
                    sizeBytes: otherBytes,
                    fileCount: otherCount
                )
            ]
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
