import CryptoKit
import Darwin
import Foundation

/// Computes verifiable SHA-256 digests for regular files, symlinks, and directory trees
/// without ever following symlinks (`O_NOFOLLOW`) so audit logs support tamper-evident Undo.
public struct ContentHasher: Sendable {
    /// Files up to this threshold receive full streaming SHA-256; larger files receive explicitly tagged sampled SHA-256.
    public let maxFullHashBytes: UInt64
    /// Directories within these bounds include child regular-file SHA-256 digests inside their manifest hash.
    public let maxManifestFileCountForDeepHash: Int
    public let maxManifestBytesForDeepHash: UInt64

    public init(
        maxFullHashBytes: UInt64 = 256 * 1024 * 1024,
        maxManifestFileCountForDeepHash: Int = 1_000,
        maxManifestBytesForDeepHash: UInt64 = 64 * 1024 * 1024
    ) {
        self.maxFullHashBytes = maxFullHashBytes
        self.maxManifestFileCountForDeepHash = maxManifestFileCountForDeepHash
        self.maxManifestBytesForDeepHash = maxManifestBytesForDeepHash
    }

    public func computeDigest(at path: String) throws -> ContentDigest {
        try Task.checkCancellation()

        let stat: POSIXStatInfo
        switch POSIXInspector.lstatPath(path) {
        case .success(let info):
            stat = info
        case .failure(let err):
            if err.isNotFound { throw SafetyError.itemNotFound(path: path) }
            if err.isPermissionDenied { throw SafetyError.permissionDenied(path: path, detail: err.description) }
            throw SafetyError.hashFailed(path: path, detail: err.description)
        }

        switch stat.entryType {
        case .regularFile:
            return try hashRegularFile(path: path, sizeBytes: stat.sizeBytes)
        case .symlink:
            return try hashSymlink(path: path, sizeBytes: stat.sizeBytes)
        case .directory:
            return try hashDirectory(rootPath: path)
        case .other:
            throw SafetyError.blocked(.unsupportedEntryType(detail: "Cannot hash special entry at \(path)"))
        }
    }

    private func hashRegularFile(path: String, sizeBytes: UInt64) throws -> ContentDigest {
        let fd = path.withCString { Darwin.open($0, O_RDONLY | O_NOFOLLOW) }
        guard fd >= 0 else {
            let err = POSIXErrno(errno)
            if err.isNotFound { throw SafetyError.itemNotFound(path: path) }
            if err.isPermissionDenied { throw SafetyError.permissionDenied(path: path, detail: err.description) }
            if err.isSymlinkLoopOrNoFollow {
                throw SafetyError.blocked(.symlinkEscape(detail: "O_NOFOLLOW rejected symlink while hashing \(path)"))
            }
            throw SafetyError.hashFailed(path: path, detail: err.description)
        }
        defer { Darwin.close(fd) }

        // Confirm opened descriptor is still a regular file.
        var st = Darwin.stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw SafetyError.hashFailed(path: path, detail: POSIXErrno(errno).description)
        }
        let actualSize = st.st_size >= 0 ? UInt64(st.st_size) : 0
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw SafetyError.toctouMismatch(path: path, detail: "Opened file descriptor is no longer a regular file")
        }

        if actualSize <= maxFullHashBytes {
            var hasher = SHA256()
            let chunkSize = 1_048_576
            var buffer = [UInt8](repeating: 0, count: chunkSize)
            while true {
                try Task.checkCancellation()
                let bytesRead = buffer.withUnsafeMutableBytes { rawBuf in
                    Darwin.read(fd, rawBuf.baseAddress, chunkSize)
                }
                if bytesRead < 0 {
                    throw SafetyError.hashFailed(path: path, detail: POSIXErrno(errno).description)
                }
                if bytesRead == 0 { break }
                hasher.update(data: Data(buffer.prefix(bytesRead)))
            }
            return ContentDigest(
                algorithm: .sha256,
                hexDigest: Self.hexString(from: hasher.finalize()),
                measuredSizeBytes: actualSize
            )
        } else {
            // Large file > threshold: deterministic sampled SHA-256 over size + first 4 MB + middle 4 MB + last 4 MB.
            var hasher = SHA256()
            var sizeLE = actualSize.littleEndian
            withUnsafeBytes(of: &sizeLE) { hasher.update(bufferPointer: $0) }

            let sampleLen = 4 * 1024 * 1024
            let offsets: [off_t] = [
                0,
                off_t(max(0, Int64(actualSize / 2) - Int64(sampleLen / 2))),
                off_t(max(0, Int64(actualSize) - Int64(sampleLen))),
            ]
            var buffer = [UInt8](repeating: 0, count: sampleLen)
            for offset in offsets {
                try Task.checkCancellation()
                let bytesRead = buffer.withUnsafeMutableBytes { rawBuf in
                    Darwin.pread(fd, rawBuf.baseAddress, sampleLen, offset)
                }
                if bytesRead < 0 {
                    throw SafetyError.hashFailed(path: path, detail: POSIXErrno(errno).description)
                }
                if bytesRead > 0 {
                    hasher.update(data: Data(buffer.prefix(bytesRead)))
                }
            }
            return ContentDigest(
                algorithm: .sha256Sampled,
                hexDigest: Self.hexString(from: hasher.finalize()),
                measuredSizeBytes: actualSize
            )
        }
    }

    private func hashSymlink(path: String, sizeBytes: UInt64) throws -> ContentDigest {
        switch POSIXInspector.readlinkPath(path) {
        case .success(let target):
            let digest = SHA256.hash(data: Data(target.utf8))
            return ContentDigest(
                algorithm: .sha256SymlinkTarget,
                hexDigest: Self.hexString(from: digest),
                measuredSizeBytes: sizeBytes
            )
        case .failure(let err):
            if err.isNotFound { throw SafetyError.itemNotFound(path: path) }
            if err.isPermissionDenied { throw SafetyError.permissionDenied(path: path, detail: err.description) }
            throw SafetyError.hashFailed(path: path, detail: err.description)
        }
    }

    private struct ManifestEntry {
        let relativePath: String
        let absolutePath: String
        let stat: POSIXStatInfo
    }

    private func hashDirectory(rootPath: String) throws -> ContentDigest {
        var entries: [ManifestEntry] = []
        var totalBytes: UInt64 = 0

        try collectEntries(directoryPath: rootPath, relativePrefix: "", entries: &entries, totalBytes: &totalBytes)
        entries.sort { $0.relativePath < $1.relativePath }

        let shouldDeepHash = entries.count <= maxManifestFileCountForDeepHash
            && totalBytes <= maxManifestBytesForDeepHash

        var hasher = SHA256()
        hasher.update(data: Data("DIR_MANIFEST_V1\n".utf8))

        for entry in entries {
            try Task.checkCancellation()
            var line = "\(entry.relativePath)|\(entry.stat.entryType.rawValue)|\(entry.stat.sizeBytes)"
            if entry.stat.entryType == .regularFile && shouldDeepHash {
                let childDigest = try hashRegularFile(path: entry.absolutePath, sizeBytes: entry.stat.sizeBytes)
                line += "|\(childDigest.hexDigest)"
            } else if entry.stat.entryType == .symlink {
                let target = (try? POSIXInspector.readlinkPath(entry.absolutePath).get()) ?? ""
                line += "|\(target)"
            } else {
                line += "|\(entry.stat.mtimeSeconds).\(entry.stat.mtimeNanoseconds)"
            }
            line += "\n"
            hasher.update(data: Data(line.utf8))
        }

        return ContentDigest(
            algorithm: .sha256DirectoryManifest,
            hexDigest: Self.hexString(from: hasher.finalize()),
            measuredSizeBytes: totalBytes
        )
    }

    private func collectEntries(
        directoryPath: String,
        relativePrefix: String,
        entries: inout [ManifestEntry],
        totalBytes: inout UInt64
    ) throws {
        try Task.checkCancellation()
        let childNames: [String]
        do {
            childNames = try FileManager.default.contentsOfDirectory(atPath: directoryPath).sorted()
        } catch let err as NSError {
            if err.domain == NSCocoaErrorDomain && err.code == NSFileReadNoPermissionError {
                throw SafetyError.permissionDenied(path: directoryPath, detail: err.localizedDescription)
            }
            throw SafetyError.hashFailed(path: directoryPath, detail: err.localizedDescription)
        }

        for name in childNames {
            let childAbs = directoryPath + "/" + name
            let childRel = relativePrefix.isEmpty ? name : (relativePrefix + "/" + name)

            let st: POSIXStatInfo
            switch POSIXInspector.lstatPath(childAbs) {
            case .success(let info):
                st = info
            case .failure(let err):
                if err.isPermissionDenied {
                    throw SafetyError.permissionDenied(path: childAbs, detail: err.description)
                }
                if err.isNotFound {
                    throw SafetyError.itemNotFound(path: childAbs)
                }
                throw SafetyError.hashFailed(path: childAbs, detail: err.description)
            }

            entries.append(ManifestEntry(relativePath: childRel, absolutePath: childAbs, stat: st))
            if st.entryType == .regularFile {
                totalBytes &+= st.sizeBytes
            } else if st.entryType == .directory {
                // Recurse ONLY into real directories (never follow symlinks).
                try collectEntries(
                    directoryPath: childAbs,
                    relativePrefix: childRel,
                    entries: &entries,
                    totalBytes: &totalBytes
                )
            }
        }
    }

    /// Recursively computes logical size of an item using `getattrlistbulk(2)` without following symlinks.
    public static func measureSizeNoFollow(at path: String) -> UInt64 {
        FastDirectoryWalker.measureSize(at: path)
    }

    /// Fast non-following partial SHA-256 (size + first 32 KB + last 32 KB) used as stage-2 pre-filter
    /// for exact duplicate detection before computing full streaming SHA-256.
    public func computeFastPartialSHA256(at path: String, expectedSize: UInt64) throws -> String {
        try Task.checkCancellation()
        let fd = path.withCString { Darwin.open($0, O_RDONLY | O_NOFOLLOW) }
        guard fd >= 0 else {
            let err = POSIXErrno(errno)
            if err.isNotFound { throw SafetyError.itemNotFound(path: path) }
            if err.isPermissionDenied { throw SafetyError.permissionDenied(path: path, detail: err.description) }
            throw SafetyError.hashFailed(path: path, detail: err.description)
        }
        defer { Darwin.close(fd) }

        var st = Darwin.stat()
        guard Darwin.fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw SafetyError.hashFailed(path: path, detail: "Not a regular file")
        }
        let actualSize = st.st_size >= 0 ? UInt64(st.st_size) : 0
        guard actualSize == expectedSize else {
            throw SafetyError.toctouMismatch(path: path, detail: "File size changed during duplicate pre-hash")
        }

        var hasher = SHA256()
        var sizeLE = actualSize.littleEndian
        withUnsafeBytes(of: &sizeLE) { hasher.update(bufferPointer: $0) }

        let window = 32_768
        var buffer = [UInt8](repeating: 0, count: window)

        let headBytes = buffer.withUnsafeMutableBytes { Darwin.pread(fd, $0.baseAddress, window, 0) }
        if headBytes < 0 { throw SafetyError.hashFailed(path: path, detail: POSIXErrno(errno).description) }
        if headBytes > 0 { hasher.update(data: Data(buffer.prefix(headBytes))) }

        if actualSize > UInt64(window) {
            let tailOffset = off_t(actualSize - UInt64(window))
            let tailBytes = buffer.withUnsafeMutableBytes { Darwin.pread(fd, $0.baseAddress, window, tailOffset) }
            if tailBytes < 0 { throw SafetyError.hashFailed(path: path, detail: POSIXErrno(errno).description) }
            if tailBytes > 0 { hasher.update(data: Data(buffer.prefix(tailBytes))) }
        }

        return Self.hexString(from: hasher.finalize())
    }

    private static func hexString(from digest: SHA256.Digest) -> String {
        digest.map { String(format: "%02x", $0) }.joined()
    }
}
