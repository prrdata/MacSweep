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

    /// Maximum directory recursion depth enforced when computing directory manifests.
    public static let defaultMaxDirectoryDepth = 64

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

        if stat.isDataless {
            throw SafetyError.hashFailed(path: path, detail: "Refused to hash dataless cloud placeholder file")
        }

        switch stat.entryType {
        case .regularFile:
            return try hashRegularFile(path: path)
        case .symlink:
            return try hashSymlink(path: path, sizeBytes: stat.sizeBytes)
        case .directory:
            return try hashDirectory(rootPath: path, maxDepth: Self.defaultMaxDirectoryDepth)
        case .other:
            throw SafetyError.blocked(.unsupportedEntryType(detail: "Cannot hash special entry at \(path)"))
        }
    }

    private func hashRegularFile(path: String) throws -> ContentDigest {
        let (fd, openErr): (Int32, Int32) = path.withCString { cPath in
            let f = Darwin.open(cPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            return (f, f < 0 ? errno : 0)
        }
        guard fd >= 0 else {
            throw mapOpenError(POSIXErrno(openErr), path: path)
        }
        defer { Darwin.close(fd) }
        return try hashOpenedRegularFile(fd: fd, path: path)
    }

    private func hashRegularFileAt(dirFD: Int32, name: String, displayPath: String) throws -> ContentDigest {
        let (fd, openErr): (Int32, Int32) = name.withCString { cName in
            let f = Darwin.openat(dirFD, cName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            return (f, f < 0 ? errno : 0)
        }
        guard fd >= 0 else {
            throw mapOpenError(POSIXErrno(openErr), path: displayPath)
        }
        defer { Darwin.close(fd) }
        return try hashOpenedRegularFile(fd: fd, path: displayPath)
    }

    private func mapOpenError(_ err: POSIXErrno, path: String) -> SafetyError {
        if err.isNotFound { return .itemNotFound(path: path) }
        if err.isPermissionDenied { return .permissionDenied(path: path, detail: err.description) }
        if err.isSymlinkLoopOrNoFollow {
            return .blocked(.symlinkEscape(detail: "O_NOFOLLOW rejected symlink while hashing \(path)"))
        }
        return .hashFailed(path: path, detail: err.description)
    }

    private func hashOpenedRegularFile(fd: Int32, path: String) throws -> ContentDigest {
        // Confirm opened descriptor is still a regular file and not a dataless cloud placeholder.
        var st = Darwin.stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw SafetyError.hashFailed(path: path, detail: POSIXErrno(errno).description)
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw SafetyError.toctouMismatch(path: path, detail: "Opened file descriptor is no longer a regular file")
        }
        guard (st.st_flags & POSIXStatInfo.flagSFDataless) == 0 else {
            throw SafetyError.hashFailed(path: path, detail: "Refused to read dataless cloud placeholder file")
        }
        let actualSize = st.st_size >= 0 ? UInt64(st.st_size) : 0

        if actualSize <= maxFullHashBytes {
            var hasher = SHA256()
            let chunkSize = 1_048_576
            var buffer = [UInt8](repeating: 0, count: chunkSize)
            while true {
                try Task.checkCancellation()
                let bytesRead = try Self.readChunkWithRetry(fd: fd, buffer: &buffer, count: chunkSize, path: path)
                if bytesRead == 0 { break }
                buffer.withUnsafeBytes { rawBuf in
                    hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: rawBuf.prefix(bytesRead)))
                }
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
            let sampleLenU64 = UInt64(sampleLen)
            let midOffset = actualSize > sampleLenU64
                ? off_t((actualSize / 2) - min(actualSize / 2, sampleLenU64 / 2))
                : 0
            let tailOffset = actualSize > sampleLenU64
                ? off_t(actualSize - sampleLenU64)
                : 0
            let offsets: [off_t] = [0, midOffset, tailOffset]

            var buffer = [UInt8](repeating: 0, count: sampleLen)
            for offset in offsets {
                try Task.checkCancellation()
                let bytesRead = try Self.preadExact(fd: fd, buffer: &buffer, count: sampleLen, offset: offset, path: path)
                if bytesRead > 0 {
                    buffer.withUnsafeBytes { rawBuf in
                        hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: rawBuf.prefix(bytesRead)))
                    }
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
        let stat: POSIXStatInfo
        let regularFileDigest: String?
        let symlinkTarget: String?
    }

    private func hashDirectory(rootPath: String, maxDepth: Int = defaultMaxDirectoryDepth) throws -> ContentDigest {
        let rootFD: Int32
        switch POSIXInspector.openDirectory(path: rootPath) {
        case .success(let fd):
            rootFD = fd
        case .failure(let err):
            throw mapOpenError(err, path: rootPath)
        }
        defer { Darwin.close(rootFD) }

        var entries: [ManifestEntry] = []
        var totalBytes: UInt64 = 0
        var sizeOverflowed = false

        try collectEntries(
            dirFD: rootFD,
            displayPath: rootPath,
            relativePrefix: "",
            depth: 0,
            maxDepth: maxDepth,
            entries: &entries,
            totalBytes: &totalBytes,
            sizeOverflowed: &sizeOverflowed
        )
        entries.sort { $0.relativePath < $1.relativePath }

        let shouldDeepHash = !sizeOverflowed
            && entries.count <= maxManifestFileCountForDeepHash
            && totalBytes <= maxManifestBytesForDeepHash

        var hasher = SHA256()
        hasher.update(data: Data("DIR_MANIFEST_V1\n".utf8))

        for entry in entries {
            try Task.checkCancellation()
            var line = "\(entry.relativePath)|\(entry.stat.entryType.rawValue)|\(entry.stat.sizeBytes)"
            if entry.stat.entryType == .regularFile && shouldDeepHash {
                guard let hexDigest = entry.regularFileDigest else {
                    throw SafetyError.hashFailed(
                        path: rootPath + "/" + entry.relativePath,
                        detail: "Missing child regular file digest in deep directory manifest"
                    )
                }
                line += "|\(hexDigest)"
            } else if entry.stat.entryType == .symlink {
                guard let target = entry.symlinkTarget else {
                    throw SafetyError.hashFailed(
                        path: rootPath + "/" + entry.relativePath,
                        detail: "Missing symlink target in directory manifest"
                    )
                }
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
        dirFD: Int32,
        displayPath: String,
        relativePrefix: String,
        depth: Int,
        maxDepth: Int,
        entries: inout [ManifestEntry],
        totalBytes: inout UInt64,
        sizeOverflowed: inout Bool
    ) throws {
        try Task.checkCancellation()
        guard depth <= maxDepth else {
            throw SafetyError.hashFailed(
                path: displayPath,
                detail: "Directory nesting depth exceeded limit (\(maxDepth))"
            )
        }

        let childNames = try Self.readDirectoryNames(dirFD: dirFD, displayPath: displayPath).sorted()

        for name in childNames {
            try Task.checkCancellation()
            let childAbs = displayPath + "/" + name
            let childRel = relativePrefix.isEmpty ? name : (relativePrefix + "/" + name)

            let st: POSIXStatInfo
            switch POSIXInspector.fstatatNoFollow(dirFD: dirFD, name: name) {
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

            if st.isDataless {
                throw SafetyError.hashFailed(path: childAbs, detail: "Refused to hash dataless cloud placeholder inside directory")
            }
            if st.isFirmlink {
                throw SafetyError.blocked(.sipProtected(detail: "Refused to traverse APFS firmlink at \(childAbs)"))
            }

            switch st.entryType {
            case .other:
                throw SafetyError.blocked(.unsupportedEntryType(detail: "Cannot hash special entry inside directory at \(childAbs)"))

            case .regularFile:
                let (newTotal, overflow) = totalBytes.addingReportingOverflow(st.sizeBytes)
                if overflow {
                    sizeOverflowed = true
                    totalBytes = UInt64.max
                } else {
                    totalBytes = newTotal
                }

                var childHex: String? = nil
                if !sizeOverflowed
                    && (entries.count + 1) <= maxManifestFileCountForDeepHash
                    && totalBytes <= maxManifestBytesForDeepHash
                {
                    let childDigest = try hashRegularFileAt(dirFD: dirFD, name: name, displayPath: childAbs)
                    childHex = childDigest.hexDigest
                }
                entries.append(
                    ManifestEntry(
                        relativePath: childRel,
                        stat: st,
                        regularFileDigest: childHex,
                        symlinkTarget: nil
                    )
                )

            case .symlink:
                let target: String
                switch POSIXInspector.readlinkAt(dirFD: dirFD, name: name) {
                case .success(let t):
                    target = t
                case .failure(let err):
                    if err.isNotFound { throw SafetyError.itemNotFound(path: childAbs) }
                    if err.isPermissionDenied { throw SafetyError.permissionDenied(path: childAbs, detail: err.description) }
                    throw SafetyError.hashFailed(path: childAbs, detail: "readlinkat failed: \(err.description)")
                }
                entries.append(
                    ManifestEntry(
                        relativePath: childRel,
                        stat: st,
                        regularFileDigest: nil,
                        symlinkTarget: target
                    )
                )

            case .directory:
                entries.append(
                    ManifestEntry(
                        relativePath: childRel,
                        stat: st,
                        regularFileDigest: nil,
                        symlinkTarget: nil
                    )
                )
                // Recurse ONLY into real directories pinned via openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC).
                let childFD: Int32
                switch POSIXInspector.openDirectoryNoFollow(dirFD: dirFD, name: name) {
                case .success(let fd):
                    childFD = fd
                case .failure(let err):
                    throw mapOpenError(err, path: childAbs)
                }
                defer { Darwin.close(childFD) }

                try collectEntries(
                    dirFD: childFD,
                    displayPath: childAbs,
                    relativePrefix: childRel,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    entries: &entries,
                    totalBytes: &totalBytes,
                    sizeOverflowed: &sizeOverflowed
                )
            }
        }
    }

    private static func readDirectoryNames(dirFD: Int32, displayPath: String) throws -> [String] {
        let dupFD = Darwin.fcntl(dirFD, F_DUPFD_CLOEXEC, 0)
        guard dupFD >= 0 else {
            let err = POSIXErrno(errno)
            if err.isPermissionDenied { throw SafetyError.permissionDenied(path: displayPath, detail: err.description) }
            throw SafetyError.hashFailed(path: displayPath, detail: err.description)
        }
        _ = Darwin.lseek(dupFD, 0, SEEK_SET)

        guard let dir = Darwin.fdopendir(dupFD) else {
            let err = POSIXErrno(errno)
            Darwin.close(dupFD)
            if err.isPermissionDenied { throw SafetyError.permissionDenied(path: displayPath, detail: err.description) }
            throw SafetyError.hashFailed(path: displayPath, detail: err.description)
        }
        defer { Darwin.closedir(dir) }

        var names: [String] = []
        while true {
            errno = 0
            guard let entryPtr = Darwin.readdir(dir) else {
                let errCode = errno
                if errCode != 0 {
                    let err = POSIXErrno(errCode)
                    if err.isPermissionDenied { throw SafetyError.permissionDenied(path: displayPath, detail: err.description) }
                    throw SafetyError.hashFailed(path: displayPath, detail: err.description)
                }
                break
            }
            let rawLen = Int(entryPtr.pointee.d_namlen)
            var dName = entryPtr.pointee.d_name
            let name = withUnsafeBytes(of: &dName) { rawBuf -> String in
                let boundLen = min(max(0, rawLen), rawBuf.count)
                let slice = rawBuf.prefix(boundLen)
                let nulIdx = slice.firstIndex(of: 0) ?? boundLen
                return String(decoding: slice[..<nulIdx], as: UTF8.self)
            }
            if !name.isEmpty && name != "." && name != ".." {
                names.append(name)
            }
        }
        return names
    }

    private static func readChunkWithRetry(
        fd: Int32,
        buffer: inout [UInt8],
        count: Int,
        path: String
    ) throws -> Int {
        while true {
            let (n, err): (Int, Int32) = buffer.withUnsafeMutableBytes { rawBuf in
                let r = Darwin.read(fd, rawBuf.baseAddress, count)
                return (r, r < 0 ? errno : 0)
            }
            if n < 0 {
                if err == EINTR { continue }
                throw SafetyError.hashFailed(path: path, detail: POSIXErrno(err).description)
            }
            return n
        }
    }

    private static func preadExact(
        fd: Int32,
        buffer: inout [UInt8],
        count: Int,
        offset: off_t,
        path: String
    ) throws -> Int {
        var totalRead = 0
        while totalRead < count {
            try Task.checkCancellation()
            let remaining = count - totalRead
            let currentOffset = offset + off_t(totalRead)
            let (n, err): (Int, Int32) = buffer.withUnsafeMutableBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return (-1, EINVAL) }
                let r = Darwin.pread(fd, base.advanced(by: totalRead), remaining, currentOffset)
                return (r, r < 0 ? errno : 0)
            }
            if n < 0 {
                if err == EINTR { continue }
                throw SafetyError.hashFailed(path: path, detail: POSIXErrno(err).description)
            }
            if n == 0 { break }
            totalRead += n
        }
        return totalRead
    }

    /// Recursively computes logical size of an item using `getattrlistbulk(2)` without following symlinks.
    public static func measureSizeNoFollow(at path: String) -> UInt64 {
        FastDirectoryWalker.measureSize(at: path)
    }

    /// Fast non-following partial SHA-256 (size + first 32 KB + last 32 KB) used as stage-2 pre-filter
    /// for exact duplicate detection before computing full streaming SHA-256.
    public func computeFastPartialSHA256(at path: String, expectedSize: UInt64) throws -> String {
        try Task.checkCancellation()
        if case .success(let preStat) = POSIXInspector.lstatPath(path), preStat.isDataless {
            throw SafetyError.hashFailed(path: path, detail: "Refused to read dataless cloud placeholder file")
        }

        let (fd, openErr): (Int32, Int32) = path.withCString { cPath in
            let f = Darwin.open(cPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            return (f, f < 0 ? errno : 0)
        }
        guard fd >= 0 else {
            throw mapOpenError(POSIXErrno(openErr), path: path)
        }
        defer { Darwin.close(fd) }

        var st = Darwin.stat()
        guard Darwin.fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw SafetyError.hashFailed(path: path, detail: "Not a regular file")
        }
        guard (st.st_flags & POSIXStatInfo.flagSFDataless) == 0 else {
            throw SafetyError.hashFailed(path: path, detail: "Refused to read dataless cloud placeholder file")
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

        let headBytes = try Self.preadExact(fd: fd, buffer: &buffer, count: window, offset: 0, path: path)
        if headBytes > 0 {
            buffer.withUnsafeBytes { rawBuf in
                hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: rawBuf.prefix(headBytes)))
            }
        }

        if actualSize > UInt64(window) {
            let tailOffset = off_t(actualSize - UInt64(window))
            let tailBytes = try Self.preadExact(fd: fd, buffer: &buffer, count: window, offset: tailOffset, path: path)
            if tailBytes > 0 {
                buffer.withUnsafeBytes { rawBuf in
                    hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: rawBuf.prefix(tailBytes)))
                }
            }
        }

        return Self.hexString(from: hasher.finalize())
    }

    private static func hexString(from digest: SHA256.Digest) -> String {
        digest.map { String(format: "%02x", $0) }.joined()
    }
}
