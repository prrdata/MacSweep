import Darwin
import Foundation

/// Parsed POSIX `stat` / `lstat` metadata used by symlink guards, SIP checks, and TOCTOU validators.
public struct POSIXStatInfo: Sendable, Equatable {
    public let deviceID: UInt64
    public let inode: UInt64
    public let entryType: FileEntryType
    public let sizeBytes: UInt64
    public let mtimeSeconds: Int64
    public let mtimeNanoseconds: Int64
    public let flags: UInt32
    public let mode: UInt16
    public let linkCount: UInt64
    public let ctimeSeconds: Int64
    public let ctimeNanoseconds: Int64

    public static let flagUFImmutable: UInt32 = 0x0000_0002
    public static let flagUFAppend: UInt32 = 0x0000_0004
    public static let flagUFDataVault: UInt32 = 0x0000_0080
    public static let flagSFImmutable: UInt32 = 0x0002_0000
    public static let flagSFAppend: UInt32 = 0x0004_0000
    public static let flagSFRestricted: UInt32 = 0x0008_0000
    public static let flagSFNoUnlink: UInt32 = 0x0010_0000
    public static let flagSFFirmlink: UInt32 = 0x0080_0000
    public static let flagSFDataless: UInt32 = 0x4000_0000

    public var isSIPRestricted: Bool {
        (flags & Self.flagSFRestricted) != 0
    }

    public var isDataVault: Bool {
        (flags & Self.flagUFDataVault) != 0
    }

    public var isImmutable: Bool {
        (flags & (Self.flagSFImmutable | Self.flagUFImmutable)) != 0
    }

    public var isNoUnlink: Bool {
        (flags & Self.flagSFNoUnlink) != 0
    }

    public var isAppendOnly: Bool {
        (flags & (Self.flagSFAppend | Self.flagUFAppend)) != 0
    }

    public var isFirmlink: Bool {
        (flags & Self.flagSFFirmlink) != 0
    }

    public var isDataless: Bool {
        (flags & Self.flagSFDataless) != 0
    }

    public var modifiedDate: Date {
        Date(timeIntervalSince1970: TimeInterval(mtimeSeconds) + (TimeInterval(mtimeNanoseconds) / 1_000_000_000.0))
    }

    public init(from st: Darwin.stat) {
        self.deviceID = UInt64(bitPattern: Int64(st.st_dev))
        self.inode = UInt64(st.st_ino)
        switch st.st_mode & S_IFMT {
        case S_IFREG:
            self.entryType = .regularFile
        case S_IFDIR:
            self.entryType = .directory
        case S_IFLNK:
            self.entryType = .symlink
        default:
            self.entryType = .other
        }
        self.sizeBytes = st.st_size >= 0 ? UInt64(st.st_size) : 0
        self.mtimeSeconds = Int64(st.st_mtimespec.tv_sec)
        self.mtimeNanoseconds = Int64(st.st_mtimespec.tv_nsec)
        self.flags = st.st_flags
        self.mode = st.st_mode
        self.linkCount = UInt64(st.st_nlink)
        self.ctimeSeconds = Int64(st.st_ctimespec.tv_sec)
        self.ctimeNanoseconds = Int64(st.st_ctimespec.tv_nsec)
    }

    public init(
        deviceID: UInt64,
        inode: UInt64,
        entryType: FileEntryType,
        sizeBytes: UInt64,
        mtimeSeconds: Int64,
        mtimeNanoseconds: Int64,
        flags: UInt32 = 0,
        mode: UInt16 = 0,
        linkCount: UInt64 = 1,
        ctimeSeconds: Int64 = 0,
        ctimeNanoseconds: Int64 = 0
    ) {
        self.deviceID = deviceID
        self.inode = inode
        self.entryType = entryType
        self.sizeBytes = sizeBytes
        self.mtimeSeconds = mtimeSeconds
        self.mtimeNanoseconds = mtimeNanoseconds
        self.flags = flags
        self.mode = mode
        self.linkCount = linkCount
        self.ctimeSeconds = ctimeSeconds
        self.ctimeNanoseconds = ctimeNanoseconds
    }

    public func toFingerprint(canonicalPath: String) -> ItemFingerprint {
        ItemFingerprint(
            canonicalPath: canonicalPath,
            deviceID: deviceID,
            inode: inode,
            entryType: entryType,
            statSizeBytes: sizeBytes,
            mtimeSeconds: mtimeSeconds,
            mtimeNanoseconds: mtimeNanoseconds,
            ctimeSeconds: ctimeSeconds,
            ctimeNanoseconds: ctimeNanoseconds
        )
    }
}

/// Low-level POSIX filesystem error wrapper preserving `errno`.
public struct POSIXErrno: Error, Sendable, Equatable, CustomStringConvertible {
    public let code: Int32

    public init(_ code: Int32) {
        self.code = code
    }

    public var isNotFound: Bool { code == ENOENT || code == ENOTDIR }
    public var isPermissionDenied: Bool { code == EACCES || code == EPERM }
    public var isSymlinkLoopOrNoFollow: Bool { code == ELOOP }

    public var description: String {
        var buffer = [CChar](repeating: 0, count: 256)
        let rc = Darwin.strerror_r(code, &buffer, buffer.count)
        if rc == 0 {
            let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
            if !bytes.isEmpty {
                return String(decoding: bytes, as: UTF8.self)
            }
        }
        return "POSIX error \(code)"
    }
}

/// Direct POSIX inspection helpers using non-following (`AT_SYMLINK_NOFOLLOW`, `O_NOFOLLOW`, `XATTR_NOFOLLOW`) calls.
public enum POSIXInspector {
    public static func lstatPath(_ path: String) -> Result<POSIXStatInfo, POSIXErrno> {
        var st = Darwin.stat()
        let (rc, err): (Int32, Int32) = path.withCString { cPath in
            let r = Darwin.lstat(cPath, &st)
            return (r, r == 0 ? 0 : errno)
        }
        guard rc == 0 else { return .failure(POSIXErrno(err)) }
        return .success(POSIXStatInfo(from: st))
    }

    public static func statFollowPath(_ path: String) -> Result<POSIXStatInfo, POSIXErrno> {
        var st = Darwin.stat()
        let (rc, err): (Int32, Int32) = path.withCString { cPath in
            let r = Darwin.fstatat(AT_FDCWD, cPath, &st, 0)
            return (r, r == 0 ? 0 : errno)
        }
        guard rc == 0 else { return .failure(POSIXErrno(err)) }
        return .success(POSIXStatInfo(from: st))
    }

    public static func fstatatNoFollow(dirFD: Int32, name: String) -> Result<POSIXStatInfo, POSIXErrno> {
        var st = Darwin.stat()
        let (rc, err): (Int32, Int32) = name.withCString { cName in
            let r = Darwin.fstatat(dirFD, cName, &st, AT_SYMLINK_NOFOLLOW)
            return (r, r == 0 ? 0 : errno)
        }
        guard rc == 0 else { return .failure(POSIXErrno(err)) }
        return .success(POSIXStatInfo(from: st))
    }

    public static func fstatatFollow(dirFD: Int32, name: String) -> Result<POSIXStatInfo, POSIXErrno> {
        var st = Darwin.stat()
        let (rc, err): (Int32, Int32) = name.withCString { cName in
            let r = Darwin.fstatat(dirFD, cName, &st, 0)
            return (r, r == 0 ? 0 : errno)
        }
        guard rc == 0 else { return .failure(POSIXErrno(err)) }
        return .success(POSIXStatInfo(from: st))
    }

    public static func readlinkAt(dirFD: Int32, name: String) -> Result<String, POSIXErrno> {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        let (length, err): (Int, Int32) = name.withCString { cName in
            buffer.withUnsafeMutableBufferPointer { ptr in
                let len = Darwin.readlinkat(dirFD, cName, ptr.baseAddress, Int(PATH_MAX))
                return (len, len < 0 ? errno : 0)
            }
        }
        guard length >= 0 else { return .failure(POSIXErrno(err)) }
        guard length < Int(PATH_MAX) else { return .failure(POSIXErrno(ENAMETOOLONG)) }
        let bytes = buffer.prefix(length).map { UInt8(bitPattern: $0) }
        return .success(String(decoding: bytes, as: UTF8.self))
    }

    public static func readlinkPath(_ path: String) -> Result<String, POSIXErrno> {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        let (length, err): (Int, Int32) = path.withCString { cPath in
            buffer.withUnsafeMutableBufferPointer { ptr in
                let len = Darwin.readlink(cPath, ptr.baseAddress, Int(PATH_MAX))
                return (len, len < 0 ? errno : 0)
            }
        }
        guard length >= 0 else { return .failure(POSIXErrno(err)) }
        guard length < Int(PATH_MAX) else { return .failure(POSIXErrno(ENAMETOOLONG)) }
        let bytes = buffer.prefix(length).map { UInt8(bitPattern: $0) }
        return .success(String(decoding: bytes, as: UTF8.self))
    }

    public static func openDirectory(path: String) -> Result<Int32, POSIXErrno> {
        let (fd, err): (Int32, Int32) = path.withCString { cPath in
            let f = Darwin.open(cPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            return (f, f < 0 ? errno : 0)
        }
        guard fd >= 0 else { return .failure(POSIXErrno(err)) }
        return .success(fd)
    }

    public static func openDirectoryNoFollow(dirFD: Int32, name: String) -> Result<Int32, POSIXErrno> {
        let (fd, err): (Int32, Int32) = name.withCString { cName in
            let f = Darwin.openat(dirFD, cName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            return (f, f < 0 ? errno : 0)
        }
        guard fd >= 0 else { return .failure(POSIXErrno(err)) }
        return .success(fd)
    }

    /// Resolves the canonical on-disk path for an open file descriptor via `fcntl(fd, F_GETPATH, ...)`.
    public static func pathForFD(_ fd: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) + 1)
        let rc: Int32 = buffer.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return -1 }
            return Darwin.fcntl(fd, F_GETPATH, base)
        }
        guard rc != -1 else { return nil }
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        guard !bytes.isEmpty else { return nil }
        return String(decoding: bytes, as: UTF8.self)
    }

    public static func isDirectoryWritableAndSearchable(dirFD: Int32) -> Bool {
        Darwin.faccessat(dirFD, ".", W_OK | X_OK, AT_EACCESS) == 0
    }

    public static func isPathReadable(_ path: String) -> Bool {
        path.withCString { Darwin.access($0, R_OK) == 0 }
    }

    public static func hasRootlessXattr(path: String) -> Bool {
        path.withCString { cPath in
            Darwin.getxattr(cPath, "com.apple.rootless", nil, 0, 0, XATTR_NOFOLLOW) >= 0
        }
    }

    public static func realpathString(_ path: String) -> String? {
        guard let resolved = path.withCString({ Darwin.realpath($0, nil) }) else {
            return nil
        }
        defer { Darwin.free(resolved) }
        return String(cString: resolved)
    }
}

/// Protocol abstracting SIP and immutable file flag inspection so unit tests can simulate SIP-protected fixtures.
public protocol SIPStatusProvider: Sendable {
    func blockReasonForProtectionFlags(path: String, stat: POSIXStatInfo?) -> SafetyBlockReason?
}

/// Live POSIX SIP & immutability inspector checking `SF_RESTRICTED`, `UF_DATAVAULT`, `SF_IMMUTABLE`, `UF_IMMUTABLE`,
/// `SF_NOUNLINK`, `SF_APPEND`, `UF_APPEND`, `SF_FIRMLINK`, and `com.apple.rootless`.
public struct POSIXSIPStatusProvider: SIPStatusProvider, Sendable {
    public init() {}

    public func blockReasonForProtectionFlags(path: String, stat: POSIXStatInfo?) -> SafetyBlockReason? {
        let info: POSIXStatInfo?
        if let stat {
            info = stat
        } else if case .success(let fetched) = POSIXInspector.lstatPath(path) {
            info = fetched
        } else {
            info = nil
        }

        if let info {
            if info.isSIPRestricted {
                return .sipProtected(detail: "SF_RESTRICTED flag set on \(path)")
            }
            if info.isDataVault {
                return .sipProtected(detail: "UF_DATAVAULT flag set on \(path)")
            }
            if info.isFirmlink {
                return .sipProtected(detail: "APFS firmlink flag set on \(path)")
            }
            if info.isImmutable {
                return .immutableFile(detail: "Immutable file flag (uchg/schg) set on \(path)")
            }
            if info.isNoUnlink {
                return .immutableFile(detail: "SF_NOUNLINK flag set on \(path)")
            }
            if info.isAppendOnly {
                return .immutableFile(detail: "Append-only file flag (uappnd/sappnd) set on \(path)")
            }
        }

        if POSIXInspector.hasRootlessXattr(path: path) {
            return .sipProtected(detail: "com.apple.rootless xattr present on \(path)")
        }

        return nil
    }
}

/// Injectable SIP provider that delegates to live POSIX checks and additionally marks specific paths as SIP-protected in tests.
public struct TestOverrideSIPStatusProvider: SIPStatusProvider, Sendable {
    public let simulatedSIPPrefixes: Set<String>
    private let fallback: POSIXSIPStatusProvider

    public init(simulatedSIPPrefixes: Set<String>) {
        self.simulatedSIPPrefixes = Set(simulatedSIPPrefixes.map { PathCanonicalizer.normalizeSystemPrefix($0) })
        self.fallback = POSIXSIPStatusProvider()
    }

    public func blockReasonForProtectionFlags(path: String, stat: POSIXStatInfo?) -> SafetyBlockReason? {
        for prefix in simulatedSIPPrefixes {
            if PathCanonicalizer.isEqualOrInside(path: path, prefix: prefix) {
                return .sipProtected(detail: "Simulated SIP protection on \(prefix)")
            }
        }
        return fallback.blockReasonForProtectionFlags(path: path, stat: stat)
    }
}
