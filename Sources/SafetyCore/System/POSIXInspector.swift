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

    public static let flagUFImmutable: UInt32 = 0x0000_0002
    public static let flagSFImmutable: UInt32 = 0x0002_0000
    public static let flagSFRestricted: UInt32 = 0x0008_0000
    public static let flagSFFirmlink: UInt32 = 0x0080_0000
    public static let flagSFDataless: UInt32 = 0x4000_0000

    public var isSIPRestricted: Bool {
        (flags & Self.flagSFRestricted) != 0
    }

    public var isImmutable: Bool {
        (flags & (Self.flagSFImmutable | Self.flagUFImmutable)) != 0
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
    }

    public init(
        deviceID: UInt64,
        inode: UInt64,
        entryType: FileEntryType,
        sizeBytes: UInt64,
        mtimeSeconds: Int64,
        mtimeNanoseconds: Int64,
        flags: UInt32 = 0,
        mode: UInt16 = 0
    ) {
        self.deviceID = deviceID
        self.inode = inode
        self.entryType = entryType
        self.sizeBytes = sizeBytes
        self.mtimeSeconds = mtimeSeconds
        self.mtimeNanoseconds = mtimeNanoseconds
        self.flags = flags
        self.mode = mode
    }

    public func toFingerprint(canonicalPath: String) -> ItemFingerprint {
        ItemFingerprint(
            canonicalPath: canonicalPath,
            deviceID: deviceID,
            inode: inode,
            entryType: entryType,
            statSizeBytes: sizeBytes,
            mtimeSeconds: mtimeSeconds,
            mtimeNanoseconds: mtimeNanoseconds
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
        String(cString: Darwin.strerror(code))
    }
}

/// Direct POSIX inspection helpers using non-following (`AT_SYMLINK_NOFOLLOW`, `O_NOFOLLOW`, `XATTR_NOFOLLOW`) calls.
public enum POSIXInspector {
    public static func lstatPath(_ path: String) -> Result<POSIXStatInfo, POSIXErrno> {
        var st = Darwin.stat()
        let rc = path.withCString { Darwin.lstat($0, &st) }
        guard rc == 0 else { return .failure(POSIXErrno(errno)) }
        return .success(POSIXStatInfo(from: st))
    }

    public static func statFollowPath(_ path: String) -> Result<POSIXStatInfo, POSIXErrno> {
        var st = Darwin.stat()
        let rc = path.withCString { Darwin.fstatat(AT_FDCWD, $0, &st, 0) }
        guard rc == 0 else { return .failure(POSIXErrno(errno)) }
        return .success(POSIXStatInfo(from: st))
    }

    public static func fstatatNoFollow(dirFD: Int32, name: String) -> Result<POSIXStatInfo, POSIXErrno> {
        var st = Darwin.stat()
        let rc = name.withCString { Darwin.fstatat(dirFD, $0, &st, AT_SYMLINK_NOFOLLOW) }
        guard rc == 0 else { return .failure(POSIXErrno(errno)) }
        return .success(POSIXStatInfo(from: st))
    }

    public static func fstatatFollow(dirFD: Int32, name: String) -> Result<POSIXStatInfo, POSIXErrno> {
        var st = Darwin.stat()
        let rc = name.withCString { Darwin.fstatat(dirFD, $0, &st, 0) }
        guard rc == 0 else { return .failure(POSIXErrno(errno)) }
        return .success(POSIXStatInfo(from: st))
    }

    public static func readlinkAt(dirFD: Int32, name: String) -> Result<String, POSIXErrno> {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        let length = name.withCString { cName in
            buffer.withUnsafeMutableBufferPointer { ptr in
                Darwin.readlinkat(dirFD, cName, ptr.baseAddress, Int(PATH_MAX))
            }
        }
        guard length >= 0 else { return .failure(POSIXErrno(errno)) }
        let bytes = buffer.prefix(length).map { UInt8(bitPattern: $0) }
        return .success(String(decoding: bytes, as: UTF8.self))
    }

    public static func readlinkPath(_ path: String) -> Result<String, POSIXErrno> {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        let length = path.withCString { cPath in
            buffer.withUnsafeMutableBufferPointer { ptr in
                Darwin.readlink(cPath, ptr.baseAddress, Int(PATH_MAX))
            }
        }
        guard length >= 0 else { return .failure(POSIXErrno(errno)) }
        let bytes = buffer.prefix(length).map { UInt8(bitPattern: $0) }
        return .success(String(decoding: bytes, as: UTF8.self))
    }

    public static func openDirectory(path: String) -> Result<Int32, POSIXErrno> {
        let fd = path.withCString { Darwin.open($0, O_RDONLY | O_DIRECTORY) }
        guard fd >= 0 else { return .failure(POSIXErrno(errno)) }
        return .success(fd)
    }

    public static func openDirectoryNoFollow(dirFD: Int32, name: String) -> Result<Int32, POSIXErrno> {
        let fd = name.withCString { Darwin.openat(dirFD, $0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) }
        guard fd >= 0 else { return .failure(POSIXErrno(errno)) }
        return .success(fd)
    }

    public static func isDirectoryWritableAndSearchable(dirFD: Int32) -> Bool {
        Darwin.faccessat(dirFD, ".", W_OK | X_OK, 0) == 0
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

/// Live POSIX SIP & immutability inspector checking `SF_RESTRICTED`, `SF_IMMUTABLE`, `UF_IMMUTABLE`, `SF_FIRMLINK`, and `com.apple.rootless`.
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
            if info.isFirmlink {
                return .sipProtected(detail: "APFS firmlink flag set on \(path)")
            }
            if info.isImmutable {
                return .immutableFile(detail: "Immutable file flag (uchg/schg) set on \(path)")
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
        let normalized = PathCanonicalizer.normalizeSystemPrefix(path)
        for prefix in simulatedSIPPrefixes {
            if normalized == prefix || normalized.hasPrefix(prefix + "/") {
                return .sipProtected(detail: "Simulated SIP protection on \(prefix)")
            }
        }
        return fallback.blockReasonForProtectionFlags(path: path, stat: stat)
    }
}
