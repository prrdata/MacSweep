import Darwin
import Foundation

/// Lightweight directory entry returned in batches by macOS `getattrlistbulk(2)`.
public struct BulkDirEntry: Sendable, Equatable {
    public let name: String
    public let entryType: FileEntryType
    public let sizeBytes: UInt64
    public let mtimeSeconds: Int64
    public let mtimeNanoseconds: Int64
    public let flags: UInt32

    public var isDataless: Bool {
        (flags & POSIXStatInfo.flagSFDataless) != 0
    }

    public var isSIPRestricted: Bool {
        (flags & POSIXStatInfo.flagSFRestricted) != 0
    }

    public var isImmutable: Bool {
        (flags & (POSIXStatInfo.flagSFImmutable | POSIXStatInfo.flagUFImmutable)) != 0
    }

    public var modifiedDate: Date {
        Date(timeIntervalSince1970: TimeInterval(mtimeSeconds) + (TimeInterval(mtimeNanoseconds) / 1_000_000_000.0))
    }

    public init(
        name: String,
        entryType: FileEntryType,
        sizeBytes: UInt64,
        mtimeSeconds: Int64,
        mtimeNanoseconds: Int64,
        flags: UInt32
    ) {
        self.name = name
        self.entryType = entryType
        self.sizeBytes = sizeBytes
        self.mtimeSeconds = mtimeSeconds
        self.mtimeNanoseconds = mtimeNanoseconds
        self.flags = flags
    }
}

/// High-throughput macOS directory enumerator using the kernel `getattrlistbulk(2)` syscall.
/// Reads hundreds of directory entries (name, type, size, mtime, flags) per syscall without
/// ever following symlinks or downloading dataless iCloud files.
public enum FastDirectoryWalker {
    /// Lists direct children of `directoryPath` in batched kernel calls using `getattrlistbulk(2)`,
    /// automatically falling back to `lstat` if a volume does not support bulk attributes.
    public static func listDirectory(at directoryPath: String) -> Result<[BulkDirEntry], POSIXErrno> {
        let fd = directoryPath.withCString { Darwin.open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) }
        guard fd >= 0 else {
            return .failure(POSIXErrno(errno))
        }
        defer { Darwin.close(fd) }

        var attrList = Darwin.attrlist()
        attrList.bitmapcount = UInt16(ATTR_BIT_MAP_COUNT)
        attrList.commonattr = attrgroup_t(
            UInt32(ATTR_CMN_RETURNED_ATTRS)
                | UInt32(ATTR_CMN_ERROR)
                | UInt32(ATTR_CMN_NAME)
                | UInt32(ATTR_CMN_OBJTYPE)
                | UInt32(ATTR_CMN_MODTIME)
                | UInt32(ATTR_CMN_FLAGS)
        )
        attrList.fileattr = attrgroup_t(UInt32(ATTR_FILE_DATALENGTH))

        let bufferSize = 64 * 1024
        let rawBuffer = UnsafeMutableRawPointer.allocate(byteCount: bufferSize, alignment: 8)
        defer { rawBuffer.deallocate() }

        var entries: [BulkDirEntry] = []

        while true {
            let count = Darwin.getattrlistbulk(fd, &attrList, rawBuffer, bufferSize, 0)
            if count < 0 {
                let err = POSIXErrno(errno)
                if err.code == ENOTSUP || err.code == EOPNOTSUPP || err.code == EINVAL {
                    return fallbackListDirectory(at: directoryPath)
                }
                return .failure(err)
            }
            if count == 0 { break }

            var cursor = UnsafeRawPointer(rawBuffer)
            let bufferEnd = UnsafeRawPointer(rawBuffer).advanced(by: bufferSize)

            for _ in 0..<count {
                guard cursor.advanced(by: 4) <= bufferEnd else { break }
                let entryLen = Int(cursor.loadUnaligned(as: UInt32.self))
                guard entryLen >= 4, cursor.advanced(by: entryLen) <= bufferEnd else { break }

                let entryStart = cursor
                var fieldPtr = entryStart.advanced(by: 4)
                let entryEnd = entryStart.advanced(by: entryLen)

                guard fieldPtr.advanced(by: MemoryLayout<attribute_set_t>.size) <= entryEnd else {
                    cursor = entryEnd
                    continue
                }
                let returned = fieldPtr.loadUnaligned(as: attribute_set_t.self)
                fieldPtr = fieldPtr.advanced(by: MemoryLayout<attribute_set_t>.size)

                // ATTR_CMN_ERROR
                if (returned.commonattr & attrgroup_t(ATTR_CMN_ERROR)) != 0 {
                    guard fieldPtr.advanced(by: 4) <= entryEnd else {
                        cursor = entryEnd
                        continue
                    }
                    let entryErr = fieldPtr.loadUnaligned(as: UInt32.self)
                    fieldPtr = fieldPtr.advanced(by: 4)
                    if entryErr != 0 {
                        cursor = entryEnd
                        continue
                    }
                }

                // ATTR_CMN_NAME
                var name = ""
                if (returned.commonattr & attrgroup_t(ATTR_CMN_NAME)) != 0 {
                    guard fieldPtr.advanced(by: MemoryLayout<attrreference_t>.size) <= entryEnd else {
                        cursor = entryEnd
                        continue
                    }
                    let nameRef = fieldPtr.loadUnaligned(as: attrreference_t.self)
                    let nameStart = fieldPtr.advanced(by: Int(nameRef.attr_dataoffset))
                    let maxLen = Int(nameRef.attr_length)
                    if maxLen > 0 && nameStart >= entryStart && nameStart.advanced(by: maxLen) <= entryEnd {
                        name = String(cString: nameStart.assumingMemoryBound(to: CChar.self))
                    }
                    fieldPtr = fieldPtr.advanced(by: MemoryLayout<attrreference_t>.size)
                }

                // ATTR_CMN_OBJTYPE
                var entryType: FileEntryType = .other
                if (returned.commonattr & attrgroup_t(ATTR_CMN_OBJTYPE)) != 0 {
                    guard fieldPtr.advanced(by: 4) <= entryEnd else {
                        cursor = entryEnd
                        continue
                    }
                    let objType = fieldPtr.loadUnaligned(as: UInt32.self)
                    fieldPtr = fieldPtr.advanced(by: 4)
                    switch objType {
                    case UInt32(VREG.rawValue): entryType = .regularFile
                    case UInt32(VDIR.rawValue): entryType = .directory
                    case UInt32(VLNK.rawValue): entryType = .symlink
                    default: entryType = .other
                    }
                }

                // ATTR_CMN_MODTIME
                var mtimeSec: Int64 = 0
                var mtimeNSec: Int64 = 0
                if (returned.commonattr & attrgroup_t(ATTR_CMN_MODTIME)) != 0 {
                    guard fieldPtr.advanced(by: MemoryLayout<timespec>.size) <= entryEnd else {
                        cursor = entryEnd
                        continue
                    }
                    let ts = fieldPtr.loadUnaligned(as: timespec.self)
                    mtimeSec = Int64(ts.tv_sec)
                    mtimeNSec = Int64(ts.tv_nsec)
                    fieldPtr = fieldPtr.advanced(by: MemoryLayout<timespec>.size)
                }

                // ATTR_CMN_FLAGS
                var flags: UInt32 = 0
                if (returned.commonattr & attrgroup_t(ATTR_CMN_FLAGS)) != 0 {
                    guard fieldPtr.advanced(by: 4) <= entryEnd else {
                        cursor = entryEnd
                        continue
                    }
                    flags = fieldPtr.loadUnaligned(as: UInt32.self)
                    fieldPtr = fieldPtr.advanced(by: 4)
                }

                // ATTR_FILE_DATALENGTH (only populated for regular files)
                var sizeBytes: UInt64 = 0
                if (returned.fileattr & attrgroup_t(ATTR_FILE_DATALENGTH)) != 0 {
                    guard fieldPtr.advanced(by: MemoryLayout<off_t>.size) <= entryEnd else {
                        cursor = entryEnd
                        continue
                    }
                    let rawSize = fieldPtr.loadUnaligned(as: off_t.self)
                    sizeBytes = rawSize >= 0 ? UInt64(rawSize) : 0
                    fieldPtr = fieldPtr.advanced(by: MemoryLayout<off_t>.size)
                }

                if !name.isEmpty && name != "." && name != ".." {
                    entries.append(
                        BulkDirEntry(
                            name: name,
                            entryType: entryType,
                            sizeBytes: sizeBytes,
                            mtimeSeconds: mtimeSec,
                            mtimeNanoseconds: mtimeNSec,
                            flags: flags
                        )
                    )
                }

                cursor = entryEnd
            }
        }

        return .success(entries)
    }

    /// Recursively computes logical size of a path using `getattrlistbulk(2)` without following symlinks
    /// or downloading dataless iCloud files. Supports cooperative Task cancellation.
    public static func measureSize(at path: String, maxDepth: Int = 32) -> UInt64 {
        guard case .success(let st) = POSIXInspector.lstatPath(path) else { return 0 }
        switch st.entryType {
        case .regularFile, .symlink:
            return st.isDataless ? 0 : st.sizeBytes
        case .directory:
            return measureDirectoryContents(at: path, depth: 0, maxDepth: maxDepth)
        case .other:
            return 0
        }
    }

    private static func measureDirectoryContents(at dirPath: String, depth: Int, maxDepth: Int) -> UInt64 {
        guard depth < maxDepth else { return 0 }
        if Task.isCancelled { return 0 }
        guard case .success(let entries) = listDirectory(at: dirPath) else { return 0 }

        var total: UInt64 = 0
        for entry in entries {
            if entry.isDataless { continue }
            switch entry.entryType {
            case .regularFile:
                total &+= entry.sizeBytes
            case .directory:
                total &+= measureDirectoryContents(at: dirPath + "/" + entry.name, depth: depth + 1, maxDepth: maxDepth)
            case .symlink, .other:
                continue
            }
        }
        return total
    }

    private static func fallbackListDirectory(at directoryPath: String) -> Result<[BulkDirEntry], POSIXErrno> {
        let names: [String]
        do {
            names = try FileManager.default.contentsOfDirectory(atPath: directoryPath)
        } catch {
            return .failure(POSIXErrno(errno != 0 ? errno : EACCES))
        }

        var entries: [BulkDirEntry] = []
        entries.reserveCapacity(names.count)
        for name in names {
            if case .success(let st) = POSIXInspector.lstatPath(directoryPath + "/" + name) {
                entries.append(
                    BulkDirEntry(
                        name: name,
                        entryType: st.entryType,
                        sizeBytes: st.sizeBytes,
                        mtimeSeconds: st.mtimeSeconds,
                        mtimeNanoseconds: st.mtimeNanoseconds,
                        flags: st.flags
                    )
                )
            }
        }
        return .success(entries)
    }
}
