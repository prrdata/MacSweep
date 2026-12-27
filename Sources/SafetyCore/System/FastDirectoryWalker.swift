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

    public var isFirmlink: Bool {
        (flags & POSIXStatInfo.flagSFFirmlink) != 0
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
    /// automatically falling back to FD-anchored `fdopendir` + `fstatat(AT_SYMLINK_NOFOLLOW)` if a
    /// volume does not support bulk attributes.
    public static func listDirectory(at directoryPath: String) -> Result<[BulkDirEntry], POSIXErrno> {
        let (fd, openErr): (Int32, Int32) = directoryPath.withCString { cPath in
            let f = Darwin.open(cPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            return (f, f < 0 ? errno : 0)
        }
        guard fd >= 0 else {
            return .failure(POSIXErrno(openErr))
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
            var count: Int32 = 0
            var callErrno: Int32 = 0
            repeat {
                count = Darwin.getattrlistbulk(fd, &attrList, rawBuffer, bufferSize, 0)
                callErrno = count < 0 ? errno : 0
            } while count < 0 && callErrno == EINTR

            if count < 0 {
                let err = POSIXErrno(callErrno)
                if err.code == ENOTSUP || err.code == EOPNOTSUPP || err.code == EINVAL {
                    return fallbackListDirectory(dirFD: fd)
                }
                return .failure(err)
            }
            if count == 0 { break }

            var cursor = UnsafeRawPointer(rawBuffer)
            let bufferEnd = UnsafeRawPointer(rawBuffer).advanced(by: bufferSize)

            for _ in 0..<count {
                guard cursor.distance(to: bufferEnd) >= 4 else { break }
                let entryLen = Int(cursor.loadUnaligned(as: UInt32.self))
                guard entryLen >= 4, entryLen <= cursor.distance(to: bufferEnd) else { break }

                let entryStart = cursor
                var fieldPtr = entryStart.advanced(by: 4)
                let entryEnd = entryStart.advanced(by: entryLen)

                guard fieldPtr.distance(to: entryEnd) >= MemoryLayout<attribute_set_t>.size else {
                    cursor = entryEnd
                    continue
                }
                let returned = fieldPtr.loadUnaligned(as: attribute_set_t.self)
                fieldPtr = fieldPtr.advanced(by: MemoryLayout<attribute_set_t>.size)

                // ATTR_CMN_ERROR
                if (returned.commonattr & attrgroup_t(ATTR_CMN_ERROR)) != 0 {
                    guard fieldPtr.distance(to: entryEnd) >= 4 else {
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

                // ATTR_CMN_NAME (strictly bounds-checked before advancing pointer; never unbounded C string)
                var name = ""
                if (returned.commonattr & attrgroup_t(ATTR_CMN_NAME)) != 0 {
                    guard fieldPtr.distance(to: entryEnd) >= MemoryLayout<attrreference_t>.size else {
                        cursor = entryEnd
                        continue
                    }
                    let nameRef = fieldPtr.loadUnaligned(as: attrreference_t.self)
                    let dataOffset = Int(nameRef.attr_dataoffset)
                    let maxLen = Int(nameRef.attr_length)
                    let remainingFromField = fieldPtr.distance(to: entryEnd)
                    if dataOffset >= 0,
                       maxLen > 0,
                       dataOffset <= remainingFromField,
                       maxLen <= (remainingFromField - dataOffset)
                    {
                        let nameStart = fieldPtr.advanced(by: dataOffset)
                        let rawBytes = UnsafeBufferPointer(
                            start: nameStart.assumingMemoryBound(to: UInt8.self),
                            count: maxLen
                        )
                        let nulIndex = rawBytes.firstIndex(of: 0) ?? maxLen
                        if nulIndex > 0 {
                            name = String(decoding: rawBytes[..<nulIndex], as: UTF8.self)
                        }
                    }
                    fieldPtr = fieldPtr.advanced(by: MemoryLayout<attrreference_t>.size)
                }

                // ATTR_CMN_OBJTYPE
                var entryType: FileEntryType = .other
                if (returned.commonattr & attrgroup_t(ATTR_CMN_OBJTYPE)) != 0 {
                    guard fieldPtr.distance(to: entryEnd) >= 4 else {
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
                    guard fieldPtr.distance(to: entryEnd) >= MemoryLayout<timespec>.size else {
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
                    guard fieldPtr.distance(to: entryEnd) >= 4 else {
                        cursor = entryEnd
                        continue
                    }
                    flags = fieldPtr.loadUnaligned(as: UInt32.self)
                    fieldPtr = fieldPtr.advanced(by: 4)
                }

                // ATTR_FILE_DATALENGTH (only populated for regular files)
                var sizeBytes: UInt64 = 0
                if (returned.fileattr & attrgroup_t(ATTR_FILE_DATALENGTH)) != 0 {
                    guard fieldPtr.distance(to: entryEnd) >= MemoryLayout<off_t>.size else {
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

    /// Recursively computes logical size of a path using `getattrlistbulk(2)` without following symlinks,
    /// traversing APFS firmlinks, or downloading dataless iCloud files. Supports cooperative Task cancellation.
    public static func measureSize(at path: String, maxDepth: Int = 32) -> UInt64 {
        guard case .success(let st) = POSIXInspector.lstatPath(path) else { return 0 }
        if st.isDataless || st.isFirmlink { return 0 }
        switch st.entryType {
        case .regularFile, .symlink:
            return st.sizeBytes
        case .directory:
            return measureDirectoryContents(at: path, depth: 0, maxDepth: maxDepth)
        case .other:
            return 0
        }
    }

    private static func saturatingAdd(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
        let (sum, overflow) = lhs.addingReportingOverflow(rhs)
        return overflow ? UInt64.max : sum
    }

    private static func measureDirectoryContents(at dirPath: String, depth: Int, maxDepth: Int) -> UInt64 {
        guard depth < maxDepth else { return 0 }
        if Task.isCancelled { return 0 }
        guard case .success(let entries) = listDirectory(at: dirPath) else { return 0 }

        var total: UInt64 = 0
        for entry in entries {
            if entry.isDataless || entry.isFirmlink { continue }
            switch entry.entryType {
            case .regularFile:
                total = saturatingAdd(total, entry.sizeBytes)
            case .directory:
                let sub = measureDirectoryContents(at: dirPath + "/" + entry.name, depth: depth + 1, maxDepth: maxDepth)
                total = saturatingAdd(total, sub)
            case .symlink, .other:
                continue
            }
        }
        return total
    }

    /// Symlink-race-free fallback directory enumerator operating directly on an already-opened `dirFD`
    /// via `dup` + `fdopendir` + `readdir` + `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
    private static func fallbackListDirectory(dirFD: Int32) -> Result<[BulkDirEntry], POSIXErrno> {
        let dupFD = Darwin.fcntl(dirFD, F_DUPFD_CLOEXEC, 0)
        guard dupFD >= 0 else {
            return .failure(POSIXErrno(errno))
        }
        _ = Darwin.lseek(dupFD, 0, SEEK_SET)

        guard let dir = Darwin.fdopendir(dupFD) else {
            let err = POSIXErrno(errno)
            Darwin.close(dupFD)
            return .failure(err)
        }
        defer { Darwin.closedir(dir) }

        var entries: [BulkDirEntry] = []
        while true {
            errno = 0
            guard let entryPtr = Darwin.readdir(dir) else {
                let err = errno
                if err != 0 {
                    return .failure(POSIXErrno(err))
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
            if name.isEmpty || name == "." || name == ".." { continue }

            if case .success(let st) = POSIXInspector.fstatatNoFollow(dirFD: dirFD, name: name) {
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
