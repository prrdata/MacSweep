import Darwin
import Foundation
import SafetyCore

/// Bounded, non-blocking, symlink-safe regular file reader for metadata/plist/manifest/config inspection.
///
/// Opens targets with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies via `fstat` that the
/// descriptor is a regular local (non-dataless) file within `maxBytes`, and reads via a bounded `Darwin.read`
/// loop so FIFOs, device nodes, symlinks, cloud placeholders, or oversized files can never block or OOM scanners.
public enum SafeFileReader {
    /// Reads a regular, non-symlink, non-dataless file up to `maxBytes` (default 2 MB).
    /// Returns `nil` if the path is missing, a symlink, FIFO/device/directory, dataless iCloud placeholder,
    /// unreadable, or exceeds `maxBytes`.
    public static func readRegularFile(at path: String, maxBytes: Int = 2 * 1024 * 1024) -> Data? {
        guard !path.isEmpty, !path.contains("\0"), maxBytes >= 0 else {
            return nil
        }

        let fd: Int32 = path.withCString { cPath in
            Darwin.open(cPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        }
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var st = Darwin.stat()
        guard Darwin.fstat(fd, &st) == 0 else { return nil }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        guard (st.st_flags & POSIXStatInfo.flagSFDataless) == 0 else { return nil }
        guard st.st_size >= 0, Int64(st.st_size) <= Int64(maxBytes) else { return nil }

        let initialCap = Int(min(Int64(st.st_size), Int64(maxBytes)))
        var data = Data()
        data.reserveCapacity(initialCap)

        let chunkSize = 64 * 1024
        var buffer = [UInt8](repeating: 0, count: chunkSize)

        while true {
            let remainingAllowed = maxBytes - data.count
            // Attempt to read 1 extra byte past the cap to detect concurrent file growth past `maxBytes`.
            let toRead = min(chunkSize, remainingAllowed + 1)

            var bytesRead: Int = 0
            var readErrno: Int32 = 0
            repeat {
                bytesRead = buffer.withUnsafeMutableBytes { rawBuf in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.read(fd, base, toRead)
                }
                readErrno = bytesRead < 0 ? errno : 0
            } while bytesRead < 0 && readErrno == EINTR

            if bytesRead < 0 {
                return nil
            }
            if bytesRead == 0 {
                break
            }
            if data.count + bytesRead > maxBytes {
                return nil
            }
            data.append(contentsOf: buffer[..<bytesRead])
        }

        return data
    }

    /// Reads a regular, non-symlink, non-dataless UTF-8 text file up to `maxBytes`.
    public static func readUTF8String(at path: String, maxBytes: Int = 2 * 1024 * 1024) -> String? {
        guard let data = readRegularFile(at: path, maxBytes: maxBytes) else { return nil }
        return String(data: data, encoding: .utf8)
    }
}
