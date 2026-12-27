import CryptoKit
import Darwin
import Foundation

// Direct binding to BSD `flock(2)` because `struct flock` shadows `int flock(int, int)` in Darwin Swift imports.
@_silgen_name("flock")
private func posixFlock(_ fd: Int32, _ operation: Int32) -> Int32

/// Verification result for the tamper-evident audit log hash chain.
public struct AuditChainVerification: Sendable, Equatable {
    public let isValid: Bool
    public let recordCount: Int
    public let brokenAtRecordID: UUID?
    public let detail: String

    public init(isValid: Bool, recordCount: Int, brokenAtRecordID: UUID? = nil, detail: String) {
        self.isValid = isValid
        self.recordCount = recordCount
        self.brokenAtRecordID = brokenAtRecordID
        self.detail = detail
    }
}

/// Crash-safe, tamper-evident JSON Lines audit log storing every dry-run preview, Trash move, block, failure, and Undo restore.
/// Persists updates via write-to-temp + `fsync` + atomic `rename(2)` and links each entry with a SHA-256 hash chain.
public actor AuditLogger {
    public nonisolated let auditDirectory: URL
    public nonisolated let logFileURL: URL

    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(auditDirectory: URL) {
        self.auditDirectory = auditDirectory
        self.logFileURL = auditDirectory.appendingPathComponent("audit-log.jsonl")

        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        enc.outputFormatting = [.sortedKeys]
        self.encoder = enc

        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec
    }

    public func append(_ record: AuditRecord) throws {
        try appendBatch([record])
    }

    /// Pre-flight writability verification so `SafetyEngine` fails closed before moving files to Trash
    /// if the audit log directory cannot persist Undo metadata (e.g., disk full or read-only directory).
    public func verifyWritable() throws {
        try ensureAuditDirectory()
        let probeURL = auditDirectory.appendingPathComponent(".write-probe.\(UUID().uuidString)")
        let (fd, openErr): (Int32, Int32) = probeURL.path.withCString { cPath in
            let f = Darwin.open(cPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
            return (f, f < 0 ? errno : 0)
        }
        guard fd >= 0 else {
            throw POSIXErrno(openErr)
        }
        Darwin.close(fd)
        _ = probeURL.path.withCString { Darwin.unlink($0) }
    }

    public func appendBatch(_ newRecords: [AuditRecord]) throws {
        guard !newRecords.isEmpty else { return }

        try ensureAuditDirectory()

        let dirFD: Int32
        switch POSIXInspector.openDirectory(path: auditDirectory.path) {
        case .success(let fd):
            dirFD = fd
        case .failure(let err):
            throw err
        }
        defer { Darwin.close(dirFD) }

        while posixFlock(dirFD, LOCK_EX) != 0 {
            let err = errno
            if err == EINTR { continue }
            throw POSIXErrno(err)
        }
        defer { _ = posixFlock(dirFD, LOCK_UN) }

        var existingData = Data()
        var previousHash: String? = nil
        if let raw = try readLogFileDataIfPresent() {
            existingData = raw
            if let lastByte = existingData.last, lastByte != UInt8(ascii: "\n") {
                existingData.append(UInt8(ascii: "\n"))
            }
            let existingRecords = try decodeRecords(from: existingData)
            if let last = existingRecords.last {
                guard let lastHash = last.recordHash, !lastHash.isEmpty else {
                    throw POSIXErrno(EILSEQ)
                }
                previousHash = lastHash
            }
        }

        for record in newRecords {
            let chained = try stampHashChain(record: record, previousHash: previousHash)
            let lineData = try encoder.encode(chained)
            existingData.append(lineData)
            existingData.append(UInt8(ascii: "\n"))
            previousHash = chained.recordHash
        }

        try atomicWriteAndSync(data: existingData, to: logFileURL, dirFD: dirFD)
    }

    public func loadAllRecords() throws -> [AuditRecord] {
        guard let rawData = try readLogFileDataIfPresent() else { return [] }
        return try decodeRecords(from: rawData)
    }

    /// Verifies that the persisted audit log hash chain has not been tampered with, corrupted, or truncated.
    public func verifyChainIntegrity() throws -> AuditChainVerification {
        let records: [AuditRecord]
        do {
            records = try loadAllRecords()
        } catch {
            return AuditChainVerification(
                isValid: false,
                recordCount: 0,
                brokenAtRecordID: nil,
                detail: "Audit log is corrupted or unreadable: \(error)"
            )
        }

        guard !records.isEmpty else {
            return AuditChainVerification(isValid: true, recordCount: 0, detail: "Audit log is empty")
        }

        var expectedPrev: String? = nil
        for record in records {
            if record.previousRecordHash != expectedPrev {
                return AuditChainVerification(
                    isValid: false,
                    recordCount: records.count,
                    brokenAtRecordID: record.id,
                    detail: "Previous hash mismatch at record \(record.id.uuidString)"
                )
            }
            let recomputed: String
            do {
                recomputed = try computeRecordHash(record: record, previousHash: expectedPrev)
            } catch {
                return AuditChainVerification(
                    isValid: false,
                    recordCount: records.count,
                    brokenAtRecordID: record.id,
                    detail: "Failed recomputing record digest at \(record.id.uuidString): \(error)"
                )
            }
            if record.recordHash != recomputed {
                return AuditChainVerification(
                    isValid: false,
                    recordCount: records.count,
                    brokenAtRecordID: record.id,
                    detail: "Record digest tampered at \(record.id.uuidString)"
                )
            }
            expectedPrev = record.recordHash
        }

        return AuditChainVerification(
            isValid: true,
            recordCount: records.count,
            detail: "Verified \(records.count) hash-chained audit record(s)"
        )
    }

    private func ensureAuditDirectory() throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: auditDirectory.path) {
            try fm.createDirectory(
                at: auditDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
    }

    private func readLogFileDataIfPresent() throws -> Data? {
        let (fd, openErr): (Int32, Int32) = logFileURL.path.withCString { cPath in
            let f = Darwin.open(cPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            return (f, f < 0 ? errno : 0)
        }
        if fd < 0 {
            if openErr == ENOENT { return nil }
            throw POSIXErrno(openErr)
        }
        defer { Darwin.close(fd) }

        var st = Darwin.stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw POSIXErrno(errno)
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw POSIXErrno(EFTYPE)
        }

        var data = Data()
        if st.st_size > 0 && st.st_size < 128 * 1024 * 1024 {
            data.reserveCapacity(Int(st.st_size))
        }
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while true {
            let (n, readErr): (Int, Int32) = buffer.withUnsafeMutableBytes { rawBuf in
                let r = Darwin.read(fd, rawBuf.baseAddress, rawBuf.count)
                return (r, r < 0 ? errno : 0)
            }
            if n < 0 {
                if readErr == EINTR { continue }
                throw POSIXErrno(readErr)
            }
            if n == 0 { break }
            data.append(contentsOf: buffer.prefix(n))
        }
        return data
    }

    private func decodeRecords(from rawData: Data) throws -> [AuditRecord] {
        guard !rawData.isEmpty else { return [] }
        guard String(data: rawData, encoding: .utf8) != nil else {
            throw POSIXErrno(EILSEQ)
        }

        var records: [AuditRecord] = []
        for lineSlice in rawData.split(separator: 0x0A, omittingEmptySubsequences: true) {
            let lineData = Data(lineSlice)
            guard String(data: lineData, encoding: .utf8) != nil else {
                throw POSIXErrno(EILSEQ)
            }
            let decoded = try decoder.decode(AuditRecord.self, from: lineData)
            records.append(decoded)
        }
        return records
    }

    private func stampHashChain(record: AuditRecord, previousHash: String?) throws -> AuditRecord {
        let digest = try computeRecordHash(record: record, previousHash: previousHash)
        return record.withChainHashes(previous: previousHash, current: digest)
    }

    private struct CanonicalHashPayload: Encodable {
        let version: Int
        let previousRecordHash: String
        let id: UUID
        let sessionID: UUID
        let timestamp: Date
        let mode: ExecutionMode
        let outcome: ItemExecutionStatus
        let originalPath: String
        let trashPath: String?
        let entryType: FileEntryType?
        let sizeBytes: UInt64
        let hashAlgorithm: HashAlgorithm?
        let sha256: String?
        let deviceID: UInt64?
        let inode: UInt64?
        let category: ScanCategory
        let riskBadge: RiskBadge
        let reason: String
        let allowedRoot: String
        let errorCode: String?
        let errorMessage: String?
        let restoredFromRecordID: UUID?
    }

    private func computeRecordHash(record: AuditRecord, previousHash: String?) throws -> String {
        let payload = CanonicalHashPayload(
            version: 2,
            previousRecordHash: previousHash ?? "GENESIS",
            id: record.id,
            sessionID: record.sessionID,
            timestamp: record.timestamp,
            mode: record.mode,
            outcome: record.outcome,
            originalPath: record.originalPath,
            trashPath: record.trashPath,
            entryType: record.entryType,
            sizeBytes: record.sizeBytes,
            hashAlgorithm: record.hashAlgorithm,
            sha256: record.sha256,
            deviceID: record.deviceID,
            inode: record.inode,
            category: record.category,
            riskBadge: record.riskBadge,
            reason: record.reason,
            allowedRoot: record.allowedRoot,
            errorCode: record.errorCode,
            errorMessage: record.errorMessage,
            restoredFromRecordID: record.restoredFromRecordID
        )
        let canonicalJSON = try encoder.encode(payload)
        let hash = SHA256.hash(data: canonicalJSON)
        return hash.map { String(format: "%02x", $0) }.joined()
    }

    public func record(withID id: UUID) throws -> AuditRecord? {
        try loadAllRecords().first(where: { $0.id == id })
    }

    public func restoredSourceRecordIDs() throws -> Set<UUID> {
        let all = try loadAllRecords()
        return Set(
            all.compactMap { record in
                record.outcome == .restored ? record.restoredFromRecordID : nil
            }
        )
    }

    /// Returns all Trash move records that have not yet been restored, in strict LIFO order
    /// (newest appended first, even when multiple moves occur within the same second).
    public func restorableRecords() throws -> [AuditRecord] {
        let all = try loadAllRecords()
        let restoredIDs = Set(
            all.compactMap { record in
                record.outcome == .restored ? record.restoredFromRecordID : nil
            }
        )
        return all
            .reversed()
            .filter { $0.outcome == .movedToTrash && $0.trashPath != nil && !restoredIDs.contains($0.id) }
    }

    private func atomicWriteAndSync(data: Data, to destination: URL, dirFD: Int32) throws {
        let tempURL = auditDirectory.appendingPathComponent(".audit-log.tmp.\(UUID().uuidString)")
        let (fd, openErr): (Int32, Int32) = tempURL.path.withCString { cPath in
            let f = Darwin.open(cPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
            return (f, f < 0 ? errno : 0)
        }
        guard fd >= 0 else {
            throw POSIXErrno(openErr)
        }

        var writeError: Error?
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < rawBuf.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuf.count - offset)
                if written < 0 {
                    let err = errno
                    if err == EINTR { continue }
                    writeError = POSIXErrno(err)
                    break
                }
                if written == 0 {
                    writeError = POSIXErrno(EIO)
                    break
                }
                offset += written
            }
        }

        if writeError == nil {
            if Darwin.fcntl(fd, F_FULLFSYNC) != 0 {
                if Darwin.fsync(fd) != 0 {
                    writeError = POSIXErrno(errno)
                }
            }
        }

        if Darwin.close(fd) != 0, writeError == nil {
            writeError = POSIXErrno(errno)
        }

        if let writeError {
            _ = tempURL.path.withCString { Darwin.unlink($0) }
            throw writeError
        }

        let (rc, renameErr): (Int32, Int32) = tempURL.path.withCString { src in
            destination.path.withCString { dst in
                let r = Darwin.rename(src, dst)
                return (r, r == 0 ? 0 : errno)
            }
        }
        if rc != 0 {
            _ = tempURL.path.withCString { Darwin.unlink($0) }
            throw POSIXErrno(renameErr)
        }

        if Darwin.fcntl(dirFD, F_FULLFSYNC) != 0 {
            _ = Darwin.fsync(dirFD)
        }
    }
}
