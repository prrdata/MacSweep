import CryptoKit
import Darwin
import Foundation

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
        let fm = FileManager.default
        if !fm.fileExists(atPath: auditDirectory.path) {
            try fm.createDirectory(at: auditDirectory, withIntermediateDirectories: true)
        }
        let probeURL = auditDirectory.appendingPathComponent(".write-probe.\(UUID().uuidString)")
        let fd = probeURL.path.withCString { cPath in
            Darwin.open(cPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        }
        guard fd >= 0 else {
            throw POSIXErrno(errno)
        }
        Darwin.close(fd)
        try? fm.removeItem(at: probeURL)
    }

    public func appendBatch(_ newRecords: [AuditRecord]) throws {
        guard !newRecords.isEmpty else { return }

        let fm = FileManager.default
        if !fm.fileExists(atPath: auditDirectory.path) {
            try fm.createDirectory(at: auditDirectory, withIntermediateDirectories: true)
        }

        var existingData = Data()
        var previousHash: String? = nil
        if fm.fileExists(atPath: logFileURL.path) {
            existingData = try Data(contentsOf: logFileURL)
            if let lastByte = existingData.last, lastByte != UInt8(ascii: "\n") {
                existingData.append(UInt8(ascii: "\n"))
            }
            if let existingRecords = try? decodeRecords(from: existingData), let last = existingRecords.last {
                previousHash = last.recordHash
            }
        }

        for record in newRecords {
            let chained = stampHashChain(record: record, previousHash: previousHash)
            let lineData = try encoder.encode(chained)
            existingData.append(lineData)
            existingData.append(UInt8(ascii: "\n"))
            previousHash = chained.recordHash
        }

        try atomicWriteAndSync(data: existingData, to: logFileURL)
    }

    public func loadAllRecords() throws -> [AuditRecord] {
        let fm = FileManager.default
        guard fm.fileExists(atPath: logFileURL.path) else { return [] }

        let rawData = try Data(contentsOf: logFileURL)
        return try decodeRecords(from: rawData)
    }

    /// Verifies that the persisted audit log hash chain has not been tampered with or truncated.
    public func verifyChainIntegrity() throws -> AuditChainVerification {
        let records = try loadAllRecords()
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
            let recomputed = computeRecordHash(record: record, previousHash: expectedPrev)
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

    private func decodeRecords(from rawData: Data) throws -> [AuditRecord] {
        guard let text = String(data: rawData, encoding: .utf8) else { return [] }
        var records: [AuditRecord] = []
        for line in text.split(separator: "\n", omittingEmptySubsequences: true) {
            let lineData = Data(line.utf8)
            let decoded = try decoder.decode(AuditRecord.self, from: lineData)
            records.append(decoded)
        }
        return records
    }

    private func stampHashChain(record: AuditRecord, previousHash: String?) -> AuditRecord {
        let digest = computeRecordHash(record: record, previousHash: previousHash)
        return record.withChainHashes(previous: previousHash, current: digest)
    }

    private func computeRecordHash(record: AuditRecord, previousHash: String?) -> String {
        let payload = [
            previousHash ?? "GENESIS",
            record.id.uuidString,
            record.sessionID.uuidString,
            String(Int64(record.timestamp.timeIntervalSince1970)),
            record.mode.rawValue,
            record.outcome.rawValue,
            record.originalPath,
            record.trashPath ?? "",
            String(record.sizeBytes),
            record.sha256 ?? "",
            record.restoredFromRecordID?.uuidString ?? "",
        ].joined(separator: "|")
        let hash = SHA256.hash(data: Data(payload.utf8))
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

    /// Returns all Trash move records that have not yet been restored, sorted newest first.
    public func restorableRecords() throws -> [AuditRecord] {
        let all = try loadAllRecords()
        let restoredIDs = Set(
            all.compactMap { record in
                record.outcome == .restored ? record.restoredFromRecordID : nil
            }
        )
        return all
            .filter { $0.outcome == .movedToTrash && $0.trashPath != nil && !restoredIDs.contains($0.id) }
            .sorted { $0.timestamp > $1.timestamp }
    }

    private func atomicWriteAndSync(data: Data, to destination: URL) throws {
        let tempURL = auditDirectory.appendingPathComponent(".audit-log.tmp.\(UUID().uuidString)")
        let fd = tempURL.path.withCString { cPath in
            Darwin.open(cPath, O_WRONLY | O_CREAT | O_TRUNC, mode_t(0o600))
        }
        guard fd >= 0 else {
            throw POSIXErrno(errno)
        }

        var writeError: Error?
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < rawBuf.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuf.count - offset)
                if written < 0 {
                    writeError = POSIXErrno(errno)
                    break
                }
                offset += written
            }
        }

        if writeError == nil && Darwin.fsync(fd) != 0 {
            writeError = POSIXErrno(errno)
        }

        Darwin.close(fd)

        if let writeError {
            try? FileManager.default.removeItem(at: tempURL)
            throw writeError
        }

        let rc = tempURL.path.withCString { src in
            destination.path.withCString { dst in
                Darwin.rename(src, dst)
            }
        }
        if rc != 0 {
            let err = POSIXErrno(errno)
            try? FileManager.default.removeItem(at: tempURL)
            throw err
        }
    }
}
