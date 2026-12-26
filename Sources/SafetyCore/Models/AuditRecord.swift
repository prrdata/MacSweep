import Foundation

/// Structured JSON audit record persisted for every dry-run preview, Trash move, block, failure, and undo restore.
public struct AuditRecord: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public let sessionID: UUID
    public let timestamp: Date
    public let mode: ExecutionMode
    public let outcome: ItemExecutionStatus
    public let originalPath: String
    public let trashPath: String?
    public let entryType: FileEntryType?
    public let sizeBytes: UInt64
    public let hashAlgorithm: HashAlgorithm?
    public let sha256: String?
    public let deviceID: UInt64?
    public let inode: UInt64?
    public let category: ScanCategory
    public let riskBadge: RiskBadge
    public let reason: String
    public let allowedRoot: String
    public let errorCode: String?
    public let errorMessage: String?
    /// For `.undo` records, references the `.movedToTrash` record ID that was restored.
    public let restoredFromRecordID: UUID?
    /// Tamper-evident hash chain linking each audit record to the prior record's digest.
    public let previousRecordHash: String?
    public let recordHash: String?

    public init(
        id: UUID = UUID(),
        sessionID: UUID,
        timestamp: Date = Date(),
        mode: ExecutionMode,
        outcome: ItemExecutionStatus,
        originalPath: String,
        trashPath: String? = nil,
        entryType: FileEntryType? = nil,
        sizeBytes: UInt64,
        hashAlgorithm: HashAlgorithm? = nil,
        sha256: String? = nil,
        deviceID: UInt64? = nil,
        inode: UInt64? = nil,
        category: ScanCategory,
        riskBadge: RiskBadge,
        reason: String,
        allowedRoot: String,
        errorCode: String? = nil,
        errorMessage: String? = nil,
        restoredFromRecordID: UUID? = nil,
        previousRecordHash: String? = nil,
        recordHash: String? = nil
    ) {
        self.id = id
        self.sessionID = sessionID
        self.timestamp = timestamp
        self.mode = mode
        self.outcome = outcome
        self.originalPath = originalPath
        self.trashPath = trashPath
        self.entryType = entryType
        self.sizeBytes = sizeBytes
        self.hashAlgorithm = hashAlgorithm
        self.sha256 = sha256
        self.deviceID = deviceID
        self.inode = inode
        self.category = category
        self.riskBadge = riskBadge
        self.reason = reason
        self.allowedRoot = allowedRoot
        self.errorCode = errorCode
        self.errorMessage = errorMessage
        self.restoredFromRecordID = restoredFromRecordID
        self.previousRecordHash = previousRecordHash
        self.recordHash = recordHash
    }

    /// Returns a copy stamped with tamper-evident chain hashes.
    public func withChainHashes(previous: String?, current: String) -> AuditRecord {
        AuditRecord(
            id: id,
            sessionID: sessionID,
            timestamp: timestamp,
            mode: mode,
            outcome: outcome,
            originalPath: originalPath,
            trashPath: trashPath,
            entryType: entryType,
            sizeBytes: sizeBytes,
            hashAlgorithm: hashAlgorithm,
            sha256: sha256,
            deviceID: deviceID,
            inode: inode,
            category: category,
            riskBadge: riskBadge,
            reason: reason,
            allowedRoot: allowedRoot,
            errorCode: errorCode,
            errorMessage: errorMessage,
            restoredFromRecordID: restoredFromRecordID,
            previousRecordHash: previous,
            recordHash: current
        )
    }
}
