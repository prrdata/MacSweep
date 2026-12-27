import Foundation

/// Restores trashed items back to their original paths using verified audit log metadata,
/// enforcing SHA-256 / manifest integrity checks, symlink-escape validation, and zero silent overwrites.
public struct UndoService: Sendable {
    public let auditLogger: AuditLogger
    public let blocklist: HardBlocklist
    public let symlinkGuard: SymlinkGuard
    public let hasher: ContentHasher
    public let trashMover: any TrashMover

    public init(
        auditLogger: AuditLogger,
        blocklist: HardBlocklist,
        symlinkGuard: SymlinkGuard = SymlinkGuard(),
        hasher: ContentHasher = ContentHasher(),
        trashMover: any TrashMover
    ) {
        self.auditLogger = auditLogger
        self.blocklist = blocklist
        self.symlinkGuard = symlinkGuard
        self.hasher = hasher
        self.trashMover = trashMover
    }

    /// Restores a previously trashed item identified by its `AuditRecord.id`.
    public func restore(recordID: UUID, sessionID: UUID = UUID()) async throws -> AuditRecord {
        // 0. Verify tamper-evident audit log hash chain BEFORE trusting any stored path or digest.
        let chainVerification = try await auditLogger.verifyChainIntegrity()
        guard chainVerification.isValid else {
            throw SafetyError.undoRestoreFailed(
                detail: "Audit log integrity verification failed: \(chainVerification.detail)"
            )
        }

        guard let sourceRecord = try await auditLogger.record(withID: recordID) else {
            throw SafetyError.undoRecordNotFound(recordID: recordID)
        }

        guard sourceRecord.outcome == .movedToTrash, let trashPath = sourceRecord.trashPath else {
            throw SafetyError.undoNotRestorable(
                detail: "Record \(recordID.uuidString) has outcome '\(sourceRecord.outcome.rawValue)' and cannot be undone"
            )
        }

        let alreadyRestored = try await auditLogger.restoredSourceRecordIDs()
        if alreadyRestored.contains(recordID) {
            throw SafetyError.undoAlreadyRestored(recordID: recordID)
        }

        // Require an explicitly authorized allowedRoot and a recorded content digest (fail closed).
        guard blocklist.isAuthorizedRoot(sourceRecord.allowedRoot) else {
            throw SafetyError.blocked(.outsideAllowedRoot(path: sourceRecord.allowedRoot))
        }
        guard let expectedHash = sourceRecord.sha256, !expectedHash.isEmpty else {
            throw SafetyError.undoNotRestorable(
                detail: "Audit record \(recordID.uuidString) is missing content digest; refusing unverified undo"
            )
        }

        // 1. Verify trashed item still exists, entry type matches, and regular files are not hardlinked.
        let trashStat: POSIXStatInfo
        switch POSIXInspector.lstatPath(trashPath) {
        case .success(let info):
            trashStat = info
        case .failure(let err) where err.isNotFound:
            throw SafetyError.undoTrashItemMissing(trashPath: trashPath)
        case .failure(let err) where err.isPermissionDenied:
            throw SafetyError.permissionDenied(path: trashPath, detail: err.description)
        case .failure(let err):
            throw SafetyError.undoRestoreFailed(detail: "Cannot stat trashed item: \(err.description)")
        }

        if let expectedType = sourceRecord.entryType, trashStat.entryType != expectedType {
            throw SafetyError.undoRestoreFailed(
                detail: "Trashed item type mismatch (expected \(expectedType.rawValue), got \(trashStat.entryType.rawValue))"
            )
        }
        if trashStat.entryType == .regularFile && trashStat.linkCount != 1 {
            throw SafetyError.undoRestoreFailed(
                detail: "Refused undo: trashed regular file has unexpected hardlink count (\(trashStat.linkCount))"
            )
        }

        // 2. Verify content integrity against recorded SHA-256 / manifest digest.
        let actualDigest = try hasher.computeDigest(at: trashPath)
        if actualDigest.hexDigest != expectedHash
            || (sourceRecord.hashAlgorithm != nil && actualDigest.algorithm != sourceRecord.hashAlgorithm)
        {
            throw SafetyError.undoIntegrityMismatch(
                expected: expectedHash,
                actual: actualDigest.hexDigest
            )
        }

        // 3. Re-verify blocklist and symlink-free restore parent chain, and refuse overwrite if destination exists.
        if let blocked = blocklist.evaluate(path: sourceRecord.originalPath, stat: nil, associatedBundleID: nil) {
            throw SafetyError.blocked(blocked)
        }

        let validatedDestination: String
        switch symlinkGuard.validateRestoreDestination(
            path: sourceRecord.originalPath,
            allowedRoot: sourceRecord.allowedRoot
        ) {
        case .success(let dest):
            validatedDestination = dest
        case .failure(let err):
            throw err
        }

        // 4. Perform atomic restore move from Trash back to original path.
        do {
            try trashMover.restoreFromTrash(
                trashURL: URL(fileURLWithPath: trashPath),
                to: URL(fileURLWithPath: validatedDestination)
            )
        } catch let safetyErr as SafetyError {
            throw safetyErr
        } catch let nsErr as NSError {
            if nsErr.domain == NSCocoaErrorDomain && nsErr.code == NSFileWriteNoPermissionError {
                throw SafetyError.permissionDenied(path: validatedDestination, detail: nsErr.localizedDescription)
            }
            throw SafetyError.undoRestoreFailed(detail: nsErr.localizedDescription)
        }

        // 5. Append verified Undo record to audit log.
        let restoredRecord = AuditRecord(
            sessionID: sessionID,
            timestamp: Date(),
            mode: .undo,
            outcome: .restored,
            originalPath: validatedDestination,
            trashPath: trashPath,
            entryType: sourceRecord.entryType,
            sizeBytes: sourceRecord.sizeBytes,
            hashAlgorithm: sourceRecord.hashAlgorithm,
            sha256: sourceRecord.sha256,
            deviceID: sourceRecord.deviceID,
            inode: sourceRecord.inode,
            category: sourceRecord.category,
            riskBadge: sourceRecord.riskBadge,
            reason: "Restored from Trash (undo of \(sourceRecord.id.uuidString))",
            allowedRoot: sourceRecord.allowedRoot,
            restoredFromRecordID: sourceRecord.id
        )
        try await auditLogger.append(restoredRecord)
        return restoredRecord
    }

    /// Outcome of restoring an entire cleanup session (batch Undo).
    public struct SessionUndoReport: Sendable, Equatable {
        public let sourceSessionID: UUID
        public let undoSessionID: UUID
        public let restoredRecords: [AuditRecord]
        public let failures: [(recordID: UUID, path: String, error: String)]

        public static func == (lhs: SessionUndoReport, rhs: SessionUndoReport) -> Bool {
            lhs.sourceSessionID == rhs.sourceSessionID
                && lhs.undoSessionID == rhs.undoSessionID
                && lhs.restoredRecords == rhs.restoredRecords
                && lhs.failures.count == rhs.failures.count
                && zip(lhs.failures, rhs.failures).allSatisfy { l, r in
                    l.recordID == r.recordID && l.path == r.path && l.error == r.error
                }
        }
    }

    /// Restores every restorable item from a cleanup session in reverse order with full SHA-256 verification.
    public func restoreSession(sessionID sourceSessionID: UUID) async throws -> SessionUndoReport {
        let chainVerification = try await auditLogger.verifyChainIntegrity()
        guard chainVerification.isValid else {
            throw SafetyError.undoRestoreFailed(
                detail: "Audit log integrity verification failed: \(chainVerification.detail)"
            )
        }

        let undoSessionID = UUID()
        let restorable = try await auditLogger.restorableRecords()
            .filter { $0.sessionID == sourceSessionID }

        var restored: [AuditRecord] = []
        var failures: [(recordID: UUID, path: String, error: String)] = []

        for record in restorable {
            do {
                let res = try await restore(recordID: record.id, sessionID: undoSessionID)
                restored.append(res)
            } catch {
                failures.append((recordID: record.id, path: record.originalPath, error: String(describing: error)))
            }
        }

        return SessionUndoReport(
            sourceSessionID: sourceSessionID,
            undoSessionID: undoSessionID,
            restoredRecords: restored,
            failures: failures
        )
    }
}
