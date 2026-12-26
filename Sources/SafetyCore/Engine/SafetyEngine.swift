import Foundation

/// Central non-negotiable Safety Engine governing candidate classification, Dry-Run previews,
/// TOCTOU re-validation, Trash-only moves, and audit logging.
public struct SafetyEngine: Sendable {
    public let blocklist: HardBlocklist
    public let symlinkGuard: SymlinkGuard
    public let toctouValidator: TOCTOUValidator
    public let hasher: ContentHasher
    public let trashMover: any TrashMover
    public let auditLogger: AuditLogger

    public init(
        blocklist: HardBlocklist,
        symlinkGuard: SymlinkGuard = SymlinkGuard(),
        hasher: ContentHasher = ContentHasher(),
        trashMover: any TrashMover,
        auditLogger: AuditLogger
    ) {
        self.blocklist = blocklist
        self.symlinkGuard = symlinkGuard
        self.toctouValidator = TOCTOUValidator(blocklist: blocklist, symlinkGuard: symlinkGuard)
        self.hasher = hasher
        self.trashMover = trashMover
        self.auditLogger = auditLogger
    }

    /// Evaluates a discovered filesystem path and constructs a fully transparent `ScanItem`
    /// with risk badge, size, reason, block status, and scan-time TOCTOU fingerprint.
    public func classifyCandidate(
        path rawPath: String,
        allowedRoot rawRoot: String,
        category: ScanCategory,
        defaultRisk: RiskBadge,
        reason: String,
        associatedBundleID: String? = nil,
        associatedBundleIDs: [String] = [],
        isReadOnlyIndex: Bool = false
    ) -> ScanItem {
        let normRoot = PathCanonicalizer.normalizeExistingRoot(rawRoot)
        let normPath = PathCanonicalizer.normalizeSystemPrefix(rawPath)

        // 1. Static / running-app / credential blocklist check.
        if let block = blocklist.evaluate(
            path: normPath,
            stat: nil,
            associatedBundleID: associatedBundleID,
            associatedBundleIDs: associatedBundleIDs
        ) {
            let size = ContentHasher.measureSizeNoFollow(at: normPath)
            return ScanItem(
                path: normPath,
                allowedRoot: normRoot,
                category: category,
                riskBadge: .protected,
                sizeBytes: size,
                reason: block.description,
                fingerprint: nil,
                associatedBundleID: associatedBundleID,
                associatedBundleIDs: associatedBundleIDs,
                modifiedAt: nil,
                blockReason: block,
                isReadOnlyIndex: isReadOnlyIndex
            )
        }

        // 2. Symlink escape & root containment check (O_NOFOLLOW).
        let allowBrokenSymlink = (category == .brokenSymlink)
        switch symlinkGuard.validate(
            path: normPath,
            allowedRoot: normRoot,
            allowBrokenSymlink: allowBrokenSymlink
        ) {
        case .blocked(let block):
            let size = ContentHasher.measureSizeNoFollow(at: normPath)
            return ScanItem(
                path: normPath,
                allowedRoot: normRoot,
                category: category,
                riskBadge: .protected,
                sizeBytes: size,
                reason: block.description,
                fingerprint: nil,
                associatedBundleID: associatedBundleID,
                modifiedAt: nil,
                blockReason: block,
                isReadOnlyIndex: isReadOnlyIndex
            )

        case .permissionDenied(let deniedPath, let detail):
            return ScanItem(
                path: deniedPath,
                allowedRoot: normRoot,
                category: category,
                riskBadge: .protected,
                sizeBytes: 0,
                reason: "Permission denied: \(detail)",
                fingerprint: nil,
                associatedBundleID: associatedBundleID,
                modifiedAt: nil,
                blockReason: .invalidPath(detail: "Permission denied: \(detail)"),
                isReadOnlyIndex: isReadOnlyIndex
            )

        case .missing(let missingPath):
            return ScanItem(
                path: missingPath,
                allowedRoot: normRoot,
                category: category,
                riskBadge: .protected,
                sizeBytes: 0,
                reason: "Item no longer exists on disk",
                fingerprint: nil,
                associatedBundleID: associatedBundleID,
                modifiedAt: nil,
                blockReason: .invalidPath(detail: "Item missing"),
                isReadOnlyIndex: isReadOnlyIndex
            )

        case .valid(let validated):
            // 3. Post-lstat SIP / immutable / target check.
            if let postBlock = blocklist.evaluate(
                path: validated.canonicalPath,
                stat: validated.stat,
                associatedBundleID: associatedBundleID,
                associatedBundleIDs: associatedBundleIDs
            ) {
                let size = ContentHasher.measureSizeNoFollow(at: validated.canonicalPath)
                return ScanItem(
                    path: validated.canonicalPath,
                    allowedRoot: validated.allowedRoot,
                    category: category,
                    riskBadge: .protected,
                    sizeBytes: size,
                    reason: postBlock.description,
                    fingerprint: nil,
                    associatedBundleID: associatedBundleID,
                    associatedBundleIDs: associatedBundleIDs,
                    modifiedAt: validated.stat.modifiedDate,
                    blockReason: postBlock,
                    isReadOnlyIndex: isReadOnlyIndex
                )
            }

            if let target = validated.symlinkResolvedTarget,
               let targetBlock = blocklist.evaluate(path: target, stat: nil, associatedBundleID: nil)
            {
                return ScanItem(
                    path: validated.canonicalPath,
                    allowedRoot: validated.allowedRoot,
                    category: category,
                    riskBadge: .protected,
                    sizeBytes: validated.stat.sizeBytes,
                    reason: targetBlock.description,
                    fingerprint: nil,
                    associatedBundleID: associatedBundleID,
                    modifiedAt: validated.stat.modifiedDate,
                    blockReason: targetBlock,
                    isReadOnlyIndex: isReadOnlyIndex
                )
            }

            let logicalSize = ContentHasher.measureSizeNoFollow(at: validated.canonicalPath)
            let fingerprint = validated.stat.toFingerprint(canonicalPath: validated.canonicalPath)

            return ScanItem(
                path: validated.canonicalPath,
                allowedRoot: validated.allowedRoot,
                category: category,
                riskBadge: isReadOnlyIndex ? .review : defaultRisk,
                sizeBytes: logicalSize,
                reason: reason,
                fingerprint: isReadOnlyIndex ? nil : fingerprint,
                associatedBundleID: associatedBundleID,
                associatedBundleIDs: associatedBundleIDs,
                modifiedAt: validated.stat.modifiedDate,
                blockReason: nil,
                isReadOnlyIndex: isReadOnlyIndex
            )
        }
    }

    /// Executes cleanup on `items`. Defaults strictly to `ExecutionMode.dryRun` (zero mutations).
    /// In `.trash` mode, performs full pre-Trash TOCTOU re-validation, computes SHA-256/manifest digest,
    /// moves via `TrashMover` (never permanent delete), and records every outcome in `AuditLogger`.
    public func execute(
        items: [ScanItem],
        mode: ExecutionMode = .dryRun,
        sessionID: UUID = UUID()
    ) async -> ExecutionReport {
        let startedAt = Date()
        var results: [ItemExecutionResult] = []
        var auditWarnings: [String] = []
        var wasCancelled = false

        // Fail closed if `.undo` is passed directly to `execute`.
        if mode == .undo {
            let err = SafetyError.blocked(.invalidPath(detail: "Use UndoService.restore(recordID:) for undo operations"))
            for item in items {
                results.append(ItemExecutionResult(item: item, status: .blocked, error: err))
            }
            return ExecutionReport(
                sessionID: sessionID,
                mode: mode,
                startedAt: startedAt,
                finishedAt: Date(),
                results: results,
                wasCancelled: false
            )
        }

        // In `.trash` mode, verify the audit log is writable BEFORE mutating any user file so Undo metadata is never silently lost.
        if mode == .trash && !items.isEmpty {
            do {
                try await auditLogger.verifyWritable()
            } catch {
                let err = SafetyError.trashMoveFailed(
                    path: auditLogger.auditDirectory.path,
                    detail: "Audit log is not writable (\(error)); aborted Trash move to guarantee Undo safety"
                )
                for item in items {
                    results.append(ItemExecutionResult(item: item, status: .failed, error: err))
                }
                return ExecutionReport(
                    sessionID: sessionID,
                    mode: mode,
                    startedAt: startedAt,
                    finishedAt: Date(),
                    results: results,
                    wasCancelled: false,
                    auditWarnings: [err.description]
                )
            }
        }

        for item in items {
            if Task.isCancelled {
                wasCancelled = true
                let record = AuditRecord(
                    sessionID: sessionID,
                    timestamp: Date(),
                    mode: mode,
                    outcome: .skippedCancelled,
                    originalPath: item.path,
                    entryType: item.fingerprint?.entryType,
                    sizeBytes: item.sizeBytes,
                    deviceID: item.fingerprint?.deviceID,
                    inode: item.fingerprint?.inode,
                    category: item.category,
                    riskBadge: item.riskBadge,
                    reason: item.reason,
                    allowedRoot: item.allowedRoot,
                    errorCode: SafetyError.cancelled.code,
                    errorMessage: SafetyError.cancelled.description
                )
                do {
                    try await auditLogger.append(record)
                } catch {
                    auditWarnings.append("Audit write failed for \(item.displayName): \(error)")
                }
                results.append(
                    ItemExecutionResult(
                        item: item,
                        status: .skippedCancelled,
                        error: .cancelled,
                        auditRecordID: record.id
                    )
                )
                continue
            }

            let (singleResult, warning) = await processSingleItem(item: item, mode: mode, sessionID: sessionID)
            if let warning { auditWarnings.append(warning) }
            results.append(singleResult)
        }

        return ExecutionReport(
            sessionID: sessionID,
            mode: mode,
            startedAt: startedAt,
            finishedAt: Date(),
            results: results,
            wasCancelled: wasCancelled,
            auditWarnings: auditWarnings
        )
    }

    private func processSingleItem(
        item: ScanItem,
        mode: ExecutionMode,
        sessionID: UUID
    ) async -> (ItemExecutionResult, String?) {
        // Step 1: Full pre-flight & TOCTOU re-validation.
        let validated: ValidatedPathInfo
        switch toctouValidator.revalidateForTrash(item: item) {
        case .success(let info):
            validated = info
        case .failure(let safetyError):
            let status: ItemExecutionStatus
            if case .blocked = safetyError {
                status = .blocked
            } else {
                status = .failed
            }
            return await recordError(item: item, mode: mode, sessionID: sessionID, status: status, error: safetyError)
        }

        // Step 2: DRY-RUN mode exits cleanly with ZERO filesystem mutation.
        if mode == .dryRun {
            let record = AuditRecord(
                sessionID: sessionID,
                timestamp: Date(),
                mode: .dryRun,
                outcome: .previewEligible,
                originalPath: validated.canonicalPath,
                entryType: validated.stat.entryType,
                sizeBytes: item.sizeBytes,
                deviceID: validated.stat.deviceID,
                inode: validated.stat.inode,
                category: item.category,
                riskBadge: item.riskBadge,
                reason: item.reason,
                allowedRoot: validated.allowedRoot
            )
            var warning: String?
            do {
                try await auditLogger.append(record)
            } catch {
                warning = "Audit write failed for dry-run preview of \(item.displayName): \(error)"
            }
            return (
                ItemExecutionResult(
                    item: item,
                    status: .previewEligible,
                    auditRecordID: record.id
                ),
                warning
            )
        }

        // Step 3: TRASH mode — compute content digest for Undo verification (O_NOFOLLOW).
        let digest: ContentDigest
        do {
            digest = try hasher.computeDigest(at: validated.canonicalPath)
        } catch is CancellationError {
            return await recordError(item: item, mode: mode, sessionID: sessionID, status: .skippedCancelled, error: .cancelled)
        } catch let safetyErr as SafetyError {
            let status: ItemExecutionStatus = {
                if case .blocked = safetyErr { return .blocked }
                return .failed
            }()
            return await recordError(item: item, mode: mode, sessionID: sessionID, status: status, error: safetyErr)
        } catch {
            return await recordError(
                item: item,
                mode: mode,
                sessionID: sessionID,
                status: .failed,
                error: .hashFailed(path: validated.canonicalPath, detail: error.localizedDescription)
            )
        }

        // Step 4: Final pre-Trash TOCTOU re-check immediately before invoking TrashMover.
        switch toctouValidator.revalidateForTrash(item: item) {
        case .success:
            break
        case .failure(let safetyErr):
            let status: ItemExecutionStatus = {
                if case .blocked = safetyErr { return .blocked }
                return .failed
            }()
            return await recordError(item: item, mode: mode, sessionID: sessionID, status: status, error: safetyErr)
        }

        // Step 5: Move to Trash (never permanent delete).
        let resultingTrashURL: URL
        do {
            resultingTrashURL = try trashMover.moveToTrash(at: URL(fileURLWithPath: validated.canonicalPath))
        } catch let safetyErr as SafetyError {
            let status: ItemExecutionStatus = {
                if case .blocked = safetyErr { return .blocked }
                return .failed
            }()
            return await recordError(item: item, mode: mode, sessionID: sessionID, status: status, error: safetyErr)
        } catch let nsErr as NSError {
            let mappedError = mapCocoaTrashError(nsErr, path: validated.canonicalPath)
            return await recordError(item: item, mode: mode, sessionID: sessionID, status: .failed, error: mappedError)
        }

        // Step 6: Append full Undo-capable audit record.
        let record = AuditRecord(
            sessionID: sessionID,
            timestamp: Date(),
            mode: .trash,
            outcome: .movedToTrash,
            originalPath: validated.canonicalPath,
            trashPath: resultingTrashURL.path,
            entryType: validated.stat.entryType,
            sizeBytes: item.sizeBytes,
            hashAlgorithm: digest.algorithm,
            sha256: digest.hexDigest,
            deviceID: validated.stat.deviceID,
            inode: validated.stat.inode,
            category: item.category,
            riskBadge: item.riskBadge,
            reason: item.reason,
            allowedRoot: validated.allowedRoot
        )
        var warning: String?
        do {
            try await auditLogger.append(record)
        } catch {
            warning = "Moved \(item.displayName) to Trash at \(resultingTrashURL.path), but audit log write failed: \(error)"
        }

        return (
            ItemExecutionResult(
                item: item,
                status: .movedToTrash,
                trashPath: resultingTrashURL.path,
                digest: digest,
                auditRecordID: record.id
            ),
            warning
        )
    }

    private func recordError(
        item: ScanItem,
        mode: ExecutionMode,
        sessionID: UUID,
        status: ItemExecutionStatus,
        error: SafetyError
    ) async -> (ItemExecutionResult, String?) {
        let record = AuditRecord(
            sessionID: sessionID,
            timestamp: Date(),
            mode: mode,
            outcome: status,
            originalPath: item.path,
            entryType: item.fingerprint?.entryType,
            sizeBytes: item.sizeBytes,
            deviceID: item.fingerprint?.deviceID,
            inode: item.fingerprint?.inode,
            category: item.category,
            riskBadge: item.riskBadge,
            reason: item.reason,
            allowedRoot: item.allowedRoot,
            errorCode: error.code,
            errorMessage: error.description
        )
        var warning: String?
        do {
            try await auditLogger.append(record)
        } catch {
            warning = "Audit write failed for error record of \(item.displayName): \(error)"
        }
        return (
            ItemExecutionResult(item: item, status: status, error: error, auditRecordID: record.id),
            warning
        )
    }

    private func mapCocoaTrashError(_ error: NSError, path: String) -> SafetyError {
        if error.domain == NSCocoaErrorDomain {
            switch error.code {
            case NSFileNoSuchFileError, NSFileReadNoSuchFileError:
                return .itemNotFound(path: path)
            case NSFileWriteNoPermissionError, NSFileReadNoPermissionError:
                return .permissionDenied(path: path, detail: error.localizedDescription)
            default:
                break
            }
        }
        if error.domain == NSPOSIXErrorDomain {
            if error.code == Int(ENOENT) {
                return .itemNotFound(path: path)
            }
            if error.code == Int(EACCES) || error.code == Int(EPERM) {
                return .permissionDenied(path: path, detail: error.localizedDescription)
            }
        }
        return .trashMoveFailed(path: path, detail: error.localizedDescription)
    }
}
