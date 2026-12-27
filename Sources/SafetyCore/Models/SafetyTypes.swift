import Foundation

/// Execution mode for the Safety Engine. Defaults to `.dryRun`.
public enum ExecutionMode: String, Codable, Sendable {
    case dryRun = "dry_run"
    case trash = "trash"
    case undo = "undo"
}

/// Specific reason an item is unconditionally blocked by the Safety Engine.
public enum SafetyBlockReason: Codable, Sendable, Equatable, CustomStringConvertible {
    case protectedSystemPath(prefix: String)
    case protectedRootDirectory(path: String)
    case sipProtected(detail: String)
    case immutableFile(detail: String)
    case keychainOrCredentialStore(detail: String)
    case sessionOrAuthData(detail: String)
    case runningApplication(bundleOrPath: String)
    case selfOrAuditProtected(detail: String)
    case symlinkEscape(detail: String)
    case outsideAllowedRoot(path: String)
    case codeSignedBundleResource(detail: String)
    case unsupportedEntryType(detail: String)
    case readOnlyIndexItem
    case invalidPath(detail: String)

    public var code: String {
        switch self {
        case .protectedSystemPath: return "protected_system_path"
        case .protectedRootDirectory: return "protected_root_directory"
        case .sipProtected: return "sip_protected"
        case .immutableFile: return "immutable_file"
        case .keychainOrCredentialStore: return "keychain_or_credential_store"
        case .sessionOrAuthData: return "session_or_auth_data"
        case .runningApplication: return "running_application"
        case .selfOrAuditProtected: return "self_or_audit_protected"
        case .symlinkEscape: return "symlink_escape"
        case .outsideAllowedRoot: return "outside_allowed_root"
        case .codeSignedBundleResource: return "code_signed_bundle_resource"
        case .unsupportedEntryType: return "unsupported_entry_type"
        case .readOnlyIndexItem: return "read_only_index_item"
        case .invalidPath: return "invalid_path"
        }
    }

    public var description: String {
        switch self {
        case .protectedSystemPath(let prefix):
            return "Blocked: path is inside protected OS location (\(prefix))"
        case .protectedRootDirectory(let path):
            return "Blocked: root directory itself cannot be removed (\(path))"
        case .sipProtected(let detail):
            return "Blocked: SIP-protected item (\(detail))"
        case .immutableFile(let detail):
            return "Blocked: immutable or locked item (\(detail))"
        case .keychainOrCredentialStore(let detail):
            return "Blocked: active login, keychain, or credential store (\(detail))"
        case .sessionOrAuthData(let detail):
            return "Blocked: browser/app authentication session or credentials (\(detail))"
        case .runningApplication(let bundleOrPath):
            return "Blocked: application is currently running (\(bundleOrPath))"
        case .selfOrAuditProtected(let detail):
            return "Blocked: utility bundle or audit log is self-protected (\(detail))"
        case .symlinkEscape(let detail):
            return "Blocked: symlink escape or unsafe symlink target (\(detail))"
        case .outsideAllowedRoot(let path):
            return "Blocked: path falls outside allowed scan roots (\(path))"
        case .codeSignedBundleResource(let detail):
            return "Blocked: modifying signed bundle resource breaks code signature (\(detail))"
        case .unsupportedEntryType(let detail):
            return "Blocked: unsupported special filesystem entry (\(detail))"
        case .readOnlyIndexItem:
            return "Blocked: item belongs to a read-only index"
        case .invalidPath(let detail):
            return "Blocked: invalid or non-canonical path (\(detail))"
        }
    }
}

/// Errors encountered during pre-flight validation, Trash move, or Undo restore.
public enum SafetyError: Error, Codable, Sendable, Equatable, CustomStringConvertible {
    case blocked(SafetyBlockReason)
    case itemNotFound(path: String)
    case permissionDenied(path: String, detail: String)
    case toctouMismatch(path: String, detail: String)
    case missingFingerprint(path: String)
    case hashFailed(path: String, detail: String)
    case trashMoveFailed(path: String, detail: String)
    case cancelled
    case undoRecordNotFound(recordID: UUID)
    case undoNotRestorable(detail: String)
    case undoAlreadyRestored(recordID: UUID)
    case undoTrashItemMissing(trashPath: String)
    case undoIntegrityMismatch(expected: String, actual: String)
    case undoDestinationAlreadyExists(originalPath: String)
    case undoRestoreFailed(detail: String)

    public var code: String {
        switch self {
        case .blocked(let reason): return reason.code
        case .itemNotFound: return "item_not_found"
        case .permissionDenied: return "permission_denied"
        case .toctouMismatch: return "toctou_mismatch"
        case .missingFingerprint: return "missing_fingerprint"
        case .hashFailed: return "hash_failed"
        case .trashMoveFailed: return "trash_move_failed"
        case .cancelled: return "cancelled"
        case .undoRecordNotFound: return "undo_record_not_found"
        case .undoNotRestorable: return "undo_not_restorable"
        case .undoAlreadyRestored: return "undo_already_restored"
        case .undoTrashItemMissing: return "undo_trash_item_missing"
        case .undoIntegrityMismatch: return "undo_integrity_mismatch"
        case .undoDestinationAlreadyExists: return "undo_destination_already_exists"
        case .undoRestoreFailed: return "undo_restore_failed"
        }
    }

    public var description: String {
        switch self {
        case .blocked(let reason): return reason.description
        case .itemNotFound(let path): return "File no longer exists at \(path)"
        case .permissionDenied(let path, let detail): return "Permission denied for \(path): \(detail)"
        case .toctouMismatch(let path, let detail): return "TOCTOU safety check failed for \(path): \(detail)"
        case .missingFingerprint(let path): return "Missing scan fingerprint for \(path)"
        case .hashFailed(let path, let detail): return "Failed computing integrity hash for \(path): \(detail)"
        case .trashMoveFailed(let path, let detail): return "Failed moving \(path) to Trash: \(detail)"
        case .cancelled: return "Operation cancelled"
        case .undoRecordNotFound(let id): return "Audit record \(id.uuidString) not found"
        case .undoNotRestorable(let detail): return "Audit record is not restorable: \(detail)"
        case .undoAlreadyRestored(let id): return "Audit record \(id.uuidString) was already restored"
        case .undoTrashItemMissing(let path): return "Trashed item no longer exists at \(path)"
        case .undoIntegrityMismatch(let expected, let actual):
            return "Undo integrity check failed (expected \(expected.prefix(12))..., got \(actual.prefix(12))...)"
        case .undoDestinationAlreadyExists(let path):
            return "Refused undo: an item already exists at \(path)"
        case .undoRestoreFailed(let detail): return "Failed restoring item from Trash: \(detail)"
        }
    }
}

/// Outcome of processing a single item in either dry-run or Trash mode.
public enum ItemExecutionStatus: String, Codable, Sendable, Equatable {
    case previewEligible = "preview_eligible"
    case movedToTrash = "moved_to_trash"
    case restored = "restored"
    case blocked = "blocked"
    case failed = "failed"
    case skippedCancelled = "skipped_cancelled"
}

/// Per-item execution detail returned in an `ExecutionReport`.
public struct ItemExecutionResult: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let item: ScanItem
    public let status: ItemExecutionStatus
    public let trashPath: String?
    public let digest: ContentDigest?
    public let error: SafetyError?
    public let auditRecordID: UUID?

    public init(
        id: UUID = UUID(),
        item: ScanItem,
        status: ItemExecutionStatus,
        trashPath: String? = nil,
        digest: ContentDigest? = nil,
        error: SafetyError? = nil,
        auditRecordID: UUID? = nil
    ) {
        self.id = id
        self.item = item
        self.status = status
        self.trashPath = trashPath
        self.digest = digest
        self.error = error
        self.auditRecordID = auditRecordID
    }
}

/// Complete report for a dry-run preview or Trash execution session.
public struct ExecutionReport: Sendable, Equatable {
    public let sessionID: UUID
    public let mode: ExecutionMode
    public let startedAt: Date
    public let finishedAt: Date
    public let results: [ItemExecutionResult]
    public let wasCancelled: Bool
    public let auditWarnings: [String]

    public var eligibleCount: Int {
        results.filter { $0.status == .previewEligible }.count
    }

    public var trashedCount: Int {
        results.filter { $0.status == .movedToTrash }.count
    }

    public var blockedCount: Int {
        results.filter { $0.status == .blocked }.count
    }

    public var failedCount: Int {
        results.filter { $0.status == .failed }.count
    }

    public var totalReclaimableBytes: UInt64 {
        results
            .filter { $0.status == .previewEligible || $0.status == .movedToTrash }
            .reduce(UInt64(0)) { partial, result in
                let (sum, overflow) = partial.addingReportingOverflow(result.item.sizeBytes)
                return overflow ? UInt64.max : sum
            }
    }

    public init(
        sessionID: UUID,
        mode: ExecutionMode,
        startedAt: Date,
        finishedAt: Date,
        results: [ItemExecutionResult],
        wasCancelled: Bool,
        auditWarnings: [String] = []
    ) {
        self.sessionID = sessionID
        self.mode = mode
        self.startedAt = startedAt
        self.finishedAt = finishedAt
        self.results = results
        self.wasCancelled = wasCancelled
        self.auditWarnings = auditWarnings
    }
}

/// Hashing algorithm used to fingerprint content in the audit log for undo verification.
public enum HashAlgorithm: String, Codable, Sendable, Equatable {
    case sha256 = "sha256"
    case sha256Sampled = "sha256-sampled"
    case sha256DirectoryManifest = "sha256-directory-manifest"
    case sha256SymlinkTarget = "sha256-symlink-target"
}

/// Content digest captured prior to Trash move and re-verified on Undo.
public struct ContentDigest: Codable, Sendable, Equatable {
    public let algorithm: HashAlgorithm
    public let hexDigest: String
    public let measuredSizeBytes: UInt64

    public init(algorithm: HashAlgorithm, hexDigest: String, measuredSizeBytes: UInt64) {
        self.algorithm = algorithm
        self.hexDigest = hexDigest
        self.measuredSizeBytes = measuredSizeBytes
    }
}
