import Foundation

/// Errors thrown by `VaultCore` cryptographic, storage, biometric, import, and breach-audit operations.
public enum VaultError: Error, Sendable, Equatable, CustomStringConvertible {
    case vaultAlreadyExists
    case vaultNotInitialized
    case vaultLocked
    case invalidMasterPassword(detail: String)
    case authenticationFailed
    case biometricUnavailable(detail: String)
    case biometricDenied(detail: String)
    case rateLimited(retryAfterSeconds: TimeInterval)
    case keychainError(status: Int32, detail: String)
    case cryptoFailure(detail: String)
    case rsaKeyGenerationFailed(detail: String)
    case rsaEncryptionFailed(detail: String)
    case rsaDecryptionFailed(detail: String)
    case storageIOFailure(detail: String)
    case unsupportedVaultVersion(Int)
    case itemNotFound(UUID)
    case invalidImportFormat(detail: String)
    case networkDisabledOrOptInRequired
    case breachCheckFailed(detail: String)

    public var description: String {
        switch self {
        case .vaultAlreadyExists:
            return "Encrypted vault already exists at this location"
        case .vaultNotInitialized:
            return "No encrypted vault exists yet — initialize your vault first"
        case .vaultLocked:
            return "Vault is locked — unlock with Master Password or Touch ID"
        case .invalidMasterPassword(let detail):
            return "Master password policy error: \(detail)"
        case .authenticationFailed:
            return "Authentication failed — wrong password, wrong Secret Key, or tampered ciphertext"
        case .biometricUnavailable(let detail):
            return "Touch ID / biometric authentication unavailable: \(detail)"
        case .biometricDenied(let detail):
            return "Biometric authentication denied: \(detail)"
        case .rateLimited(let seconds):
            return "Too many failed unlock attempts — wait \(Int(ceil(seconds)))s before retrying"
        case .keychainError(let status, let detail):
            return "macOS Keychain error (\(status)): \(detail)"
        case .cryptoFailure(let detail):
            return "Cryptographic operation failed: \(detail)"
        case .rsaKeyGenerationFailed(let detail):
            return "RSA-4096 key generation failed: \(detail)"
        case .rsaEncryptionFailed(let detail):
            return "RSA-4096-OAEP encryption failed: \(detail)"
        case .rsaDecryptionFailed(let detail):
            return "RSA-4096-OAEP decryption failed: \(detail)"
        case .storageIOFailure(let detail):
            return "Vault storage I/O failed: \(detail)"
        case .unsupportedVaultVersion(let ver):
            return "Unsupported vault schema version: \(ver)"
        case .itemNotFound(let id):
            return "Vault item \(id.uuidString) not found"
        case .invalidImportFormat(let detail):
            return "CSV import format error: \(detail)"
        case .networkDisabledOrOptInRequired:
            return "Online k-Anonymity breach check is opt-in and currently disabled"
        case .breachCheckFailed(let detail):
            return "k-Anonymity breach lookup failed: \(detail)"
        }
    }
}

/// Supported password manager export formats for explicit user-selected CSV import.
public enum ImportSourceFormat: String, Codable, Sendable, CaseIterable, Identifiable {
    case autoDetect = "Auto-Detect CSV"
    case chrome = "Google Chrome / Chromium CSV"
    case applePasswords = "Apple Passwords CSV"
    case onePassword = "1Password CSV"
    case bitwarden = "Bitwarden CSV"

    public var id: String { rawValue }
}

/// Guided rotation status tracked on each credential.
public enum RotationStatus: String, Codable, Sendable, Equatable {
    case upToDate = "up_to_date"
    case needsRotation = "needs_rotation"
    case inProgress = "in_progress"
    case rotated = "rotated"
}

/// Encrypted historical password record preserved during guided rotation so users never lose access mid-reset.
public struct PasswordHistoryEntry: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public let password: String
    public let retiredAt: Date
    public let reason: String

    public init(id: UUID = UUID(), password: String, retiredAt: Date = Date(), reason: String) {
        self.id = id
        self.password = password
        self.retiredAt = retiredAt
        self.reason = reason
    }
}

/// Decrypted password vault entry held ONLY in memory while the vault is unlocked.
/// On disk, every entry is individually encrypted via AES-256-GCM with unique nonce and AAD.
public struct VaultItem: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var title: String
    public var urlString: String
    public var username: String
    public var password: String
    public var notes: String
    public var otpAuthURI: String?
    public var sourceLabel: String
    public var createdAt: Date
    public var updatedAt: Date
    public var passwordLastChangedAt: Date
    public var rotationStatus: RotationStatus
    public var knownBreachCount: Int?
    public var lastBreachCheckedAt: Date?
    public var passwordHistory: [PasswordHistoryEntry]

    public var normalizedDomain: String? {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let withScheme = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let host = URL(string: withScheme)?.host?.lowercased() else { return nil }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }

    public var hasTwoFactorConfigured: Bool {
        guard let otp = otpAuthURI?.trimmingCharacters(in: .whitespacesAndNewlines) else { return false }
        return !otp.isEmpty
    }

    public var usesInsecureHTTP: Bool {
        urlString.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("http://")
    }

    public init(
        id: UUID = UUID(),
        title: String,
        urlString: String,
        username: String,
        password: String,
        notes: String = "",
        otpAuthURI: String? = nil,
        sourceLabel: String = "Manual",
        createdAt: Date = Date(),
        updatedAt: Date = Date(),
        passwordLastChangedAt: Date = Date(),
        rotationStatus: RotationStatus = .upToDate,
        knownBreachCount: Int? = nil,
        lastBreachCheckedAt: Date? = nil,
        passwordHistory: [PasswordHistoryEntry] = []
    ) {
        self.id = id
        self.title = title
        self.urlString = urlString
        self.username = username
        self.password = password
        self.notes = notes
        self.otpAuthURI = otpAuthURI
        self.sourceLabel = sourceLabel
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.passwordLastChangedAt = passwordLastChangedAt
        self.rotationStatus = rotationStatus
        self.knownBreachCount = knownBreachCount
        self.lastBreachCheckedAt = lastBreachCheckedAt
        self.passwordHistory = passwordHistory
    }
}

/// Strength classification for a password evaluated strictly offline.
public enum PasswordStrengthLevel: String, Codable, Sendable, Equatable, Comparable {
    case critical = "Critical"
    case weak = "Weak"
    case fair = "Fair"
    case strong = "Strong"
    case excellent = "Excellent"

    private var rank: Int {
        switch self {
        case .critical: return 0
        case .weak: return 1
        case .fair: return 2
        case .strong: return 3
        case .excellent: return 4
        }
    }

    public static func < (lhs: PasswordStrengthLevel, rhs: PasswordStrengthLevel) -> Bool {
        lhs.rank < rhs.rank
    }
}

/// Offline strength & entropy assessment for a single password.
public struct PasswordStrengthReport: Sendable, Equatable {
    public let entropyBits: Double
    public let level: PasswordStrengthLevel
    public let estimatedCrackTime: String
    public let warnings: [String]
    public let isCommonBreachedWord: Bool

    public init(
        entropyBits: Double,
        level: PasswordStrengthLevel,
        estimatedCrackTime: String,
        warnings: [String],
        isCommonBreachedWord: Bool
    ) {
        self.entropyBits = entropyBits
        self.level = level
        self.estimatedCrackTime = estimatedCrackTime
        self.warnings = warnings
        self.isCommonBreachedWord = isCommonBreachedWord
    }
}

/// Specific hygiene or compromise finding produced by Watchtower for a vault item.
public enum WatchtowerFindingKind: String, Codable, Sendable, Equatable, CaseIterable {
    case compromisedBreach = "Compromised in Breach"
    case reusedPassword = "Reused Password"
    case weakPassword = "Weak Password"
    case insecureHTTP = "Unencrypted HTTP URL"
    case missing2FA = "No 2FA / TOTP Stored"
    case stalePassword = "Stale Password (> 1 yr)"
}

/// Complete Watchtower audit report for a single vault item (never stores plaintext password).
public struct WatchtowerItemAudit: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let itemID: UUID
    public let title: String
    public let domain: String?
    public let username: String
    public let strength: PasswordStrengthReport
    public let breachCount: Int?
    public let reuseGroupID: String?
    public let reusePeerCount: Int
    public let findings: [WatchtowerFindingKind]
    public let recommendedResetURL: URL?
    public let rotationStatus: RotationStatus

    public var isCompromised: Bool {
        (breachCount ?? 0) > 0 || strength.isCommonBreachedWord
    }

    public var requiresUrgentRotation: Bool {
        isCompromised || findings.contains(.reusedPassword) || strength.level <= .weak
    }

    public init(
        itemID: UUID,
        title: String,
        domain: String?,
        username: String,
        strength: PasswordStrengthReport,
        breachCount: Int?,
        reuseGroupID: String?,
        reusePeerCount: Int,
        findings: [WatchtowerFindingKind],
        recommendedResetURL: URL?,
        rotationStatus: RotationStatus
    ) {
        self.id = itemID
        self.itemID = itemID
        self.title = title
        self.domain = domain
        self.username = username
        self.strength = strength
        self.breachCount = breachCount
        self.reuseGroupID = reuseGroupID
        self.reusePeerCount = reusePeerCount
        self.findings = findings
        self.recommendedResetURL = recommendedResetURL
        self.rotationStatus = rotationStatus
    }
}

/// Aggregated Watchtower security posture summary across the entire vault.
public struct WatchtowerSummary: Sendable, Equatable {
    public let auditedAt: Date
    public let totalItems: Int
    public let compromisedCount: Int
    public let reusedCount: Int
    public let weakCount: Int
    public let insecureHTTPCount: Int
    public let missing2FACount: Int
    public let overallScore: Int // 0...100
    public let itemAudits: [WatchtowerItemAudit]
    public let usedOnlineKAnonymity: Bool

    public init(
        auditedAt: Date = Date(),
        totalItems: Int,
        compromisedCount: Int,
        reusedCount: Int,
        weakCount: Int,
        insecureHTTPCount: Int,
        missing2FACount: Int,
        overallScore: Int,
        itemAudits: [WatchtowerItemAudit],
        usedOnlineKAnonymity: Bool
    ) {
        self.auditedAt = auditedAt
        self.totalItems = totalItems
        self.compromisedCount = compromisedCount
        self.reusedCount = reusedCount
        self.weakCount = weakCount
        self.insecureHTTPCount = insecureHTTPCount
        self.missing2FACount = missing2FACount
        self.overallScore = overallScore
        self.itemAudits = itemAudits
        self.usedOnlineKAnonymity = usedOnlineKAnonymity
    }
}

/// RSA-4096-OAEP-SHA256 hybrid encrypted emergency recovery bundle for backing up the vault key safely.
public struct RSARecoveryEnvelope: Codable, Sendable, Equatable {
    public let version: Int
    public let algorithm: String
    public let keySizeBits: Int
    public let vaultID: UUID
    public let createdAt: Date
    /// Vault master DEK wrapped with RSA-4096-OAEP-SHA256.
    public let rsaWrappedKeyBase64: String
    /// Public key SHA-256 fingerprint for verification.
    public let publicKeyFingerprintSHA256: String
    /// AES-256-GCM encrypted backup metadata bound with AAD.
    public let encryptedMetadataBase64: String

    public init(
        version: Int = 1,
        algorithm: String = "RSA-4096-OAEP-SHA256+AES-256-GCM",
        keySizeBits: Int = 4096,
        vaultID: UUID,
        createdAt: Date = Date(),
        rsaWrappedKeyBase64: String,
        publicKeyFingerprintSHA256: String,
        encryptedMetadataBase64: String
    ) {
        self.version = version
        self.algorithm = algorithm
        self.keySizeBits = keySizeBits
        self.vaultID = vaultID
        self.createdAt = createdAt
        self.rsaWrappedKeyBase64 = rsaWrappedKeyBase64
        self.publicKeyFingerprintSHA256 = publicKeyFingerprintSHA256
        self.encryptedMetadataBase64 = encryptedMetadataBase64
    }
}

/// Configuration for vault KDF iterations & auto-lock behavior (production defaults to OWASP 600,000 PBKDF2-SHA512 iterations).
public struct VaultSecurityPolicy: Codable, Sendable, Equatable {
    public let pbkdf2Iterations: UInt32
    public let autoLockIdleSeconds: TimeInterval
    public let clipboardClearSeconds: TimeInterval
    public let minimumMasterPasswordLength: Int

    public static let productionDefault = VaultSecurityPolicy(
        pbkdf2Iterations: 600_000,
        autoLockIdleSeconds: 300,
        clipboardClearSeconds: 30,
        minimumMasterPasswordLength: 10
    )

    /// Fast KDF iteration count strictly for unit tests (never used as production default).
    public static let fastForTests = VaultSecurityPolicy(
        pbkdf2Iterations: 10_000,
        autoLockIdleSeconds: 300,
        clipboardClearSeconds: 5,
        minimumMasterPasswordLength: 8
    )

    public init(
        pbkdf2Iterations: UInt32,
        autoLockIdleSeconds: TimeInterval,
        clipboardClearSeconds: TimeInterval,
        minimumMasterPasswordLength: Int
    ) {
        self.pbkdf2Iterations = pbkdf2Iterations
        self.autoLockIdleSeconds = autoLockIdleSeconds
        self.clipboardClearSeconds = clipboardClearSeconds
        self.minimumMasterPasswordLength = minimumMasterPasswordLength
    }
}
