import CryptoKit
import Darwin
import Foundation

// MARK: - On-Disk Encrypted Vault File Schema

/// Individual encrypted vault item record stored inside `EncryptedVaultFile`.
/// Bound via AES-256-GCM AAD to both `vaultID` and `id` so cross-item or cross-vault ciphertext swapping fails authentication.
public struct EncryptedVaultRecord: Codable, Sendable, Equatable {
    public var id: UUID
    public var envelope: EncryptedBlob

    public init(id: UUID, envelope: EncryptedBlob) {
        self.id = id
        self.envelope = envelope
    }
}

/// Complete on-disk encrypted vault file (`vault.msvault`).
/// Never stores plaintext passwords, Secret Keys, or unencrypted Vault DEKs.
public struct EncryptedVaultFile: Codable, Sendable, Equatable {
    public static let currentVersion = 1
    public static let defaultKDFAlgorithm = "PBKDF2-HMAC-SHA512+HKDF-SHA256-2SKD"

    public var version: Int
    public var vaultID: UUID
    public var kdfAlgorithm: String
    public var kdfIterations: UInt32
    public var saltBase64: String
    public var wrappedVaultDEK: EncryptedBlob
    public var keyVerifier: EncryptedBlob
    public var items: [EncryptedVaultRecord]
    public var rsaRecoveryEnvelope: RSARecoveryEnvelope?

    public init(
        version: Int = EncryptedVaultFile.currentVersion,
        vaultID: UUID,
        kdfAlgorithm: String = EncryptedVaultFile.defaultKDFAlgorithm,
        kdfIterations: UInt32,
        saltBase64: String,
        wrappedVaultDEK: EncryptedBlob,
        keyVerifier: EncryptedBlob,
        items: [EncryptedVaultRecord] = [],
        rsaRecoveryEnvelope: RSARecoveryEnvelope? = nil
    ) {
        self.version = version
        self.vaultID = vaultID
        self.kdfAlgorithm = kdfAlgorithm
        self.kdfIterations = kdfIterations
        self.saltBase64 = saltBase64
        self.wrappedVaultDEK = wrappedVaultDEK
        self.keyVerifier = keyVerifier
        self.items = items
        self.rsaRecoveryEnvelope = rsaRecoveryEnvelope
    }
}

// MARK: - Encrypted Vault Store Actor

/// Strict-concurrency actor managing the lifecycle, authenticated encryption, key zeroization,
/// brute-force rate limiting, Touch ID unlock, and RSA-4096 emergency recovery of the local password vault.
public actor EncryptedVaultStore {
    public nonisolated let vaultFileURL: URL
    public nonisolated let policy: VaultSecurityPolicy
    private let keychain: any VaultKeychainStore
    private let biometrics: any BiometricAuthProvider

    private static let minKDFIterations: UInt32 = 10_000
    private static let maxKDFIterations: UInt32 = 5_000_000
    private static let maxMasterPasswordUTF8Bytes = 4096
    private static let maxVaultFileBytes = 100 * 1024 * 1024 // 100 MB

    public private(set) var isUnlocked: Bool = false
    public private(set) var vaultID: UUID?
    private var vaultDEK: SecureBytes?
    private var reuseHMACKey: SecureBytes?
    private var decryptedItems: [UUID: VaultItem] = [:]
    public private(set) var failedUnlockAttempts: Int = 0
    public private(set) var lockedUntilDate: Date?
    private var lockedUntilUptime: TimeInterval?
    public private(set) var lastActivityAt: Date = Date()
    private var lastActivityUptime: TimeInterval = ProcessInfo.processInfo.systemUptime
    private var isBiometricAuthInFlight: Bool = false
    private var stateGeneration: UInt64 = 0

    private var persistedHeader: PersistedVaultHeader?

    private struct PersistedVaultHeader: Sendable {
        var version: Int
        var vaultID: UUID
        var kdfAlgorithm: String
        var kdfIterations: UInt32
        var saltBase64: String
        var wrappedVaultDEK: EncryptedBlob
        var keyVerifier: EncryptedBlob
        var rsaRecoveryEnvelope: RSARecoveryEnvelope?
    }

    private struct PersistedLockoutState: Codable, Sendable {
        var failedAttempts: Int
        var lockedUntilWallEpoch: TimeInterval?
        var lockDurationSeconds: TimeInterval?
        var lockedUntilUptime: TimeInterval?
        var bootSessionUUID: String?
    }

    private struct RSARecoveryMetadata: Codable, Sendable {
        let version: Int
        let vaultID: UUID
        let exportedAt: Date
        let itemCount: Int
        let kdfAlgorithm: String
        let kdfIterations: UInt32
    }

    public init(
        vaultFileURL: URL,
        policy: VaultSecurityPolicy = .productionDefault,
        keychain: any VaultKeychainStore = MacOSDeviceOnlyKeychainStore(),
        biometrics: any BiometricAuthProvider = LocalAuthenticationBiometricProvider()
    ) {
        self.vaultFileURL = vaultFileURL
        self.policy = policy
        self.keychain = keychain
        self.biometrics = biometrics
    }

    deinit {
        vaultDEK?.wipe()
        reuseHMACKey?.wipe()
    }

    // MARK: - Lifecycle & Initialization

    /// Returns `true` if an encrypted vault file already exists at `vaultFileURL`.
    public func vaultExists() -> Bool {
        FileManager.default.fileExists(atPath: vaultFileURL.path)
    }

    /// Initializes a brand-new 2SKD-protected encrypted vault at `vaultFileURL`,
    /// stores the 128-bit Secret Key (and optional device-only biometric key copy) in `keychain`,
    /// persists `vault.msvault` atomically with `0600` POSIX permissions, and leaves the vault unlocked.
    public func initializeVault(
        masterPassword: String,
        enableBiometricUnlock: Bool = true
    ) async throws -> (vaultID: UUID, secretKey: String) {
        guard !vaultExists() else {
            throw VaultError.vaultAlreadyExists
        }
        try validateMasterPassword(masterPassword)
        try validatePolicyIterations()

        let shouldStoreBiometricKeys = enableBiometricUnlock && biometrics.canEvaluateBiometrics()

        let newVaultID = UUID()
        let secretKey = try VaultCryptoEngine.generateSecretKey()
        let salt = try VaultCryptoEngine.generateRandomBytes(count: 32)
        let dek = try SecureBytes.random(count: 32)

        let derived = try VaultCryptoEngine.deriveKeys2SKD(
            masterPassword: masterPassword,
            secretKey: secretKey,
            salt: salt,
            iterations: policy.pbkdf2Iterations
        )
        defer {
            derived.vaultWrappingKey.wipe()
        }

        var committed = false
        defer {
            if !committed {
                dek.wipe()
                derived.reuseHMACKey.wipe()
            }
        }

        var dekBytes = dek.copyData()
        defer { Self.zeroize(&dekBytes) }

        let wrappedDEK = try VaultCryptoEngine.sealAESGCM(
            plaintext: dekBytes,
            key: derived.vaultWrappingKey,
            aad: Self.dekAAD(vaultID: newVaultID)
        )
        let keyVerifier = try VaultCryptoEngine.sealAESGCM(
            plaintext: Self.verifierPlaintext(vaultID: newVaultID),
            key: dek,
            aad: Self.verifierAAD(vaultID: newVaultID)
        )

        let file = EncryptedVaultFile(
            version: EncryptedVaultFile.currentVersion,
            vaultID: newVaultID,
            kdfAlgorithm: EncryptedVaultFile.defaultKDFAlgorithm,
            kdfIterations: policy.pbkdf2Iterations,
            saltBase64: salt.base64EncodedString(),
            wrappedVaultDEK: wrappedDEK,
            keyVerifier: keyVerifier,
            items: [],
            rsaRecoveryEnvelope: nil
        )

        // Persist device-only Secret Key (and optional biometric copies ONLY when hardware
        // biometrics are actually available) to Keychain first, rolling back if disk write fails.
        var secretKeyData = Data(secretKey.utf8)
        defer { Self.zeroize(&secretKeyData) }

        try keychain.storeSecret(secretKeyData, account: Self.secretKeyAccount(for: newVaultID))
        if shouldStoreBiometricKeys {
            var reuseBytes = derived.reuseHMACKey.copyData()
            defer { Self.zeroize(&reuseBytes) }
            do {
                try keychain.storeSecret(
                    dekBytes,
                    account: Self.biometricDEKAccount(for: newVaultID),
                    biometricProtected: true
                )
                try keychain.storeSecret(
                    reuseBytes,
                    account: Self.biometricReuseKeyAccount(for: newVaultID),
                    biometricProtected: true
                )
            } catch {
                try? keychain.deleteSecret(account: Self.secretKeyAccount(for: newVaultID))
                try? keychain.deleteSecret(account: Self.biometricDEKAccount(for: newVaultID))
                try? keychain.deleteSecret(account: Self.biometricReuseKeyAccount(for: newVaultID))
                throw error
            }
        }

        do {
            try writeVaultFileAtomically(file)
        } catch {
            try? keychain.deleteSecret(account: Self.secretKeyAccount(for: newVaultID))
            if shouldStoreBiometricKeys {
                try? keychain.deleteSecret(account: Self.biometricDEKAccount(for: newVaultID))
                try? keychain.deleteSecret(account: Self.biometricReuseKeyAccount(for: newVaultID))
            }
            throw error
        }

        // Transition actor into unlocked state.
        vaultDEK?.wipe()
        reuseHMACKey?.wipe()

        self.vaultID = newVaultID
        self.vaultDEK = dek
        self.reuseHMACKey = derived.reuseHMACKey
        self.decryptedItems = [:]
        self.persistedHeader = PersistedVaultHeader(
            version: file.version,
            vaultID: file.vaultID,
            kdfAlgorithm: file.kdfAlgorithm,
            kdfIterations: file.kdfIterations,
            saltBase64: file.saltBase64,
            wrappedVaultDEK: file.wrappedVaultDEK,
            keyVerifier: file.keyVerifier,
            rsaRecoveryEnvelope: nil
        )
        self.isUnlocked = true
        self.stateGeneration &+= 1
        self.failedUnlockAttempts = 0
        self.lockedUntilDate = nil
        self.lockedUntilUptime = nil
        self.recordActivity()

        committed = true
        return (vaultID: newVaultID, secretKey: secretKey)
    }

    // MARK: - Unlock, Biometrics & Lock

    /// Unlocks the vault using Master Password + 128-bit Secret Key (2SKD), enforcing persistent
    /// tamper-resistant exponential brute-force backoff (`failedUnlockAttempts >= 3` -> `2^(attempts-2)`
    /// seconds, capped at 60s), unwrapping the Vault DEK, verifying `keyVerifier`, authenticating
    /// every item with per-item AAD, and immediately wiping the 2SKD wrapping key.
    public func unlock(masterPassword: String, secretKeyOverride: String? = nil) async throws {
        guard vaultExists() else {
            throw VaultError.vaultNotInitialized
        }

        try enforceInMemoryNotRateLimited()

        let file = try readVaultFile()
        try enforceNotRateLimited(for: file.vaultID)

        guard file.version == EncryptedVaultFile.currentVersion else {
            throw VaultError.unsupportedVaultVersion(file.version)
        }
        guard file.kdfAlgorithm == EncryptedVaultFile.defaultKDFAlgorithm,
              file.kdfIterations >= Self.minKDFIterations,
              file.kdfIterations <= Self.maxKDFIterations
        else {
            recordFailedUnlockAttempt(for: file.vaultID)
            throw VaultError.authenticationFailed
        }

        guard let salt = Data(base64Encoded: file.saltBase64), salt.count >= 16 else {
            recordFailedUnlockAttempt(for: file.vaultID)
            throw VaultError.authenticationFailed
        }

        guard !masterPassword.isEmpty, masterPassword.utf8.count <= Self.maxMasterPasswordUTF8Bytes else {
            recordFailedUnlockAttempt(for: file.vaultID)
            throw VaultError.authenticationFailed
        }

        let resolvedSecretKey: String
        if let override = secretKeyOverride?.trimmingCharacters(in: .whitespacesAndNewlines), !override.isEmpty {
            resolvedSecretKey = override
        } else {
            guard var storedData = try keychain.loadSecret(account: Self.secretKeyAccount(for: file.vaultID)) else {
                recordFailedUnlockAttempt(for: file.vaultID)
                throw VaultError.authenticationFailed
            }
            defer { Self.zeroize(&storedData) }
            guard let decoded = String(data: storedData, encoding: .utf8), !decoded.isEmpty else {
                recordFailedUnlockAttempt(for: file.vaultID)
                throw VaultError.authenticationFailed
            }
            resolvedSecretKey = decoded
        }

        let derived: DerivedVaultKeys
        do {
            derived = try VaultCryptoEngine.deriveKeys2SKD(
                masterPassword: masterPassword,
                secretKey: resolvedSecretKey,
                salt: salt,
                iterations: file.kdfIterations
            )
        } catch {
            recordFailedUnlockAttempt(for: file.vaultID)
            throw VaultError.authenticationFailed
        }
        defer {
            derived.vaultWrappingKey.wipe()
        }

        var unlockedSuccessfully = false
        var unwrappedDEK: SecureBytes?
        defer {
            if !unlockedSuccessfully {
                unwrappedDEK?.wipe()
                derived.reuseHMACKey.wipe()
            }
        }

        do {
            var rawDEK = try VaultCryptoEngine.openAESGCM(
                blob: file.wrappedVaultDEK,
                key: derived.vaultWrappingKey,
                aad: Self.dekAAD(vaultID: file.vaultID)
            )
            defer { Self.zeroize(&rawDEK) }

            guard rawDEK.count == 32 else {
                throw VaultError.authenticationFailed
            }

            let candidateDEK = SecureBytes(data: rawDEK)
            unwrappedDEK = candidateDEK

            let itemsDict = try verifyAndDecryptVaultContents(file: file, vaultDEK: candidateDEK)

            // Success — replace active session keys and wipe any prior keys.
            vaultDEK?.wipe()
            reuseHMACKey?.wipe()

            self.vaultID = file.vaultID
            self.vaultDEK = candidateDEK
            self.reuseHMACKey = derived.reuseHMACKey
            self.decryptedItems = itemsDict
            self.persistedHeader = header(from: file)
            self.isUnlocked = true
            self.stateGeneration &+= 1
            self.clearLockoutState(for: file.vaultID)
            self.recordActivity()
            unlockedSuccessfully = true
        } catch {
            recordFailedUnlockAttempt(for: file.vaultID)
            throw VaultError.authenticationFailed
        }
    }

    /// Unlocks the vault via user-present Touch ID / macOS LocalAuthentication using
    /// the device-only Keychain-stored Vault DEK and Reuse HMAC key, verifying all AAD tags.
    /// Enforces persistent brute-force lockout and actor reentrancy guards across the biometric suspension point.
    public func unlockWithBiometrics() async throws {
        guard vaultExists() else {
            throw VaultError.vaultNotInitialized
        }

        guard !isBiometricAuthInFlight else {
            throw VaultError.biometricDenied(detail: "Biometric authentication is already in progress")
        }

        try enforceInMemoryNotRateLimited()

        let preAuthFile = try readVaultFile()
        try enforceNotRateLimited(for: preAuthFile.vaultID)

        guard preAuthFile.version == EncryptedVaultFile.currentVersion else {
            throw VaultError.unsupportedVaultVersion(preAuthFile.version)
        }
        guard preAuthFile.kdfAlgorithm == EncryptedVaultFile.defaultKDFAlgorithm,
              preAuthFile.kdfIterations >= Self.minKDFIterations,
              preAuthFile.kdfIterations <= Self.maxKDFIterations
        else {
            recordFailedUnlockAttempt(for: preAuthFile.vaultID)
            throw VaultError.authenticationFailed
        }

        guard biometrics.canEvaluateBiometrics() else {
            throw VaultError.biometricUnavailable(detail: "Touch ID / biometric authentication is not available on this Mac")
        }

        let capturedGeneration = stateGeneration
        isBiometricAuthInFlight = true
        defer { isBiometricAuthInFlight = false }

        try await biometrics.authenticate(reason: "Unlock your MacSweep Encrypted Password Vault")

        // Guard against concurrent lock/unlock/recovery while suspended on biometric prompt.
        guard !isUnlocked, stateGeneration == capturedGeneration else {
            throw VaultError.biometricDenied(detail: "Vault state changed while awaiting biometric authentication")
        }
        guard vaultExists() else {
            throw VaultError.vaultNotInitialized
        }

        // Re-read vault.msvault after suspension so decryption operates strictly on fresh on-disk state.
        let file = try readVaultFile()
        try enforceNotRateLimited(for: file.vaultID)

        guard file.version == EncryptedVaultFile.currentVersion else {
            throw VaultError.unsupportedVaultVersion(file.version)
        }
        guard file.kdfAlgorithm == EncryptedVaultFile.defaultKDFAlgorithm,
              file.kdfIterations >= Self.minKDFIterations,
              file.kdfIterations <= Self.maxKDFIterations
        else {
            recordFailedUnlockAttempt(for: file.vaultID)
            throw VaultError.authenticationFailed
        }

        guard var dekData = try keychain.loadSecret(account: Self.biometricDEKAccount(for: file.vaultID)),
              var reuseData = try keychain.loadSecret(account: Self.biometricReuseKeyAccount(for: file.vaultID))
        else {
            throw VaultError.biometricUnavailable(
                detail: "Biometric unlock is not enabled for this vault — unlock with your Master Password"
            )
        }
        defer {
            Self.zeroize(&dekData)
            Self.zeroize(&reuseData)
        }

        guard dekData.count == 32, reuseData.count == 32 else {
            recordFailedUnlockAttempt(for: file.vaultID)
            throw VaultError.authenticationFailed
        }

        let candidateDEK = SecureBytes(data: dekData)
        let candidateReuseKey = SecureBytes(data: reuseData)

        var unlockedSuccessfully = false
        defer {
            if !unlockedSuccessfully {
                candidateDEK.wipe()
                candidateReuseKey.wipe()
            }
        }

        let itemsDict: [UUID: VaultItem]
        do {
            itemsDict = try verifyAndDecryptVaultContents(file: file, vaultDEK: candidateDEK)
        } catch {
            recordFailedUnlockAttempt(for: file.vaultID)
            throw VaultError.authenticationFailed
        }

        vaultDEK?.wipe()
        reuseHMACKey?.wipe()

        self.vaultID = file.vaultID
        self.vaultDEK = candidateDEK
        self.reuseHMACKey = candidateReuseKey
        self.decryptedItems = itemsDict
        self.persistedHeader = header(from: file)
        self.isUnlocked = true
        self.stateGeneration &+= 1
        self.clearLockoutState(for: file.vaultID)
        self.recordActivity()
        unlockedSuccessfully = true
    }

    /// Immediately wipes all in-memory cryptographic key material via `memset_s`,
    /// discards decrypted items, and transitions the vault to locked state.
    public func lock() {
        vaultDEK?.wipe()
        vaultDEK = nil
        reuseHMACKey?.wipe()
        reuseHMACKey = nil
        decryptedItems.removeAll(keepingCapacity: false)
        persistedHeader = nil
        isUnlocked = false
        stateGeneration &+= 1
    }

    /// Locks the vault automatically if idle duration since `lastActivityAt` (wall clock OR monotonic uptime)
    /// meets or exceeds `policy.autoLockIdleSeconds`. Returns `true` if the vault was locked by this check.
    public func checkIdleAutoLock(now: Date = Date()) -> Bool {
        guard isUnlocked else { return false }
        let idleLimit = policy.autoLockIdleSeconds
        let wallElapsed = now.timeIntervalSince(lastActivityAt)
        let monotonicElapsed = ProcessInfo.processInfo.systemUptime - lastActivityUptime
        if !idleLimit.isFinite || idleLimit <= 0 || wallElapsed >= idleLimit || monotonicElapsed >= idleLimit {
            lock()
            return true
        }
        return false
    }

    // MARK: - Vault CRUD & Password Rotation

    /// Lists all decrypted vault items sorted deterministically (requires unlocked vault).
    public func listItems() throws -> [VaultItem] {
        _ = try requireUnlockedSession()
        recordActivity()
        return decryptedItems.values.sorted { lhs, rhs in
            let titleCmp = lhs.title.localizedCaseInsensitiveCompare(rhs.title)
            if titleCmp != .orderedSame {
                return titleCmp == .orderedAscending
            }
            let userCmp = lhs.username.localizedCaseInsensitiveCompare(rhs.username)
            if userCmp != .orderedSame {
                return userCmp == .orderedAscending
            }
            return lhs.id.uuidString < rhs.id.uuidString
        }
    }

    /// Inserts or updates a single `VaultItem`, re-encrypting with a fresh 96-bit nonce and per-item AAD,
    /// and saves the vault atomically with `0600` permissions.
    public func upsertItem(_ item: VaultItem) throws {
        let session = try requireUnlockedSession()
        recordActivity()

        let previous = decryptedItems[item.id]
        decryptedItems[item.id] = item
        do {
            try persistUnlockedVault(session: session)
        } catch {
            if let previous {
                decryptedItems[item.id] = previous
            } else {
                decryptedItems.removeValue(forKey: item.id)
            }
            throw error
        }
    }

    /// Batch inserts or updates multiple `VaultItem` entries with a single atomic `0600` save.
    public func upsertItems(_ items: [VaultItem]) throws {
        let session = try requireUnlockedSession()
        recordActivity()
        guard !items.isEmpty else { return }

        let snapshot = decryptedItems
        for item in items {
            decryptedItems[item.id] = item
        }
        do {
            try persistUnlockedVault(session: session)
        } catch {
            decryptedItems = snapshot
            throw error
        }
    }

    /// Safely records Watchtower breach-check counts ONLY on still-existing items whose current
    /// `password` still matches the audited password, preventing stale async Watchtower checks
    /// from resurrecting deleted logins or overwriting concurrent edits/rotations.
    public func recordBreachCounts(
        _ updates: [UUID: (password: String, count: Int, checkedAt: Date)]
    ) throws {
        let session = try requireUnlockedSession()
        recordActivity()
        guard !updates.isEmpty else { return }

        let snapshot = decryptedItems
        var didMutate = false

        for (itemID, update) in updates {
            guard var item = decryptedItems[itemID] else { continue }
            var currentPasswordBytes = Data(item.password.utf8)
            var auditedPasswordBytes = Data(update.password.utf8)
            let passwordMatches = VaultCryptoEngine.constantTimeEqual(
                currentPasswordBytes,
                auditedPasswordBytes
            )
            Self.zeroize(&currentPasswordBytes)
            Self.zeroize(&auditedPasswordBytes)
            guard passwordMatches else {
                continue
            }

            let sanitizedCount = max(0, update.count)
            let newRotationStatus: RotationStatus = sanitizedCount > 0 ? .needsRotation : item.rotationStatus

            if item.knownBreachCount != sanitizedCount
                || item.lastBreachCheckedAt != update.checkedAt
                || item.rotationStatus != newRotationStatus
            {
                item.knownBreachCount = sanitizedCount
                item.lastBreachCheckedAt = update.checkedAt
                item.rotationStatus = newRotationStatus
                decryptedItems[itemID] = item
                didMutate = true
            }
        }

        guard didMutate else { return }

        do {
            try persistUnlockedVault(session: session)
        } catch {
            decryptedItems = snapshot
            throw error
        }
    }

    /// Deletes a `VaultItem` by `id` and atomically saves the vault (`0600`).
    public func deleteItem(id: UUID) throws {
        let session = try requireUnlockedSession()
        recordActivity()

        guard let removed = decryptedItems.removeValue(forKey: id) else {
            throw VaultError.itemNotFound(id)
        }
        do {
            try persistUnlockedVault(session: session)
        } catch {
            decryptedItems[id] = removed
            throw error
        }
    }

    /// Guided password rotation: archives the existing password into `item.passwordHistory`,
    /// sets `newPassword`, updates `passwordLastChangedAt` and `updatedAt`, clears `knownBreachCount = 0`,
    /// sets `rotationStatus = .rotated`, and saves atomically.
    public func rotatePassword(itemID: UUID, newPassword: String, reason: String) throws -> VaultItem {
        let session = try requireUnlockedSession()
        guard !newPassword.isEmpty else {
            throw VaultError.cryptoFailure(detail: "New password must not be empty")
        }
        recordActivity()

        guard var item = decryptedItems[itemID] else {
            throw VaultError.itemNotFound(itemID)
        }
        let previous = item
        let now = Date()

        item.passwordHistory.append(
            PasswordHistoryEntry(password: item.password, retiredAt: now, reason: reason)
        )
        item.password = newPassword
        item.passwordLastChangedAt = now
        item.updatedAt = now
        item.knownBreachCount = 0
        item.rotationStatus = .rotated

        decryptedItems[itemID] = item
        do {
            try persistUnlockedVault(session: session)
        } catch {
            decryptedItems[itemID] = previous
            throw error
        }
        return item
    }

    // MARK: - RSA-4096-OAEP-SHA256 Hybrid Recovery Kit

    /// Generates an ephemeral RSA keypair (`4096`-bit default), wraps the active Vault DEK using
    /// `RSA-OAEP-SHA256` with `AES-256-GCM` authenticated metadata, attaches the recovery envelope
    /// to the persisted vault file atomically, and returns `(envelope, privateKeyPEM)` for offline backup.
    public func exportRSARecoveryBundle(
        keySizeBits: Int = 4096
    ) throws -> (envelope: RSARecoveryEnvelope, privateKeyPEM: String) {
        let session = try requireUnlockedSession()
        recordActivity()

        let keyPair = try VaultCryptoEngine.generateRSAKeyPair(keySizeBits: keySizeBits)
        let metadata = RSARecoveryMetadata(
            version: EncryptedVaultFile.currentVersion,
            vaultID: session.vaultID,
            exportedAt: Date(),
            itemCount: decryptedItems.count,
            kdfAlgorithm: session.header.kdfAlgorithm,
            kdfIterations: session.header.kdfIterations
        )
        let metadataData: Data
        do {
            metadataData = try Self.makeJSONEncoder().encode(metadata)
        } catch {
            throw VaultError.cryptoFailure(detail: "Failed to encode RSA recovery metadata")
        }

        let envelope = try VaultCryptoEngine.wrapVaultKeyWithRSA(
            vaultDEK: session.vaultDEK,
            vaultID: session.vaultID,
            metadata: metadataData,
            publicKey: keyPair.publicKey,
            keySizeBits: keySizeBits
        )

        let previousHeader = persistedHeader
        var updatedHeader = session.header
        updatedHeader.rsaRecoveryEnvelope = envelope
        persistedHeader = updatedHeader

        do {
            try persistUnlockedVault(session: (session.vaultID, session.vaultDEK, updatedHeader))
        } catch {
            persistedHeader = previousHeader
            throw error
        }

        return (envelope: envelope, privateKeyPEM: keyPair.privateKeyPEM)
    }

    /// Recovers a locked vault using its offline `RSARecoveryEnvelope` and PEM private key:
    /// unwraps the old Vault DEK via `RSA-OAEP-SHA256`, verifies and decrypts all vault items,
    /// rotates to a brand-new 32-byte Vault DEK, re-encrypts every item and verifier under the
    /// new DEK, clears the retired `rsaRecoveryEnvelope`, wraps the new DEK under a brand-new
    /// Master Password + fresh 128-bit Secret Key (2SKD), stages Keychain updates with rollback
    /// on disk failure, saves atomically (`0600`), unlocks the vault, and returns the new Secret Key.
    public func recoverVaultUsingRSA(
        envelope: RSARecoveryEnvelope,
        privateKeyPEM: String,
        newMasterPassword: String
    ) throws -> String {
        try validateMasterPassword(newMasterPassword)
        try validatePolicyIterations()
        guard vaultExists() else {
            throw VaultError.vaultNotInitialized
        }

        let file = try readVaultFile()
        guard file.version == EncryptedVaultFile.currentVersion else {
            throw VaultError.unsupportedVaultVersion(file.version)
        }
        guard file.kdfAlgorithm == EncryptedVaultFile.defaultKDFAlgorithm,
              file.kdfIterations >= Self.minKDFIterations,
              file.kdfIterations <= Self.maxKDFIterations
        else {
            throw VaultError.authenticationFailed
        }
        guard envelope.vaultID == file.vaultID else {
            throw VaultError.authenticationFailed
        }

        let privateKey = try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: privateKeyPEM)
        let (recoveredOldDEK, _) = try VaultCryptoEngine.unwrapVaultKeyWithRSA(
            envelope: envelope,
            privateKey: privateKey
        )
        defer { recoveredOldDEK.wipe() }

        let itemsDict = try verifyAndDecryptVaultContents(file: file, vaultDEK: recoveredOldDEK)

        // Rotate away from the old/potentially compromised DEK to a brand-new 256-bit DEK.
        let newDEK = try SecureBytes.random(count: 32)
        let newSecretKey = try VaultCryptoEngine.generateSecretKey()
        let newSalt = try VaultCryptoEngine.generateRandomBytes(count: 32)
        let newDerived = try VaultCryptoEngine.deriveKeys2SKD(
            masterPassword: newMasterPassword,
            secretKey: newSecretKey,
            salt: newSalt,
            iterations: policy.pbkdf2Iterations
        )
        defer {
            newDerived.vaultWrappingKey.wipe()
        }

        var committed = false
        defer {
            if !committed {
                newDEK.wipe()
                newDerived.reuseHMACKey.wipe()
            }
        }

        var newDEKBytes = newDEK.copyData()
        defer { Self.zeroize(&newDEKBytes) }

        let newWrappedDEK = try VaultCryptoEngine.sealAESGCM(
            plaintext: newDEKBytes,
            key: newDerived.vaultWrappingKey,
            aad: Self.dekAAD(vaultID: file.vaultID)
        )
        let newKeyVerifier = try VaultCryptoEngine.sealAESGCM(
            plaintext: Self.verifierPlaintext(vaultID: file.vaultID),
            key: newDEK,
            aad: Self.verifierAAD(vaultID: file.vaultID)
        )
        let encryptedRecords = try encryptAllItems(
            itemsDict,
            vaultID: file.vaultID,
            vaultDEK: newDEK
        )

        let updatedFile = EncryptedVaultFile(
            version: EncryptedVaultFile.currentVersion,
            vaultID: file.vaultID,
            kdfAlgorithm: EncryptedVaultFile.defaultKDFAlgorithm,
            kdfIterations: policy.pbkdf2Iterations,
            saltBase64: newSalt.base64EncodedString(),
            wrappedVaultDEK: newWrappedDEK,
            keyVerifier: newKeyVerifier,
            items: encryptedRecords,
            rsaRecoveryEnvelope: nil
        )

        // Snapshot previous Keychain Secret Key so we can roll back cleanly if atomic disk write fails.
        let secretAccount = Self.secretKeyAccount(for: file.vaultID)
        var previousSecretKeyData: Data = (try? keychain.loadSecret(account: secretAccount)) ?? Data()
        let hadPreviousSecretKey = !previousSecretKeyData.isEmpty
        defer { Self.zeroize(&previousSecretKeyData) }
        let hadBiometricKeys = (try? keychain.hasSecret(account: Self.biometricDEKAccount(for: file.vaultID))) ?? false

        var newSecretKeyData = Data(newSecretKey.utf8)
        defer { Self.zeroize(&newSecretKeyData) }

        try keychain.storeSecret(newSecretKeyData, account: secretAccount)

        do {
            try writeVaultFileAtomically(updatedFile)
        } catch {
            if hadPreviousSecretKey {
                try? keychain.storeSecret(previousSecretKeyData, account: secretAccount)
            } else {
                try? keychain.deleteSecret(account: secretAccount)
            }
            throw error
        }

        // Disk and primary Keychain Secret Key are now durably committed — update memory immediately.
        vaultDEK?.wipe()
        reuseHMACKey?.wipe()

        self.vaultID = file.vaultID
        self.vaultDEK = newDEK
        self.reuseHMACKey = newDerived.reuseHMACKey
        self.decryptedItems = itemsDict
        self.persistedHeader = header(from: updatedFile)
        self.isUnlocked = true
        self.stateGeneration &+= 1
        self.clearLockoutState(for: file.vaultID)
        self.recordActivity()
        committed = true

        // Sync biometric Keychain copies to the rotated DEK if biometrics were previously enabled;
        // if biometric hardware is unavailable or update fails, purge the stale retired biometric keys.
        if hadBiometricKeys {
            if biometrics.canEvaluateBiometrics() {
                var newReuseBytes = newDerived.reuseHMACKey.copyData()
                defer { Self.zeroize(&newReuseBytes) }
                do {
                    try keychain.storeSecret(
                        newDEKBytes,
                        account: Self.biometricDEKAccount(for: file.vaultID),
                        biometricProtected: true
                    )
                    try keychain.storeSecret(
                        newReuseBytes,
                        account: Self.biometricReuseKeyAccount(for: file.vaultID),
                        biometricProtected: true
                    )
                } catch {
                    try? keychain.deleteSecret(account: Self.biometricDEKAccount(for: file.vaultID))
                    try? keychain.deleteSecret(account: Self.biometricReuseKeyAccount(for: file.vaultID))
                }
            } else {
                try? keychain.deleteSecret(account: Self.biometricDEKAccount(for: file.vaultID))
                try? keychain.deleteSecret(account: Self.biometricReuseKeyAccount(for: file.vaultID))
            }
        }

        return newSecretKey
    }

    // MARK: - Master Password Change (Re-Keys Vault Wrapping Without Losing Items)

    /// Re-keys the encrypted vault under a new Master Password while keeping all items encrypted with the vault DEK.
    /// Enforces idle auto-lock and persistent brute-force rate limiting, verifies `currentPassword` + Secret Key first,
    /// generates a fresh 256-bit salt, re-wraps the vault DEK, updates in-memory state immediately after atomic
    /// `0600` disk commit, and safely syncs any biometric reuse key without reverting disk state.
    public func changeMasterPassword(
        currentPassword: String,
        newPassword: String,
        secretKeyOverride: String? = nil
    ) throws {
        let session = try requireUnlockedSession()
        let currentVaultID = session.vaultID
        let dek = session.vaultDEK

        try enforceNotRateLimited(for: currentVaultID)
        try validateMasterPassword(newPassword)
        try validatePolicyIterations()
        recordActivity()

        let file = try readVaultFile()
        guard file.version == EncryptedVaultFile.currentVersion else {
            throw VaultError.unsupportedVaultVersion(file.version)
        }
        guard file.vaultID == currentVaultID,
              file.kdfAlgorithm == EncryptedVaultFile.defaultKDFAlgorithm,
              file.kdfIterations >= Self.minKDFIterations,
              file.kdfIterations <= Self.maxKDFIterations
        else {
            recordFailedUnlockAttempt(for: currentVaultID)
            throw VaultError.authenticationFailed
        }
        guard let oldSalt = Data(base64Encoded: file.saltBase64), oldSalt.count >= 16 else {
            recordFailedUnlockAttempt(for: currentVaultID)
            throw VaultError.authenticationFailed
        }

        guard !currentPassword.isEmpty, currentPassword.utf8.count <= Self.maxMasterPasswordUTF8Bytes else {
            recordFailedUnlockAttempt(for: currentVaultID)
            throw VaultError.authenticationFailed
        }

        let secretKey: String
        if let override = secretKeyOverride, !override.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            secretKey = VaultCryptoEngine.normalizeSecretKey(override)
        } else if var loaded = try keychain.loadSecret(account: Self.secretKeyAccount(for: currentVaultID)) {
            defer { Self.zeroize(&loaded) }
            guard let decoded = String(data: loaded, encoding: .utf8), !decoded.isEmpty else {
                recordFailedUnlockAttempt(for: currentVaultID)
                throw VaultError.authenticationFailed
            }
            secretKey = VaultCryptoEngine.normalizeSecretKey(decoded)
        } else {
            recordFailedUnlockAttempt(for: currentVaultID)
            throw VaultError.authenticationFailed
        }

        // 1. Verify current Master Password + Secret Key by unwrapping the on-disk DEK.
        var activeDEKBytes = dek.copyData()
        defer { Self.zeroize(&activeDEKBytes) }

        do {
            let oldDerived = try VaultCryptoEngine.deriveKeys2SKD(
                masterPassword: currentPassword,
                secretKey: secretKey,
                salt: oldSalt,
                iterations: file.kdfIterations
            )
            defer { oldDerived.wipeAll() }

            var verifiedDEKBytes = try VaultCryptoEngine.openAESGCM(
                blob: file.wrappedVaultDEK,
                key: oldDerived.vaultWrappingKey,
                aad: Self.dekAAD(vaultID: currentVaultID)
            )
            defer { Self.zeroize(&verifiedDEKBytes) }

            guard VaultCryptoEngine.constantTimeEqual(verifiedDEKBytes, activeDEKBytes) else {
                throw VaultError.authenticationFailed
            }
        } catch {
            recordFailedUnlockAttempt(for: currentVaultID)
            throw VaultError.authenticationFailed
        }

        // 2. Derive new 2SKD wrapping key with a fresh 256-bit salt and production KDF iterations.
        let newSalt = try VaultCryptoEngine.generateRandomBytes(count: 32)
        let newDerived = try VaultCryptoEngine.deriveKeys2SKD(
            masterPassword: newPassword,
            secretKey: secretKey,
            salt: newSalt,
            iterations: policy.pbkdf2Iterations
        )
        var committed = false
        defer {
            newDerived.vaultWrappingKey.wipe()
            if !committed { newDerived.reuseHMACKey.wipe() }
        }

        let newWrappedDEK = try VaultCryptoEngine.sealAESGCM(
            plaintext: activeDEKBytes,
            key: newDerived.vaultWrappingKey,
            aad: Self.dekAAD(vaultID: currentVaultID)
        )
        let newKeyVerifier = try VaultCryptoEngine.sealAESGCM(
            plaintext: Self.verifierPlaintext(vaultID: currentVaultID),
            key: dek,
            aad: Self.verifierAAD(vaultID: currentVaultID)
        )
        let encryptedRecords = try encryptAllItems(decryptedItems, vaultID: currentVaultID, vaultDEK: dek)

        let updatedFile = EncryptedVaultFile(
            version: EncryptedVaultFile.currentVersion,
            vaultID: currentVaultID,
            kdfAlgorithm: EncryptedVaultFile.defaultKDFAlgorithm,
            kdfIterations: policy.pbkdf2Iterations,
            saltBase64: newSalt.base64EncodedString(),
            wrappedVaultDEK: newWrappedDEK,
            keyVerifier: newKeyVerifier,
            items: encryptedRecords,
            rsaRecoveryEnvelope: file.rsaRecoveryEnvelope
        )
        try writeVaultFileAtomically(updatedFile)

        // Immediately synchronize in-memory state with the committed disk file before Keychain biometric sync
        // so memory NEVER lags behind on-disk wrappedVaultDEK / saltBase64.
        self.reuseHMACKey?.wipe()
        self.reuseHMACKey = newDerived.reuseHMACKey
        self.persistedHeader = header(from: updatedFile)
        self.clearLockoutState(for: currentVaultID)
        self.recordActivity()
        committed = true

        // Safely sync biometric reuse key if biometrics were enabled without reverting disk state.
        if (try? keychain.hasSecret(account: Self.biometricDEKAccount(for: currentVaultID))) == true {
            var newReuseBytes = newDerived.reuseHMACKey.copyData()
            defer { Self.zeroize(&newReuseBytes) }
            try? keychain.storeSecret(
                newReuseBytes,
                account: Self.biometricReuseKeyAccount(for: currentVaultID),
                biometricProtected: true
            )
        }
    }

    // MARK: - Watchtower Blinded Reuse Fingerprinting

    /// Computes a vault-scoped blinded `HMAC-SHA256` fingerprint of `password` using the unlocked
    /// `reuseHMACKey` so Watchtower can group reused passwords without ever storing or comparing plaintext.
    public func reuseKeyFingerprint(for password: String) throws -> String {
        if checkIdleAutoLock() {
            throw VaultError.vaultLocked
        }
        guard isUnlocked, let reuseKey = reuseHMACKey, !reuseKey.isWiped else {
            throw VaultError.vaultLocked
        }
        recordActivity()

        var payload = Data("macsweep:v1:reuse:".utf8)
        payload.append(Data(password.utf8))
        defer { Self.zeroize(&payload) }

        return try VaultCryptoEngine.computeBlindedHMAC(data: payload, key: reuseKey)
    }

    // MARK: - Private Vault Helpers

    private func recordActivity(at now: Date = Date()) {
        lastActivityAt = now
        lastActivityUptime = ProcessInfo.processInfo.systemUptime
    }

    private func validateMasterPassword(_ masterPassword: String) throws {
        guard masterPassword.count >= policy.minimumMasterPasswordLength else {
            throw VaultError.invalidMasterPassword(
                detail: "Master password must be at least \(policy.minimumMasterPasswordLength) characters"
            )
        }
        guard !masterPassword.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultError.invalidMasterPassword(
                detail: "Master password must not be whitespace-only"
            )
        }
        guard masterPassword.utf8.count <= Self.maxMasterPasswordUTF8Bytes else {
            throw VaultError.invalidMasterPassword(
                detail: "Master password must not exceed \(Self.maxMasterPasswordUTF8Bytes) bytes"
            )
        }
    }

    private func validatePolicyIterations() throws {
        guard policy.pbkdf2Iterations >= Self.minKDFIterations,
              policy.pbkdf2Iterations <= Self.maxKDFIterations
        else {
            throw VaultError.cryptoFailure(
                detail: "Vault policy PBKDF2 iterations (\(policy.pbkdf2Iterations)) must be within \(Self.minKDFIterations)...\(Self.maxKDFIterations)"
            )
        }
    }

    private func enforceInMemoryNotRateLimited(now: Date = Date()) throws {
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        if let targetUptime = lockedUntilUptime {
            let remaining = targetUptime - uptimeNow
            if remaining > 0 {
                lockedUntilDate = now.addingTimeInterval(remaining)
                throw VaultError.rateLimited(retryAfterSeconds: remaining)
            }
            lockedUntilUptime = nil
            lockedUntilDate = nil
        } else if let targetDate = lockedUntilDate {
            let remaining = targetDate.timeIntervalSince(now)
            if remaining > 0 {
                throw VaultError.rateLimited(retryAfterSeconds: remaining)
            }
            lockedUntilDate = nil
        }
    }

    private func enforceNotRateLimited(for vaultID: UUID, now: Date = Date()) throws {
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        let currentBoot = Self.currentBootSessionUUID()

        var effectiveAttempts = failedUnlockAttempts
        var remaining: TimeInterval = 0

        if let memUptime = lockedUntilUptime {
            remaining = max(remaining, memUptime - uptimeNow)
        } else if let memDate = lockedUntilDate {
            remaining = max(remaining, memDate.timeIntervalSince(now))
        }

        if let rawData = try? keychain.loadSecret(account: Self.lockoutStateAccount(for: vaultID)),
           !rawData.isEmpty
        {
            guard let persisted = try? Self.makeJSONDecoder().decode(PersistedLockoutState.self, from: rawData) else {
                // Fail-closed if persisted lockout metadata was corrupted.
                lockedUntilDate = now.addingTimeInterval(60.0)
                lockedUntilUptime = uptimeNow + 60.0
                throw VaultError.rateLimited(retryAfterSeconds: 60.0)
            }

            effectiveAttempts = max(effectiveAttempts, persisted.failedAttempts)

            let persistedRemaining: TimeInterval
            if let savedBoot = persisted.bootSessionUUID,
               let curBoot = currentBoot,
               savedBoot == curBoot,
               let targetUptime = persisted.lockedUntilUptime
            {
                // Same boot session: monotonic systemUptime is immune to wall-clock manipulation.
                persistedRemaining = max(0, targetUptime - uptimeNow)
            } else if let targetWall = persisted.lockedUntilWallEpoch {
                // Cross-reboot fallback: wall clock clamped to the recorded lock duration.
                let rawWall = targetWall - now.timeIntervalSince1970
                if rawWall > 0 {
                    let cap = (persisted.lockDurationSeconds ?? 60.0) > 0
                        ? (persisted.lockDurationSeconds ?? 60.0)
                        : 60.0
                    persistedRemaining = min(rawWall, cap)
                } else {
                    persistedRemaining = 0
                }
            } else {
                persistedRemaining = 0
            }

            remaining = max(remaining, persistedRemaining)
        }

        failedUnlockAttempts = effectiveAttempts
        if remaining > 0 {
            lockedUntilDate = now.addingTimeInterval(remaining)
            lockedUntilUptime = uptimeNow + remaining
            throw VaultError.rateLimited(retryAfterSeconds: remaining)
        } else {
            lockedUntilDate = nil
            lockedUntilUptime = nil
        }
    }

    private func recordFailedUnlockAttempt(for vaultID: UUID?, now: Date = Date()) {
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        let currentBoot = Self.currentBootSessionUUID()

        var persistedAttempts = 0
        if let vaultID,
           let rawData = try? keychain.loadSecret(account: Self.lockoutStateAccount(for: vaultID)),
           let persisted = try? Self.makeJSONDecoder().decode(PersistedLockoutState.self, from: rawData)
        {
            persistedAttempts = persisted.failedAttempts
        }

        failedUnlockAttempts = max(failedUnlockAttempts, persistedAttempts) + 1

        var wallEpoch: TimeInterval?
        var durationSeconds: TimeInterval?
        var uptimeTarget: TimeInterval?

        if failedUnlockAttempts >= 3 {
            let exponent = min(failedUnlockAttempts - 2, 10)
            let delaySeconds = min(pow(2.0, Double(exponent)), 60.0)
            let targetDate = now.addingTimeInterval(delaySeconds)
            let targetUptime = uptimeNow + delaySeconds

            lockedUntilDate = targetDate
            lockedUntilUptime = targetUptime
            wallEpoch = targetDate.timeIntervalSince1970
            durationSeconds = delaySeconds
            uptimeTarget = targetUptime
        } else {
            lockedUntilDate = nil
            lockedUntilUptime = nil
        }

        if let vaultID {
            let state = PersistedLockoutState(
                failedAttempts: failedUnlockAttempts,
                lockedUntilWallEpoch: wallEpoch,
                lockDurationSeconds: durationSeconds,
                lockedUntilUptime: uptimeTarget,
                bootSessionUUID: currentBoot
            )
            if let encoded = try? Self.makeJSONEncoder().encode(state) {
                try? keychain.storeSecret(encoded, account: Self.lockoutStateAccount(for: vaultID))
            }
        }
    }

    private func clearLockoutState(for vaultID: UUID) {
        failedUnlockAttempts = 0
        lockedUntilDate = nil
        lockedUntilUptime = nil
        try? keychain.deleteSecret(account: Self.lockoutStateAccount(for: vaultID))
    }

    private static func currentBootSessionUUID() -> String? {
        var size: Int = 0
        guard Darwin.sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0,
              size > 0,
              size <= 128
        else {
            return nil
        }
        var buffer = [CChar](repeating: 0, count: size)
        guard Darwin.sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 else {
            return nil
        }
        buffer[buffer.count - 1] = 0
        let uuidBytes = buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
        let uuidString = String(decoding: uuidBytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return uuidString.isEmpty ? nil : uuidString
    }

    private func requireUnlockedSession() throws -> (vaultID: UUID, vaultDEK: SecureBytes, header: PersistedVaultHeader) {
        if checkIdleAutoLock() {
            throw VaultError.vaultLocked
        }
        guard isUnlocked,
              let id = vaultID,
              let dek = vaultDEK,
              !dek.isWiped,
              let header = persistedHeader
        else {
            throw VaultError.vaultLocked
        }
        return (id, dek, header)
    }

    private func header(from file: EncryptedVaultFile) -> PersistedVaultHeader {
        PersistedVaultHeader(
            version: file.version,
            vaultID: file.vaultID,
            kdfAlgorithm: file.kdfAlgorithm,
            kdfIterations: file.kdfIterations,
            saltBase64: file.saltBase64,
            wrappedVaultDEK: file.wrappedVaultDEK,
            keyVerifier: file.keyVerifier,
            rsaRecoveryEnvelope: file.rsaRecoveryEnvelope
        )
    }

    private func verifyAndDecryptVaultContents(
        file: EncryptedVaultFile,
        vaultDEK: SecureBytes
    ) throws -> [UUID: VaultItem] {
        var decryptedVerifier = try VaultCryptoEngine.openAESGCM(
            blob: file.keyVerifier,
            key: vaultDEK,
            aad: Self.verifierAAD(vaultID: file.vaultID)
        )
        defer { Self.zeroize(&decryptedVerifier) }

        let expectedVerifier = Self.verifierPlaintext(vaultID: file.vaultID)
        guard VaultCryptoEngine.constantTimeEqual(decryptedVerifier, expectedVerifier) else {
            throw VaultError.authenticationFailed
        }

        let decoder = Self.makeJSONDecoder()
        var itemsDict: [UUID: VaultItem] = [:]
        itemsDict.reserveCapacity(file.items.count)

        for record in file.items {
            var itemPlaintext = try VaultCryptoEngine.openAESGCM(
                blob: record.envelope,
                key: vaultDEK,
                aad: Self.itemAAD(vaultID: file.vaultID, itemID: record.id)
            )
            defer { Self.zeroize(&itemPlaintext) }

            let decodedItem: VaultItem
            do {
                decodedItem = try decoder.decode(VaultItem.self, from: itemPlaintext)
            } catch {
                throw VaultError.authenticationFailed
            }

            // Defend against record ID spoofing and duplicate record IDs.
            guard decodedItem.id == record.id, itemsDict[decodedItem.id] == nil else {
                throw VaultError.authenticationFailed
            }
            itemsDict[decodedItem.id] = decodedItem
        }

        return itemsDict
    }

    private func encryptAllItems(
        _ items: [UUID: VaultItem],
        vaultID: UUID,
        vaultDEK: SecureBytes
    ) throws -> [EncryptedVaultRecord] {
        let encoder = Self.makeJSONEncoder()
        let orderedIDs = items.keys.sorted { $0.uuidString < $1.uuidString }
        var records: [EncryptedVaultRecord] = []
        records.reserveCapacity(orderedIDs.count)

        for id in orderedIDs {
            guard let item = items[id] else { continue }
            var plaintext: Data
            do {
                plaintext = try encoder.encode(item)
            } catch {
                throw VaultError.storageIOFailure(detail: "Failed to encode vault item for encryption")
            }
            defer { Self.zeroize(&plaintext) }

            let envelope = try VaultCryptoEngine.sealAESGCM(
                plaintext: plaintext,
                key: vaultDEK,
                aad: Self.itemAAD(vaultID: vaultID, itemID: item.id)
            )
            records.append(EncryptedVaultRecord(id: item.id, envelope: envelope))
        }
        return records
    }

    private func persistUnlockedVault(
        session: (vaultID: UUID, vaultDEK: SecureBytes, header: PersistedVaultHeader)
    ) throws {
        let records = try encryptAllItems(
            decryptedItems,
            vaultID: session.vaultID,
            vaultDEK: session.vaultDEK
        )
        let file = EncryptedVaultFile(
            version: session.header.version,
            vaultID: session.vaultID,
            kdfAlgorithm: session.header.kdfAlgorithm,
            kdfIterations: session.header.kdfIterations,
            saltBase64: session.header.saltBase64,
            wrappedVaultDEK: session.header.wrappedVaultDEK,
            keyVerifier: session.header.keyVerifier,
            items: records,
            rsaRecoveryEnvelope: session.header.rsaRecoveryEnvelope
        )
        try writeVaultFileAtomically(file)
    }

    // MARK: - Hardened Atomic 0600 File I/O

    private func readVaultFile() throws -> EncryptedVaultFile {
        let fd = Darwin.open(vaultFileURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            throw VaultError.storageIOFailure(
                detail: "Unable to open vault file: \(String(cString: Darwin.strerror(errno)))"
            )
        }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw VaultError.storageIOFailure(
                detail: "Unable to inspect vault file: \(String(cString: Darwin.strerror(errno)))"
            )
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw VaultError.storageIOFailure(detail: "Vault path is not a regular file")
        }
        guard st.st_size >= 0 && st.st_size <= Int64(Self.maxVaultFileBytes) else {
            throw VaultError.storageIOFailure(
                detail: "Vault file exceeds maximum allowed size (\(Self.maxVaultFileBytes / (1024 * 1024)) MB)"
            )
        }

        var data = Data()
        data.reserveCapacity(Int(st.st_size))
        var chunk = [UInt8](repeating: 0, count: 65_536)

        while true {
            let bytesRead = chunk.withUnsafeMutableBytes { buf -> Int in
                guard let base = buf.baseAddress else { return -1 }
                return Darwin.read(fd, base, buf.count)
            }
            if bytesRead < 0 {
                if errno == EINTR { continue }
                throw VaultError.storageIOFailure(
                    detail: "Unable to read vault file: \(String(cString: Darwin.strerror(errno)))"
                )
            }
            if bytesRead == 0 {
                break
            }
            if data.count + bytesRead > Self.maxVaultFileBytes {
                throw VaultError.storageIOFailure(
                    detail: "Vault file exceeds maximum allowed size (\(Self.maxVaultFileBytes / (1024 * 1024)) MB)"
                )
            }
            data.append(contentsOf: chunk[0..<bytesRead])
        }

        do {
            return try Self.makeJSONDecoder().decode(EncryptedVaultFile.self, from: data)
        } catch {
            throw VaultError.storageIOFailure(detail: "Corrupted or unreadable vault file format")
        }
    }

    /// Writes `EncryptedVaultFile` atomically:
    /// 1. Ensures parent directory exists and enforces `0700` permissions (rejecting symlink vault directories)
    /// 2. Creates sibling temp file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode `0600`)
    /// 3. Writes full JSON payload handling partial writes / `EINTR` and rejecting zero-progress writes
    /// 4. Enforces `fchmod(fd, 0600)` and `fcntl(fd, F_FULLFSYNC)` (fallback `fsync`) before closing
    /// 5. Atomically replaces destination via POSIX `rename(2)` and flushes the parent directory fd
    private func writeVaultFileAtomically(_ file: EncryptedVaultFile) throws {
        let encodedData: Data
        do {
            encodedData = try Self.makeJSONEncoder().encode(file)
        } catch {
            throw VaultError.storageIOFailure(detail: "Failed to serialize encrypted vault file")
        }

        let parentDirectory = vaultFileURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: parentDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: 0o700)]
            )
        } catch {
            throw VaultError.storageIOFailure(
                detail: "Failed to create vault directory: \(error.localizedDescription)"
            )
        }

        let dirFD = Darwin.open(parentDirectory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            throw VaultError.storageIOFailure(
                detail: "Failed to open vault directory safely: \(String(cString: Darwin.strerror(errno)))"
            )
        }
        defer { _ = Darwin.close(dirFD) }

        var dirStat = stat()
        if Darwin.fstat(dirFD, &dirStat) == 0 && dirStat.st_uid == Darwin.geteuid() {
            guard Darwin.fchmod(dirFD, mode_t(0o700)) == 0 else {
                throw VaultError.storageIOFailure(
                    detail: "Failed to enforce 0700 permissions on vault directory: \(String(cString: Darwin.strerror(errno)))"
                )
            }
        }

        let tempFileName = ".\(vaultFileURL.lastPathComponent).tmp.\(UUID().uuidString)"
        let tempURL = parentDirectory.appendingPathComponent(tempFileName)
        let tempPath = tempURL.path
        let targetPath = vaultFileURL.path

        let fd = Darwin.open(tempPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else {
            throw VaultError.storageIOFailure(
                detail: "Failed to open temporary vault file: \(String(cString: Darwin.strerror(errno)))"
            )
        }

        var renamed = false
        var fdClosed = false
        defer {
            if !fdClosed {
                _ = Darwin.close(fd)
            }
            if !renamed {
                _ = Darwin.unlink(tempPath)
            }
        }

        guard Darwin.fchmod(fd, mode_t(0o600)) == 0 else {
            throw VaultError.storageIOFailure(
                detail: "Failed to set 0600 permissions on temporary vault file: \(String(cString: Darwin.strerror(errno)))"
            )
        }

        try encodedData.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress, rawBuffer.count > 0 else { return }
            var totalWritten = 0
            while totalWritten < rawBuffer.count {
                let written = Darwin.write(
                    fd,
                    base.advanced(by: totalWritten),
                    rawBuffer.count - totalWritten
                )
                if written < 0 {
                    if errno == EINTR { continue }
                    throw VaultError.storageIOFailure(
                        detail: "write() failed on temporary vault file: \(String(cString: Darwin.strerror(errno)))"
                    )
                }
                if written == 0 {
                    throw VaultError.storageIOFailure(
                        detail: "write() returned zero bytes on temporary vault file"
                    )
                }
                totalWritten += written
            }
        }

        if Darwin.fcntl(fd, F_FULLFSYNC) != 0 {
            guard Darwin.fsync(fd) == 0 else {
                throw VaultError.storageIOFailure(
                    detail: "fsync() failed on temporary vault file: \(String(cString: Darwin.strerror(errno)))"
                )
            }
        }

        guard Darwin.close(fd) == 0 else {
            fdClosed = true
            throw VaultError.storageIOFailure(
                detail: "close() failed on temporary vault file: \(String(cString: Darwin.strerror(errno)))"
            )
        }
        fdClosed = true

        guard Darwin.rename(tempPath, targetPath) == 0 else {
            throw VaultError.storageIOFailure(
                detail: "Atomic rename() failed for vault file: \(String(cString: Darwin.strerror(errno)))"
            )
        }
        renamed = true

        // Durably flush parent directory metadata after atomic rename.
        if Darwin.fcntl(dirFD, F_FULLFSYNC) != 0 {
            _ = Darwin.fsync(dirFD)
        }
    }

    // MARK: - Domain Separation & Keychain Accounts

    private static func dekAAD(vaultID: UUID) -> Data {
        Data("macsweep:v1:dek:\(vaultID.uuidString)".utf8)
    }

    private static func verifierAAD(vaultID: UUID) -> Data {
        Data("macsweep:v1:verifier:\(vaultID.uuidString)".utf8)
    }

    private static func verifierPlaintext(vaultID: UUID) -> Data {
        Data("macsweep:v1:verifier-ok:\(vaultID.uuidString)".utf8)
    }

    private static func itemAAD(vaultID: UUID, itemID: UUID) -> Data {
        Data("macsweep:v1:item:\(vaultID.uuidString):\(itemID.uuidString)".utf8)
    }

    private static func secretKeyAccount(for vaultID: UUID) -> String {
        "vault.\(vaultID.uuidString).secretKey"
    }

    private static func biometricDEKAccount(for vaultID: UUID) -> String {
        "vault.\(vaultID.uuidString).biometricDEK"
    }

    private static func biometricReuseKeyAccount(for vaultID: UUID) -> String {
        "vault.\(vaultID.uuidString).biometricReuseKey"
    }

    private static func lockoutStateAccount(for vaultID: UUID) -> String {
        "vault.\(vaultID.uuidString).lockoutState"
    }

    private static func makeJSONEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    private static func makeJSONDecoder() -> JSONDecoder {
        JSONDecoder()
    }

    private static func zeroize(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress, buf.count > 0 {
                _ = Darwin.memset_s(base, buf.count, 0, buf.count)
            }
        }
    }
}
