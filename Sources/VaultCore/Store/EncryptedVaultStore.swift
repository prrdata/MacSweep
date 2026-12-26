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

    public private(set) var isUnlocked: Bool = false
    public private(set) var vaultID: UUID?
    private var vaultDEK: SecureBytes?
    private var reuseHMACKey: SecureBytes?
    private var decryptedItems: [UUID: VaultItem] = [:]
    public private(set) var failedUnlockAttempts: Int = 0
    public private(set) var lockedUntilDate: Date?
    public private(set) var lastActivityAt: Date = Date()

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

        // Persist device-only Secret Key (and optional biometric copies) to Keychain first,
        // rolling back cleanly if atomic disk write fails.
        var secretKeyData = Data(secretKey.utf8)
        defer { Self.zeroize(&secretKeyData) }

        try keychain.storeSecret(secretKeyData, account: Self.secretKeyAccount(for: newVaultID))
        if enableBiometricUnlock {
            var reuseBytes = derived.reuseHMACKey.copyData()
            defer { Self.zeroize(&reuseBytes) }
            do {
                try keychain.storeSecret(dekBytes, account: Self.biometricDEKAccount(for: newVaultID))
                try keychain.storeSecret(reuseBytes, account: Self.biometricReuseKeyAccount(for: newVaultID))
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
            if enableBiometricUnlock {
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
        self.failedUnlockAttempts = 0
        self.lockedUntilDate = nil
        self.lastActivityAt = Date()

        committed = true
        return (vaultID: newVaultID, secretKey: secretKey)
    }

    // MARK: - Unlock, Biometrics & Lock

    /// Unlocks the vault using Master Password + 128-bit Secret Key (2SKD), enforcing exponential
    /// brute-force backoff (`failedUnlockAttempts >= 3` -> `2^(attempts-2)` seconds, capped at 60s),
    /// unwrapping the Vault DEK, verifying `keyVerifier`, authenticating every item with per-item AAD,
    /// and immediately wiping the 2SKD wrapping key.
    public func unlock(masterPassword: String, secretKeyOverride: String? = nil) async throws {
        guard vaultExists() else {
            throw VaultError.vaultNotInitialized
        }

        let now = Date()
        if let lockedUntil = lockedUntilDate, now < lockedUntil {
            throw VaultError.rateLimited(retryAfterSeconds: lockedUntil.timeIntervalSince(now))
        }

        let file = try readVaultFile()
        guard file.version == EncryptedVaultFile.currentVersion else {
            throw VaultError.unsupportedVaultVersion(file.version)
        }

        guard let salt = Data(base64Encoded: file.saltBase64), salt.count >= 16 else {
            recordFailedUnlockAttempt()
            throw VaultError.authenticationFailed
        }

        guard !masterPassword.isEmpty else {
            recordFailedUnlockAttempt()
            throw VaultError.authenticationFailed
        }

        let resolvedSecretKey: String
        if let override = secretKeyOverride?.trimmingCharacters(in: .whitespacesAndNewlines), !override.isEmpty {
            resolvedSecretKey = override
        } else {
            guard var storedData = try keychain.loadSecret(account: Self.secretKeyAccount(for: file.vaultID)) else {
                recordFailedUnlockAttempt()
                throw VaultError.authenticationFailed
            }
            defer { Self.zeroize(&storedData) }
            guard let decoded = String(data: storedData, encoding: .utf8), !decoded.isEmpty else {
                recordFailedUnlockAttempt()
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
            recordFailedUnlockAttempt()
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
            self.failedUnlockAttempts = 0
            self.lockedUntilDate = nil
            self.lastActivityAt = Date()
            unlockedSuccessfully = true
        } catch {
            recordFailedUnlockAttempt()
            throw VaultError.authenticationFailed
        }
    }

    /// Unlocks the vault via user-present Touch ID / macOS LocalAuthentication using
    /// the device-only Keychain-stored Vault DEK and Reuse HMAC key, verifying all AAD tags.
    public func unlockWithBiometrics() async throws {
        guard vaultExists() else {
            throw VaultError.vaultNotInitialized
        }

        let file = try readVaultFile()
        guard file.version == EncryptedVaultFile.currentVersion else {
            throw VaultError.unsupportedVaultVersion(file.version)
        }

        guard biometrics.canEvaluateBiometrics() else {
            throw VaultError.biometricUnavailable(detail: "Touch ID / biometric authentication is not available on this Mac")
        }

        try await biometrics.authenticate(reason: "Unlock your MacSweep Encrypted Password Vault")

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

        let itemsDict = try verifyAndDecryptVaultContents(file: file, vaultDEK: candidateDEK)

        vaultDEK?.wipe()
        reuseHMACKey?.wipe()

        self.vaultID = file.vaultID
        self.vaultDEK = candidateDEK
        self.reuseHMACKey = candidateReuseKey
        self.decryptedItems = itemsDict
        self.persistedHeader = header(from: file)
        self.isUnlocked = true
        self.failedUnlockAttempts = 0
        self.lockedUntilDate = nil
        self.lastActivityAt = Date()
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
    }

    /// Locks the vault automatically if idle duration since `lastActivityAt` meets or exceeds `policy.autoLockIdleSeconds`.
    /// Returns `true` if the vault was locked by this check.
    public func checkIdleAutoLock(now: Date = Date()) -> Bool {
        guard isUnlocked else { return false }
        if now.timeIntervalSince(lastActivityAt) >= policy.autoLockIdleSeconds {
            lock()
            return true
        }
        return false
    }

    // MARK: - Vault CRUD & Password Rotation

    /// Lists all decrypted vault items sorted deterministically (requires unlocked vault).
    public func listItems() throws -> [VaultItem] {
        _ = try requireUnlockedSession()
        lastActivityAt = Date()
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
        lastActivityAt = Date()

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
        lastActivityAt = Date()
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

    /// Deletes a `VaultItem` by `id` and atomically saves the vault (`0600`).
    public func deleteItem(id: UUID) throws {
        let session = try requireUnlockedSession()
        lastActivityAt = Date()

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
        lastActivityAt = Date()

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
        lastActivityAt = Date()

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
    /// unwraps the Vault DEK via `RSA-OAEP-SHA256`, verifies and decrypts all vault items,
    /// re-wraps the Vault DEK under a brand-new Master Password + fresh 128-bit Secret Key (2SKD),
    /// saves atomically (`0600`), unlocks the vault, and returns the new Secret Key.
    public func recoverVaultUsingRSA(
        envelope: RSARecoveryEnvelope,
        privateKeyPEM: String,
        newMasterPassword: String
    ) throws -> String {
        try validateMasterPassword(newMasterPassword)
        guard vaultExists() else {
            throw VaultError.vaultNotInitialized
        }

        let file = try readVaultFile()
        guard file.version == EncryptedVaultFile.currentVersion else {
            throw VaultError.unsupportedVaultVersion(file.version)
        }
        guard envelope.vaultID == file.vaultID else {
            throw VaultError.authenticationFailed
        }

        let privateKey = try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: privateKeyPEM)
        let (recoveredDEK, _) = try VaultCryptoEngine.unwrapVaultKeyWithRSA(
            envelope: envelope,
            privateKey: privateKey
        )

        var committed = false
        var newReuseKey: SecureBytes?
        defer {
            if !committed {
                recoveredDEK.wipe()
                newReuseKey?.wipe()
            }
        }

        let itemsDict = try verifyAndDecryptVaultContents(file: file, vaultDEK: recoveredDEK)

        let newSecretKey = try VaultCryptoEngine.generateSecretKey()
        let newSalt = try VaultCryptoEngine.generateRandomBytes(count: 32)
        let newDerived = try VaultCryptoEngine.deriveKeys2SKD(
            masterPassword: newMasterPassword,
            secretKey: newSecretKey,
            salt: newSalt,
            iterations: policy.pbkdf2Iterations
        )
        newReuseKey = newDerived.reuseHMACKey
        defer {
            newDerived.vaultWrappingKey.wipe()
        }

        var dekBytes = recoveredDEK.copyData()
        defer { Self.zeroize(&dekBytes) }

        let newWrappedDEK = try VaultCryptoEngine.sealAESGCM(
            plaintext: dekBytes,
            key: newDerived.vaultWrappingKey,
            aad: Self.dekAAD(vaultID: file.vaultID)
        )
        let newKeyVerifier = try VaultCryptoEngine.sealAESGCM(
            plaintext: Self.verifierPlaintext(vaultID: file.vaultID),
            key: recoveredDEK,
            aad: Self.verifierAAD(vaultID: file.vaultID)
        )

        let encryptedRecords = try encryptAllItems(
            itemsDict,
            vaultID: file.vaultID,
            vaultDEK: recoveredDEK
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
            rsaRecoveryEnvelope: file.rsaRecoveryEnvelope ?? envelope
        )

        try writeVaultFileAtomically(updatedFile)

        var newSecretKeyData = Data(newSecretKey.utf8)
        defer { Self.zeroize(&newSecretKeyData) }
        try keychain.storeSecret(newSecretKeyData, account: Self.secretKeyAccount(for: file.vaultID))

        // Keep biometric Keychain copies in sync if biometric unlock was previously enabled.
        if let existingBioDEK = try? keychain.loadSecret(account: Self.biometricDEKAccount(for: file.vaultID)),
           !existingBioDEK.isEmpty {
            var mutableExisting = existingBioDEK
            Self.zeroize(&mutableExisting)

            var reuseBytes = newDerived.reuseHMACKey.copyData()
            defer { Self.zeroize(&reuseBytes) }
            try keychain.storeSecret(dekBytes, account: Self.biometricDEKAccount(for: file.vaultID))
            try keychain.storeSecret(reuseBytes, account: Self.biometricReuseKeyAccount(for: file.vaultID))
        }

        vaultDEK?.wipe()
        reuseHMACKey?.wipe()

        self.vaultID = file.vaultID
        self.vaultDEK = recoveredDEK
        self.reuseHMACKey = newDerived.reuseHMACKey
        self.decryptedItems = itemsDict
        self.persistedHeader = header(from: updatedFile)
        self.isUnlocked = true
        self.failedUnlockAttempts = 0
        self.lockedUntilDate = nil
        self.lastActivityAt = Date()

        committed = true
        return newSecretKey
    }

    // MARK: - Master Password Change (Re-Keys Vault Wrapping Without Losing Items)

    /// Re-keys the encrypted vault under a new Master Password while keeping all items encrypted with the vault DEK.
    /// Verifies `currentPassword` + Secret Key first, generates a fresh 256-bit salt, re-wraps the vault DEK,
    /// and preserves the existing Secret Key (so previously saved Secret Keys remain valid) while updating atomic `0600` storage.
    public func changeMasterPassword(
        currentPassword: String,
        newPassword: String,
        secretKeyOverride: String? = nil
    ) throws {
        guard isUnlocked, let currentVaultID = vaultID, let dek = vaultDEK, !dek.isWiped else {
            throw VaultError.vaultLocked
        }
        try validateMasterPassword(newPassword)

        let file = try readVaultFile()
        guard file.vaultID == currentVaultID else {
            throw VaultError.authenticationFailed
        }
        guard let oldSalt = Data(base64Encoded: file.saltBase64), oldSalt.count >= 16 else {
            throw VaultError.authenticationFailed
        }

        let secretKey: String
        if let override = secretKeyOverride, !override.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            secretKey = VaultCryptoEngine.normalizeSecretKey(override)
        } else if let loaded = try keychain.loadSecret(account: Self.secretKeyAccount(for: currentVaultID)) {
            var mutableLoaded = loaded
            defer { Self.zeroize(&mutableLoaded) }
            guard let decoded = String(data: mutableLoaded, encoding: .utf8), !decoded.isEmpty else {
                throw VaultError.authenticationFailed
            }
            secretKey = VaultCryptoEngine.normalizeSecretKey(decoded)
        } else {
            throw VaultError.authenticationFailed
        }

        // 1. Verify current Master Password + Secret Key by unwrapping the on-disk DEK.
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

        var activeDEKBytes = dek.copyData()
        defer { Self.zeroize(&activeDEKBytes) }
        guard VaultCryptoEngine.constantTimeEqual(verifiedDEKBytes, activeDEKBytes) else {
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

        // Sync biometric reuse key if biometrics were enabled.
        if let existingBioDEK = try? keychain.loadSecret(account: Self.biometricDEKAccount(for: currentVaultID)),
           !existingBioDEK.isEmpty {
            var mutableExisting = existingBioDEK
            Self.zeroize(&mutableExisting)
            var newReuseBytes = newDerived.reuseHMACKey.copyData()
            defer { Self.zeroize(&newReuseBytes) }
            try keychain.storeSecret(newReuseBytes, account: Self.biometricReuseKeyAccount(for: currentVaultID))
        }

        self.reuseHMACKey?.wipe()
        self.reuseHMACKey = newDerived.reuseHMACKey
        self.persistedHeader = header(from: updatedFile)
        self.lastActivityAt = Date()
        committed = true
    }

    // MARK: - Watchtower Blinded Reuse Fingerprinting

    /// Computes a vault-scoped blinded `HMAC-SHA256` fingerprint of `password` using the unlocked
    /// `reuseHMACKey` so Watchtower can group reused passwords without ever storing or comparing plaintext.
    public func reuseKeyFingerprint(for password: String) throws -> String {
        guard isUnlocked, let reuseKey = reuseHMACKey, !reuseKey.isWiped else {
            throw VaultError.vaultLocked
        }
        lastActivityAt = Date()

        var payload = Data("macsweep:v1:reuse:".utf8)
        payload.append(Data(password.utf8))
        defer { Self.zeroize(&payload) }

        return try VaultCryptoEngine.computeBlindedHMAC(data: payload, key: reuseKey)
    }

    // MARK: - Private Vault Helpers

    private func validateMasterPassword(_ masterPassword: String) throws {
        guard masterPassword.count >= policy.minimumMasterPasswordLength else {
            throw VaultError.invalidMasterPassword(
                detail: "Master password must be at least \(policy.minimumMasterPasswordLength) characters"
            )
        }
    }

    private func recordFailedUnlockAttempt() {
        failedUnlockAttempts += 1
        if failedUnlockAttempts >= 3 {
            let exponent = min(failedUnlockAttempts - 2, 10)
            let delaySeconds = min(pow(2.0, Double(exponent)), 60.0)
            lockedUntilDate = Date().addingTimeInterval(delaySeconds)
        }
    }

    private func requireUnlockedSession() throws -> (vaultID: UUID, vaultDEK: SecureBytes, header: PersistedVaultHeader) {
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

            // Defend against record ID spoofing even if inner JSON were somehow altered.
            guard decodedItem.id == record.id else {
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

    // MARK: - Atomic 0600 File I/O

    private func readVaultFile() throws -> EncryptedVaultFile {
        let data: Data
        do {
            data = try Data(contentsOf: vaultFileURL)
        } catch {
            throw VaultError.storageIOFailure(detail: "Unable to read vault file: \(error.localizedDescription)")
        }

        do {
            return try Self.makeJSONDecoder().decode(EncryptedVaultFile.self, from: data)
        } catch {
            throw VaultError.storageIOFailure(detail: "Corrupted or unreadable vault file format")
        }
    }

    /// Writes `EncryptedVaultFile` atomically:
    /// 1. Ensures parent directory exists (`0700`)
    /// 2. Creates sibling temp file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`)
    /// 3. Writes full JSON payload handling partial writes / `EINTR`
    /// 4. Enforces `fchmod(fd, 0600)` and `fsync(fd)` before closing
    /// 5. Atomically replaces destination via POSIX `rename(2)`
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

        let tempFileName = ".\(vaultFileURL.lastPathComponent).tmp.\(UUID().uuidString)"
        let tempURL = parentDirectory.appendingPathComponent(tempFileName)
        let tempPath = tempURL.path
        let targetPath = vaultFileURL.path

        let fd = Darwin.open(tempPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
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
                totalWritten += written
            }
        }

        guard Darwin.fsync(fd) == 0 else {
            throw VaultError.storageIOFailure(
                detail: "fsync() failed on temporary vault file: \(String(cString: Darwin.strerror(errno)))"
            )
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
