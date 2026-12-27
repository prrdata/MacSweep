import CryptoKit
import Darwin
import Foundation
import Security
import Testing
import VaultCore

@Suite("Vault Cryptography, AEAD Integrity, 2SKD & RSA-4096 Recovery")
struct VaultCryptoAndRSATests {

    // MARK: - Helpers

    private func makeIsolatedVaultDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("MacSweepVaultCryptoTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func removeDirectory(_ dir: URL) {
        try? FileManager.default.removeItem(at: dir)
    }

    private func posixPermissions(at url: URL) throws -> mode_t {
        var st = stat()
        let rc = url.path.withCString { Darwin.lstat($0, &st) }
        guard rc == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        return st.st_mode & 0o777
    }

    private func flipBit(inBase64 base64: String, byteOffset: Int = 0, bitMask: UInt8 = 0x01) throws -> String {
        guard var data = Data(base64Encoded: base64), !data.isEmpty else {
            throw VaultError.cryptoFailure(detail: "Expected non-empty valid base64 in test helper")
        }
        let idx = min(max(0, byteOffset), data.count - 1)
        data[idx] ^= bitMask
        return data.base64EncodedString()
    }

    private func truncateBase64(_ base64: String, dropLast count: Int = 1) throws -> String {
        guard let data = Data(base64Encoded: base64), data.count > count else {
            throw VaultError.cryptoFailure(detail: "Expected sufficient bytes for truncation in test helper")
        }
        return Data(data.dropLast(count)).base64EncodedString()
    }

    // MARK: - 1. Production Security Policy Invariant

    @Test("Production default security policy enforces OWASP 600,000 PBKDF2-SHA512 iterations")
    func productionSecurityPolicyEnforcesOWASP600kPBKDF2Iterations() {
        let prod = VaultSecurityPolicy.productionDefault
        #expect(prod.pbkdf2Iterations == 600_000)
        #expect(prod.autoLockIdleSeconds == 300)
        #expect(prod.clipboardClearSeconds == 30)
        #expect(prod.minimumMasterPasswordLength >= 10)

        let fast = VaultSecurityPolicy.fastForTests
        #expect(fast.pbkdf2Iterations < prod.pbkdf2Iterations)
        #expect(fast.pbkdf2Iterations >= 10_000)
    }

    // MARK: - 2. Zero Plaintext at Rest & POSIX 0600 Permissions

    @Test("Zero plaintext at rest in vault.msvault and strict POSIX 0600 permissions enforced")
    func zeroPlaintextAtRestAndPosix0600Permissions() async throws {
        let rootDir = try makeIsolatedVaultDirectory()
        defer { removeDirectory(rootDir) }

        let vaultSubdir = rootDir.appendingPathComponent("secure-vault-subdir", isDirectory: true)
        let vaultFileURL = vaultSubdir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let biometrics = MockBiometricAuthProvider()
        let masterPassword = "Sentinel-Master-Passphrase-98765!"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: biometrics
        )

        let created = try await store.initializeVault(
            masterPassword: masterPassword,
            enableBiometricUnlock: true
        )

        // Verify vault file permissions are strictly 0600 and newly created parent directory is 0700.
        #expect(try posixPermissions(at: vaultFileURL) == 0o600)
        #expect(try posixPermissions(at: vaultSubdir) == 0o700)

        let sentinels = (
            title1: "SENTINEL_TITLE_OMEGA_9182",
            url1: "https://sentinel-bank-portal.internal.example/vault",
            user1: "sentinel.operator.4419@corp.example",
            pass1: "S3nt!nel#Pass_Alpha_7721_DoNotLeak",
            notes1: "SENTINEL_NOTE_WIRE_ROUTING_884422",
            otp1: "otpauth://totp/SentinelBank:operator?secret=JBSWY3DPEHPK3PXP&issuer=SentinelBank",
            rotatedPass1: "R0t@ted#Sentinel_Beta_9934_UltraSecret",
            rotationReason1: "SENTINEL_ROTATION_REASON_AUDIT_2026",
            title2: "SENTINEL_SECOND_SERVICE_ZETA",
            user2: "second.sentinel.user@private.example",
            pass2: "Sec0nd$Sentinel_Gamma_5512_ZeroPlaintext"
        )

        let item1 = VaultItem(
            title: sentinels.title1,
            urlString: sentinels.url1,
            username: sentinels.user1,
            password: sentinels.pass1,
            notes: sentinels.notes1,
            otpAuthURI: sentinels.otp1
        )
        let item2 = VaultItem(
            title: sentinels.title2,
            urlString: "https://zeta-secrets.example",
            username: sentinels.user2,
            password: sentinels.pass2,
            notes: "Confidential backup codes 1122-3344-5566"
        )

        try await store.upsertItems([item1, item2])
        #expect(try posixPermissions(at: vaultFileURL) == 0o600)

        // Rotate item1 so passwordHistory is also serialized and encrypted at rest.
        _ = try await store.rotatePassword(
            itemID: item1.id,
            newPassword: sentinels.rotatedPass1,
            reason: sentinels.rotationReason1
        )
        #expect(try posixPermissions(at: vaultFileURL) == 0o600)

        await store.lock()

        let rawFileData = try Data(contentsOf: vaultFileURL)
        #expect(!rawFileData.isEmpty)

        let forbiddenPlaintexts = [
            masterPassword,
            created.secretKey,
            VaultCryptoEngine.normalizeSecretKey(created.secretKey),
            sentinels.title1,
            sentinels.url1,
            sentinels.user1,
            sentinels.pass1,
            sentinels.notes1,
            sentinels.otp1,
            "JBSWY3DPEHPK3PXP",
            sentinels.rotatedPass1,
            sentinels.rotationReason1,
            sentinels.title2,
            sentinels.user2,
            sentinels.pass2,
            "1122-3344-5566",
            "sentinel-bank-portal",
            "zeta-secrets",
        ]

        for secret in forbiddenPlaintexts {
            let utf8Needle = Data(secret.utf8)
            #expect(
                rawFileData.range(of: utf8Needle) == nil,
                "Plaintext sentinel '\(secret)' leaked in raw vault.msvault bytes!"
            )

            // Also verify unencrypted base64 representation is absent.
            let base64Needle = Data(utf8Needle.base64EncodedString().utf8)
            if base64Needle.count >= 8 {
                #expect(
                    rawFileData.range(of: base64Needle) == nil,
                    "Base64-encoded sentinel '\(secret)' leaked in raw vault.msvault bytes!"
                )
            }
        }
    }

    // MARK: - 3. AEAD Integrity & Tamper Attacks (Primitive Layer)

    @Test("AES-256-GCM rejects ciphertext, nonce, tag bit-flips, truncation, AAD mismatch, and wrong/wiped keys")
    func aeadIntegrityBitFlipAndTruncationTamperAttacksOnPrimitives() throws {
        let key = try SecureBytes.random(count: 32)
        defer { key.wipe() }

        let plaintext = Data("Top-Secret Vault Payload: 42-bytes-of-confidential-data".utf8)
        let aad = Data("macsweep:v1:item:vault-A:item-1".utf8)

        let blob = try VaultCryptoEngine.sealAESGCM(plaintext: plaintext, key: key, aad: aad)

        // Baseline valid decryption succeeds.
        let decrypted = try VaultCryptoEngine.openAESGCM(blob: blob, key: key, aad: aad)
        #expect(decrypted == plaintext)

        // 1. Flip 1 bit in ciphertext (start, middle, end).
        let rawCiphertext = try #require(Data(base64Encoded: blob.ciphertextBase64))
        for offset in [0, rawCiphertext.count / 2, rawCiphertext.count - 1] {
            var tampered = blob
            tampered.ciphertextBase64 = try flipBit(inBase64: blob.ciphertextBase64, byteOffset: offset, bitMask: 0x01)
            #expect(throws: VaultError.authenticationFailed) {
                _ = try VaultCryptoEngine.openAESGCM(blob: tampered, key: key, aad: aad)
            }
        }

        // 2. Flip 1 bit in nonce (start & end).
        for offset in [0, 11] {
            var tampered = blob
            tampered.nonceBase64 = try flipBit(inBase64: blob.nonceBase64, byteOffset: offset, bitMask: 0x80)
            #expect(throws: VaultError.authenticationFailed) {
                _ = try VaultCryptoEngine.openAESGCM(blob: tampered, key: key, aad: aad)
            }
        }

        // 3. Flip 1 bit in 128-bit GCM auth tag (start & end).
        for offset in [0, 15] {
            var tampered = blob
            tampered.tagBase64 = try flipBit(inBase64: blob.tagBase64, byteOffset: offset, bitMask: 0x04)
            #expect(throws: VaultError.authenticationFailed) {
                _ = try VaultCryptoEngine.openAESGCM(blob: tampered, key: key, aad: aad)
            }
        }

        // 4. Truncate ciphertext, nonce, and tag.
        var truncatedCipher = blob
        truncatedCipher.ciphertextBase64 = try truncateBase64(blob.ciphertextBase64, dropLast: 1)
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.openAESGCM(blob: truncatedCipher, key: key, aad: aad)
        }

        var halfCipher = blob
        halfCipher.ciphertextBase64 = try truncateBase64(blob.ciphertextBase64, dropLast: rawCiphertext.count / 2)
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.openAESGCM(blob: halfCipher, key: key, aad: aad)
        }

        var truncatedNonce = blob
        truncatedNonce.nonceBase64 = try truncateBase64(blob.nonceBase64, dropLast: 1)
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.openAESGCM(blob: truncatedNonce, key: key, aad: aad)
        }

        var truncatedTag = blob
        truncatedTag.tagBase64 = try truncateBase64(blob.tagBase64, dropLast: 1)
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.openAESGCM(blob: truncatedTag, key: key, aad: aad)
        }

        // 5. Wrong AAD (single character difference).
        let wrongAAD = Data("macsweep:v1:item:vault-A:item-2".utf8)
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.openAESGCM(blob: blob, key: key, aad: wrongAAD)
        }

        // 6. Wrong key.
        let wrongKey = try SecureBytes.random(count: 32)
        defer { wrongKey.wipe() }
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.openAESGCM(blob: blob, key: wrongKey, aad: aad)
        }

        // 7. Wiped key rejected on both open and seal.
        let wipedKey = try SecureBytes.random(count: 32)
        wipedKey.wipe()
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.openAESGCM(blob: blob, key: wipedKey, aad: aad)
        }
        do {
            _ = try VaultCryptoEngine.sealAESGCM(plaintext: plaintext, key: wipedKey, aad: aad)
            Issue.record("Expected sealAESGCM with wiped key to throw VaultError.cryptoFailure")
        } catch VaultError.cryptoFailure {
            // Expected
        } catch {
            Issue.record("Unexpected error sealing with wiped key: \(error)")
        }
    }

    // MARK: - 4. On-Disk Vault AEAD Tamper Attacks

    @Test("On-disk vault.msvault bit-flips and truncation in DEK, verifier, and item envelopes fail closed")
    func onDiskVaultAEADTamperAttacksFailClosed() async throws {
        let rootDir = try makeIsolatedVaultDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let masterPassword = "Vault-Tamper-Proof-Master-2026!"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        let created = try await store.initializeVault(masterPassword: masterPassword)
        try await store.upsertItem(VaultItem(
            title: "Production Root",
            urlString: "https://prod.example.com",
            username: "admin",
            password: "Ultra-Secret-Prod-Password-42!"
        ))
        await store.lock()

        let cleanData = try Data(contentsOf: vaultFileURL)
        let cleanFile = try JSONDecoder().decode(EncryptedVaultFile.self, from: cleanData)
        #expect(cleanFile.items.count == 1)

        let tamperCases: [(name: String, mutate: (inout EncryptedVaultFile) throws -> Void)] = [
            ("item ciphertext bit-flip", { file in
                file.items[0].envelope.ciphertextBase64 = try self.flipBit(inBase64: file.items[0].envelope.ciphertextBase64)
            }),
            ("item nonce bit-flip", { file in
                file.items[0].envelope.nonceBase64 = try self.flipBit(inBase64: file.items[0].envelope.nonceBase64)
            }),
            ("item tag bit-flip", { file in
                file.items[0].envelope.tagBase64 = try self.flipBit(inBase64: file.items[0].envelope.tagBase64)
            }),
            ("item ciphertext truncation", { file in
                file.items[0].envelope.ciphertextBase64 = try self.truncateBase64(file.items[0].envelope.ciphertextBase64, dropLast: 4)
            }),
            ("wrappedVaultDEK ciphertext bit-flip", { file in
                file.wrappedVaultDEK.ciphertextBase64 = try self.flipBit(inBase64: file.wrappedVaultDEK.ciphertextBase64)
            }),
            ("wrappedVaultDEK nonce bit-flip", { file in
                file.wrappedVaultDEK.nonceBase64 = try self.flipBit(inBase64: file.wrappedVaultDEK.nonceBase64)
            }),
            ("wrappedVaultDEK tag bit-flip", { file in
                file.wrappedVaultDEK.tagBase64 = try self.flipBit(inBase64: file.wrappedVaultDEK.tagBase64)
            }),
            ("keyVerifier ciphertext bit-flip", { file in
                file.keyVerifier.ciphertextBase64 = try self.flipBit(inBase64: file.keyVerifier.ciphertextBase64)
            }),
            ("keyVerifier tag bit-flip", { file in
                file.keyVerifier.tagBase64 = try self.flipBit(inBase64: file.keyVerifier.tagBase64)
            }),
            ("vaultID header mutation (AAD break)", { file in
                file.vaultID = UUID()
            }),
        ]

        let encoder = JSONEncoder()
        for (name, mutate) in tamperCases {
            var mutatedFile = cleanFile
            try mutate(&mutatedFile)
            let tamperedURL = rootDir.appendingPathComponent("tampered-\(UUID().uuidString).msvault")
            try encoder.encode(mutatedFile).write(to: tamperedURL)

            let verifierStore = EncryptedVaultStore(
                vaultFileURL: tamperedURL,
                policy: .fastForTests,
                keychain: InMemoryVaultKeychainStore(),
                biometrics: MockBiometricAuthProvider()
            )
            do {
                try await verifierStore.unlock(
                    masterPassword: masterPassword,
                    secretKeyOverride: created.secretKey
                )
                Issue.record("Tamper case '\(name)' unexpectedly unlocked!")
            } catch let error as VaultError {
                #expect(error == .authenticationFailed, "Tamper case '\(name)' threw \(error) instead of authenticationFailed")
            }
            #expect(await verifierStore.isUnlocked == false)
        }
    }

    // MARK: - 5. Cross-Item & Cross-Vault Ciphertext Substitution (AAD Binding Attack)

    @Test("Cross-item ciphertext swap and cross-vault ciphertext transplant fail closed via AAD binding")
    func crossItemCiphertextSubstitutionAADBindingAttack() async throws {
        let rootDir = try makeIsolatedVaultDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let masterPassword = "AAD-Binding-Test-Password-2026!"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        let created = try await store.initializeVault(masterPassword: masterPassword)

        let itemA = VaultItem(
            title: "Item A (Bank)",
            urlString: "https://bank.example",
            username: "alice",
            password: "BankPassword-Alpha-123!"
        )
        let itemB = VaultItem(
            title: "Item B (Forum)",
            urlString: "https://forum.example",
            username: "bob",
            password: "ForumPassword-Beta-456!"
        )
        try await store.upsertItems([itemA, itemB])
        await store.lock()

        let originalData = try Data(contentsOf: vaultFileURL)
        let originalFile = try JSONDecoder().decode(EncryptedVaultFile.self, from: originalData)
        #expect(originalFile.items.count == 2)

        // Attack 1: Swap item A's encrypted envelope into item B's record (keeping original IDs).
        var swappedFile = originalFile
        let env0 = swappedFile.items[0].envelope
        let env1 = swappedFile.items[1].envelope
        swappedFile.items[0].envelope = env1
        swappedFile.items[1].envelope = env0

        try JSONEncoder().encode(swappedFile).write(to: vaultFileURL)

        let swappedStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await swappedStore.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
        }
        #expect(await swappedStore.isUnlocked == false)

        // Attack 2: Copy item A's envelope into item B's record (keeping B's ID).
        var duplicatedEnvelopeFile = originalFile
        duplicatedEnvelopeFile.items[1].envelope = duplicatedEnvelopeFile.items[0].envelope
        try JSONEncoder().encode(duplicatedEnvelopeFile).write(to: vaultFileURL)

        let dupStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await dupStore.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
        }

        // Attack 3: Cross-vault ciphertext transplant from a second vault with the same master password.
        let vault2URL = rootDir.appendingPathComponent("vault2.msvault")
        let store2 = EncryptedVaultStore(
            vaultFileURL: vault2URL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        let created2 = try await store2.initializeVault(masterPassword: masterPassword)
        try await store2.upsertItem(VaultItem(
            title: "Vault 2 Secret",
            urlString: "https://v2.example",
            username: "carol",
            password: "Vault2-Password-789!"
        ))
        await store2.lock()

        var vault2File = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vault2URL))
        vault2File.items.append(originalFile.items[0])
        try JSONEncoder().encode(vault2File).write(to: vault2URL)

        let transplantVerifier = EncryptedVaultStore(
            vaultFileURL: vault2URL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await transplantVerifier.unlock(masterPassword: masterPassword, secretKeyOverride: created2.secretKey)
        }
    }

    // MARK: - 6. 2SKD Two-Secret Enforcement

    @Test("2SKD enforces BOTH Master Password and 128-bit Secret Key, supports normalization, and separates HKDF keys")
    func twoSecretKeyDerivationEnforcesBothMasterPasswordAndSecretKey() async throws {
        let rootDir = try makeIsolatedVaultDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        // Include an accented character to also prove Unicode NFC/NFD canonical equivalence.
        let masterPasswordNFC = "Caf\u{00E9}-Master-Secret-2026!"
        let masterPasswordNFD = "Cafe\u{0301}-Master-Secret-2026!"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        let created = try await store.initializeVault(masterPassword: masterPasswordNFC)
        let expectedItem = VaultItem(
            title: "2SKD Protected Account",
            urlString: "https://2skd.example",
            username: "alice",
            password: "VeryStrongPassword!99"
        )
        try await store.upsertItem(expectedItem)
        await store.lock()

        // 1. Wrong Master Password + Right Secret Key -> MUST fail.
        let wrongPassStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await wrongPassStore.unlock(
                masterPassword: "Wrong-Master-Password-2026!",
                secretKeyOverride: created.secretKey
            )
        }

        // 2. Right Master Password + Wrong Secret Key -> MUST fail.
        let wrongSecretKey = try VaultCryptoEngine.generateSecretKey()
        #expect(wrongSecretKey != created.secretKey)
        let wrongKeyStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await wrongKeyStore.unlock(
                masterPassword: masterPasswordNFC,
                secretKeyOverride: wrongSecretKey
            )
        }

        // 3. Right Master Password + 1-character mutated Secret Key -> MUST fail.
        var chars = Array(created.secretKey)
        chars[chars.count - 1] = (chars.last == "A") ? "B" : "A"
        let nearMissSecretKey = String(chars)
        let nearMissStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await nearMissStore.unlock(
                masterPassword: masterPasswordNFC,
                secretKeyOverride: nearMissSecretKey
            )
        }

        // 4. Right Master Password + Missing Secret Key in Keychain (no override) -> MUST fail.
        let emptyKeychainStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await emptyKeychainStore.unlock(masterPassword: masterPasswordNFC)
        }

        // 5. Right Master Password (NFD) + Right Secret Key (lowercase, unhyphenated, padded) -> SUCCEEDS.
        let unformattedSecretKey = "  " + created.secretKey.lowercased().replacingOccurrences(of: "-", with: " ") + "  "
        let validStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        try await validStore.unlock(
            masterPassword: masterPasswordNFD,
            secretKeyOverride: unformattedSecretKey
        )
        #expect(await validStore.isUnlocked == true)
        let recoveredItems = try await validStore.listItems()
        #expect(recoveredItems == [expectedItem])
        await validStore.lock()

        // 6. Verify HKDF domain separation and Secret Key entropy/format properties.
        let salt = try VaultCryptoEngine.generateRandomBytes(count: 32)
        let derived1 = try VaultCryptoEngine.deriveKeys2SKD(
            masterPassword: masterPasswordNFC,
            secretKey: created.secretKey,
            salt: salt,
            iterations: VaultSecurityPolicy.fastForTests.pbkdf2Iterations
        )
        defer { derived1.wipeAll() }
        #expect(derived1.vaultWrappingKey.count == 32)
        #expect(derived1.reuseHMACKey.count == 32)
        #expect(derived1.vaultWrappingKey.copyData() != derived1.reuseHMACKey.copyData())

        var generatedSecretKeys = Set<String>()
        let forbiddenAmbiguous = Set<Character>(["0", "1", "I", "O"])
        for _ in 0..<100 {
            let key = try VaultCryptoEngine.generateSecretKey()
            #expect(key.hasPrefix("MS1-"))
            let groups = key.split(separator: "-")
            #expect(groups.count == 6)
            #expect(groups[0] == "MS1")
            #expect(groups[1].count == 6)
            for idx in 2...5 {
                #expect(groups[idx].count == 5)
            }
            let payloadChars = key.dropFirst(4).filter { $0 != "-" }
            #expect(payloadChars.count == 26)
            #expect(payloadChars.allSatisfy { !forbiddenAmbiguous.contains($0) })
            generatedSecretKeys.insert(key)
        }
        #expect(generatedSecretKeys.count == 100)
    }

    // MARK: - 7. Nonce Uniqueness (IND-CPA)

    @Test("AES-256-GCM produces 100 unique 96-bit nonces and 100 unique ciphertexts for identical plaintext")
    func nonceUniquenessINDCPAOver100Encryptions() async throws {
        let key = try SecureBytes.random(count: 32)
        defer { key.wipe() }

        let plaintext = Data("Identical plaintext payload for IND-CPA verification".utf8)
        let aad = Data("macsweep:v1:ind-cpa-test".utf8)

        var nonces = Set<String>()
        var ciphertexts = Set<String>()
        var tags = Set<String>()

        for _ in 0..<100 {
            let blob = try VaultCryptoEngine.sealAESGCM(plaintext: plaintext, key: key, aad: aad)
            let nonceBytes = try #require(Data(base64Encoded: blob.nonceBase64))
            let tagBytes = try #require(Data(base64Encoded: blob.tagBase64))
            #expect(nonceBytes.count == 12)
            #expect(tagBytes.count == 16)

            nonces.insert(blob.nonceBase64)
            ciphertexts.insert(blob.ciphertextBase64)
            tags.insert(blob.tagBase64)

            let opened = try VaultCryptoEngine.openAESGCM(blob: blob, key: key, aad: aad)
            #expect(opened == plaintext)
        }

        #expect(nonces.count == 100)
        #expect(ciphertexts.count == 100)
        #expect(tags.count == 100)

        // Also confirm EncryptedVaultStore rotates item nonces on every save.
        let rootDir = try makeIsolatedVaultDirectory()
        defer { removeDirectory(rootDir) }
        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        _ = try await store.initializeVault(masterPassword: "Nonce-Rotation-Master-2026!")

        let item = VaultItem(title: "Same", urlString: "https://same.example", username: "u", password: "p")
        try await store.upsertItem(item)
        let firstDisk = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vaultFileURL))
        try await store.upsertItem(item)
        let secondDisk = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vaultFileURL))

        #expect(firstDisk.items.count == 1)
        #expect(secondDisk.items.count == 1)
        #expect(firstDisk.items[0].envelope.nonceBase64 != secondDisk.items[0].envelope.nonceBase64)
        #expect(firstDisk.items[0].envelope.ciphertextBase64 != secondDisk.items[0].envelope.ciphertextBase64)
    }

    // MARK: - 8. SecureBytes Memory Zeroization (memset_s) & Constant-Time Comparison

    @Test("SecureBytes zeroizes backing heap memory via memset_s on wipe() and DerivedVaultKeys.wipeAll()")
    func secureBytesMemsetSZeroizationAndConstantTimeCompare() throws {
        let sentinelBytes: [UInt8] = Array("SUPER_SENSITIVE_KEY_MATERIAL_32B".utf8)
        let sbFromBytes = SecureBytes(bytes: sentinelBytes)
        let sbFromData = SecureBytes(data: Data(sentinelBytes))
        let sbRandom = try SecureBytes.random(count: 32)
        let sbFromUnsafe: SecureBytes = sentinelBytes.withUnsafeBytes { SecureBytes(unsafeBytes: $0) }

        for sb in [sbFromBytes, sbFromData, sbRandom, sbFromUnsafe] {
            #expect(sb.isWiped == false)
            #expect(sb.count == 32)
            #expect(sb.debugRawZeroedCheck == false)
            #expect(sb.copyData().count == 32)

            sb.wipe()

            #expect(sb.debugRawZeroedCheck == true)
            #expect(sb.isWiped == true)
            #expect(sb.count == 0)
            #expect(sb.copyData().isEmpty == true)
            let exposedCount = sb.withUnsafeBytes { $0.count }
            #expect(exposedCount == 0)

            // Idempotent double-wipe must remain safe and zeroed.
            sb.wipe()
            #expect(sb.debugRawZeroedCheck == true)
            #expect(sb.isWiped == true)
        }

        // DerivedVaultKeys.wipeAll() zeroizes both wrapping and reuse keys.
        let salt = try VaultCryptoEngine.generateRandomBytes(count: 32)
        let secretKey = try VaultCryptoEngine.generateSecretKey()
        let derived = try VaultCryptoEngine.deriveKeys2SKD(
            masterPassword: "Zeroize-Derived-Keys-2026!",
            secretKey: secretKey,
            salt: salt,
            iterations: VaultSecurityPolicy.fastForTests.pbkdf2Iterations
        )
        #expect(derived.vaultWrappingKey.debugRawZeroedCheck == false)
        #expect(derived.reuseHMACKey.debugRawZeroedCheck == false)

        derived.wipeAll()

        #expect(derived.vaultWrappingKey.debugRawZeroedCheck == true)
        #expect(derived.vaultWrappingKey.isWiped == true)
        #expect(derived.vaultWrappingKey.copyData().isEmpty)
        #expect(derived.reuseHMACKey.debugRawZeroedCheck == true)
        #expect(derived.reuseHMACKey.isWiped == true)
        #expect(derived.reuseHMACKey.copyData().isEmpty)

        // Constant-time byte comparison invariants.
        let a = Data([0x10, 0x20, 0x30, 0x40, 0x50])
        let b = Data([0x10, 0x20, 0x30, 0x40, 0x50])
        let diffStart = Data([0x11, 0x20, 0x30, 0x40, 0x50])
        let diffMid = Data([0x10, 0x20, 0x31, 0x40, 0x50])
        let diffEnd = Data([0x10, 0x20, 0x30, 0x40, 0x51])
        let shorter = Data([0x10, 0x20, 0x30, 0x40])

        #expect(VaultCryptoEngine.constantTimeEqual(a, b) == true)
        #expect(VaultCryptoEngine.constantTimeEqual(Data(), Data()) == true)
        #expect(VaultCryptoEngine.constantTimeEqual(a, diffStart) == false)
        #expect(VaultCryptoEngine.constantTimeEqual(a, diffMid) == false)
        #expect(VaultCryptoEngine.constantTimeEqual(a, diffEnd) == false)
        #expect(VaultCryptoEngine.constantTimeEqual(a, shorter) == false)
    }

    // MARK: - 9. RSA-4096-OAEP-SHA256 Hybrid Wrapping, PEM Round-Trip & Tamper Rejection

    @Test("RSA-4096-OAEP-SHA256 hybrid wrap/unwrap, PEM round-trip, and tamper/wrong-key rejection")
    func rsa4096OAEPSHA256HybridWrapUnwrapPEMRoundTripAndTamperRejection() throws {
        // Reject weak RSA key sizes (< 2048 or non-multiple of 1024).
        for weakBits in [512, 1024, 1536, 2500] {
            do {
                _ = try VaultCryptoEngine.generateRSAKeyPair(keySizeBits: weakBits)
                Issue.record("Expected generateRSAKeyPair(\(weakBits)) to reject weak key size")
            } catch VaultError.rsaKeyGenerationFailed {
                // Expected
            }
        }

        // Generate genuine 4096-bit RSA keypair via Apple Security.framework.
        let keyPair = try VaultCryptoEngine.generateRSAKeyPair(keySizeBits: 4096)
        #expect(SecKeyGetBlockSize(keyPair.publicKey) * 8 == 4096)
        #expect(SecKeyGetBlockSize(keyPair.privateKey) * 8 == 4096)
        #expect(keyPair.publicKeyPEM.hasPrefix("-----BEGIN RSA PUBLIC KEY-----"))
        #expect(keyPair.publicKeyPEM.hasSuffix("-----END RSA PUBLIC KEY-----"))
        #expect(keyPair.privateKeyPEM.hasPrefix("-----BEGIN RSA PRIVATE KEY-----"))
        #expect(keyPair.privateKeyPEM.hasSuffix("-----END RSA PRIVATE KEY-----"))
        #expect(keyPair.publicKeyFingerprintSHA256.count == 64)

        // PEM round-trip parsing for both public and private keys.
        let parsedPublic = try VaultCryptoEngine.parseRSAPublicKey(fromPEM: keyPair.publicKeyPEM)
        let parsedPrivate = try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: keyPair.privateKeyPEM)
        #expect(SecKeyGetBlockSize(parsedPublic) * 8 == 4096)
        #expect(SecKeyGetBlockSize(parsedPrivate) * 8 == 4096)

        // Reject malformed PEM strings.
        do {
            _ = try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: "not a valid pem")
            Issue.record("Expected malformed private PEM to fail")
        } catch VaultError.rsaDecryptionFailed {
            // Expected
        }
        do {
            _ = try VaultCryptoEngine.parseRSAPublicKey(fromPEM: "-----BEGIN RSA PUBLIC KEY-----\n!!!\n-----END RSA PUBLIC KEY-----")
            Issue.record("Expected malformed public PEM to fail")
        } catch VaultError.rsaEncryptionFailed {
            // Expected
        }

        // Hybrid wrap 32-byte Vault DEK + authenticated recovery metadata.
        let originalDEK = try SecureBytes.random(count: 32)
        defer { originalDEK.wipe() }
        let originalDEKCopy = originalDEK.copyData()
        let vaultID = UUID()
        let metadata = Data("{\"vault\":\"\(vaultID.uuidString)\",\"itemCount\":7}".utf8)

        let envelope = try VaultCryptoEngine.wrapVaultKeyWithRSA(
            vaultDEK: originalDEK,
            vaultID: vaultID,
            metadata: metadata,
            publicKey: parsedPublic,
            keySizeBits: 4096
        )

        #expect(envelope.version == 1)
        #expect(envelope.keySizeBits == 4096)
        #expect(envelope.algorithm == "RSA-4096-OAEP-SHA256+AES-256-GCM")
        #expect(envelope.vaultID == vaultID)
        #expect(envelope.publicKeyFingerprintSHA256 == keyPair.publicKeyFingerprintSHA256)

        let wrappedBytes = try #require(Data(base64Encoded: envelope.rsaWrappedKeyBase64))
        #expect(wrappedBytes.count == 512) // 4096 bits = 512 bytes
        #expect(wrappedBytes != originalDEKCopy)
        #expect(wrappedBytes.range(of: originalDEKCopy) == nil)

        // Valid unwrap recovers exact DEK and exact metadata.
        let (unwrappedDEK, unwrappedMetadata) = try VaultCryptoEngine.unwrapVaultKeyWithRSA(
            envelope: envelope,
            privateKey: parsedPrivate
        )
        defer { unwrappedDEK.wipe() }
        #expect(unwrappedDEK.copyData() == originalDEKCopy)
        #expect(unwrappedMetadata == metadata)

        // Tamper 1: Flip 1 bit in rsaWrappedKeyBase64 -> MUST fail.
        let tamperedWrappedEnvelope = RSARecoveryEnvelope(
            version: envelope.version,
            algorithm: envelope.algorithm,
            keySizeBits: envelope.keySizeBits,
            vaultID: envelope.vaultID,
            createdAt: envelope.createdAt,
            rsaWrappedKeyBase64: try flipBit(inBase64: envelope.rsaWrappedKeyBase64, byteOffset: 100),
            publicKeyFingerprintSHA256: envelope.publicKeyFingerprintSHA256,
            encryptedMetadataBase64: envelope.encryptedMetadataBase64
        )
        #expect(throws: (any Error).self) {
            _ = try VaultCryptoEngine.unwrapVaultKeyWithRSA(envelope: tamperedWrappedEnvelope, privateKey: parsedPrivate)
        }

        // Tamper 2: Flip 1 bit in encryptedMetadataBase64 (nonce, ciphertext, and tag positions) -> MUST throw authenticationFailed.
        let rawMeta = try #require(Data(base64Encoded: envelope.encryptedMetadataBase64))
        for offset in [0, rawMeta.count / 2, rawMeta.count - 1] {
            let tamperedMetaEnvelope = RSARecoveryEnvelope(
                version: envelope.version,
                algorithm: envelope.algorithm,
                keySizeBits: envelope.keySizeBits,
                vaultID: envelope.vaultID,
                createdAt: envelope.createdAt,
                rsaWrappedKeyBase64: envelope.rsaWrappedKeyBase64,
                publicKeyFingerprintSHA256: envelope.publicKeyFingerprintSHA256,
                encryptedMetadataBase64: try flipBit(inBase64: envelope.encryptedMetadataBase64, byteOffset: offset)
            )
            #expect(throws: VaultError.authenticationFailed) {
                _ = try VaultCryptoEngine.unwrapVaultKeyWithRSA(envelope: tamperedMetaEnvelope, privateKey: parsedPrivate)
            }
        }

        // Tamper 3: Mutate vaultID (breaks metadata AAD & key derivation) -> MUST throw authenticationFailed.
        let tamperedVaultIDEnvelope = RSARecoveryEnvelope(
            version: envelope.version,
            algorithm: envelope.algorithm,
            keySizeBits: envelope.keySizeBits,
            vaultID: UUID(),
            createdAt: envelope.createdAt,
            rsaWrappedKeyBase64: envelope.rsaWrappedKeyBase64,
            publicKeyFingerprintSHA256: envelope.publicKeyFingerprintSHA256,
            encryptedMetadataBase64: envelope.encryptedMetadataBase64
        )
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.unwrapVaultKeyWithRSA(envelope: tamperedVaultIDEnvelope, privateKey: parsedPrivate)
        }

        // Tamper 4: Mutate publicKeyFingerprintSHA256 -> MUST throw authenticationFailed.
        let badFingerprint = String(repeating: "f", count: 64)
        let tamperedFingerprintEnvelope = RSARecoveryEnvelope(
            version: envelope.version,
            algorithm: envelope.algorithm,
            keySizeBits: envelope.keySizeBits,
            vaultID: envelope.vaultID,
            createdAt: envelope.createdAt,
            rsaWrappedKeyBase64: envelope.rsaWrappedKeyBase64,
            publicKeyFingerprintSHA256: badFingerprint == envelope.publicKeyFingerprintSHA256
                ? String(repeating: "0", count: 64)
                : badFingerprint,
            encryptedMetadataBase64: envelope.encryptedMetadataBase64
        )
        #expect(throws: VaultError.authenticationFailed) {
            _ = try VaultCryptoEngine.unwrapVaultKeyWithRSA(envelope: tamperedFingerprintEnvelope, privateKey: parsedPrivate)
        }

        // Tamper 5: Unsupported recovery envelope version -> MUST throw unsupportedVaultVersion.
        let futureVersionEnvelope = RSARecoveryEnvelope(
            version: 99,
            algorithm: envelope.algorithm,
            keySizeBits: envelope.keySizeBits,
            vaultID: envelope.vaultID,
            createdAt: envelope.createdAt,
            rsaWrappedKeyBase64: envelope.rsaWrappedKeyBase64,
            publicKeyFingerprintSHA256: envelope.publicKeyFingerprintSHA256,
            encryptedMetadataBase64: envelope.encryptedMetadataBase64
        )
        #expect(throws: VaultError.unsupportedVaultVersion(99)) {
            _ = try VaultCryptoEngine.unwrapVaultKeyWithRSA(envelope: futureVersionEnvelope, privateKey: parsedPrivate)
        }

        // Tamper 6: Wrong RSA private key -> MUST fail.
        let wrongKeyPair = try VaultCryptoEngine.generateRSAKeyPair(keySizeBits: 4096)
        #expect(throws: (any Error).self) {
            _ = try VaultCryptoEngine.unwrapVaultKeyWithRSA(envelope: envelope, privateKey: wrongKeyPair.privateKey)
        }
    }

    // MARK: - 10. End-to-End RSA Vault Recovery

    @Test("End-to-end exportRSARecoveryBundle + recoverVaultUsingRSA rotates credentials and preserves all items")
    func fullEndToEndRSARecoveryRotatesMasterPasswordAndSecretKeyAndPreservesItems() async throws {
        let rootDir = try makeIsolatedVaultDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let oldMasterPassword = "Original-Master-Password-2026!"
        let newMasterPassword = "Recovered-Brand-New-Password-99!"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        let created = try await store.initializeVault(masterPassword: oldMasterPassword)

        let item1 = VaultItem(
            title: "GitHub Enterprise",
            urlString: "https://github.com/login",
            username: "engineer@corp.example",
            password: "GitHub-Ultra-Strong-Password!99",
            notes: "SSH recovery codes stored safely",
            otpAuthURI: "otpauth://totp/GitHub:engineer?secret=KRSXG5CTMVRXEZLU"
        )
        let item2 = VaultItem(
            title: "AWS Production",
            urlString: "https://console.aws.amazon.com/iam",
            username: "aws-root-admin",
            password: "AWS-Root-Strong-Password#2026",
            notes: "Hardware MFA enabled",
            passwordHistory: [
                PasswordHistoryEntry(password: "Prior-AWS-Password-2025", reason: "Annual policy rotation"),
            ]
        )
        try await store.upsertItems([item1, item2])

        // Export RSA recovery bundle (2048-bit for fast full-vault E2E; RSA-4096 tested directly above).
        let bundle = try await store.exportRSARecoveryBundle(keySizeBits: 2048)
        #expect(bundle.envelope.vaultID == created.vaultID)
        #expect(bundle.envelope.keySizeBits == 2048)
        #expect(try posixPermissions(at: vaultFileURL) == 0o600)

        await store.lock()
        #expect(await store.isUnlocked == false)

        // Wrong private key PEM MUST fail recovery.
        let unrelatedRSA = try VaultCryptoEngine.generateRSAKeyPair(keySizeBits: 2048)
        do {
            _ = try await store.recoverVaultUsingRSA(
                envelope: bundle.envelope,
                privateKeyPEM: unrelatedRSA.privateKeyPEM,
                newMasterPassword: newMasterPassword
            )
            Issue.record("Expected RSA recovery with unrelated private key to fail")
        } catch {
            // Expected
        }
        #expect(await store.isUnlocked == false)

        // Valid RSA recovery rotates Master Password + Secret Key and unlocks vault with all items intact.
        let newSecretKey = try await store.recoverVaultUsingRSA(
            envelope: bundle.envelope,
            privateKeyPEM: bundle.privateKeyPEM,
            newMasterPassword: newMasterPassword
        )
        #expect(newSecretKey != created.secretKey)
        #expect(await store.isUnlocked == true)
        #expect(try posixPermissions(at: vaultFileURL) == 0o600)

        let expectedSorted = [item1, item2].sorted { $0.id.uuidString < $1.id.uuidString }
        let itemsImmediatelyAfterRecovery = try await store.listItems()
        #expect(itemsImmediatelyAfterRecovery.count == 2)
        #expect(itemsImmediatelyAfterRecovery.sorted { $0.id.uuidString < $1.id.uuidString } == expectedSorted)

        await store.lock()

        // Old password + old Secret Key MUST fail.
        let oldBothStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await oldBothStore.unlock(
                masterPassword: oldMasterPassword,
                secretKeyOverride: created.secretKey
            )
        }

        // Old password + new Secret Key MUST fail.
        let oldPassNewKeyStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await oldPassNewKeyStore.unlock(
                masterPassword: oldMasterPassword,
                secretKeyOverride: newSecretKey
            )
        }

        // New password + old Secret Key MUST fail.
        let newPassOldKeyStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await newPassOldKeyStore.unlock(
                masterPassword: newMasterPassword,
                secretKeyOverride: created.secretKey
            )
        }

        // New password + new Secret Key SUCCEEDS and recovers all items intact!
        let freshStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        try await freshStore.unlock(
            masterPassword: newMasterPassword,
            secretKeyOverride: newSecretKey
        )
        let recoveredItems = try await freshStore.listItems()
        #expect(recoveredItems.count == 2)
        #expect(recoveredItems.sorted { $0.id.uuidString < $1.id.uuidString } == expectedSorted)
    }

    // MARK: - 11. 2SKD Parameter Validation & Unsupported Vault Schema Version

    @Test("2SKD rejects weak KDF inputs (empty password/secret, short salt, zero iterations) and store rejects unknown vault versions")
    func kdfInputGuardsAndUnsupportedVaultVersionRejected() async throws {
        let validSalt = try VaultCryptoEngine.generateRandomBytes(count: 32)
        let validSecret = try VaultCryptoEngine.generateSecretKey()

        do {
            _ = try VaultCryptoEngine.deriveKeys2SKD(masterPassword: "", secretKey: validSecret, salt: validSalt, iterations: 10_000)
            Issue.record("Expected empty master password to fail")
        } catch VaultError.invalidMasterPassword {
            // Expected
        }

        do {
            _ = try VaultCryptoEngine.deriveKeys2SKD(masterPassword: "ValidPassword123!", secretKey: "   ---  ", salt: validSalt, iterations: 10_000)
            Issue.record("Expected empty normalized secret key to fail")
        } catch VaultError.cryptoFailure {
            // Expected
        }

        do {
            _ = try VaultCryptoEngine.deriveKeys2SKD(masterPassword: "ValidPassword123!", secretKey: validSecret, salt: Data(repeating: 0xAB, count: 8), iterations: 10_000)
            Issue.record("Expected < 16-byte salt to fail")
        } catch VaultError.cryptoFailure {
            // Expected
        }

        do {
            _ = try VaultCryptoEngine.deriveKeys2SKD(masterPassword: "ValidPassword123!", secretKey: validSecret, salt: validSalt, iterations: 0)
            Issue.record("Expected 0 PBKDF2 iterations to fail")
        } catch VaultError.cryptoFailure {
            // Expected
        }

        // Unsupported vault schema version fails cleanly with unsupportedVaultVersion.
        let rootDir = try makeIsolatedVaultDirectory()
        defer { removeDirectory(rootDir) }
        let vaultFileURL = rootDir.appendingPathComponent("future.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        let created = try await store.initializeVault(masterPassword: "Version-Check-Master-2026!")
        await store.lock()

        var file = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vaultFileURL))
        file.version = 99
        try JSONEncoder().encode(file).write(to: vaultFileURL)

        await #expect(throws: VaultError.unsupportedVaultVersion(99)) {
            try await store.unlock(masterPassword: "Version-Check-Master-2026!", secretKeyOverride: created.secretKey)
        }
    }

    // MARK: - 12. Master Password Rotation (changeMasterPassword)

    @Test("changeMasterPassword verifies current credentials, rejects weak passwords, rotates wrapping key, preserves items/Secret Key, and keeps 0600 permissions")
    func changeMasterPasswordReWrapsVaultDEKAndPreservesAllItems() async throws {
        let rootDir = try makeIsolatedVaultDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let biometrics = MockBiometricAuthProvider()
        let oldPassword = "Initial-Master-Password-2026!"
        let newPassword = "Rotated-Master-Password-2026#99"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: biometrics
        )
        let created = try await store.initializeVault(masterPassword: oldPassword, enableBiometricUnlock: true)

        let savedItem = VaultItem(
            title: "Production Database",
            urlString: "https://db.corp.example",
            username: "dba",
            password: "Super-Strong-DB-Password-77!",
            notes: "Primary cluster",
            passwordHistory: [
                PasswordHistoryEntry(password: "Legacy-DB-Pass-2025", reason: "Quarterly rotation"),
            ]
        )
        try await store.upsertItem(savedItem)

        let beforeDisk = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vaultFileURL))

        // 1. Wrong current password MUST fail closed without mutating the vault.
        await #expect(throws: VaultError.authenticationFailed) {
            try await store.changeMasterPassword(currentPassword: "Wrong-Current-Password!", newPassword: newPassword)
        }

        // 2. Weak / too-short new password MUST fail closed.
        do {
            try await store.changeMasterPassword(currentPassword: oldPassword, newPassword: "short")
            Issue.record("Expected short new password to fail with invalidMasterPassword")
        } catch VaultError.invalidMasterPassword {
            // Expected
        }

        // 3. Valid Master Password change succeeds, rotates salt, preserves items, and keeps POSIX 0600.
        try await store.changeMasterPassword(currentPassword: oldPassword, newPassword: newPassword)
        #expect(await store.isUnlocked == true)
        #expect(try posixPermissions(at: vaultFileURL) == 0o600)

        let afterDisk = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vaultFileURL))
        #expect(afterDisk.vaultID == beforeDisk.vaultID)
        #expect(afterDisk.saltBase64 != beforeDisk.saltBase64)
        #expect(afterDisk.wrappedVaultDEK.ciphertextBase64 != beforeDisk.wrappedVaultDEK.ciphertextBase64)

        await store.lock()

        // 4. Cold unlock with OLD Master Password + original Secret Key MUST fail.
        let coldOldStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await coldOldStore.unlock(masterPassword: oldPassword, secretKeyOverride: created.secretKey)
        }

        // 5. Cold unlock with NEW Master Password + original Secret Key SUCCEEDS and recovers all items + history.
        let coldNewStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        try await coldNewStore.unlock(masterPassword: newPassword, secretKeyOverride: created.secretKey)
        let recovered = try await coldNewStore.listItems()
        #expect(recovered == [savedItem])

        // 6. Biometric unlock remains functional after Master Password change (synced reuse key).
        let bioStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: biometrics
        )
        try await bioStore.unlockWithBiometrics()
        #expect(try await bioStore.listItems() == [savedItem])
    }
}
