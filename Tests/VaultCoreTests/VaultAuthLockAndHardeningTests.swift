import AppKit
import Darwin
import Foundation
import SafetyCore
import Testing
import VaultCore

@Suite("Vault Auth, Brute-Force Backoff, Biometrics, Auto-Lock & Security Hardening")
struct VaultAuthLockAndHardeningTests {

    // MARK: - Helpers

    private func makeIsolatedDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("MacSweepVaultHardeningTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func removeDirectory(_ dir: URL) {
        try? FileManager.default.removeItem(at: dir)
    }

    private func flipBit(inBase64 base64: String) throws -> String {
        guard var data = Data(base64Encoded: base64), !data.isEmpty else {
            throw VaultError.cryptoFailure(detail: "Invalid base64 in test helper")
        }
        data[0] ^= 0x01
        return data.base64EncodedString()
    }

    // MARK: - 1. Brute-Force Exponential Backoff

    @Test("3 consecutive wrong passwords trigger exponential brute-force rate limiting and escalate on repeat failures")
    func bruteForceExponentialBackoffRateLimitingAndCounterReset() async throws {
        let rootDir = try makeIsolatedDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let masterPassword = "BruteForce-Protected-Master-2026!"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        let created = try await store.initializeVault(masterPassword: masterPassword)
        await store.lock()

        // Attempts 1 & 2 fail with authenticationFailed; no lockout yet.
        await #expect(throws: VaultError.authenticationFailed) {
            try await store.unlock(masterPassword: "wrong-attempt-1", secretKeyOverride: created.secretKey)
        }
        #expect(await store.failedUnlockAttempts == 1)
        #expect(await store.lockedUntilDate == nil)

        await #expect(throws: VaultError.authenticationFailed) {
            try await store.unlock(masterPassword: "wrong-attempt-2", secretKeyOverride: created.secretKey)
        }
        #expect(await store.failedUnlockAttempts == 2)
        #expect(await store.lockedUntilDate == nil)

        // Attempt 3 triggers exponential backoff (2^(3-2) = 2s).
        await #expect(throws: VaultError.authenticationFailed) {
            try await store.unlock(masterPassword: "wrong-attempt-3", secretKeyOverride: created.secretKey)
        }
        #expect(await store.failedUnlockAttempts == 3)
        #expect(await store.lockedUntilDate != nil)

        // Immediate attempt (even with the RIGHT password!) MUST be rejected with rateLimited.
        do {
            try await store.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
            Issue.record("Expected VaultError.rateLimited after 3 consecutive failed unlock attempts")
        } catch VaultError.rateLimited(let retryAfterSeconds) {
            #expect(retryAfterSeconds > 0.0)
            #expect(retryAfterSeconds <= 2.5)
        }
        #expect(await store.isUnlocked == false)

        // Wait for the 2-second backoff window to elapse, then verify a 4th wrong password escalates to 4s (2^(4-2)).
        try await Task.sleep(for: .milliseconds(2_150))

        await #expect(throws: VaultError.authenticationFailed) {
            try await store.unlock(masterPassword: "wrong-attempt-4", secretKeyOverride: created.secretKey)
        }
        #expect(await store.failedUnlockAttempts == 4)

        do {
            try await store.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
            Issue.record("Expected escalated VaultError.rateLimited after 4th failed unlock attempt")
        } catch VaultError.rateLimited(let retryAfterSeconds) {
            #expect(retryAfterSeconds > 2.0)
            #expect(retryAfterSeconds <= 4.5)
        }

        // Verify brute-force lockout PERSISTS across cold restarts on the same Keychain!
        let coldRestartStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        do {
            try await coldRestartStore.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
            Issue.record("Expected persistent lockout across cold restart on same Keychain")
        } catch VaultError.rateLimited(let retryAfterSeconds) {
            #expect(retryAfterSeconds > 1.0)
        }

        // Verify valid unlock resets failedUnlockAttempts and lockedUntilDate cleanly on a fresh Keychain state.
        let resetStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await resetStore.unlock(masterPassword: "wrong-1", secretKeyOverride: created.secretKey)
        }
        await #expect(throws: VaultError.authenticationFailed) {
            try await resetStore.unlock(masterPassword: "wrong-2", secretKeyOverride: created.secretKey)
        }
        #expect(await resetStore.failedUnlockAttempts == 2)

        try await resetStore.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
        #expect(await resetStore.isUnlocked == true)
        #expect(await resetStore.failedUnlockAttempts == 0)
        #expect(await resetStore.lockedUntilDate == nil)
    }

    // MARK: - 2. Biometric (Touch ID) Unlock & Device-Only Keychain Binding

    @Test("Biometric unlock handles success, user denial, hardware absence, opt-out, and tampered vault fail-closed")
    func biometricTouchIDUnlockSucceedsDeniedUnavailableAndKeychainBinding() async throws {
        let rootDir = try makeIsolatedDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let biometrics = MockBiometricAuthProvider(canEvaluate: true, shouldSucceed: true)
        let masterPassword = "Biometric-Bound-Master-2026!"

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

        // Confirm Keychain holds device-only Secret Key + biometric DEK & reuse key for this vaultID.
        #expect(keychain.storedAccounts.contains("vault.\(created.vaultID.uuidString).secretKey"))
        #expect(keychain.storedAccounts.contains("vault.\(created.vaultID.uuidString).biometricDEK"))
        #expect(keychain.storedAccounts.contains("vault.\(created.vaultID.uuidString).biometricReuseKey"))

        let sentinelItem = VaultItem(
            title: "Touch ID Protected Login",
            urlString: "https://biometric.example",
            username: "touchid-user",
            password: "Biometric-Verified-Secret-77!"
        )
        try await store.upsertItem(sentinelItem)
        await store.lock()

        // 1. Touch ID allowed -> succeeds and decrypts vault contents.
        try await store.unlockWithBiometrics()
        #expect(await store.isUnlocked == true)
        #expect(biometrics.authenticateCallCount == 1)
        #expect(biometrics.lastReason?.isEmpty == false)
        #expect(try await store.listItems() == [sentinelItem])

        await store.lock()

        // 2. User cancels / denies Touch ID -> throws .biometricDenied and keeps vault locked.
        biometrics.canEvaluate = true
        biometrics.shouldSucceed = false
        do {
            try await store.unlockWithBiometrics()
            Issue.record("Expected VaultError.biometricDenied when biometric authentication fails")
        } catch VaultError.biometricDenied {
            // Expected
        }
        #expect(await store.isUnlocked == false)
        await #expect(throws: VaultError.vaultLocked) {
            _ = try await store.listItems()
        }

        // 3. Hardware unavailable -> throws .biometricUnavailable and keeps vault locked.
        biometrics.canEvaluate = false
        biometrics.shouldSucceed = true
        do {
            try await store.unlockWithBiometrics()
            Issue.record("Expected VaultError.biometricUnavailable when hardware is absent")
        } catch VaultError.biometricUnavailable {
            // Expected
        }
        #expect(await store.isUnlocked == false)

        // 4. Vault initialized WITHOUT biometric unlock stores NO biometric DEK in Keychain and rejects Touch ID.
        let noBioURL = rootDir.appendingPathComponent("nobio.msvault")
        let noBioKeychain = InMemoryVaultKeychainStore()
        let noBioBiometrics = MockBiometricAuthProvider(canEvaluate: true, shouldSucceed: true)
        let noBioStore = EncryptedVaultStore(
            vaultFileURL: noBioURL,
            policy: .fastForTests,
            keychain: noBioKeychain,
            biometrics: noBioBiometrics
        )
        let noBioCreated = try await noBioStore.initializeVault(
            masterPassword: masterPassword,
            enableBiometricUnlock: false
        )
        #expect(noBioKeychain.storedAccounts == ["vault.\(noBioCreated.vaultID.uuidString).secretKey"])
        await noBioStore.lock()

        do {
            try await noBioStore.unlockWithBiometrics()
            Issue.record("Expected VaultError.biometricUnavailable when biometric unlock was never enabled")
        } catch VaultError.biometricUnavailable {
            // Expected
        }
        #expect(await noBioStore.isUnlocked == false)

        // 5. Tampered vault.msvault still fails closed with authenticationFailed even during Touch ID unlock!
        biometrics.canEvaluate = true
        biometrics.shouldSucceed = true
        var tamperedFile = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vaultFileURL))
        tamperedFile.items[0].envelope.tagBase64 = try flipBit(inBase64: tamperedFile.items[0].envelope.tagBase64)
        try JSONEncoder().encode(tamperedFile).write(to: vaultFileURL)

        await #expect(throws: VaultError.authenticationFailed) {
            try await store.unlockWithBiometrics()
        }
        #expect(await store.isUnlocked == false)
    }

    // MARK: - 3. Explicit Lock & Idle Auto-Lock

    @Test("Explicit lock() and checkIdleAutoLock(now:) wipe keys and fail closed on every vault operation")
    func explicitLockAndIdleAutoLockWipeKeysAndRejectAllOperations() async throws {
        let rootDir = try makeIsolatedDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let policy = VaultSecurityPolicy(
            pbkdf2Iterations: 10_000,
            autoLockIdleSeconds: 120,
            clipboardClearSeconds: 5,
            minimumMasterPasswordLength: 8
        )
        let masterPassword = "Idle-AutoLock-Master-2026!"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: policy,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )
        let created = try await store.initializeVault(masterPassword: masterPassword)
        let item = VaultItem(
            title: "Cloud Console",
            urlString: "https://cloud.example",
            username: "ops",
            password: "CloudOps-Password-88!"
        )
        try await store.upsertItem(item)

        // Explicit lock() wipes keys and denies every unlocked API.
        await store.lock()
        #expect(await store.isUnlocked == false)

        await #expect(throws: VaultError.vaultLocked) {
            _ = try await store.listItems()
        }
        await #expect(throws: VaultError.vaultLocked) {
            try await store.upsertItem(item)
        }
        await #expect(throws: VaultError.vaultLocked) {
            try await store.upsertItems([item])
        }
        await #expect(throws: VaultError.vaultLocked) {
            try await store.deleteItem(id: item.id)
        }
        await #expect(throws: VaultError.vaultLocked) {
            _ = try await store.rotatePassword(itemID: item.id, newPassword: "NewPassword!99", reason: "test")
        }
        await #expect(throws: VaultError.vaultLocked) {
            _ = try await store.exportRSARecoveryBundle(keySizeBits: 2048)
        }
        await #expect(throws: VaultError.vaultLocked) {
            _ = try await store.reuseKeyFingerprint(for: "any-password")
        }
        // checkIdleAutoLock returns false when already locked.
        #expect(await store.checkIdleAutoLock(now: Date().addingTimeInterval(999)) == false)

        // Unlock again and verify idle auto-lock boundary behavior.
        try await store.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
        #expect(await store.isUnlocked == true)

        let baselineActivity = await store.lastActivityAt
        // Just before idle timeout (119s < 120s) -> stays unlocked.
        #expect(await store.checkIdleAutoLock(now: baselineActivity.addingTimeInterval(119.0)) == false)
        #expect(await store.isUnlocked == true)
        #expect(try await store.listItems() == [item])

        // At / past idle timeout (>= 120s) -> automatically locks and wipes keys!
        let refreshedActivity = await store.lastActivityAt
        #expect(await store.checkIdleAutoLock(now: refreshedActivity.addingTimeInterval(120.0)) == true)
        #expect(await store.isUnlocked == false)

        await #expect(throws: VaultError.vaultLocked) {
            _ = try await store.listItems()
        }
        await #expect(throws: VaultError.vaultLocked) {
            _ = try await store.reuseKeyFingerprint(for: item.password)
        }
    }

    // MARK: - 4. HardBlocklist Self-Protection for .msvault and .msrecovery

    @Test("SafetyCore.HardBlocklist unconditionally blocks .msvault and .msrecovery files even inside allowed directories")
    func hardBlocklistUnconditionallyProtectsMSVaultAndMSRecoveryFiles() throws {
        let rootDir = try makeIsolatedDirectory()
        defer { removeDirectory(rootDir) }

        let homeDir = rootDir.appendingPathComponent("Home", isDirectory: true)
        let cachesDir = homeDir.appendingPathComponent("Library/Caches", isDirectory: true)
        let downloadsDir = homeDir.appendingPathComponent("Downloads", isDirectory: true)
        let auditDir = rootDir.appendingPathComponent(".audit", isDirectory: true)

        for dir in [cachesDir, downloadsDir, auditDir] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }

        // Verify static credential extension list explicitly includes vault and recovery extensions.
        #expect(HardBlocklist.protectedCredentialExtensions.contains("msvault"))
        #expect(HardBlocklist.protectedCredentialExtensions.contains("msrecovery"))

        let blocklist = HardBlocklist(
            homeDirectory: homeDir.path,
            allowedRoots: [cachesDir.path, downloadsDir.path],
            auditLogDirectory: auditDir.path,
            selfBundlePath: nil,
            sipProvider: POSIXSIPStatusProvider(),
            processInspector: StaticProcessInspector(apps: [])
        )

        // Control check: an ordinary temp file inside the allowed caches directory is NOT blocked.
        let harmlessCacheFile = cachesDir.appendingPathComponent("harmless-cache.tmp")
        try Data("cache".utf8).write(to: harmlessCacheFile)
        #expect(blocklist.evaluate(path: harmlessCacheFile.path) == nil)

        // Protected vault & recovery paths inside allowed directories MUST be unconditionally blocked.
        let protectedVaultPaths = [
            cachesDir.appendingPathComponent("vault.msvault").path,
            cachesDir.appendingPathComponent("nested/BACKUP_VAULT.MSVAULT").path,
            downloadsDir.appendingPathComponent("emergency-kit.msrecovery").path,
            downloadsDir.appendingPathComponent("archive/Recovery_2026.MSRECOVERY").path,
            homeDir.appendingPathComponent("Library/Application Support/MacSweep/vault/vault.msvault").path,
        ]

        for path in protectedVaultPaths {
            let reason = blocklist.evaluate(path: path)
            if case .keychainOrCredentialStore = reason {
                // Expected unconditional block
            } else {
                Issue.record("Expected HardBlocklist .keychainOrCredentialStore for '\(path)', got \(String(describing: reason))")
            }
        }
    }

    // MARK: - 5. Zero Secret Leakage in Descriptions & Watchtower Summaries

    @Test("SecureBytes descriptions and WatchtowerSummary never leak raw bytes or plaintext passwords")
    func zeroSecretLeakageInDescriptionsDebugDescriptionsAndWatchtowerSummaries() async throws {
        let sentinelSecret = "RAW_MEMORY_SENTINEL_DO_NOT_PRINT_998877"
        let secureBytes = SecureBytes(data: Data(sentinelSecret.utf8))
        defer { secureBytes.wipe() }

        let desc = String(describing: secureBytes)
        let debugDesc = String(reflecting: secureBytes)

        #expect(desc.contains("redacted"))
        #expect(debugDesc.contains("redacted"))
        #expect(!desc.contains(sentinelSecret))
        #expect(!debugDesc.contains(sentinelSecret))
        #expect(!desc.contains("RAW_MEMORY_SENTINEL"))
        #expect(!debugDesc.contains("RAW_MEMORY_SENTINEL"))
        // Also verify no hex dump of "RAW_MEM" (5241575f4d454d) leaked.
        #expect(!desc.lowercased().contains("5241575f"))
        #expect(!debugDesc.lowercased().contains("5241575f"))

        // Verify WatchtowerSummary, WatchtowerItemAudit, strength warnings, and rotation checklists
        // NEVER contain any plaintext password.
        let pwReused = "UniqueReusedSentinel_ZxQ9!4421_NoLeak"
        let pwWeak = "z9k!p2"
        let pwStrong = "K7#mP2$vL9@nQ4!wR8%xT6^yB3"

        let items = [
            VaultItem(title: "Alpha", urlString: "https://alpha.example", username: "u1", password: pwReused),
            VaultItem(title: "Beta", urlString: "https://beta.example", username: "u2", password: pwReused),
            VaultItem(title: "Gamma", urlString: "http://gamma.example", username: "u3", password: pwWeak),
            VaultItem(
                title: "Delta",
                urlString: "https://delta.example",
                username: "u4",
                password: pwStrong,
                otpAuthURI: "otpauth://totp/Delta:u4?secret=JBSWY3DPEHPK3PXP"
            ),
        ]

        let auditor = WatchtowerAuditor()
        let summary = try await auditor.audit(items: items, allowOnlineKAnonymity: false)

        let summaryDesc = String(describing: summary)
        let summaryDebug = String(reflecting: summary)

        for secret in [pwReused, pwWeak, pwStrong] {
            #expect(!summaryDesc.contains(secret), "Plaintext password leaked in WatchtowerSummary description!")
            #expect(!summaryDebug.contains(secret), "Plaintext password leaked in WatchtowerSummary debugDescription!")
        }

        for itemAudit in summary.itemAudits {
            let itemDesc = String(describing: itemAudit)
            let checklistText = PasswordRotationAdvisor.buildRotationChecklist(for: itemAudit).joined(separator: "\n")
            let warningsText = itemAudit.strength.warnings.joined(separator: "\n")

            for secret in [pwReused, pwWeak, pwStrong] {
                #expect(!itemDesc.contains(secret))
                #expect(!checklistText.contains(secret))
                #expect(!warningsText.contains(secret))
            }
        }
    }

    // MARK: - 6. Password History Preservation Across Rotations & Lock/Unlock Cycles

    @Test("Multi-rotation password history is preserved encrypted across cold restarts and lock/unlock cycles")
    func passwordHistoryPreservationAcrossMultipleRotationsAndLockUnlockCycles() async throws {
        let rootDir = try makeIsolatedDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let biometrics = MockBiometricAuthProvider(canEvaluate: true, shouldSucceed: true)
        let masterPassword = "History-Persistence-Master-2026!"

        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: biometrics
        )
        let created = try await store.initializeVault(masterPassword: masterPassword, enableBiometricUnlock: true)

        let p0 = "InitialBreachedSentinel_P0_111"
        let p1 = "FirstRotatedSentinel_P1_222!"
        let p2 = "SecondRotatedSentinel_P2_333@"
        let p3 = "ThirdRotatedSentinel_P3_444#"

        let initialItem = VaultItem(
            title: "Production Database",
            urlString: "https://db.internal.example",
            username: "dba",
            password: p0,
            rotationStatus: .needsRotation,
            knownBreachCount: 12_345
        )
        try await store.upsertItem(initialItem)

        _ = try await store.rotatePassword(itemID: initialItem.id, newPassword: p1, reason: "Breach remediation")
        _ = try await store.rotatePassword(itemID: initialItem.id, newPassword: p2, reason: "Quarterly policy")
        let finalRotated = try await store.rotatePassword(itemID: initialItem.id, newPassword: p3, reason: "Incident audit")

        #expect(finalRotated.password == p3)
        #expect(finalRotated.knownBreachCount == 0)
        #expect(finalRotated.rotationStatus == .rotated)
        #expect(finalRotated.passwordHistory.count == 3)
        #expect(finalRotated.passwordHistory.map(\.password) == [p0, p1, p2])
        #expect(finalRotated.passwordHistory.map(\.reason) == ["Breach remediation", "Quarterly policy", "Incident audit"])

        await store.lock()

        // Confirm zero historical or current passwords appear in raw vault.msvault bytes on disk.
        let rawDisk = try Data(contentsOf: vaultFileURL)
        for secret in [p0, p1, p2, p3, "Breach remediation", "Quarterly policy", "Incident audit"] {
            #expect(rawDisk.range(of: Data(secret.utf8)) == nil)
        }

        // Cold restart: instantiate a brand-new EncryptedVaultStore pointing to the same file + Keychain.
        let coldStore = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: biometrics
        )
        try await coldStore.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
        let reloadedItems = try await coldStore.listItems()
        #expect(reloadedItems.count == 1)
        #expect(reloadedItems[0] == finalRotated)
        #expect(reloadedItems[0].passwordHistory.map(\.password) == [p0, p1, p2])

        // Lock again and re-unlock via Touch ID to confirm biometric unlock preserves exact history too.
        await coldStore.lock()
        try await coldStore.unlockWithBiometrics()
        let bioReloaded = try await coldStore.listItems()
        #expect(bioReloaded == [finalRotated])
    }

    // MARK: - 7. Lifecycle Validation & Concealed Clipboard Isolation

    @Test("Vault lifecycle enforces initialization/password policies and ConcealedClipboard tags private pasteboard safely")
    func vaultLifecycleValidationErrorsAndConcealedClipboard() async throws {
        let rootDir = try makeIsolatedDirectory()
        defer { removeDirectory(rootDir) }

        let vaultFileURL = rootDir.appendingPathComponent("vault.msvault")
        let keychain = InMemoryVaultKeychainStore()
        let store = EncryptedVaultStore(
            vaultFileURL: vaultFileURL,
            policy: .fastForTests,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )

        // Operations on an uninitialized vault throw .vaultNotInitialized.
        #expect(await store.vaultExists() == false)
        await #expect(throws: VaultError.vaultNotInitialized) {
            try await store.unlock(masterPassword: "Any-Master-Password")
        }
        await #expect(throws: VaultError.vaultNotInitialized) {
            try await store.unlockWithBiometrics()
        }

        // Master password shorter than policy minimum throws .invalidMasterPassword.
        do {
            _ = try await store.initializeVault(masterPassword: "short")
            Issue.record("Expected VaultError.invalidMasterPassword for too-short master password")
        } catch VaultError.invalidMasterPassword {
            // Expected
        }

        // Double initialization throws .vaultAlreadyExists.
        _ = try await store.initializeVault(masterPassword: "Valid-Master-Password-2026!")
        await #expect(throws: VaultError.vaultAlreadyExists) {
            _ = try await store.initializeVault(masterPassword: "Another-Valid-Password-2026!")
        }

        // Unknown item ID throws .itemNotFound.
        let missingID = UUID()
        await #expect(throws: VaultError.itemNotFound(missingID)) {
            try await store.deleteItem(id: missingID)
        }
        await #expect(throws: VaultError.itemNotFound(missingID)) {
            _ = try await store.rotatePassword(itemID: missingID, newPassword: "NewPassword123!", reason: "test")
        }

        // ConcealedClipboard tested strictly on an ephemeral named NSPasteboard (never .general!).
        let isolatedPasteboard = NSPasteboard(name: NSPasteboard.Name("com.macsweep.test.clipboard.\(UUID().uuidString)"))
        defer { isolatedPasteboard.releaseGlobally() }

        let clipboard = ConcealedClipboard(pasteboard: isolatedPasteboard)
        let secretToCopy = "Clipboard-Secret-9911!"
        let changeCount = clipboard.copySecret(secretToCopy, clearAfterSeconds: 0)

        #expect(isolatedPasteboard.string(forType: .string) == secretToCopy)
        #expect(isolatedPasteboard.types?.contains(ConcealedClipboard.concealedType) == true)
        #expect(isolatedPasteboard.types?.contains(ConcealedClipboard.transientType) == true)

        // clearIfUnchanged clears when changeCount still matches.
        clipboard.clearIfUnchanged(expectedChangeCount: changeCount)
        #expect(isolatedPasteboard.string(forType: .string) == nil)

        // clearIfUnchanged MUST NOT clobber newer content written by the user afterward.
        let secondChangeCount = clipboard.copySecret("OlderSecret", clearAfterSeconds: 0)
        isolatedPasteboard.clearContents()
        isolatedPasteboard.setString("UserNewerText", forType: .string)
        clipboard.clearIfUnchanged(expectedChangeCount: secondChangeCount)
        #expect(isolatedPasteboard.string(forType: .string) == "UserNewerText")
    }
}
