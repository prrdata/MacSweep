import AppKit
import Foundation
import Observation
import SafetyCore
import VaultCore

/// Observable MainActor state driving the encrypted Password Vault, Watchtower Auditor,
/// Explicit CSV Importer, Guided Rotation, and RSA-4096 Emergency Recovery Kit.
@Observable
@MainActor
public final class VaultViewModel {
    public var isInitialized: Bool = false
    public var isUnlocked: Bool = false
    public var isBusy: Bool = false
    public var vaultID: UUID?

    // Setup / Unlock form state (cleared immediately after use)
    public var masterPasswordInput: String = ""
    public var confirmPasswordInput: String = ""
    public var secretKeyOverrideInput: String = ""
    public var enableTouchIDOnCreate: Bool = true
    public var newlyCreatedSecretKey: String?

    // Decrypted items & Watchtower state (held in memory ONLY while unlocked; cleared on lock!)
    public var items: [VaultItem] = []
    public var watchtowerSummary: WatchtowerSummary?
    public var selectedItemID: UUID?
    public var allowOnlineKAnonymity: Bool = false

    // Guided rotation state
    public var generatedCandidatePassword: String = ""
    public var generatedPasswordStrength: PasswordStrengthReport?
    public var rotationLength: Int = 24
    public var rotationUsePassphrase: Bool = false

    // RSA-4096 Recovery Kit state
    public var rsaRecoveryEnvelopeJSON: String?
    public var rsaRecoveryPrivateKeyPEM: String?
    public var showRSARecoverySheet: Bool = false
    public var showRSARestoreSheet: Bool = false

    // Explicit CSV Import sheet state
    public var pendingImportedCSVURL: URL?
    public var offerTrashImportedCSV: Bool = true
    public var lastImportSummary: String?

    // Feedback banners
    public var statusMessage: String?
    public var errorMessage: String?
    public var biometricsAvailable: Bool = false

    private let store: EncryptedVaultStore
    private let biometrics: any BiometricAuthProvider
    private let clipboard = ConcealedClipboard()
    private var sleepObserver: NSObjectProtocol?
    private var lockObserver: NSObjectProtocol?
    private var idleTimerTask: Task<Void, Never>?

    public var vaultDirectoryURL: URL {
        store.vaultFileURL.deletingLastPathComponent()
    }

    public init(
        vaultDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/MacSweep/vault"),
        policy: VaultSecurityPolicy = .productionDefault,
        keychain: any VaultKeychainStore = MacOSDeviceOnlyKeychainStore(),
        biometrics: any BiometricAuthProvider = LocalAuthenticationBiometricProvider()
    ) {
        let vaultFile = vaultDirectory.appendingPathComponent("vault.msvault")
        self.biometrics = biometrics
        self.biometricsAvailable = biometrics.canEvaluateBiometrics()
        self.store = EncryptedVaultStore(
            vaultFileURL: vaultFile,
            policy: policy,
            keychain: keychain,
            biometrics: biometrics
        )
        Task {
            await self.refreshVaultStatus()
        }
        installSystemLockObservers()
    }

    private func installSystemLockObservers() {
        sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.screensDidSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.lockVault(reason: "Auto-locked on display sleep")
            }
        }

        lockObserver = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.lockVault(reason: "Auto-locked on macOS screen lock")
            }
        }
    }

    /// Cleanly removes system notification observers, cancels timers, locks vault, and clears concealed clipboard on quit.
    public func cleanupForTermination() {
        idleTimerTask?.cancel()
        idleTimerTask = nil
        if let sleepObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(sleepObserver)
            self.sleepObserver = nil
        }
        if let lockObserver {
            DistributedNotificationCenter.default().removeObserver(lockObserver)
            self.lockObserver = nil
        }
        clearInMemorySecrets()
        let storeRef = store
        Task.detached(priority: .userInitiated) {
            await storeRef.lock()
        }
    }

    private func startIdleAutoLockMonitor() {
        idleTimerTask?.cancel()
        idleTimerTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(15))
                guard let self, self.isUnlocked else { break }
                if await self.store.checkIdleAutoLock() {
                    self.clearInMemorySecrets()
                    self.statusMessage = "Vault auto-locked after inactivity timeout."
                    break
                }
            }
        }
    }

    public func refreshVaultStatus() async {
        self.isInitialized = await store.vaultExists()
        self.isUnlocked = await store.isUnlocked
        self.vaultID = await store.vaultID
        self.biometricsAvailable = biometrics.canEvaluateBiometrics()
    }

    // MARK: - Vault Initialization, Unlock & Lock

    public func createNewVault() {
        errorMessage = nil
        statusMessage = nil

        guard masterPasswordInput == confirmPasswordInput else {
            errorMessage = "Master passwords do not match."
            return
        }
        let pw = masterPasswordInput
        let useTouchID = enableTouchIDOnCreate
        isBusy = true

        Task {
            do {
                let created = try await store.initializeVault(
                    masterPassword: pw,
                    enableBiometricUnlock: useTouchID
                )
                self.masterPasswordInput = ""
                self.confirmPasswordInput = ""
                self.newlyCreatedSecretKey = created.secretKey
                self.vaultID = created.vaultID
                self.isInitialized = true
                self.isUnlocked = true
                self.items = []
                self.startIdleAutoLockMonitor()
                self.statusMessage = "Encrypted vault initialized with 2SKD (600,000-round PBKDF2-SHA512 + AES-256-GCM). Save your Secret Key!"
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    public func unlockWithMasterPassword() {
        errorMessage = nil
        statusMessage = nil
        let pw = masterPasswordInput
        let secretOverride = secretKeyOverrideInput.trimmingCharacters(in: .whitespacesAndNewlines)
        isBusy = true

        Task {
            do {
                try await store.unlock(
                    masterPassword: pw,
                    secretKeyOverride: secretOverride.isEmpty ? nil : secretOverride
                )
                self.masterPasswordInput = ""
                self.secretKeyOverrideInput = ""
                self.isUnlocked = true
                self.vaultID = await store.vaultID
                try await self.reloadUnlockedItems()
                self.startIdleAutoLockMonitor()
                self.statusMessage = "Vault unlocked via 2SKD Master Password + device Secret Key."
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    public func unlockWithTouchID() {
        errorMessage = nil
        statusMessage = nil
        isBusy = true

        Task {
            do {
                try await store.unlockWithBiometrics()
                self.isUnlocked = true
                self.vaultID = await store.vaultID
                try await self.reloadUnlockedItems()
                self.startIdleAutoLockMonitor()
                self.statusMessage = "Vault unlocked with Touch ID / macOS authentication."
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    public func lockVault(reason: String = "Vault locked — keys wiped from memory.") async {
        idleTimerTask?.cancel()
        idleTimerTask = nil
        await store.lock()
        clearInMemorySecrets()
        statusMessage = reason
    }

    private func clearInMemorySecrets() {
        isUnlocked = false
        items = []
        watchtowerSummary = nil
        selectedItemID = nil
        masterPasswordInput = ""
        confirmPasswordInput = ""
        secretKeyOverrideInput = ""
        generatedCandidatePassword = ""
        generatedPasswordStrength = nil
        newlyCreatedSecretKey = nil
        rsaRecoveryPrivateKeyPEM = nil
        rsaRecoveryEnvelopeJSON = nil
        clipboard.cancelPendingClear()
    }

    private func reloadUnlockedItems() async throws {
        let fetched = try await store.listItems()
        self.items = fetched.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        if self.selectedItemID == nil || !self.items.contains(where: { $0.id == self.selectedItemID }) {
            self.selectedItemID = self.items.first?.id
        }
    }

    // MARK: - Explicit User-Selected CSV Import (Zero Silent Scraping)

    public func presentCSVImportPanel(format: ImportSourceFormat = .autoDetect) {
        let panel = NSOpenPanel()
        panel.title = "Import Password Export CSV into Encrypted Vault"
        panel.message = "Select an exported CSV file from Apple Passwords, Chrome, 1Password, or Bitwarden. MacSweep never scrapes browser databases silently."
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.allowedContentTypes = [.commaSeparatedText, .plainText]

        guard panel.runModal() == .OK, let url = panel.url else { return }
        importExplicitCSV(at: url, format: format)
    }

    public func importExplicitCSV(at url: URL, format: ImportSourceFormat = .autoDetect) {
        errorMessage = nil
        statusMessage = nil
        isBusy = true

        Task {
            do {
                let report = try await Task.detached(priority: .userInitiated) {
                    try PasswordCSVImporter.importFile(at: url, format: format)
                }.value
                try await store.upsertItems(report.items)
                try await self.reloadUnlockedItems()
                self.pendingImportedCSVURL = url
                self.lastImportSummary = "Imported \(report.items.count) credential(s) from \(report.detectedFormat.rawValue) (\(report.skippedRowCount) skipped)."
                self.statusMessage = self.lastImportSummary
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    /// Moves the user's temporary plaintext CSV export to macOS Trash after encrypted import.
    public func trashTemporaryImportedCSV() {
        guard let url = pendingImportedCSVURL else { return }
        do {
            var resulting: NSURL?
            try FileManager.default.trashItem(at: url, resultingItemURL: &resulting)
            pendingImportedCSVURL = nil
            statusMessage = "Moved temporary plaintext CSV export (\(url.lastPathComponent)) to Trash."
        } catch {
            errorMessage = "Could not move CSV to Trash: \(error.localizedDescription)"
        }
    }

    // MARK: - Item CRUD

    public func addManualItem(title: String, urlString: String, username: String, password: String, notes: String, otpAuthURI: String?) {
        errorMessage = nil
        let item = VaultItem(
            title: title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? (urlString.isEmpty ? "Untitled" : urlString) : title,
            urlString: urlString,
            username: username,
            password: password,
            notes: notes,
            otpAuthURI: otpAuthURI?.isEmpty == true ? nil : otpAuthURI,
            sourceLabel: "Manual"
        )
        isBusy = true
        Task {
            do {
                try await store.upsertItem(item)
                try await self.reloadUnlockedItems()
                self.selectedItemID = item.id
                self.statusMessage = "Saved '\(item.title)' encrypted with AES-256-GCM."
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    public func updateExistingItem(
        _ original: VaultItem,
        title: String,
        urlString: String,
        username: String,
        notes: String,
        otpAuthURI: String?
    ) {
        errorMessage = nil
        var updated = original
        updated.title = title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? original.title : title
        updated.urlString = urlString
        updated.username = username
        updated.notes = notes
        updated.otpAuthURI = otpAuthURI?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == true ? nil : otpAuthURI
        updated.updatedAt = Date()

        isBusy = true
        Task {
            do {
                try await store.upsertItem(updated)
                try await self.reloadUnlockedItems()
                self.selectedItemID = updated.id
                self.statusMessage = "Updated '\(updated.title)' encrypted with fresh AES-256-GCM nonce."
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    public func changeMasterPassword(currentPassword: String, newPassword: String, onSuccess: @escaping () -> Void) {
        errorMessage = nil
        isBusy = true
        Task {
            do {
                try await store.changeMasterPassword(currentPassword: currentPassword, newPassword: newPassword)
                self.statusMessage = "Master Password updated — vault DEK re-wrapped with fresh 256-bit salt and 600,000-round PBKDF2-SHA512."
                onSuccess()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    /// Loads 4 synthetic sample credentials so users can explore Watchtower & Guided Rotation
    /// without exporting real personal passwords first.
    public func loadSampleDemoCredentials() {
        errorMessage = nil
        isBusy = true
        let strongPw = (try? PasswordGenerator.generatePassword()) ?? "Tr0p!cal-M0unt@in-94#Kite"
        let samples: [VaultItem] = [
            VaultItem(
                title: "Demo Social (Compromised)",
                urlString: "https://github.com",
                username: "demo@example.com",
                password: "password123",
                notes: "Sample weak/common breached password for testing Guided Rotation.",
                sourceLabel: "Demo Sample"
            ),
            VaultItem(
                title: "Demo Forum (Reused + HTTP)",
                urlString: "http://forum.example.com",
                username: "demo@example.com",
                password: "ReusedDemoPassword!2024",
                notes: "Reused password over unencrypted HTTP.",
                sourceLabel: "Demo Sample"
            ),
            VaultItem(
                title: "Demo Store (Reused)",
                urlString: "https://shop.example.com",
                username: "demo@example.com",
                password: "ReusedDemoPassword!2024",
                notes: "Shares password with Demo Forum.",
                sourceLabel: "Demo Sample"
            ),
            VaultItem(
                title: "Demo Banking (Healthy)",
                urlString: "https://bank.example.com",
                username: "demo@example.com",
                password: strongPw,
                notes: "Strong unique password with 2FA enabled.",
                otpAuthURI: "otpauth://totp/DemoBank:demo@example.com?secret=JBSWY3DPEHPK3PXP",
                sourceLabel: "Demo Sample"
            ),
        ]
        Task {
            do {
                try await store.upsertItems(samples)
                try await self.reloadUnlockedItems()
                self.statusMessage = "Added 4 sample credentials — inspect Watchtower alerts and try Guided Rotation."
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    public func saveRSAEnvelopeToFile() {
        guard let json = rsaRecoveryEnvelopeJSON else { return }
        let panel = NSSavePanel()
        panel.title = "Save RSA-4096 Recovery Envelope (.msrecovery)"
        panel.nameFieldStringValue = "MacSweep-Recovery.msrecovery"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try Data(json.utf8).write(to: url, options: .atomic)
            statusMessage = "Saved Recovery Envelope to \(url.lastPathComponent). Store the Private Key PEM separately offline."
        } catch {
            errorMessage = "Could not save recovery file: \(error.localizedDescription)"
        }
    }

    public func loadRSAEnvelopeFromFile() -> String? {
        let panel = NSOpenPanel()
        panel.title = "Select RSA-4096 Recovery Envelope (.msrecovery)"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    public func deleteItem(_ item: VaultItem) {
        isBusy = true
        Task {
            do {
                try await store.deleteItem(id: item.id)
                try await self.reloadUnlockedItems()
                self.statusMessage = "Removed '\(item.title)' from encrypted vault."
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = String(describing: error)
            }
            self.isBusy = false
        }
    }

    // MARK: - Watchtower Audit (Offline + Opt-In k-Anonymity)

    public func runWatchtowerAudit() async {
        guard isUnlocked else { return }
        isBusy = true
        errorMessage = nil

        let currentItems = items
        let onlineOptIn = allowOnlineKAnonymity

        do {
            // Compute blinded HMAC reuse tags inside the unlocked vault actor so Watchtower never compares plaintext.
            var reuseTags: [String: String] = [:]
            for item in currentItems {
                if reuseTags[item.password] == nil {
                    reuseTags[item.password] = try await store.reuseKeyFingerprint(for: item.password)
                }
            }
            let tagSnapshot = reuseTags

            let auditor = WatchtowerAuditor()
            let summary = try await auditor.audit(
                items: currentItems,
                reuseTagProvider: { pw in tagSnapshot[pw] ?? WatchtowerAuditor.defaultSHA256ReuseTag(pw) },
                allowOnlineKAnonymity: onlineOptIn
            )

            // Persist breach counts discovered via opt-in k-Anonymity onto the encrypted items.
            if onlineOptIn {
                var updatedItems: [VaultItem] = []
                for audit in summary.itemAudits {
                    if var item = currentItems.first(where: { $0.id == audit.itemID }),
                       let count = audit.breachCount
                    {
                        if item.knownBreachCount != count {
                            item.knownBreachCount = count
                            item.lastBreachCheckedAt = summary.auditedAt
                            if count > 0 {
                                item.rotationStatus = .needsRotation
                            }
                            updatedItems.append(item)
                        }
                    }
                }
                if !updatedItems.isEmpty {
                    try await store.upsertItems(updatedItems)
                    try await self.reloadUnlockedItems()
                }
            }

            self.watchtowerSummary = summary
        } catch {
            self.errorMessage = "Watchtower audit failed: \(error)"
        }
        self.isBusy = false
    }

    // MARK: - Guided Compromised Password Rotation & Concealed Clipboard

    public func generateFreshRotationPassword() {
        do {
            let pw: String
            if rotationUsePassphrase {
                pw = try PasswordGenerator.generatePassphrase(wordCount: 6, separator: "-", capitalize: true, includeDigit: true)
            } else {
                pw = try PasswordGenerator.generatePassword(
                    options: PasswordGenerationOptions(
                        length: max(14, min(64, rotationLength)),
                        includeUppercase: true,
                        includeLowercase: true,
                        includeDigits: true,
                        includeSymbols: true,
                        excludeAmbiguous: true
                    )
                )
            }
            generatedCandidatePassword = pw
            generatedPasswordStrength = PasswordStrengthAnalyzer.analyze(pw)
        } catch {
            errorMessage = "CSPRNG generation failed: \(error)"
        }
    }

    public func copySecretConcealed(_ secret: String, label: String = "Password") {
        let secs = store.policy.clipboardClearSeconds
        clipboard.copySecret(secret, clearAfterSeconds: secs)
        statusMessage = "Copied \(label) to concealed clipboard (auto-clears in \(Int(secs))s; hidden from clipboard managers)."
    }

    public func openChangePasswordPage(for item: VaultItem) {
        guard let url = PasswordRotationAdvisor.changePasswordURL(for: item.urlString) else {
            errorMessage = "No valid HTTPS URL available for '\(item.title)'."
            return
        }
        NSWorkspace.shared.open(url)
        statusMessage = "Opened \(url.absoluteString) in your browser. Paste your new password there, then click 'Save Rotated Password'."
    }

    public func commitRotatedPassword(for item: VaultItem, newPassword: String, reason: String = "Watchtower compromised/weak password rotation") {
        let trimmed = newPassword
        guard !trimmed.isEmpty else {
            errorMessage = "Generate or enter a new password first."
            return
        }
        isBusy = true
        errorMessage = nil

        Task {
            do {
                _ = try await store.rotatePassword(itemID: item.id, newPassword: trimmed, reason: reason)
                self.generatedCandidatePassword = ""
                self.generatedPasswordStrength = nil
                try await self.reloadUnlockedItems()
                self.statusMessage = "Rotated password for '\(item.title)' — previous password archived safely in encrypted history."
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = "Rotation save failed: \(error)"
            }
            self.isBusy = false
        }
    }

    // MARK: - RSA-4096-OAEP-SHA256 Hybrid Recovery Kit

    public func generateRSA4096RecoveryKit() {
        isBusy = true
        errorMessage = nil

        Task {
            do {
                let bundle = try await store.exportRSARecoveryBundle(keySizeBits: 4096)
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .iso8601
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                let data = try encoder.encode(bundle.envelope)
                self.rsaRecoveryEnvelopeJSON = String(data: data, encoding: .utf8)
                self.rsaRecoveryPrivateKeyPEM = bundle.privateKeyPEM
                self.showRSARecoverySheet = true
                self.statusMessage = "Generated RSA-4096-OAEP-SHA256 Emergency Recovery Kit (keep offline in a secure place)."
            } catch {
                self.errorMessage = "RSA-4096 recovery export failed: \(error)"
            }
            self.isBusy = false
        }
    }

    public func recoverVaultWithRSAKey(envelopeJSON: String, privateKeyPEM: String, newMasterPassword: String) {
        isBusy = true
        errorMessage = nil

        Task {
            do {
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                let envelope = try decoder.decode(RSARecoveryEnvelope.self, from: Data(envelopeJSON.utf8))
                let newSecretKey = try await store.recoverVaultUsingRSA(
                    envelope: envelope,
                    privateKeyPEM: privateKeyPEM,
                    newMasterPassword: newMasterPassword
                )
                self.newlyCreatedSecretKey = newSecretKey
                self.isUnlocked = true
                self.showRSARestoreSheet = false
                try await self.reloadUnlockedItems()
                self.startIdleAutoLockMonitor()
                self.statusMessage = "Vault recovered via RSA-4096-OAEP-SHA256! Save your new Secret Key."
                await self.runWatchtowerAudit()
            } catch {
                self.errorMessage = "RSA recovery failed: \(error)"
            }
            self.isBusy = false
        }
    }
}
