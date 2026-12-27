import AppKit
import Darwin
import Foundation
import Observation
import SafetyCore
import VaultCore

/// Observable MainActor state driving the encrypted Password Vault, Watchtower Auditor,
/// Explicit CSV Importer, Guided Rotation, and RSA-4096 Emergency Recovery Kit.
@Observable
@MainActor
public final class VaultViewModel {
    private static let maxRecoveryEnvelopeBytes = 1_048_576 // 1 MB

    public var isInitialized: Bool = false
    public var isUnlocked: Bool = false
    public var isBusy: Bool = false
    public var vaultID: UUID?

    // Setup / Unlock form state (cleared immediately after use)
    public var masterPasswordInput: String = ""
    public var confirmPasswordInput: String = ""
    public var secretKeyOverrideInput: String = ""
    public var enableTouchIDOnCreate: Bool = false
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
    private var sessionEpoch: UInt64 = 0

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
        let canUseBiometrics = biometrics.canEvaluateBiometrics()
        self.biometricsAvailable = canUseBiometrics
        self.enableTouchIDOnCreate = canUseBiometrics
        self.isInitialized = FileManager.default.fileExists(atPath: vaultFile.path)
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
        sessionEpoch &+= 1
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
                guard !Task.isCancelled else { break }
                guard let self, self.isUnlocked else { break }
                if await self.store.checkIdleAutoLock() {
                    self.sessionEpoch &+= 1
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
        guard !isBusy else { return }
        errorMessage = nil
        statusMessage = nil

        let pw = masterPasswordInput
        let confirm = confirmPasswordInput
        let useTouchID = enableTouchIDOnCreate
        let canUseBiometrics = biometricsAvailable
        masterPasswordInput = ""
        confirmPasswordInput = ""
        secretKeyOverrideInput = ""

        guard pw == confirm else {
            errorMessage = "Master passwords do not match."
            return
        }

        sessionEpoch &+= 1
        let epoch = sessionEpoch
        isBusy = true

        Task {
            defer { self.isBusy = false }
            do {
                let created = try await store.initializeVault(
                    masterPassword: pw,
                    enableBiometricUnlock: useTouchID && canUseBiometrics
                )
                guard self.sessionEpoch == epoch else {
                    await store.lock()
                    return
                }
                self.newlyCreatedSecretKey = created.secretKey
                self.vaultID = created.vaultID
                self.isInitialized = true
                self.isUnlocked = true
                self.items = []
                self.startIdleAutoLockMonitor()
                self.statusMessage = "Encrypted vault initialized with 2SKD (600,000-round PBKDF2-SHA512 + AES-256-GCM). Save your Secret Key!"
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    public func unlockWithMasterPassword() {
        guard !isBusy else { return }
        errorMessage = nil
        statusMessage = nil
        let pw = masterPasswordInput
        let secretOverride = secretKeyOverrideInput.trimmingCharacters(in: .whitespacesAndNewlines)
        masterPasswordInput = ""
        confirmPasswordInput = ""
        secretKeyOverrideInput = ""

        sessionEpoch &+= 1
        let epoch = sessionEpoch
        isBusy = true

        Task {
            defer { self.isBusy = false }
            do {
                try await store.unlock(
                    masterPassword: pw,
                    secretKeyOverride: secretOverride.isEmpty ? nil : secretOverride
                )
                guard self.sessionEpoch == epoch else {
                    await store.lock()
                    return
                }
                self.isUnlocked = true
                self.vaultID = await store.vaultID
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.startIdleAutoLockMonitor()
                self.statusMessage = "Vault unlocked via 2SKD Master Password + device Secret Key."
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    public func unlockWithTouchID() {
        guard !isBusy else { return }
        errorMessage = nil
        statusMessage = nil
        masterPasswordInput = ""
        confirmPasswordInput = ""
        secretKeyOverrideInput = ""

        sessionEpoch &+= 1
        let epoch = sessionEpoch
        isBusy = true

        Task {
            defer { self.isBusy = false }
            do {
                try await store.unlockWithBiometrics()
                guard self.sessionEpoch == epoch else {
                    await store.lock()
                    return
                }
                self.isUnlocked = true
                self.vaultID = await store.vaultID
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.startIdleAutoLockMonitor()
                self.statusMessage = "Vault unlocked with Touch ID / macOS authentication."
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    public func lockVault(reason: String = "Vault locked — keys wiped from memory.") async {
        sessionEpoch &+= 1
        idleTimerTask?.cancel()
        idleTimerTask = nil
        clearInMemorySecrets()
        await store.lock()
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
        showRSARecoverySheet = false
        pendingImportedCSVURL = nil
        lastImportSummary = nil
        clipboard.clearNowIfUnchanged()
    }

    private func reloadUnlockedItems(expectedEpoch: UInt64? = nil) async throws {
        let fetched = try await store.listItems()
        if let expectedEpoch, (!self.isUnlocked || self.sessionEpoch != expectedEpoch) {
            return
        }
        self.items = fetched.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        if self.selectedItemID == nil || !self.items.contains(where: { $0.id == self.selectedItemID }) {
            self.selectedItemID = self.items.first?.id
        }
    }

    // MARK: - Explicit User-Selected CSV Import (Zero Silent Scraping)

    public func presentCSVImportPanel(format: ImportSourceFormat = .autoDetect) {
        guard !isBusy else { return }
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
        guard !isBusy, isUnlocked else { return }
        errorMessage = nil
        statusMessage = nil
        let epoch = sessionEpoch
        isBusy = true

        Task {
            defer { self.isBusy = false }
            do {
                let report = try await Task.detached(priority: .userInitiated) {
                    try PasswordCSVImporter.importFile(at: url, format: format)
                }.value
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                try await store.upsertItems(report.items)
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.pendingImportedCSVURL = url
                self.lastImportSummary = "Imported \(report.items.count) credential(s) from \(report.detectedFormat.rawValue) (\(report.skippedRowCount) skipped)."
                self.statusMessage = self.lastImportSummary
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    /// Moves the user's temporary plaintext CSV export to macOS Trash after encrypted import,
    /// validating it is a regular `.csv` file outside all protected system/credential/vault paths.
    public func trashTemporaryImportedCSV() {
        guard let url = pendingImportedCSVURL else { return }
        errorMessage = nil
        let resolvedPath = url.path

        guard url.pathExtension.lowercased() == "csv" else {
            errorMessage = "Blocked: only temporary .csv export files can be moved to Trash from the vault banner."
            pendingImportedCSVURL = nil
            return
        }

        let statInfo: POSIXStatInfo
        switch POSIXInspector.lstatPath(resolvedPath) {
        case .success(let info):
            statInfo = info
        case .failure(let err):
            errorMessage = "Could not inspect CSV file before trashing: \(err.description)"
            return
        }

        guard statInfo.entryType == .regularFile else {
            errorMessage = "Blocked: refusing to trash non-regular file or symlink '\(url.lastPathComponent)'."
            pendingImportedCSVURL = nil
            return
        }

        let homeDir = FileManager.default.homeDirectoryForCurrentUser.path
        let vaultDir = vaultDirectoryURL.path
        let appSupportDir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/MacSweep").path
        if PathCanonicalizer.isEqualOrInside(path: resolvedPath, prefix: vaultDir)
            || PathCanonicalizer.isEqualOrInside(path: resolvedPath, prefix: appSupportDir)
        {
            errorMessage = "Blocked: refusing to trash files inside MacSweep vault or application storage."
            pendingImportedCSVURL = nil
            return
        }

        let blocklist = HardBlocklist(
            homeDirectory: homeDir,
            allowedRoots: [url.deletingLastPathComponent().path],
            auditLogDirectory: vaultDir
        )
        if let reason = blocklist.evaluate(path: resolvedPath, stat: statInfo) {
            errorMessage = "Blocked moving '\(url.lastPathComponent)' to Trash: \(reason.description)"
            pendingImportedCSVURL = nil
            return
        }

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

    public func addManualItem(
        title: String,
        urlString: String,
        username: String,
        password: String,
        notes: String,
        otpAuthURI: String?,
        onSuccess: (@MainActor () -> Void)? = nil
    ) {
        guard !isBusy, isUnlocked else { return }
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
        let epoch = sessionEpoch
        isBusy = true
        Task {
            defer { self.isBusy = false }
            do {
                try await store.upsertItem(item)
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.selectedItemID = item.id
                self.statusMessage = "Saved '\(item.title)' encrypted with AES-256-GCM."
                onSuccess?()
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    public func updateExistingItem(
        _ original: VaultItem,
        title: String,
        urlString: String,
        username: String,
        notes: String,
        otpAuthURI: String?,
        onSuccess: (@MainActor () -> Void)? = nil
    ) {
        guard !isBusy, isUnlocked else { return }
        errorMessage = nil
        var updated = original
        updated.title = title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? original.title : title
        updated.urlString = urlString
        updated.username = username
        updated.notes = notes
        updated.otpAuthURI = otpAuthURI?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == true ? nil : otpAuthURI
        updated.updatedAt = Date()

        let epoch = sessionEpoch
        isBusy = true
        Task {
            defer { self.isBusy = false }
            do {
                try await store.upsertItem(updated)
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.selectedItemID = updated.id
                self.statusMessage = "Updated '\(updated.title)' encrypted with fresh AES-256-GCM nonce."
                onSuccess?()
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    public func changeMasterPassword(
        currentPassword: String,
        newPassword: String,
        onSuccess: (@MainActor () -> Void)? = nil
    ) {
        guard !isBusy, isUnlocked else { return }
        errorMessage = nil
        let epoch = sessionEpoch
        isBusy = true
        Task {
            defer { self.isBusy = false }
            do {
                try await store.changeMasterPassword(currentPassword: currentPassword, newPassword: newPassword)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.statusMessage = "Master Password updated — vault DEK re-wrapped with fresh 256-bit salt and 600,000-round PBKDF2-SHA512."
                onSuccess?()
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    /// Loads 4 synthetic sample credentials so users can explore Watchtower & Guided Rotation
    /// without exporting real personal passwords first.
    public func loadSampleDemoCredentials() {
        guard !isBusy, isUnlocked else { return }
        errorMessage = nil
        let epoch = sessionEpoch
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
            defer { self.isBusy = false }
            do {
                try await store.upsertItems(samples)
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.statusMessage = "Added 4 sample credentials — inspect Watchtower alerts and try Guided Rotation."
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    public func saveRSAEnvelopeToFile() {
        guard let json = rsaRecoveryEnvelopeJSON else { return }
        errorMessage = nil
        let panel = NSSavePanel()
        panel.title = "Save RSA-4096 Recovery Envelope (.msrecovery)"
        panel.nameFieldStringValue = "MacSweep-Recovery.msrecovery"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try Self.writeFileAtomicallyMode0600(Data(json.utf8), to: url)
            statusMessage = "Saved Recovery Envelope (0600 permissions) to \(url.lastPathComponent). Store the Private Key PEM separately offline."
        } catch {
            errorMessage = "Could not save recovery file: \(error.localizedDescription)"
        }
    }

    public func loadRSAEnvelopeFromFile() -> String? {
        errorMessage = nil
        let panel = NSOpenPanel()
        panel.title = "Select RSA-4096 Recovery Envelope (.msrecovery)"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }

        let fd = url.path.withCString { Darwin.open($0, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC) }
        guard fd >= 0 else {
            let err = POSIXErrno(errno)
            if err.isSymlinkLoopOrNoFollow {
                errorMessage = "Refused to load recovery file: symbolic links are not permitted."
            } else {
                errorMessage = "Could not open recovery file: \(err.description)"
            }
            return nil
        }
        defer { _ = Darwin.close(fd) }

        var st = Darwin.stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            errorMessage = "Could not inspect recovery file: \(POSIXErrno(errno).description)"
            return nil
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            errorMessage = "Selected recovery path is not a regular file."
            return nil
        }
        guard st.st_size >= 0 && st.st_size <= Int64(Self.maxRecoveryEnvelopeBytes) else {
            errorMessage = "Recovery envelope exceeds the maximum allowed size (1 MB)."
            return nil
        }

        var data = Data()
        data.reserveCapacity(Int(st.st_size))
        var chunk = [UInt8](repeating: 0, count: 16_384)
        while true {
            let bytesRead = chunk.withUnsafeMutableBytes { buf -> Int in
                guard let base = buf.baseAddress else { return -1 }
                return Darwin.read(fd, base, buf.count)
            }
            if bytesRead < 0 {
                if errno == EINTR { continue }
                errorMessage = "Could not read recovery file: \(POSIXErrno(errno).description)"
                return nil
            }
            if bytesRead == 0 { break }
            if data.count + bytesRead > Self.maxRecoveryEnvelopeBytes {
                errorMessage = "Recovery envelope exceeds the maximum allowed size (1 MB)."
                return nil
            }
            data.append(contentsOf: chunk[0..<bytesRead])
        }

        guard let text = String(data: data, encoding: .utf8), !text.isEmpty else {
            errorMessage = "Recovery file is empty or not valid UTF-8 text."
            return nil
        }
        return text
    }

    private static func writeFileAtomicallyMode0600(_ data: Data, to destinationURL: URL) throws {
        let parentDir = destinationURL.deletingLastPathComponent()
        let tempName = ".\(destinationURL.lastPathComponent).tmp.\(UUID().uuidString)"
        let tempURL = parentDir.appendingPathComponent(tempName)
        let tempPath = tempURL.path
        let targetPath = destinationURL.path

        let fd = tempPath.withCString {
            Darwin.open($0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        }
        guard fd >= 0 else {
            let err = errno
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: POSIXErrno(err).description]
            )
        }

        var renamed = false
        var fdClosed = false
        defer {
            if !fdClosed {
                _ = Darwin.close(fd)
            }
            if !renamed {
                _ = tempPath.withCString { Darwin.unlink($0) }
            }
        }

        guard Darwin.fchmod(fd, mode_t(0o600)) == 0 else {
            let err = errno
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: "Failed to enforce 0600 permissions: \(POSIXErrno(err).description)"]
            )
        }

        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress, rawBuffer.count > 0 else { return }
            var totalWritten = 0
            while totalWritten < rawBuffer.count {
                let written = Darwin.write(fd, base.advanced(by: totalWritten), rawBuffer.count - totalWritten)
                if written < 0 {
                    let err = errno
                    if err == EINTR { continue }
                    throw NSError(
                        domain: NSPOSIXErrorDomain,
                        code: Int(err),
                        userInfo: [NSLocalizedDescriptionKey: POSIXErrno(err).description]
                    )
                }
                if written == 0 {
                    throw NSError(
                        domain: NSPOSIXErrorDomain,
                        code: Int(EIO),
                        userInfo: [NSLocalizedDescriptionKey: "Short write while saving recovery file"]
                    )
                }
                totalWritten += written
            }
        }

        if Darwin.fcntl(fd, F_FULLFSYNC) != 0 {
            _ = Darwin.fsync(fd)
        }

        guard Darwin.close(fd) == 0 else {
            let err = errno
            fdClosed = true
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: POSIXErrno(err).description]
            )
        }
        fdClosed = true

        guard tempPath.withCString({ t in targetPath.withCString { d in Darwin.rename(t, d) } }) == 0 else {
            let err = errno
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: POSIXErrno(err).description]
            )
        }
        renamed = true

        try? FileManager.default.setAttributes(
            [.posixPermissions: NSNumber(value: 0o600)],
            ofItemAtPath: targetPath
        )
    }

    public func deleteItem(_ item: VaultItem) {
        guard !isBusy, isUnlocked else { return }
        errorMessage = nil
        let epoch = sessionEpoch
        isBusy = true
        Task {
            defer { self.isBusy = false }
            do {
                try await store.deleteItem(id: item.id)
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.statusMessage = "Removed '\(item.title)' from encrypted vault."
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = String(describing: error)
            }
        }
    }

    // MARK: - Watchtower Audit (Offline + Opt-In k-Anonymity)

    public func runWatchtowerAudit() async {
        guard isUnlocked, !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        errorMessage = nil
        await performWatchtowerRefresh(epoch: sessionEpoch)
    }

    private func performWatchtowerRefresh(epoch: UInt64) async {
        guard isUnlocked, sessionEpoch == epoch else { return }
        let currentItems = items
        let onlineOptIn = allowOnlineKAnonymity
        let auditedPasswordsByID: [UUID: String] = Dictionary(
            uniqueKeysWithValues: currentItems.map { ($0.id, $0.password) }
        )

        do {
            // Compute blinded HMAC reuse tags inside the unlocked vault actor so Watchtower never compares plaintext.
            var reuseTags: [String: String] = [:]
            for item in currentItems {
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                if reuseTags[item.password] == nil {
                    reuseTags[item.password] = try await store.reuseKeyFingerprint(for: item.password)
                }
            }
            guard self.isUnlocked, self.sessionEpoch == epoch else { return }
            let tagSnapshot = reuseTags

            let auditor = WatchtowerAuditor()
            let summary = try await auditor.audit(
                items: currentItems,
                reuseTagProvider: { pw in tagSnapshot[pw] ?? WatchtowerAuditor.defaultSHA256ReuseTag(pw) },
                allowOnlineKAnonymity: onlineOptIn
            )

            guard self.isUnlocked, self.sessionEpoch == epoch else { return }

            // Persist breach counts discovered via opt-in k-Anonymity safely via `recordBreachCounts(_:)`
            // so concurrent deletes, edits, or rotations are never overwritten or resurrected.
            if onlineOptIn {
                var updates: [UUID: (password: String, count: Int, checkedAt: Date)] = [:]
                for audit in summary.itemAudits {
                    if let auditedPassword = auditedPasswordsByID[audit.itemID],
                       let count = audit.breachCount
                    {
                        updates[audit.itemID] = (
                            password: auditedPassword,
                            count: count,
                            checkedAt: summary.auditedAt
                        )
                    }
                }
                if !updates.isEmpty {
                    try await store.recordBreachCounts(updates)
                    guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                    try await self.reloadUnlockedItems(expectedEpoch: epoch)
                }
            }

            guard self.isUnlocked, self.sessionEpoch == epoch else { return }
            self.watchtowerSummary = summary
        } catch {
            guard self.isUnlocked, self.sessionEpoch == epoch else { return }
            self.errorMessage = "Watchtower audit failed: \(error)"
        }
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
        guard !isBusy, isUnlocked else { return }
        let trimmed = newPassword
        guard !trimmed.isEmpty else {
            errorMessage = "Generate or enter a new password first."
            return
        }
        let epoch = sessionEpoch
        isBusy = true
        errorMessage = nil

        Task {
            defer { self.isBusy = false }
            do {
                _ = try await store.rotatePassword(itemID: item.id, newPassword: trimmed, reason: reason)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.generatedCandidatePassword = ""
                self.generatedPasswordStrength = nil
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.statusMessage = "Rotated password for '\(item.title)' — previous password archived safely in encrypted history."
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = "Rotation save failed: \(error)"
            }
        }
    }

    // MARK: - RSA-4096-OAEP-SHA256 Hybrid Recovery Kit

    public func generateRSA4096RecoveryKit() {
        guard !isBusy, isUnlocked else { return }
        let epoch = sessionEpoch
        isBusy = true
        errorMessage = nil

        Task {
            defer { self.isBusy = false }
            do {
                let bundle = try await store.exportRSARecoveryBundle(keySizeBits: 4096)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .iso8601
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                let data = try encoder.encode(bundle.envelope)
                self.rsaRecoveryEnvelopeJSON = String(data: data, encoding: .utf8)
                self.rsaRecoveryPrivateKeyPEM = bundle.privateKeyPEM
                self.showRSARecoverySheet = true
                self.statusMessage = "Generated RSA-4096-OAEP-SHA256 Emergency Recovery Kit (keep offline in a secure place)."
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = "RSA-4096 recovery export failed: \(error)"
            }
        }
    }

    public func recoverVaultWithRSAKey(
        envelopeJSON: String,
        privateKeyPEM: String,
        newMasterPassword: String,
        onSuccess: (@MainActor () -> Void)? = nil
    ) {
        guard !isBusy else { return }
        masterPasswordInput = ""
        confirmPasswordInput = ""
        secretKeyOverrideInput = ""
        errorMessage = nil

        sessionEpoch &+= 1
        let epoch = sessionEpoch
        isBusy = true

        Task {
            defer { self.isBusy = false }
            do {
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                let envelope = try decoder.decode(RSARecoveryEnvelope.self, from: Data(envelopeJSON.utf8))
                let newSecretKey = try await store.recoverVaultUsingRSA(
                    envelope: envelope,
                    privateKeyPEM: privateKeyPEM,
                    newMasterPassword: newMasterPassword
                )
                guard self.sessionEpoch == epoch else {
                    await store.lock()
                    return
                }
                self.newlyCreatedSecretKey = newSecretKey
                self.isInitialized = true
                self.isUnlocked = true
                self.vaultID = await store.vaultID
                self.showRSARestoreSheet = false
                try await self.reloadUnlockedItems(expectedEpoch: epoch)
                guard self.isUnlocked, self.sessionEpoch == epoch else { return }
                self.startIdleAutoLockMonitor()
                self.statusMessage = "Vault recovered via RSA-4096-OAEP-SHA256! Save your new Secret Key."
                onSuccess?()
                await self.performWatchtowerRefresh(epoch: epoch)
            } catch {
                guard self.sessionEpoch == epoch else { return }
                self.errorMessage = "RSA recovery failed: \(error)"
            }
        }
    }
}
