import AppKit
import Foundation
import Testing
import VaultCore

@Suite("Bank-Grade Audit: VaultCore Adversarial Crypto, Network & Session Tests")
struct BankAuditVaultTests {

    private func makeIsolatedDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("MacSweepBankVaultAudit-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func removeDirectory(_ dir: URL) {
        try? FileManager.default.removeItem(at: dir)
    }

    // MARK: - 1. Enforced Automatic Idle Auto-Lock, Throttled Password Change & Safe Breach Merge

    @Test("Idle auto-lock is enforced automatically inside listItems(), changeMasterPassword enforces backoff, empty/whitespace passwords rejected, and recordBreachCounts never resurrects deleted/rotated items")
    func idleAutoLockThrottledChangeAndSafeBreachMerge() async throws {
        let dir = try makeIsolatedDirectory()
        defer { removeDirectory(dir) }

        let shortIdlePolicy = VaultSecurityPolicy(
            pbkdf2Iterations: 10_000,
            autoLockIdleSeconds: 0.2,
            clipboardClearSeconds: 30,
            minimumMasterPasswordLength: 10
        )
        let keychain = InMemoryVaultKeychainStore()
        let store = EncryptedVaultStore(
            vaultFileURL: dir.appendingPathComponent("vault.msvault"),
            policy: shortIdlePolicy,
            keychain: keychain,
            biometrics: MockBiometricAuthProvider()
        )

        // 1. Whitespace-only Master Password rejected.
        do {
            _ = try await store.initializeVault(masterPassword: "            ", enableBiometricUnlock: false)
            Issue.record("Expected whitespace-only master password to be rejected")
        } catch VaultError.invalidMasterPassword {
            // Expected
        }

        let masterPassword = "BankAudit-Master-Password-2026!"
        let created = try await store.initializeVault(masterPassword: masterPassword, enableBiometricUnlock: false)

        let itemKeep = VaultItem(title: "KeepMe", urlString: "https://keep.example", username: "u1", password: "OldPassword-Keep-1!")
        let itemDelete = VaultItem(title: "DeleteMe", urlString: "https://del.example", username: "u2", password: "OldPassword-Del-2!")
        let itemRotate = VaultItem(title: "RotateMe", urlString: "https://rot.example", username: "u3", password: "OldPassword-Rot-3!")
        try await store.upsertItems([itemKeep, itemDelete, itemRotate])

        // 2. Empty newPassword rejected by rotatePassword.
        do {
            _ = try await store.rotatePassword(itemID: itemRotate.id, newPassword: "", reason: "Empty test")
            Issue.record("Expected empty newPassword in rotatePassword to fail")
        } catch VaultError.cryptoFailure {
            // Expected
        }

        // 3. Delete itemDelete & rotate itemRotate, then apply stale Watchtower updates via recordBreachCounts.
        try await store.deleteItem(id: itemDelete.id)
        let freshPassword = "Fresh-Rotated-Strong-Password-99!"
        _ = try await store.rotatePassword(itemID: itemRotate.id, newPassword: freshPassword, reason: "Rotated")

        let checkTime = Date()
        try await store.recordBreachCounts([
            itemKeep.id: (password: itemKeep.password, count: 42, checkedAt: checkTime),
            itemDelete.id: (password: itemDelete.password, count: 999, checkedAt: checkTime),
            itemRotate.id: (password: itemRotate.password, count: 777, checkedAt: checkTime), // stale password!
        ])

        let currentItems = try await store.listItems()
        #expect(currentItems.count == 2)
        #expect(!currentItems.contains(where: { $0.id == itemDelete.id }))

        let updatedKeep = try #require(currentItems.first(where: { $0.id == itemKeep.id }))
        #expect(updatedKeep.knownBreachCount == 42)
        #expect(updatedKeep.rotationStatus == .needsRotation)

        let updatedRotate = try #require(currentItems.first(where: { $0.id == itemRotate.id }))
        #expect(updatedRotate.password == freshPassword)
        #expect(updatedRotate.knownBreachCount == 0)
        #expect(updatedRotate.rotationStatus == .rotated)

        // 4. Wait past autoLockIdleSeconds (0.2s) and call listItems() WITHOUT calling checkIdleAutoLock() first.
        try await Task.sleep(for: .milliseconds(300))
        await #expect(throws: VaultError.vaultLocked) {
            _ = try await store.listItems()
        }
        #expect(await store.isUnlocked == false)

        // 5. Re-unlock and verify 3 wrong currentPasswords on changeMasterPassword trigger rateLimited.
        try await store.unlock(masterPassword: masterPassword, secretKeyOverride: created.secretKey)
        for attempt in 1...3 {
            await #expect(throws: VaultError.authenticationFailed) {
                try await store.changeMasterPassword(
                    currentPassword: "WrongCurrent-\(attempt)!",
                    newPassword: "NewStrongMasterPassword-2026!"
                )
            }
        }
        do {
            try await store.changeMasterPassword(
                currentPassword: masterPassword,
                newPassword: "NewStrongMasterPassword-2026!"
            )
            Issue.record("Expected VaultError.rateLimited after 3 failed changeMasterPassword attempts")
        } catch VaultError.rateLimited(let retryAfter) {
            #expect(retryAfter > 0)
        }
    }

    // MARK: - 2. ConcealedClipboard Lock-Clear & CurrentHostOnly Invariant

    @Test("ConcealedClipboard.clearNowIfUnchanged() clears copied secrets on lock while preserving user-overwritten pasteboard contents")
    func concealedClipboardClearsOnLockUnlessUserOverwrote() throws {
        let privateBoard = NSPasteboard.withUniqueName()
        defer { privateBoard.releaseGlobally() }

        let clipboard = ConcealedClipboard(pasteboard: privateBoard)
        let secret = "Super-Secret-Bank-Audit-Pass-99!"
        clipboard.copySecret(secret, clearAfterSeconds: 60)

        #expect(privateBoard.string(forType: .string) == secret)
        #expect(privateBoard.types?.contains(ConcealedClipboard.concealedType) == true)
        #expect(privateBoard.types?.contains(ConcealedClipboard.transientType) == true)
        #expect(privateBoard.types?.contains(ConcealedClipboard.autoGeneratedType) == true)

        // Simulate vault lock / screen lock / app quit -> clipboard MUST clear immediately.
        clipboard.clearNowIfUnchanged()
        #expect(privateBoard.string(forType: .string) == nil)

        // Copy secret again, then simulate user copying something else -> clearNowIfUnchanged MUST preserve user's new text.
        clipboard.copySecret(secret, clearAfterSeconds: 60)
        privateBoard.clearContents()
        privateBoard.setString("UserCopiedSomethingElse", forType: .string)
        clipboard.clearNowIfUnchanged()
        #expect(privateBoard.string(forType: .string) == "UserCopiedSomethingElse")
    }

    // MARK: - 3. HIBP Transport Redirect Blocking, 512 KB Size Cap & HTTP 429 Rejection

    @Test("URLSessionHIBPTransport blocks HTTP 302 redirects, enforces 512 KB streaming response cap, and rejects HTTP 429")
    func hibpTransportBlocksRedirectsOversizedResponsesAnd429() async throws {
        // 1. HTTP 302 Redirect -> MUST fail closed (zero redirect follow to evil host!).
        let redirectSession = BankAuditStubURLProtocol.makeSession(handler: { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 302,
                httpVersion: "HTTP/1.1",
                headerFields: ["Location": "https://evil.example/steal"]
            )!
            return (response, Data())
        })
        let redirectTransport = URLSessionHIBPTransport(session: redirectSession)
        do {
            _ = try await redirectTransport.fetchRange(prefix: "5BAA6", addPadding: true)
            Issue.record("Expected HTTP 302 redirect to fail closed with breachCheckFailed")
        } catch VaultError.breachCheckFailed {
            // Expected — redirect was NOT followed and status 302 was rejected.
        }

        // 2. Oversized >512 KB response -> MUST abort and fail closed.
        let oversizedPayload = Data(repeating: UInt8(ascii: "A"), count: 600_000)
        let oversizedSession = BankAuditStubURLProtocol.makeSession(handler: { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "text/plain"]
            )!
            return (response, oversizedPayload)
        })
        let oversizedTransport = URLSessionHIBPTransport(session: oversizedSession)
        do {
            _ = try await oversizedTransport.fetchRange(prefix: "5BAA6", addPadding: true)
            Issue.record("Expected >512 KB response to be rejected")
        } catch let VaultError.breachCheckFailed(detail) {
            #expect(detail.localizedCaseInsensitiveContains("maximum allowed size") || detail.localizedCaseInsensitiveContains("512"))
        }

        // 3. HTTP 429 Too Many Requests -> MUST fail closed.
        let throttledSession = BankAuditStubURLProtocol.makeSession(handler: { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 429,
                httpVersion: "HTTP/1.1",
                headerFields: ["Retry-After": "10"]
            )!
            return (response, Data("rate limited".utf8))
        })
        let throttledTransport = URLSessionHIBPTransport(session: throttledSession)
        do {
            _ = try await throttledTransport.fetchRange(prefix: "5BAA6", addPadding: true)
            Issue.record("Expected HTTP 429 to fail closed")
        } catch let VaultError.breachCheckFailed(detail) {
            #expect(detail.contains("429"))
        }
    }

    // MARK: - 4. CSV Importer Size Cap, O_NOFOLLOW Symlink Rejection & BiDi Sanitization

    @Test("PasswordCSVImporter rejects >20 MB in-memory data, rejects symlinked CSV files, and strips BiDi controls from metadata while keeping password verbatim")
    func csvImporterDoSLimitsSymlinkRejectionAndBiDiSanitization() throws {
        // 1. >20 MB in-memory Data rejected immediately.
        let hugeData = Data(repeating: UInt8(ascii: "a"), count: (20 * 1024 * 1024) + 1)
        do {
            _ = try PasswordCSVImporter.parse(csvData: hugeData)
            Issue.record("Expected oversized parse(csvData:) input to fail")
        } catch VaultError.invalidImportFormat {
            // Expected
        }

        // 2. Symlinked CSV file rejected via O_NOFOLLOW.
        let dir = try makeIsolatedDirectory()
        defer { removeDirectory(dir) }
        let realCSV = dir.appendingPathComponent("real.csv")
        let csvBody = "Title,URL,Username,Password,Notes,OTPAuth\nExample,https://example.com,alice@example.com,StrongPass!99,Note,\n"
        try Data(csvBody.utf8).write(to: realCSV)

        let symlinkCSV = dir.appendingPathComponent("linked.csv")
        try FileManager.default.createSymbolicLink(at: symlinkCSV, withDestinationURL: realCSV)
        do {
            _ = try PasswordCSVImporter.importFile(at: symlinkCSV)
            Issue.record("Expected symlinked CSV import to be rejected via O_NOFOLLOW")
        } catch VaultError.invalidImportFormat {
            // Expected
        }

        // 3. Unicode BiDi override stripped from title/username while password stays verbatim.
        let bidiCSV = "name,url,username,password,note\nBank\u{202E}Spoof,https://bank.example,user\u{202E}@bank.example,  KeepMeExact!99  ,Clean\u{202E}Note\n"
        let parsed = try PasswordCSVImporter.parse(csvData: Data(bidiCSV.utf8))
        #expect(parsed.items.count == 1)
        #expect(!parsed.items[0].title.contains("\u{202E}"))
        #expect(!parsed.items[0].username.contains("\u{202E}"))
        #expect(!parsed.items[0].notes.contains("\u{202E}"))
        #expect(parsed.items[0].password == "  KeepMeExact!99  ")
    }

    // MARK: - 5. PasswordRotationAdvisor & VaultItem.normalizedDomain Spoofing Defense

    @Test("PasswordRotationAdvisor and VaultItem.normalizedDomain reject userinfo @ spoofing, IPv4, weird ports, percent-encoded hosts, Punycode, and BiDi chars")
    func rotationAdvisorAndNormalizedDomainRejectPhishingAndSpoofing() {
        let maliciousInputs = [
            "https://accounts.google.com@evil.example/login",
            "accounts.google.com@evil.example",
            "http://127.0.0.1:8080/admin",
            "https://169.254.169.254/latest",
            "https://192.168.1.1/login",
            "https://0x7f.0.0.1/login",
            "https://example.com:8443/login",
            "https://example.com:0/login",
            "https://%65%76%69%6c.com/login",
            "https://xn--80ak6aa92e.com/login",
            "https://-bad-.example.com/login",
            "https://printer.local/admin",
            "https://evil.example/\u{0000}test",
            "https://\u{202E}moc.elgoog/login",
        ]

        for input in maliciousInputs {
            #expect(
                PasswordRotationAdvisor.changePasswordURL(for: input) == nil,
                "Expected malicious input '\(input)' to be rejected by PasswordRotationAdvisor"
            )
        }

        // "www.com" must NOT strip "www." into broken "com".
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://www.com/login")?.absoluteString
                == "https://www.com/.well-known/change-password"
        )

        // VaultItem.normalizedDomain rejects javascript://, file://, userinfo @, and Punycode.
        for badURL in [
            "javascript://google.com/%0aalert(1)",
            "file://google.com/etc/passwd",
            "https://google.com@evil.example/login",
            "https://xn--80ak6aa92e.com/login",
        ] {
            let item = VaultItem(title: "Test", urlString: badURL, username: "u", password: "p")
            #expect(item.normalizedDomain == nil, "Expected normalizedDomain nil for '\(badURL)', got '\(String(describing: item.normalizedDomain))'")
        }
    }

    // MARK: - 6. RSA DEK Rotation on Recovery, Strict PEM Validation & Duplicate ID Rejection

    @Test("Strict PEM rejects PKCS#8 and multi-block PEMs; RSA recovery rotates Vault DEK; duplicate record IDs fail closed")
    func strictPEMRSADEKRotationAndDuplicateRecordIDRejection() async throws {
        // 1. Strict PEM rejections.
        let kp = try VaultCryptoEngine.generateRSAKeyPair(keySizeBits: 2048)

        let pkcs8Fake = kp.privateKeyPEM
            .replacingOccurrences(of: "BEGIN RSA PRIVATE KEY", with: "BEGIN PRIVATE KEY")
            .replacingOccurrences(of: "END RSA PRIVATE KEY", with: "END PRIVATE KEY")
        do {
            _ = try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: pkcs8Fake)
            Issue.record("Expected PKCS#8 PRIVATE KEY header to be rejected")
        } catch VaultError.rsaDecryptionFailed {
            // Expected
        }

        let multiBlock = kp.privateKeyPEM + "\n" + kp.privateKeyPEM
        do {
            _ = try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: multiBlock)
            Issue.record("Expected concatenated multi-block PEM to be rejected")
        } catch VaultError.rsaDecryptionFailed {
            // Expected
        }

        let noisyPEM = kp.privateKeyPEM.replacingOccurrences(of: "\n", with: "\n$$$")
        do {
            _ = try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: noisyPEM)
            Issue.record("Expected corrupted Base64 characters in PEM to be rejected")
        } catch VaultError.rsaDecryptionFailed {
            // Expected
        }

        // 2. RSA recovery rotates Vault DEK & clears old rsaRecoveryEnvelope from disk.
        let dir = try makeIsolatedDirectory()
        defer { removeDirectory(dir) }
        let vaultURL = dir.appendingPathComponent("vault.msvault")

        let store = EncryptedVaultStore(
            vaultFileURL: vaultURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        _ = try await store.initializeVault(masterPassword: "Initial-RSA-Master-2026!", enableBiometricUnlock: false)
        try await store.upsertItem(VaultItem(title: "Before", urlString: "https://before.example", username: "a", password: "PassBefore!1"))

        let oldBundle = try await store.exportRSARecoveryBundle(keySizeBits: 2048)
        let (oldDEK, _) = try VaultCryptoEngine.unwrapVaultKeyWithRSA(envelope: oldBundle.envelope, privateKey: try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: oldBundle.privateKeyPEM))
        let oldDEKBytes = oldDEK.copyData()
        oldDEK.wipe()

        await store.lock()
        let newSecret = try await store.recoverVaultUsingRSA(
            envelope: oldBundle.envelope,
            privateKeyPEM: oldBundle.privateKeyPEM,
            newMasterPassword: "Recovered-RSA-Master-2026!"
        )
        let postRecoveryFile = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vaultURL))
        #expect(postRecoveryFile.rsaRecoveryEnvelope == nil)

        // Export a fresh recovery kit and confirm the underlying Vault DEK actually rotated!
        let newBundle = try await store.exportRSARecoveryBundle(keySizeBits: 2048)
        let (newDEK, _) = try VaultCryptoEngine.unwrapVaultKeyWithRSA(envelope: newBundle.envelope, privateKey: try VaultCryptoEngine.parseRSAPrivateKey(fromPEM: newBundle.privateKeyPEM))
        let newDEKBytes = newDEK.copyData()
        newDEK.wipe()
        #expect(newDEKBytes != oldDEKBytes)

        // 3. Inject duplicate record.id into vault.msvault -> unlock MUST fail closed with authenticationFailed.
        await store.lock()
        var dupFile = try JSONDecoder().decode(EncryptedVaultFile.self, from: Data(contentsOf: vaultURL))
        #expect(dupFile.items.count == 1)
        dupFile.items.append(dupFile.items[0])
        try JSONEncoder().encode(dupFile).write(to: vaultURL)

        let dupCheckStore = EncryptedVaultStore(
            vaultFileURL: vaultURL,
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        await #expect(throws: VaultError.authenticationFailed) {
            try await dupCheckStore.unlock(masterPassword: "Recovered-RSA-Master-2026!", secretKeyOverride: newSecret)
        }
    }
}

private final class LockedHandlerMap: @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest) -> (HTTPURLResponse, Data)
    private let lock = NSLock()
    private var storage: [String: Handler] = [:]

    func set(_ handler: @escaping Handler, for token: String) {
        lock.withLock { storage[token] = handler }
    }

    func get(for token: String) -> Handler? {
        lock.withLock { storage[token] }
    }
}

private final class BankAuditStubURLProtocol: URLProtocol, @unchecked Sendable {
    private static let handlers = LockedHandlerMap()

    static func makeSession(handler: @escaping LockedHandlerMap.Handler) -> URLSession {
        let token = UUID().uuidString
        handlers.set(handler, for: token)
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [BankAuditStubURLProtocol.self]
        config.httpAdditionalHeaders = ["X-MacSweep-Audit-Token": token]
        return URLSession(configuration: config)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let token = request.value(forHTTPHeaderField: "X-MacSweep-Audit-Token") ?? ""
        guard let handler = Self.handlers.get(for: token) else {
            client?.urlProtocol(self, didFailWithError: URLError(.unknown))
            return
        }
        let (response, data) = handler(request)
        if (300...399).contains(response.statusCode),
           let location = response.value(forHTTPHeaderField: "Location"),
           let redirectURL = URL(string: location)
        {
            var redirected = URLRequest(url: redirectURL)
            redirected.httpMethod = "GET"
            client?.urlProtocol(self, wasRedirectedTo: redirected, redirectResponse: response)
            // Note: URLSession delegate calls completionHandler(nil), cancelling redirection and delivering the 3xx response!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if !data.isEmpty {
            client?.urlProtocol(self, didLoad: data)
        }
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
