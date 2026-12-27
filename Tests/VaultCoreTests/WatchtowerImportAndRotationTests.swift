import Foundation
import Testing
import VaultCore

/// Thread-safe mock HIBP k-Anonymity transport that records every outgoing `(prefix, addPadding)` call.
private final class MockRangeLookupTransport: RangeLookupTransport, @unchecked Sendable {
    struct RequestRecord: Sendable, Equatable {
        let prefix: String
        let addPadding: Bool
    }

    private let lock = NSLock()
    private var _requests: [RequestRecord] = []
    private let responsesByPrefix: [String: String]

    var requests: [RequestRecord] {
        lock.withLock { _requests }
    }

    init(responsesByPrefix: [String: String] = [:]) {
        self.responsesByPrefix = responsesByPrefix
    }

    private func recordRequest(prefix: String, addPadding: Bool) {
        lock.withLock {
            _requests.append(RequestRecord(prefix: prefix, addPadding: addPadding))
        }
    }

    func fetchRange(prefix: String, addPadding: Bool) async throws -> String {
        recordRequest(prefix: prefix, addPadding: addPadding)
        return responsesByPrefix[prefix] ?? ""
    }
}

@Suite("Watchtower Auditing, HIBP k-Anonymity, CSV Importers, CSPRNG Generator & Guided Rotation")
struct WatchtowerImportAndRotationTests {

    // MARK: - Helpers

    private func makeIsolatedDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("MacSweepWatchtowerTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func removeDirectory(_ dir: URL) {
        try? FileManager.default.removeItem(at: dir)
    }

    // MARK: - 1. HIBP k-Anonymity Strict Privacy Invariant

    @Test("HIBP k-Anonymity sends ONLY 5-char uppercase hex prefixes with Add-Padding, ignores zero-count lines, and deduplicates prefix buckets")
    func hibpKAnonymityStrictPrivacyInvariantAndPrefixDeduplication() async throws {
        // Known SHA-1 vectors:
        // "password" -> 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
        // Deterministic shared 5-char prefix pair:
        // "MacSweepPrefixProbe-955"  -> 90A1A A3A07ECE243E01BA3FD1215BC78045FCD2D
        // "MacSweepPrefixProbe-1198" -> 90A1A 92FA32386BBE4E05E6D3B9228276A94975D
        let pwKnownBreached = "password"
        let pwSharedA = "MacSweepPrefixProbe-955"
        let pwSharedB = "MacSweepPrefixProbe-1198"
        let pwPaddedZeroOnly = "UniqueSafePasswordForZeroPaddingCheck!99"

        let (prefixKnown, suffixKnown) = HIBPKAnonymityClient.sha1PrefixAndSuffix(for: pwKnownBreached)
        #expect(prefixKnown == "5BAA6")
        #expect(suffixKnown == "1E4C9B93F3F0682250B6CF8331B7EE68FD8")

        let (prefixA, suffixA) = HIBPKAnonymityClient.sha1PrefixAndSuffix(for: pwSharedA)
        let (prefixB, suffixB) = HIBPKAnonymityClient.sha1PrefixAndSuffix(for: pwSharedB)
        #expect(prefixA == "90A1A")
        #expect(prefixB == "90A1A")
        #expect(suffixA != suffixB)

        let (prefixZero, suffixZero) = HIBPKAnonymityClient.sha1PrefixAndSuffix(for: pwPaddedZeroOnly)

        let mockTransport = MockRangeLookupTransport(responsesByPrefix: [
            prefixKnown: """
            00000000000000000000000000000000000:0
            \(suffixKnown):10542817
            FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0
            """,
            "90A1A": """
            \(suffixA):4219
            \(suffixB):0
            11111111111111111111111111111111111:0
            MALFORMED_LINE_WITHOUT_COLON
            SHORT:99
            """,
            prefixZero: """
            \(suffixZero):0
            AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0
            """,
        ])

        let client = HIBPKAnonymityClient(transport: mockTransport)

        // Single lookup: exact match returns exact breach count.
        let knownCount = try await client.checkPassword(pwKnownBreached)
        #expect(knownCount == 10_542_817)

        // Padding line with count == 0 MUST be ignored (returns 0, NOT breached).
        let zeroPaddedCount = try await client.checkPassword(pwPaddedZeroOnly)
        #expect(zeroPaddedCount == 0)

        // Batch lookup: duplicates AND distinct passwords in the SAME 5-char prefix bucket ("90A1A")
        // MUST trigger only ONE fetch per unique 5-char prefix!
        let batchTransport = MockRangeLookupTransport(responsesByPrefix: [
            "90A1A": """
            \(suffixA):4219
            \(suffixB):0
            """,
            prefixKnown: """
            \(suffixKnown):10542817
            """,
        ])
        let batchClient = HIBPKAnonymityClient(transport: batchTransport)
        let batchResults = try await batchClient.checkBatch([
            pwSharedA,
            pwSharedB,
            pwSharedA, // duplicate password
            pwKnownBreached,
            pwKnownBreached, // duplicate password
        ])

        #expect(batchResults[pwSharedA] == 4219)
        #expect(batchResults[pwSharedB] == 0) // count == 0 padding line ignored!
        #expect(batchResults[pwKnownBreached] == 10_542_817)

        // Verify exact prefix deduplication: 5 inputs -> only 2 unique prefix fetches ("90A1A" and "5BAA6").
        #expect(batchTransport.requests.count == 2)
        #expect(Set(batchTransport.requests.map(\.prefix)) == Set(["90A1A", prefixKnown]))

        // Verify strict k-Anonymity privacy invariants across EVERY recorded request from both transports.
        let allRequests = mockTransport.requests + batchTransport.requests
        let allPasswords = [pwKnownBreached, pwSharedA, pwSharedB, pwPaddedZeroOnly]
        let allFullHashes = allPasswords.map {
            let pair = HIBPKAnonymityClient.sha1PrefixAndSuffix(for: $0)
            return pair.prefix + pair.suffix
        }

        #expect(!allRequests.isEmpty)
        for req in allRequests {
            #expect(req.prefix.count == 5)
            #expect(HIBPKAnonymityClient.isValidHexPrefix(req.prefix) == true)
            #expect(req.prefix == req.prefix.uppercased())
            #expect(req.addPadding == true)

            for fullHash in allFullHashes {
                #expect(req.prefix != fullHash)
                #expect(req.prefix.count < fullHash.count)
            }
            for secret in allPasswords {
                #expect(!req.prefix.contains(secret))
            }
        }

        // Prefix validator and production URLSessionHIBPTransport reject invalid prefixes locally before network I/O.
        #expect(HIBPKAnonymityClient.isValidHexPrefix("5BAA6") == true)
        #expect(HIBPKAnonymityClient.isValidHexPrefix("5baa6") == false)
        #expect(HIBPKAnonymityClient.isValidHexPrefix("5BAA") == false)
        #expect(HIBPKAnonymityClient.isValidHexPrefix("5BAA61") == false)
        #expect(HIBPKAnonymityClient.isValidHexPrefix("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8") == false)
        #expect(HIBPKAnonymityClient.isValidHexPrefix("ZZZZZ") == false)

        let prodTransport = URLSessionHIBPTransport()
        do {
            _ = try await prodTransport.fetchRange(prefix: "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", addPadding: true)
            Issue.record("Expected URLSessionHIBPTransport to reject full 40-char SHA-1 prefix locally")
        } catch VaultError.breachCheckFailed {
            // Expected local guard rejection
        }
    }

    // MARK: - 2. Offline PasswordStrengthAnalyzer

    @Test("Offline PasswordStrengthAnalyzer flags common breached passwords and scores 24-char CSPRNG passwords as excellent >= 100 bits")
    func offlinePasswordStrengthAnalyzerClassification() throws {
        // Common breached & l33t/suffix variants MUST be flagged critical/weak AND isCommonBreachedWord == true.
        let breachedPasswords = ["password", "P@ssw0rd123", "qwerty123456", "11111111"]
        for pw in breachedPasswords {
            let report = PasswordStrengthAnalyzer.analyze(pw)
            #expect(report.level <= .weak, "Expected '\(pw)' to be .critical or .weak, got \(report.level)")
            #expect(report.isCommonBreachedWord == true, "Expected '\(pw)' to have isCommonBreachedWord == true")
            #expect(report.estimatedCrackTime == "Instant")
            #expect(!report.warnings.isEmpty)
        }

        // Empty password is .critical with 0 bits.
        let emptyReport = PasswordStrengthAnalyzer.analyze("")
        #expect(emptyReport.level == .critical)
        #expect(emptyReport.entropyBits == 0.0)

        // Pattern detections: keyboard walk, sequential run, repeating pattern, year suffix.
        let walkReport = PasswordStrengthAnalyzer.analyze("qazwsxedc#9")
        #expect(walkReport.warnings.contains { $0.localizedCaseInsensitiveContains("keyboard walk") })

        let repeatReport = PasswordStrengthAnalyzer.analyze("Abc!Abc!Abc!")
        #expect(repeatReport.warnings.contains { $0.localizedCaseInsensitiveContains("repeat") })

        let yearReport = PasswordStrengthAnalyzer.analyze("CobaltHorse2024!")
        #expect(yearReport.warnings.contains { $0.localizedCaseInsensitiveContains("year or date") })

        // 24-char CSPRNG passwords score .excellent with >= 100 bits of entropy.
        for _ in 0..<20 {
            let generated = try PasswordGenerator.generatePassword(options: PasswordGenerationOptions(length: 24))
            let strongReport = PasswordStrengthAnalyzer.analyze(generated)
            #expect(strongReport.level == .excellent)
            #expect(strongReport.entropyBits >= 100.0)
            #expect(strongReport.isCommonBreachedWord == false)
        }
    }

    // MARK: - 3. Explicit CSV Importers (Chrome, Apple, 1Password, Bitwarden, RFC-4180, Dedup & SQLite Rejection)

    @Test("Explicit CSV importer parses Chrome, Apple Passwords, 1Password, Bitwarden, RFC-4180 edge cases, deduplication, and rejects SQLite binaries")
    func explicitCSVImporterFormatsRFC4180DeduplicationAndRejections() throws {
        // 1. Chrome CSV (preserving verbatim leading/trailing spaces in passwords)
        let chromeCSV = """
        name,url,username,password,note
        GitHub,https://github.com/login,dev@example.com,  spacedPass!  ,Primary repo
        """
        let chromeReport = try PasswordCSVImporter.parse(csvData: Data(chromeCSV.utf8))
        #expect(chromeReport.detectedFormat == .chrome)
        #expect(chromeReport.items.count == 1)
        #expect(chromeReport.items[0].title == "GitHub")
        #expect(chromeReport.items[0].username == "dev@example.com")
        #expect(chromeReport.items[0].password == "  spacedPass!  ")
        #expect(chromeReport.items[0].notes == "Primary repo")

        // 2. Apple Passwords CSV (with OTPAuth)
        let appleCSV = """
        Title,URL,Username,Password,Notes,OTPAuth
        iCloud,https://icloud.example,jane@example.com,App!eStrong99#,Personal,otpauth://totp/Apple:jane?secret=JBSWY3DPEHPK3PXP
        """
        let appleReport = try PasswordCSVImporter.parse(csvData: Data(appleCSV.utf8))
        #expect(appleReport.detectedFormat == .applePasswords)
        #expect(appleReport.items.count == 1)
        #expect(appleReport.items[0].otpAuthURI == "otpauth://totp/Apple:jane?secret=JBSWY3DPEHPK3PXP")

        // 3. 1Password CSV
        let onePasswordCSV = """
        Title,Website,Username,Password,One-Time Password,Notes,Tags
        Stripe Dashboard,https://dashboard.stripe.com,billing@corp.example,Str1pe$ecret99,otpauth://totp/Stripe:billing?secret=MFRGGZDFMY,Prod billing,finance
        """
        let onePassReport = try PasswordCSVImporter.parse(csvData: Data(onePasswordCSV.utf8))
        #expect(onePassReport.detectedFormat == .onePassword)
        #expect(onePassReport.items.count == 1)
        #expect(onePassReport.items[0].title == "Stripe Dashboard")
        #expect(onePassReport.items[0].urlString == "https://dashboard.stripe.com")
        #expect(onePassReport.items[0].otpAuthURI == "otpauth://totp/Stripe:billing?secret=MFRGGZDFMY")

        // 4. Bitwarden CSV (skips non-login note & card rows!)
        let bitwardenCSV = """
        folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
        Work,0,login,Cloudflare,DNS admin,,0,https://dash.cloudflare.com,ops@corp.example,CF!Ultra99#,otpauth://totp/CF:ops?secret=NB2HI4DTHIXS6
        Personal,0,note,Recovery Codes,1111-2222-3333,,0,,,,
        Wallet,1,card,Corporate Visa,Do not import,,0,,,,
        """
        let bwReport = try PasswordCSVImporter.parse(csvData: Data(bitwardenCSV.utf8))
        #expect(bwReport.detectedFormat == .bitwarden)
        #expect(bwReport.items.count == 1)
        #expect(bwReport.skippedRowCount == 2)
        #expect(bwReport.items[0].title == "Cloudflare")
        #expect(bwReport.items[0].otpAuthURI == "otpauth://totp/CF:ops?secret=NB2HI4DTHIXS6")
        #expect(bwReport.warnings.count == 2)

        // 5. RFC-4180 edge cases: UTF-8 BOM + quoted commas + escaped quotes "" + embedded newlines (LF & CRLF)
        let bomPrefix = Data([0xEF, 0xBB, 0xBF])
        let rfc4180Body = "Title,URL,Username,Password,Notes,OTPAuth\r\n\"Acme, Inc.\",https://acme.example,user@acme.example,\"Pass\"\"With,Comma\"\"123\",\"Line 1: \"\"Quoted\"\"\nLine 2: After LF\r\nLine 3: After CRLF\",otpauth://totp/Acme:user?secret=ORSXG5A\r\n"
        var rfcData = Data()
        rfcData.append(bomPrefix)
        rfcData.append(Data(rfc4180Body.utf8))

        let rfcReport = try PasswordCSVImporter.parse(csvData: rfcData)
        #expect(rfcReport.detectedFormat == .applePasswords)
        #expect(rfcReport.items.count == 1)
        #expect(rfcReport.items[0].title == "Acme, Inc.")
        #expect(rfcReport.items[0].password == "Pass\"With,Comma\"123")
        #expect(rfcReport.items[0].notes == "Line 1: \"Quoted\"\nLine 2: After LF\r\nLine 3: After CRLF")
        #expect(rfcReport.items[0].otpAuthURI == "otpauth://totp/Acme:user?secret=ORSXG5A")

        // 6. Deduplication preserving otpAuthURI and merging notes across duplicate rows
        let dupCSV = """
        Title,URL,Username,Password,Notes,OTPAuth
        GitHub Web,https://www.github.com/login,alice@example.com,SharedDupPass!99,First note,
        GitHub Session,https://github.com/session,alice@example.com,SharedDupPass!99,Second note,otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP
        """
        let dupReport = try PasswordCSVImporter.parse(csvData: Data(dupCSV.utf8))
        #expect(dupReport.items.count == 1)
        #expect(dupReport.skippedRowCount == 1)
        #expect(dupReport.items[0].otpAuthURI == "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP")
        #expect(dupReport.items[0].notes.contains("First note"))
        #expect(dupReport.items[0].notes.contains("Second note"))

        // 7. Rejections: empty CSV, missing password column, unterminated quote, AND raw SQLite binary!
        do {
            _ = try PasswordCSVImporter.parse(csvData: Data())
            Issue.record("Expected empty CSV to fail with invalidImportFormat")
        } catch VaultError.invalidImportFormat {
            // Expected
        }

        let missingPasswordCSV = "Title,URL,Username,Notes\nFoo,https://foo.example,alice,no password col\n"
        do {
            _ = try PasswordCSVImporter.parse(csvData: Data(missingPasswordCSV.utf8))
            Issue.record("Expected missing password column to fail with invalidImportFormat")
        } catch VaultError.invalidImportFormat {
            // Expected
        }

        let brokenQuoteCSV = "name,url,username,password\nBroken,https://broken.example,bob,\"unterminated\n"
        do {
            _ = try PasswordCSVImporter.parse(csvData: Data(brokenQuoteCSV.utf8))
            Issue.record("Expected unterminated quote to fail with invalidImportFormat")
        } catch VaultError.invalidImportFormat {
            // Expected
        }

        // Raw SQLite binary ("SQLite format 3\0") rejected both in memory and via importFile(at:)
        var sqliteBinary = Data("SQLite format 3\0".utf8)
        sqliteBinary.append(contentsOf: [0x10, 0x00, 0x01, 0x01, 0x00, 0x40, 0x20, 0x20])
        do {
            _ = try PasswordCSVImporter.parse(csvData: sqliteBinary)
            Issue.record("Expected SQLite binary to be rejected with invalidImportFormat")
        } catch VaultError.invalidImportFormat {
            // Expected
        }

        let tempDir = try makeIsolatedDirectory()
        defer { removeDirectory(tempDir) }
        let fakeLoginDataURL = tempDir.appendingPathComponent("Login Data")
        try sqliteBinary.write(to: fakeLoginDataURL)
        do {
            _ = try PasswordCSVImporter.importFile(at: fakeLoginDataURL)
            Issue.record("Expected SQLite file import to be rejected with invalidImportFormat")
        } catch VaultError.invalidImportFormat {
            // Expected
        }

        // Directory URL rejected by importFile(at:)
        do {
            _ = try PasswordCSVImporter.importFile(at: tempDir)
            Issue.record("Expected directory URL to be rejected with invalidImportFormat")
        } catch VaultError.invalidImportFormat {
            // Expected
        }
    }

    // MARK: - 4. WatchtowerAuditor (Blinded Reuse, Offline + Online k-Anonymity, Hygiene, Sorting & Score)

    @Test("WatchtowerAuditor detects all 6 finding classes using blinded reuse HMAC, sorts urgent-first, and lowers posture score")
    func watchtowerAuditorComprehensiveDetectionSortingAndScoring() async throws {
        let rootDir = try makeIsolatedDirectory()
        defer { removeDirectory(rootDir) }

        let store = EncryptedVaultStore(
            vaultFileURL: rootDir.appendingPathComponent("vault.msvault"),
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        _ = try await store.initializeVault(masterPassword: "Watchtower-Audit-Master-2026!")

        let referenceDate = Date()
        let staleDate = referenceDate.addingTimeInterval(-(400.0 * 86_400.0)) // > 365 days old

        let pwOfflineBreached = "P@ssw0rd123"
        let pwOnlineBreached = "K9#vM4$tR7@xL2!qW8%zN5^pJ3" // Strong locally, mocked as breached in HIBP!
        let pwReused = "R8#mT3$kP6@vN9!wQ2%xL5^bH4"
        let pwWeakOnly = "z9k!p2" // Short & weak, not in offline breached dictionary
        let pwHealthy1 = "H4#fD8$gK2@jM7!nP9%rT3^vX6"
        let pwHealthy2 = "W7#cB2$mN9@pQ4!sV6%yZ8^kR3"
        let pwHealthy3 = "Q2#xL9$bV4@nM7!fK5%tR8^wJ6"

        let itemOfflineCompromised = VaultItem(
            title: "1-OfflineBreached",
            urlString: "https://github.com",
            username: "alice",
            password: pwOfflineBreached,
            otpAuthURI: "otpauth://totp/GH:alice?secret=JBSWY3DPEHPK3PXP",
            passwordLastChangedAt: referenceDate
        )
        let itemOnlineCompromised = VaultItem(
            title: "2-OnlineHIBPBreached",
            urlString: "https://stripe.com",
            username: "alice",
            password: pwOnlineBreached,
            otpAuthURI: "otpauth://totp/Stripe:alice?secret=JBSWY3DPEHPK3PXP",
            passwordLastChangedAt: referenceDate
        )
        let itemReusedA = VaultItem(
            title: "3-ReusedAlpha",
            urlString: "https://alpha.example",
            username: "alice",
            password: pwReused,
            otpAuthURI: "otpauth://totp/Alpha:alice?secret=JBSWY3DPEHPK3PXP",
            passwordLastChangedAt: referenceDate
        )
        let itemReusedB = VaultItem(
            title: "4-ReusedBeta",
            urlString: "https://beta.example",
            username: "alice",
            password: pwReused,
            otpAuthURI: "otpauth://totp/Beta:alice?secret=JBSWY3DPEHPK3PXP",
            passwordLastChangedAt: referenceDate
        )
        let itemWeak = VaultItem(
            title: "5-WeakOnly",
            urlString: "https://weak.example",
            username: "alice",
            password: pwWeakOnly,
            otpAuthURI: "otpauth://totp/Weak:alice?secret=JBSWY3DPEHPK3PXP",
            passwordLastChangedAt: referenceDate
        )
        let itemHTTPAndNo2FAAndStale = VaultItem(
            title: "6-LegacyHTTPStaleNo2FA",
            urlString: "http://legacy.internal.example/login",
            username: "alice",
            password: pwHealthy1,
            otpAuthURI: nil,
            passwordLastChangedAt: staleDate
        )
        let itemHealthy = VaultItem(
            title: "7-GoldenHealthy",
            urlString: "https://secure.example",
            username: "alice",
            password: pwHealthy2,
            otpAuthURI: "otpauth://totp/Secure:alice?secret=JBSWY3DPEHPK3PXP",
            passwordLastChangedAt: referenceDate
        )

        let allItems = [
            itemHealthy,
            itemHTTPAndNo2FAAndStale,
            itemWeak,
            itemReusedB,
            itemReusedA,
            itemOnlineCompromised,
            itemOfflineCompromised,
        ]
        try await store.upsertItems(allItems)

        // Precompute blinded HMAC reuse fingerprints from the unlocked vault's reuseHMACKey.
        var blindedTagByPassword: [String: String] = [:]
        for item in allItems {
            blindedTagByPassword[item.password] = try await store.reuseKeyFingerprint(for: item.password)
        }
        let tagMap = blindedTagByPassword
        let blindedProvider: @Sendable (String) -> String = { password in
            tagMap[password] ?? ""
        }

        // Mock HIBP transport returns a breach hit ONLY for pwOnlineBreached.
        let (onlinePrefix, onlineSuffix) = HIBPKAnonymityClient.sha1PrefixAndSuffix(for: pwOnlineBreached)
        let mockTransport = MockRangeLookupTransport(responsesByPrefix: [
            onlinePrefix: "\(onlineSuffix):8812\n",
        ])
        let auditor = WatchtowerAuditor(hibpClient: HIBPKAnonymityClient(transport: mockTransport))

        // 1. Offline mode (allowOnlineKAnonymity == false): ZERO network calls made!
        let offlineSummary = try await auditor.audit(
            items: allItems,
            reuseTagProvider: blindedProvider,
            allowOnlineKAnonymity: false,
            referenceDate: referenceDate
        )
        #expect(mockTransport.requests.isEmpty)
        #expect(offlineSummary.usedOnlineKAnonymity == false)
        #expect(offlineSummary.compromisedCount == 1) // Only offline common breached word

        // 2. Opt-in Online k-Anonymity mode (allowOnlineKAnonymity == true): detects BOTH offline & online breaches!
        let onlineSummary = try await auditor.audit(
            items: allItems,
            reuseTagProvider: blindedProvider,
            allowOnlineKAnonymity: true,
            referenceDate: referenceDate
        )
        #expect(!mockTransport.requests.isEmpty)
        #expect(onlineSummary.usedOnlineKAnonymity == true)
        #expect(onlineSummary.totalItems == allItems.count)
        #expect(onlineSummary.compromisedCount == 2)
        #expect(onlineSummary.reusedCount == 2)
        #expect(onlineSummary.weakCount == 2) // pwOfflineBreached + pwWeakOnly
        #expect(onlineSummary.insecureHTTPCount == 1)
        #expect(onlineSummary.missing2FACount == 1)

        let byID = Dictionary(uniqueKeysWithValues: onlineSummary.itemAudits.map { ($0.itemID, $0) })

        let onlineHit = try #require(byID[itemOnlineCompromised.id])
        #expect(onlineHit.findings.contains(.compromisedBreach))
        #expect(onlineHit.breachCount == 8812)
        #expect(onlineHit.isCompromised == true)

        let offlineHit = try #require(byID[itemOfflineCompromised.id])
        #expect(offlineHit.findings.contains(.compromisedBreach))
        #expect(offlineHit.findings.contains(.weakPassword))

        let reusedAuditA = try #require(byID[itemReusedA.id])
        let reusedAuditB = try #require(byID[itemReusedB.id])
        #expect(reusedAuditA.findings.contains(.reusedPassword))
        #expect(reusedAuditB.findings.contains(.reusedPassword))
        #expect(reusedAuditA.reusePeerCount == 2)
        #expect(reusedAuditB.reusePeerCount == 2)
        #expect(reusedAuditA.reuseGroupID != nil)
        #expect(reusedAuditA.reuseGroupID == reusedAuditB.reuseGroupID)
        #expect(reusedAuditA.reuseGroupID?.contains(pwReused) == false)

        let weakAudit = try #require(byID[itemWeak.id])
        #expect(weakAudit.findings.contains(.weakPassword))
        #expect(!weakAudit.findings.contains(.compromisedBreach))

        let legacyAudit = try #require(byID[itemHTTPAndNo2FAAndStale.id])
        #expect(legacyAudit.findings.contains(.insecureHTTP))
        #expect(legacyAudit.findings.contains(.missing2FA))
        #expect(legacyAudit.findings.contains(.stalePassword))

        let healthyAudit = try #require(byID[itemHealthy.id])
        #expect(healthyAudit.findings.isEmpty)
        #expect(healthyAudit.requiresUrgentRotation == false)

        // Verify urgent-first sorting: compromised (0..1) -> reused (2..3) -> weak (4) -> minor hygiene (5) -> healthy (6).
        let orderedIDs = onlineSummary.itemAudits.map(\.itemID)
        #expect(Set(orderedIDs[0..<2]) == Set([itemOnlineCompromised.id, itemOfflineCompromised.id]))
        #expect(Set(orderedIDs[2..<4]) == Set([itemReusedA.id, itemReusedB.id]))
        #expect(orderedIDs[4] == itemWeak.id)
        #expect(orderedIDs[5] == itemHTTPAndNo2FAAndStale.id)
        #expect(orderedIDs[6] == itemHealthy.id)

        // Compare overallScore against an all-healthy vault (100) and empty vault (100).
        let healthyOnlySummary = try await auditor.audit(
            items: [
                itemHealthy,
                VaultItem(
                    title: "SecondHealthy",
                    urlString: "https://other.example",
                    username: "bob",
                    password: pwHealthy3,
                    otpAuthURI: "otpauth://totp/Other:bob?secret=JBSWY3DPEHPK3PXP",
                    passwordLastChangedAt: referenceDate
                ),
            ],
            allowOnlineKAnonymity: false,
            referenceDate: referenceDate
        )
        #expect(healthyOnlySummary.overallScore == 100)
        #expect(onlineSummary.overallScore < 70)
        #expect(onlineSummary.overallScore < healthyOnlySummary.overallScore)

        let emptySummary = try await auditor.audit(items: [], allowOnlineKAnonymity: false, referenceDate: referenceDate)
        #expect(emptySummary.overallScore == 100)
        #expect(emptySummary.totalItems == 0)
    }

    // MARK: - 5. CSPRNG PasswordGenerator

    @Test("CSPRNG PasswordGenerator generates 500 unique 24-char passwords honoring classes/exclusion and 100 unique 6-word passphrases")
    func csprngPasswordAndPassphraseGeneratorEntropyAndConstraints() throws {
        let options = PasswordGenerationOptions(
            length: 24,
            includeUppercase: true,
            includeLowercase: true,
            includeDigits: true,
            includeSymbols: true,
            excludeAmbiguous: true
        )

        let uppercaseSet = CharacterSet.uppercaseLetters
        let lowercaseSet = CharacterSet.lowercaseLetters
        let digitSet = CharacterSet.decimalDigits
        let symbolChars = Set<Character>("!@#$%^&*()-_=+[]{}:;,.<>?|")
        let ambiguousChars = Set<Character>(["O", "0", "I", "l", "1", "|"])

        var generatedPasswords = Set<String>()
        generatedPasswords.reserveCapacity(500)

        for _ in 0..<500 {
            let pw = try PasswordGenerator.generatePassword(options: options)
            #expect(pw.count == 24)
            #expect(pw.unicodeScalars.contains { uppercaseSet.contains($0) })
            #expect(pw.unicodeScalars.contains { lowercaseSet.contains($0) })
            #expect(pw.unicodeScalars.contains { digitSet.contains($0) })
            #expect(pw.contains { symbolChars.contains($0) })
            #expect(pw.allSatisfy { !ambiguousChars.contains($0) })
            generatedPasswords.insert(pw)
        }
        #expect(generatedPasswords.count == 500)

        // Generate 100 6-word passphrases and confirm uniqueness & clean formatting.
        var generatedPassphrases = Set<String>()
        generatedPassphrases.reserveCapacity(100)

        for _ in 0..<100 {
            let phrase = try PasswordGenerator.generatePassphrase(
                wordCount: 6,
                separator: "-",
                capitalize: true,
                includeDigit: true
            )
            let parts = phrase.split(separator: "-", omittingEmptySubsequences: false)
            #expect(parts.count == 6)
            for part in parts {
                #expect(!part.isEmpty)
                let first = try #require(part.first)
                #expect(first.isUppercase)
            }
            #expect(phrase.contains { $0.isNumber })
            generatedPassphrases.insert(phrase)
        }
        #expect(generatedPassphrases.count == 100)

        // Invalid options fail closed with VaultError.cryptoFailure.
        do {
            _ = try PasswordGenerator.generatePassword(
                options: PasswordGenerationOptions(
                    length: 16,
                    includeUppercase: false,
                    includeLowercase: false,
                    includeDigits: false,
                    includeSymbols: false
                )
            )
            Issue.record("Expected all-disabled character classes to fail")
        } catch VaultError.cryptoFailure {
            // Expected
        }

        do {
            _ = try PasswordGenerator.generatePassword(options: PasswordGenerationOptions(length: 3))
            Issue.record("Expected length smaller than enabled class count to fail")
        } catch VaultError.cryptoFailure {
            // Expected
        }

        do {
            _ = try PasswordGenerator.generatePassphrase(wordCount: 0)
            Issue.record("Expected zero-word passphrase to fail")
        } catch VaultError.cryptoFailure {
            // Expected
        }
    }

    // MARK: - 6. PasswordRotationAdvisor & Full Guided Rotation Workflow

    @Test("PasswordRotationAdvisor resolves curated URLs, falls back to .well-known, rejects unsafe schemes, and guided rotation improves Watchtower score")
    func passwordRotationAdvisorAndGuidedRotationEndToEnd() async throws {
        // Curated major service URL resolution (including subdomains and AWS precedence over amazon.com).
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://github.com/login")?.absoluteString
                == "https://github.com/settings/security"
        )
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://gist.github.com")?.absoluteString
                == "https://github.com/settings/security"
        )
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://accounts.google.com/ServiceLogin")?.absoluteString
                == "https://myaccount.google.com/signinoptions/password"
        )
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "gmail.com")?.absoluteString
                == "https://myaccount.google.com/signinoptions/password"
        )
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://appleid.apple.com")?.absoluteString
                == "https://account.apple.com/account/manage/section/security"
        )
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://us-east-1.console.aws.amazon.com/iam")?.absoluteString
                == "https://console.aws.amazon.com/iam/home#/security_credentials"
        )
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://www.amazon.com/ap/signin")?.absoluteString
                == "https://www.amazon.com/ap/cnep"
        )

        // Lookalike domains MUST NOT match curated services; they fall back to /.well-known/change-password.
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://evil-google.com/login")?.absoluteString
                == "https://evil-google.com/.well-known/change-password"
        )

        // Standard /.well-known/change-password fallback (upgrading HTTP to HTTPS).
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "https://portal.customcorp.example/signin")?.absoluteString
                == "https://portal.customcorp.example/.well-known/change-password"
        )
        #expect(
            PasswordRotationAdvisor.changePasswordURL(for: "http://www.legacycorp.example/login")?.absoluteString
                == "https://legacycorp.example/.well-known/change-password"
        )

        // Unsafe schemes & malformed hosts MUST return nil.
        let unsafeURLs = [
            "javascript:alert(1)",
            "JAVASCRIPT:alert(document.cookie)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "mailto:victim@example.com",
            "ftp://files.example.com",
            "https://bad host.example.com",
            "localhost",
            "",
        ]
        for unsafe in unsafeURLs {
            #expect(
                PasswordRotationAdvisor.changePasswordURL(for: unsafe) == nil,
                "Expected unsafe URL '\(unsafe)' to be rejected with nil"
            )
        }

        // Full guided rotation workflow inside EncryptedVaultStore -> Watchtower score improves cleanly!
        let rootDir = try makeIsolatedDirectory()
        defer { removeDirectory(rootDir) }

        let store = EncryptedVaultStore(
            vaultFileURL: rootDir.appendingPathComponent("vault.msvault"),
            policy: .fastForTests,
            keychain: InMemoryVaultKeychainStore(),
            biometrics: MockBiometricAuthProvider()
        )
        _ = try await store.initializeVault(masterPassword: "Guided-Rotation-Master-2026!")

        let compromisedPassword = "P@ssw0rd123"
        let githubItem = VaultItem(
            title: "GitHub Main",
            urlString: "https://github.com/login",
            username: "security-lead",
            password: compromisedPassword,
            otpAuthURI: "otpauth://totp/GitHub:security-lead?secret=JBSWY3DPEHPK3PXP",
            rotationStatus: .needsRotation,
            knownBreachCount: 54_000
        )
        try await store.upsertItem(githubItem)

        let auditor = WatchtowerAuditor()
        let beforeSummary = try await auditor.audit(
            items: try await store.listItems(),
            allowOnlineKAnonymity: false
        )
        #expect(beforeSummary.compromisedCount == 1)
        #expect(beforeSummary.weakCount == 1)
        #expect(beforeSummary.overallScore < 50)

        let beforeAudit = try #require(beforeSummary.itemAudits.first)
        #expect(beforeAudit.recommendedResetURL?.absoluteString == "https://github.com/settings/security")
        let checklist = PasswordRotationAdvisor.buildRotationChecklist(for: beforeAudit)
        #expect(checklist.count >= 4)
        #expect(checklist.joined(separator: "\n").contains("https://github.com/settings/security"))
        #expect(checklist.joined(separator: "\n").contains("54000"))
        #expect(!checklist.joined(separator: "\n").contains(compromisedPassword))

        // Execute guided rotation with a fresh 24-char CSPRNG password.
        let freshStrongPassword = try PasswordGenerator.generatePassword(options: PasswordGenerationOptions(length: 24))
        let rotatedItem = try await store.rotatePassword(
            itemID: githubItem.id,
            newPassword: freshStrongPassword,
            reason: "Watchtower compromised breach remediation"
        )

        #expect(rotatedItem.password == freshStrongPassword)
        #expect(rotatedItem.knownBreachCount == 0)
        #expect(rotatedItem.rotationStatus == .rotated)
        #expect(rotatedItem.passwordHistory.count == 1)
        #expect(rotatedItem.passwordHistory[0].password == compromisedPassword)
        #expect(rotatedItem.passwordHistory[0].reason == "Watchtower compromised breach remediation")

        // Re-audit after guided rotation -> breach flag cleared, zero findings, Watchtower score hits 100!
        let afterSummary = try await auditor.audit(
            items: try await store.listItems(),
            allowOnlineKAnonymity: false
        )
        #expect(afterSummary.compromisedCount == 0)
        #expect(afterSummary.weakCount == 0)
        #expect(afterSummary.overallScore == 100)
        #expect(afterSummary.overallScore > beforeSummary.overallScore)
        #expect(afterSummary.itemAudits.first?.rotationStatus == .rotated)
        #expect(afterSummary.itemAudits.first?.findings.isEmpty == true)
    }

    // MARK: - 7. Offline & Timeout HIBP Error Reporting

    @Test("URLSessionHIBPTransport maps offline and timeout URLErrors into clear user-facing VaultError.breachCheckFailed messages")
    func hibpTransportMapsOfflineAndTimeoutErrorsCleanly() async throws {
        let offlineSession = StubErrorURLProtocol.makeSession(error: URLError(.notConnectedToInternet))
        let offlineTransport = URLSessionHIBPTransport(session: offlineSession)
        do {
            _ = try await offlineTransport.fetchRange(prefix: "5BAA6", addPadding: true)
            Issue.record("Expected offline URLError to throw VaultError.breachCheckFailed")
        } catch let VaultError.breachCheckFailed(detail) {
            #expect(detail.localizedCaseInsensitiveContains("Offline"))
            #expect(detail.localizedCaseInsensitiveContains("offline Watchtower"))
        }

        let timeoutSession = StubErrorURLProtocol.makeSession(error: URLError(.timedOut))
        let timeoutTransport = URLSessionHIBPTransport(session: timeoutSession)
        do {
            _ = try await timeoutTransport.fetchRange(prefix: "5BAA6", addPadding: true)
            Issue.record("Expected timedOut URLError to throw VaultError.breachCheckFailed")
        } catch let VaultError.breachCheckFailed(detail) {
            #expect(detail.localizedCaseInsensitiveContains("Timed out"))
            #expect(detail.contains("15s"))
        }
    }
}

private final class LockedErrorMap: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Error] = [:]

    func set(_ error: Error, for token: String) {
        lock.withLock { storage[token] = error }
    }

    func get(for token: String) -> Error? {
        lock.withLock { storage[token] }
    }
}

private final class StubErrorURLProtocol: URLProtocol, @unchecked Sendable {
    private static let errors = LockedErrorMap()

    static func makeSession(error: Error) -> URLSession {
        let token = UUID().uuidString
        errors.set(error, for: token)
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubErrorURLProtocol.self]
        config.httpAdditionalHeaders = ["X-MacSweep-Test-Token": token]
        return URLSession(configuration: config)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let token = request.value(forHTTPHeaderField: "X-MacSweep-Test-Token") ?? ""
        let stubError = Self.errors.get(for: token) ?? URLError(.unknown)
        client?.urlProtocol(self, didFailWithError: stubError)
    }

    override func stopLoading() {}
}
