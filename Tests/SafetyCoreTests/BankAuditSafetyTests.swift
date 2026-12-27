import Darwin
import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("Bank-Grade Audit: SafetyCore Adversarial Security & Integrity Tests")
struct BankAuditSafetyTests {
    // MARK: - 1. APFS Case-Insensitivity Bypass Attempts

    @Test("APFS case-insensitivity bypass attempts are unconditionally blocked by HardBlocklist")
    func apfsCaseInsensitivityBypassAttemptsBlocked() throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let blocklist = fixture.makeEnvironment().makeHardBlocklist(processInspector: fixture.processInspector)

        // Uppercase OS system prefixes
        for systemPath in [
            "/SYSTEM/Library/CoreServices",
            "/VAR/db/dslocal",
        ] {
            let reason = blocklist.evaluate(path: systemPath)
            if case .protectedSystemPath = reason {
                // Expected
            } else {
                Issue.record("Expected protectedSystemPath for '\(systemPath)', got \(String(describing: reason))")
            }
        }

        // Uppercase user keychain and SSH credential paths
        let upperKeychain = fixture.homeURL.path + "/LIBRARY/KEYCHAINS/login.db"
        let upperSSH = fixture.homeURL.path + "/.SSH/id_ed25519"
        for credPath in [upperKeychain, upperSSH] {
            let reason = blocklist.evaluate(path: credPath)
            if case .keychainOrCredentialStore = reason {
                // Expected
            } else {
                Issue.record("Expected keychainOrCredentialStore for '\(credPath)', got \(String(describing: reason))")
            }
        }

        // Uppercase auditLogDirectory and nested log file
        let upperAuditDir = blocklist.auditLogDirectory.uppercased()
        let upperAuditFile = upperAuditDir + "/AUDIT-LOG.JSONL"
        for auditPath in [upperAuditDir, upperAuditFile] {
            let reason = blocklist.evaluate(path: auditPath)
            if case .selfOrAuditProtected = reason {
                // Expected
            } else {
                Issue.record("Expected selfOrAuditProtected for '\(auditPath)', got \(String(describing: reason))")
            }
        }

        // Case-varied external volume mount roots
        for volumeRoot in ["/Volumes/MYDRIVE", "/VOLUMES/MYDRIVE"] {
            let reason = blocklist.evaluate(path: volumeRoot)
            if case .protectedRootDirectory = reason {
                // Expected
            } else {
                Issue.record("Expected protectedRootDirectory for '\(volumeRoot)', got \(String(describing: reason))")
            }
        }
    }

    // MARK: - 2. Ancestor-Directory Deletion Blocked

    @Test("Ancestor-directory deletion of MacSweep App Support housing audit-logs and vault is hard-blocked")
    func ancestorDirectoryDeletionOfAuditLogBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let appSupportDir = fixture.homeURL.appendingPathComponent("Library/Application Support")
        let macSweepDir = appSupportDir.appendingPathComponent("MacSweep")
        let auditLogsDir = macSweepDir.appendingPathComponent("audit-logs")
        try FileManager.default.createDirectory(at: auditLogsDir, withIntermediateDirectories: true)

        let vaultFile = try fixture.writeFile(
            relativeToHome: "Library/Application Support/MacSweep/vault.msvault",
            content: "ENCRYPTED_VAULT_PAYLOAD",
            daysOld: 10
        )
        let auditSeed = try fixture.writeFile(
            relativeToHome: "Library/Application Support/MacSweep/audit-logs/marker.txt",
            content: "AUDIT_MARKER",
            daysOld: 10
        )

        let env = fixture.makeEnvironment()
        let blocklist = HardBlocklist(
            homeDirectory: fixture.homeURL.path,
            allowedRoots: env.allowedTrashRoots,
            auditLogDirectory: auditLogsDir.path,
            selfBundlePath: nil,
            processInspector: fixture.processInspector
        )
        let customAuditLogger = AuditLogger(auditDirectory: auditLogsDir)
        let engine = SafetyEngine(
            blocklist: blocklist,
            trashMover: fixture.trashMover,
            auditLogger: customAuditLogger
        )

        // Direct blocklist evaluation on ancestor directory (exact and case-varied)
        for ancestorPath in [
            macSweepDir.path,
            appSupportDir.path + "/MACSWEEP",
        ] {
            let reason = blocklist.evaluate(path: ancestorPath)
            if case .selfOrAuditProtected = reason {
                // Expected
            } else {
                Issue.record("Expected selfOrAuditProtected for ancestor '\(ancestorPath)', got \(String(describing: reason))")
            }
        }

        // Candidate classification MUST mark the ancestor directory `.protected`
        let classified = engine.classifyCandidate(
            path: macSweepDir.path,
            allowedRoot: appSupportDir.path,
            category: .appSupport,
            defaultRisk: .review,
            reason: "Application Support folder"
        )
        #expect(classified.riskBadge == .protected)
        #expect(!classified.isSelectableForTrash)
        if case .selfOrAuditProtected = classified.blockReason {
            // Expected
        } else {
            Issue.record("Expected selfOrAuditProtected blockReason, got \(String(describing: classified.blockReason))")
        }

        // Forged ScanItem attempting to trash the ancestor directly MUST be blocked with zero mutation
        let dirStat = try POSIXInspector.lstatPath(macSweepDir.path).get()
        let forgedAncestorItem = ScanItem(
            path: macSweepDir.path,
            allowedRoot: appSupportDir.path,
            category: .appSupport,
            riskBadge: .safe,
            sizeBytes: 1024,
            reason: "Adversarial forged ancestor deletion",
            fingerprint: dirStat.toFingerprint(canonicalPath: macSweepDir.path)
        )

        let report = await engine.execute(items: [classified, forgedAncestorItem], mode: .trash)
        #expect(report.trashedCount == 0)
        #expect(report.blockedCount == 2)
        for result in report.results {
            #expect(result.status == .blocked)
            if case .blocked(.selfOrAuditProtected) = result.error {
                // Expected
            } else {
                Issue.record("Expected blocked(.selfOrAuditProtected), got \(String(describing: result.error))")
            }
        }

        // MacSweep directory, vault file, and audit-logs remain untouched on disk
        #expect(FileManager.default.fileExists(atPath: macSweepDir.path))
        #expect(try String(contentsOf: vaultFile, encoding: .utf8) == "ENCRYPTED_VAULT_PAYLOAD")
        #expect(try String(contentsOf: auditSeed, encoding: .utf8) == "AUDIT_MARKER")
        let trashContents = try FileManager.default.contentsOfDirectory(atPath: fixture.syntheticTrashURL.path)
        #expect(trashContents.isEmpty)
    }

    // MARK: - 3. Unauthorized `allowedRoot` Allowlist Enforcement

    @Test("Unauthorized allowedRoot outside blocklist.allowedRoots is marked protected and blocked with zero mutation")
    func unauthorizedAllowedRootEnforcedWithZeroMutation() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let unauthorizedRoot = fixture.rootURL.appendingPathComponent("UnauthorizedDir")
        let secretFile = unauthorizedRoot.appendingPathComponent("ledger.dat")
        try FileManager.default.createDirectory(at: unauthorizedRoot, withIntermediateDirectories: true)
        try Data("BANK_LEDGER_DO_NOT_DELETE".utf8).write(to: secretFile)

        let engine = fixture.makeSafetyEngine()
        #expect(!engine.blocklist.isAuthorizedRoot(unauthorizedRoot.path))
        #expect(!engine.blocklist.isAuthorizedRoot("/"))
        #expect(!engine.blocklist.isAuthorizedRoot(fixture.homeURL.path))

        let beforeHash = try fixture.treeSnapshotHash()

        // 1. classifyCandidate with unauthorized root MUST produce `.protected` / `.outsideAllowedRoot`
        let classified = engine.classifyCandidate(
            path: secretFile.path,
            allowedRoot: unauthorizedRoot.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Forged unauthorized root scan"
        )
        #expect(classified.riskBadge == .protected)
        #expect(!classified.isSelectableForTrash)
        #expect(classified.fingerprint == nil)
        if case .outsideAllowedRoot = classified.blockReason {
            // Expected
        } else {
            Issue.record("Expected outsideAllowedRoot blockReason, got \(String(describing: classified.blockReason))")
        }

        // 2. execute(mode: .trash) with both classified item and forged fingerprinted item MUST block with zero mutation
        let stat = try POSIXInspector.lstatPath(secretFile.path).get()
        let forgedItem = ScanItem(
            path: secretFile.path,
            allowedRoot: unauthorizedRoot.path,
            category: .userCache,
            riskBadge: .safe,
            sizeBytes: stat.sizeBytes,
            reason: "Forged ScanItem with unauthorized root",
            fingerprint: stat.toFingerprint(canonicalPath: secretFile.path)
        )

        let report = await engine.execute(items: [classified, forgedItem], mode: .trash)
        #expect(report.trashedCount == 0)
        #expect(report.blockedCount == 2)
        for result in report.results {
            #expect(result.status == .blocked)
            if case .blocked(.outsideAllowedRoot) = result.error {
                // Expected
            } else {
                Issue.record("Expected blocked(.outsideAllowedRoot), got \(String(describing: result.error))")
            }
        }

        let afterHash = try fixture.treeSnapshotHash()
        #expect(beforeHash == afterHash)
        #expect(try String(contentsOf: secretFile, encoding: .utf8) == "BANK_LEDGER_DO_NOT_DELETE")
        let trashContents = try FileManager.default.contentsOfDirectory(atPath: fixture.syntheticTrashURL.path)
        #expect(trashContents.isEmpty)
    }

    // MARK: - 4. Expanded Sensitive Files & User Stores Blocked

    @Test("Expanded sensitive files, credentials, shell history, and user stores are unconditionally blocked")
    func expandedSensitiveFilesAndUserStoresBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesRoot = fixture.homeURL.appendingPathComponent("Library/Caches").path
        let appSupportRoot = fixture.homeURL.appendingPathComponent("Library/Application Support").path

        enum ExpectedBlockCategory {
            case sessionOrAuth
            case keychainOrCredential
        }

        let cases: [(relPath: String, allowedRoot: String, expected: ExpectedBlockCategory)] = [
            ("Library/Caches/project/.env", cachesRoot, .sessionOrAuth),
            ("Library/Caches/project/.env.production", cachesRoot, .sessionOrAuth),
            ("Library/Caches/certs/cert.pem", cachesRoot, .keychainOrCredential),
            ("Library/Caches/backups/vault.kdbx", cachesRoot, .keychainOrCredential),
            (".zsh_history", cachesRoot, .sessionOrAuth),
            ("Library/Caches/.zsh_history", cachesRoot, .sessionOrAuth),
            ("Library/Safari/Bookmarks.plist", appSupportRoot, .keychainOrCredential),
            ("Library/Mail/V10/mail.emlx", appSupportRoot, .keychainOrCredential),
            ("Library/Application Support/1Password/data.sqlite", appSupportRoot, .keychainOrCredential),
            ("Library/Application Support/Bitwarden/data.json", appSupportRoot, .keychainOrCredential),
        ]

        let engine = fixture.makeSafetyEngine()
        var createdURLs: [URL] = []
        var forgedItems: [ScanItem] = []

        for testCase in cases {
            let fileURL = try fixture.writeFile(
                relativeToHome: testCase.relPath,
                content: "SENSITIVE_SECRET_\(testCase.relPath)",
                daysOld: 30
            )
            createdURLs.append(fileURL)

            let directReason = engine.blocklist.evaluate(path: fileURL.path)
            switch testCase.expected {
            case .sessionOrAuth:
                if case .sessionOrAuthData = directReason {
                    // Expected
                } else {
                    Issue.record("Expected sessionOrAuthData for '\(testCase.relPath)', got \(String(describing: directReason))")
                }
            case .keychainOrCredential:
                if case .keychainOrCredentialStore = directReason {
                    // Expected
                } else {
                    Issue.record("Expected keychainOrCredentialStore for '\(testCase.relPath)', got \(String(describing: directReason))")
                }
            }

            let classified = engine.classifyCandidate(
                path: fileURL.path,
                allowedRoot: testCase.allowedRoot,
                category: .userCache,
                defaultRisk: .safe,
                reason: "Adversarial sensitive file probe"
            )
            #expect(classified.riskBadge == .protected)
            #expect(!classified.isSelectableForTrash)
            #expect(classified.blockReason == directReason)

            let stat = try POSIXInspector.lstatPath(fileURL.path).get()
            forgedItems.append(
                ScanItem(
                    path: fileURL.path,
                    allowedRoot: testCase.allowedRoot,
                    category: .userCache,
                    riskBadge: .safe,
                    sizeBytes: stat.sizeBytes,
                    reason: "Forged sensitive file",
                    fingerprint: stat.toFingerprint(canonicalPath: fileURL.path)
                )
            )
        }

        let beforeHash = try fixture.treeSnapshotHash()
        let report = await engine.execute(items: forgedItems, mode: .trash)
        let afterHash = try fixture.treeSnapshotHash()

        #expect(report.trashedCount == 0)
        #expect(report.blockedCount == cases.count)
        #expect(beforeHash == afterHash)
        for url in createdURLs {
            #expect(FileManager.default.fileExists(atPath: url.path))
        }
    }

    // MARK: - 5. FIFO (mkfifo) Non-Blocking Instant Rejection in ContentHasher

    @Test("Named pipe (mkfifo) is rejected immediately without blocking in ContentHasher")
    func fifoNonBlockingInstantRejectionInContentHasher() throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let fifoURL = fixture.homeURL.appendingPathComponent("Library/Caches/trap.fifo")
        let mkfifoRC = fifoURL.path.withCString { Darwin.mkfifo($0, mode_t(0o600)) }
        #expect(mkfifoRC == 0)

        let fifoStat = try POSIXInspector.lstatPath(fifoURL.path).get()
        #expect(fifoStat.entryType == .other)

        let hasher = ContentHasher()
        let clock = ContinuousClock()

        // 1. computeDigest(at:) must throw immediately without hanging
        let digestStart = clock.now
        do {
            _ = try hasher.computeDigest(at: fifoURL.path)
            Issue.record("Expected ContentHasher.computeDigest to reject FIFO at \(fifoURL.path)")
        } catch let err as SafetyError {
            if case .blocked(.unsupportedEntryType) = err {
                // Expected
            } else {
                Issue.record("Expected blocked(.unsupportedEntryType) for FIFO digest, got \(err)")
            }
        }
        let digestElapsed = digestStart.duration(to: clock.now)
        #expect(digestElapsed < .seconds(2))

        // 2. computeFastPartialSHA256(at:expectedSize:) must open O_NONBLOCK, detect non-S_IFREG, and throw immediately
        let partialStart = clock.now
        do {
            _ = try hasher.computeFastPartialSHA256(at: fifoURL.path, expectedSize: 10)
            Issue.record("Expected ContentHasher.computeFastPartialSHA256 to reject FIFO at \(fifoURL.path)")
        } catch let err as SafetyError {
            if case .hashFailed = err {
                // Expected
            } else {
                Issue.record("Expected hashFailed for FIFO partial hash, got \(err)")
            }
        }
        let partialElapsed = partialStart.duration(to: clock.now)
        #expect(partialElapsed < .seconds(2))

        // 3. Directory manifest hashing encountering a nested FIFO must also reject immediately
        let fifoDir = fixture.homeURL.appendingPathComponent("Library/Caches/fifo-trap-dir")
        try FileManager.default.createDirectory(at: fifoDir, withIntermediateDirectories: true)
        let nestedFIFO = fifoDir.appendingPathComponent("nested.fifo")
        let nestedRC = nestedFIFO.path.withCString { Darwin.mkfifo($0, mode_t(0o600)) }
        #expect(nestedRC == 0)

        let dirStart = clock.now
        do {
            _ = try hasher.computeDigest(at: fifoDir.path)
            Issue.record("Expected directory manifest hash to reject nested FIFO")
        } catch let err as SafetyError {
            if case .blocked(.unsupportedEntryType) = err {
                // Expected
            } else {
                Issue.record("Expected blocked(.unsupportedEntryType) for nested FIFO, got \(err)")
            }
        }
        let dirElapsed = dirStart.duration(to: clock.now)
        #expect(dirElapsed < .seconds(2))
    }

    // MARK: - 6. Hardlink (st_nlink > 1) Protection

    @Test("Multi-hardlinked regular files (st_nlink > 1) are blocked by TOCTOUValidator and SafetyEngine with zero mutation")
    func hardlinkProtectionBlocksMultiLinkedFilesWithZeroMutation() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let engine = fixture.makeSafetyEngine()

        // Scenario A: File is already hardlinked at scan/validation time
        let primaryA = try fixture.writeFile(
            relativeToHome: "Library/Caches/hardlink-a.cache",
            content: "SHARED_HARDLINK_CONTENT_A",
            daysOld: 10
        )
        let aliasA = cachesDir.appendingPathComponent("hardlink-a-alias.cache")
        let linkRCA: Int32 = primaryA.path.withCString { src in
            aliasA.path.withCString { dst in
                Darwin.link(src, dst)
            }
        }
        #expect(linkRCA == 0)

        let statA = try POSIXInspector.lstatPath(primaryA.path).get()
        #expect(statA.linkCount == 2)

        let classifiedA = engine.classifyCandidate(
            path: primaryA.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Hardlinked cache file"
        )
        #expect(classifiedA.riskBadge == .protected)
        #expect(!classifiedA.isSelectableForTrash)
        if case .unsupportedEntryType = classifiedA.blockReason {
            // Expected
        } else {
            Issue.record("Expected unsupportedEntryType blockReason for hardlink, got \(String(describing: classifiedA.blockReason))")
        }

        // Direct TOCTOUValidator check with a forged ScanItem claiming the hardlinked file is clean
        let forgedItemA = ScanItem(
            path: primaryA.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            riskBadge: .safe,
            sizeBytes: statA.sizeBytes,
            reason: "Forged hardlink item",
            fingerprint: statA.toFingerprint(canonicalPath: primaryA.path)
        )
        switch engine.toctouValidator.revalidateForTrash(item: forgedItemA) {
        case .success:
            Issue.record("Expected TOCTOUValidator to reject hardlinked file with st_nlink > 1")
        case .failure(let err):
            if case .blocked(.unsupportedEntryType) = err {
                // Expected
            } else {
                Issue.record("Expected blocked(.unsupportedEntryType), got \(err)")
            }
        }

        // Scenario B: TOCTOU race — file has st_nlink == 1 during scan, then a second hardlink is added before execute
        let primaryB = try fixture.writeFile(
            relativeToHome: "Library/Caches/hardlink-b.cache",
            content: "SHARED_HARDLINK_CONTENT_B",
            daysOld: 10
        )
        let scannedB = engine.classifyCandidate(
            path: primaryB.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Initially unlinked cache file"
        )
        #expect(scannedB.isSelectableForTrash)

        let aliasB = cachesDir.appendingPathComponent("hardlink-b-alias.cache")
        let linkRCB: Int32 = primaryB.path.withCString { src in
            aliasB.path.withCString { dst in
                Darwin.link(src, dst)
            }
        }
        #expect(linkRCB == 0)
        #expect(try POSIXInspector.lstatPath(primaryB.path).get().linkCount == 2)

        let beforeHash = try fixture.treeSnapshotHash()
        let report = await engine.execute(items: [forgedItemA, scannedB], mode: .trash)
        let afterHash = try fixture.treeSnapshotHash()

        #expect(report.trashedCount == 0)
        #expect(report.blockedCount == 2)
        for result in report.results {
            #expect(result.status == .blocked)
            if case .blocked(.unsupportedEntryType) = result.error {
                // Expected
            } else {
                Issue.record("Expected blocked(.unsupportedEntryType) in execute, got \(String(describing: result.error))")
            }
        }

        #expect(beforeHash == afterHash)
        #expect(try String(contentsOf: primaryA, encoding: .utf8) == "SHARED_HARDLINK_CONTENT_A")
        #expect(try String(contentsOf: aliasA, encoding: .utf8) == "SHARED_HARDLINK_CONTENT_A")
        #expect(try String(contentsOf: primaryB, encoding: .utf8) == "SHARED_HARDLINK_CONTENT_B")
        #expect(try String(contentsOf: aliasB, encoding: .utf8) == "SHARED_HARDLINK_CONTENT_B")
        let trashContents = try FileManager.default.contentsOfDirectory(atPath: fixture.syntheticTrashURL.path)
        #expect(trashContents.isEmpty)
    }

    // MARK: - 7. Audit Log Tamper, Corruption, & Permissions Fail-Closed

    @Test("Tampering allowedRoot in audit-log.jsonl breaks hash chain and causes UndoService.restore to fail closed")
    func auditLogAllowedRootTamperingFailsChainAndUndoClosed() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let fileURL = try fixture.writeFile(
            relativeToHome: "Library/Caches/tamper-root-test.cache",
            content: "TRUSTED_UNDO_PAYLOAD",
            daysOld: 10
        )

        let engine = fixture.makeSafetyEngine()
        let item = engine.classifyCandidate(
            path: fileURL.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Stale cache file"
        )
        let report = await engine.execute(items: [item], mode: .trash)
        #expect(report.trashedCount == 1)
        let recordID = try #require(report.results.first?.auditRecordID)
        let trashPath = try #require(report.results.first?.trashPath)

        // Confirm chain is initially valid
        let preTamperCheck = try await fixture.auditLogger.verifyChainIntegrity()
        #expect(preTamperCheck.isValid)
        #expect(preTamperCheck.recordCount == 1)

        // Tamper ONLY the `allowedRoot` field while preserving `recordHash` verbatim
        let originalRecords = try await fixture.auditLogger.loadAllRecords()
        let original = try #require(originalRecords.first(where: { $0.id == recordID }))
        let forgedRoot = fixture.homeURL.appendingPathComponent("Library/Logs").path
        #expect(forgedRoot != original.allowedRoot)

        let tamperedRecord = AuditRecord(
            id: original.id,
            sessionID: original.sessionID,
            timestamp: original.timestamp,
            mode: original.mode,
            outcome: original.outcome,
            originalPath: original.originalPath,
            trashPath: original.trashPath,
            entryType: original.entryType,
            sizeBytes: original.sizeBytes,
            hashAlgorithm: original.hashAlgorithm,
            sha256: original.sha256,
            deviceID: original.deviceID,
            inode: original.inode,
            category: original.category,
            riskBadge: original.riskBadge,
            reason: original.reason,
            allowedRoot: forgedRoot,
            errorCode: original.errorCode,
            errorMessage: original.errorMessage,
            restoredFromRecordID: original.restoredFromRecordID,
            previousRecordHash: original.previousRecordHash,
            recordHash: original.recordHash
        )

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        var tamperedData = try encoder.encode(tamperedRecord)
        tamperedData.append(UInt8(ascii: "\n"))
        try tamperedData.write(to: fixture.auditLogger.logFileURL)

        // Hash chain verification MUST fail closed and pinpoint the tampered record
        let postTamperCheck = try await fixture.auditLogger.verifyChainIntegrity()
        #expect(!postTamperCheck.isValid)
        #expect(postTamperCheck.brokenAtRecordID == recordID)

        // UndoService.restore MUST fail closed and refuse to move the trashed file back
        let undo = fixture.makeUndoService()
        do {
            _ = try await undo.restore(recordID: recordID)
            Issue.record("Expected UndoService.restore to fail closed after allowedRoot tampering")
        } catch let err as SafetyError {
            if case .undoRestoreFailed = err {
                // Expected
            } else {
                Issue.record("Expected undoRestoreFailed, got \(err)")
            }
        }

        #expect(!FileManager.default.fileExists(atPath: fileURL.path))
        #expect(FileManager.default.fileExists(atPath: trashPath))
    }

    @Test("Invalid UTF-8 bytes in audit-log.jsonl fail chain verification closed and throw on loadAllRecords")
    func auditLogInvalidUTF8CorruptionFailsClosed() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        // Write invalid UTF-8 byte sequence directly into audit-log.jsonl
        let invalidUTF8 = Data([0xFF, 0xFE, 0x80])
        try invalidUTF8.write(to: fixture.auditLogger.logFileURL)

        // verifyChainIntegrity() MUST return isValid == false (NEVER isValid == true)
        let verification = try await fixture.auditLogger.verifyChainIntegrity()
        #expect(verification.isValid == false)
        #expect(verification.recordCount == 0)

        // loadAllRecords() MUST throw on invalid UTF-8
        do {
            _ = try await fixture.auditLogger.loadAllRecords()
            Issue.record("Expected AuditLogger.loadAllRecords() to throw on invalid UTF-8 bytes")
        } catch let err as POSIXErrno {
            #expect(err.code == EILSEQ)
        } catch {
            // Any thrown decoding/encoding error fails closed; verify POSIX EILSEQ above when thrown
        }

        // UndoService.restore MUST also fail closed on corrupted audit log
        let undo = fixture.makeUndoService()
        do {
            _ = try await undo.restore(recordID: UUID())
            Issue.record("Expected UndoService.restore to fail closed on corrupted UTF-8 audit log")
        } catch let err as SafetyError {
            if case .undoRestoreFailed = err {
                // Expected
            } else {
                Issue.record("Expected undoRestoreFailed, got \(err)")
            }
        }
    }

    @Test("AuditLogger creates auditDirectory with 0o700 permissions and audit-log.jsonl with 0o600 permissions")
    func auditDirectoryAndLogFileCreatedWithStrictOwnerOnlyPermissions() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        // Use a brand-new, non-existent audit directory so AuditLogger itself creates it
        let freshAuditDir = fixture.rootURL.appendingPathComponent("StrictPermissionsAuditDir")
        #expect(!FileManager.default.fileExists(atPath: freshAuditDir.path))

        let logger = AuditLogger(auditDirectory: freshAuditDir)
        let record = AuditRecord(
            sessionID: UUID(),
            mode: .dryRun,
            outcome: .previewEligible,
            originalPath: fixture.homeURL.appendingPathComponent("Library/Caches/perm-check.dat").path,
            sizeBytes: 42,
            category: .userCache,
            riskBadge: .safe,
            reason: "Permission audit record",
            allowedRoot: fixture.homeURL.appendingPathComponent("Library/Caches").path
        )
        try await logger.append(record)

        let dirStat = try POSIXInspector.lstatPath(freshAuditDir.path).get()
        #expect((dirStat.mode & 0o777) == 0o700)
        #expect((dirStat.mode & 0o077) == 0)

        let logStat = try POSIXInspector.lstatPath(logger.logFileURL.path).get()
        #expect((logStat.mode & 0o777) == 0o600)
        #expect((logStat.mode & 0o077) == 0)
    }

    // MARK: - 8. Atomic RENAME_EXCL Undo Non-Overwrite

    @Test("SyntheticTrashMover.restoreFromTrash enforces atomic RENAME_EXCL non-overwrite preserving both files")
    func atomicRenameExclUndoRefusesOverwritePreservingBothFiles() throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        // 1. Regular file placed at originalURL after Trash move
        let originalURL = try fixture.writeFile(
            relativeToHome: "Library/Caches/atomic-undo.dat",
            content: "ORIGINAL_TRASHED_CONTENT",
            daysOld: 10
        )
        let trashedURL = try fixture.trashMover.moveToTrash(at: originalURL)
        #expect(!FileManager.default.fileExists(atPath: originalURL.path))
        #expect(FileManager.default.fileExists(atPath: trashedURL.path))

        // Place a brand-new file at originalURL before restoring
        try Data("NEW_FILE_MUST_NOT_BE_OVERWRITTEN".utf8).write(to: originalURL)

        #expect(throws: SafetyError.undoDestinationAlreadyExists(originalPath: originalURL.path)) {
            try fixture.trashMover.restoreFromTrash(trashURL: trashedURL, to: originalURL)
        }

        // Both the newly placed file and the trashed file must remain completely intact
        #expect(try String(contentsOf: originalURL, encoding: .utf8) == "NEW_FILE_MUST_NOT_BE_OVERWRITTEN")
        #expect(FileManager.default.fileExists(atPath: trashedURL.path))
        #expect(try String(contentsOf: trashedURL, encoding: .utf8) == "ORIGINAL_TRASHED_CONTENT")

        // 2. Dangling symlink placed at destination also triggers RENAME_EXCL EEXIST non-overwrite
        let originalURL2 = try fixture.writeFile(
            relativeToHome: "Library/Caches/atomic-undo-symlink.dat",
            content: "SECOND_TRASHED_CONTENT",
            daysOld: 10
        )
        let trashedURL2 = try fixture.trashMover.moveToTrash(at: originalURL2)
        try fixture.createSymlink(at: originalURL2, target: "/nonexistent/dangling/target")

        #expect(throws: SafetyError.undoDestinationAlreadyExists(originalPath: originalURL2.path)) {
            try fixture.trashMover.restoreFromTrash(trashURL: trashedURL2, to: originalURL2)
        }

        let danglingStat = try POSIXInspector.lstatPath(originalURL2.path).get()
        #expect(danglingStat.entryType == .symlink)
        #expect(try String(contentsOf: trashedURL2, encoding: .utf8) == "SECOND_TRASHED_CONTENT")

        // 3. Removing the colliding file allows atomic restore to succeed cleanly
        try FileManager.default.removeItem(at: originalURL)
        try fixture.trashMover.restoreFromTrash(trashURL: trashedURL, to: originalURL)
        #expect(try String(contentsOf: originalURL, encoding: .utf8) == "ORIGINAL_TRASHED_CONTENT")
        #expect(!FileManager.default.fileExists(atPath: trashedURL.path))
    }
}
