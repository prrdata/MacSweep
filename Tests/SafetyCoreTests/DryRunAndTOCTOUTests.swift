import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("Dry-Run Zero-Mutation Invariant & TOCTOU Re-Validation")
struct DryRunAndTOCTOUTests {
    @Test("Default execution mode is Dry-Run and guarantees byte-for-byte zero filesystem mutation")
    func dryRunZeroMutationInvariant() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cacheA = try fixture.writeFile(relativeToHome: "Library/Caches/com.example.alpha/blob.dat", content: "ALPHA_DATA", daysOld: 15)
        let logB = try fixture.writeFile(relativeToHome: "Library/Logs/old.log", content: "LOG_LINE", daysOld: 30)
        _ = try fixture.createSyntheticApp(name: "IdleTool", bundleID: "com.example.IdleTool")

        let env = fixture.makeEnvironment()
        let engine = fixture.makeSafetyEngine(environment: env)

        let junkScanner = SystemJunkScanner(environment: env, safetyEngine: engine)
        let scanResult = try await junkScanner.scan()
        #expect(!scanResult.items.isEmpty)

        // Capture full cryptographic tree hash (excluding `.audit`) before default dry-run execution.
        let beforeHash = try fixture.treeSnapshotHash()

        // Invoke `execute(items:)` WITHOUT specifying `mode` — must default strictly to `.dryRun`.
        let report = await engine.execute(items: scanResult.items)

        let afterHash = try fixture.treeSnapshotHash()

        #expect(report.mode == .dryRun)
        #expect(report.eligibleCount >= 2)
        #expect(report.trashedCount == 0)
        #expect(beforeHash == afterHash)
        #expect(FileManager.default.fileExists(atPath: cacheA.path))
        #expect(FileManager.default.fileExists(atPath: logB.path))

        // Synthetic Trash must remain completely empty.
        let trashContents = try FileManager.default.contentsOfDirectory(atPath: fixture.syntheticTrashURL.path)
        #expect(trashContents.isEmpty)

        // Audit log must record dry-run preview entries with nil trashPath.
        let records = try await fixture.auditLogger.loadAllRecords()
        #expect(!records.isEmpty)
        #expect(records.allSatisfy { $0.mode == .dryRun && $0.trashPath == nil })
    }

    @Test("TOCTOU swap of scanned regular file into an escaping symlink aborts with zero mutation")
    func toctouSwapFileToSymlinkAborted() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let victim = try fixture.writeFile(relativeToHome: "Library/Caches/target.cache", content: "SAFE_CONTENT", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let scannedItem = engine.classifyCandidate(
            path: victim.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Stale cache file"
        )
        #expect(scannedItem.isSelectableForTrash)

        // Adversarial TOCTOU attack between scan and Trash move: swap regular file with symlink to outside secret.
        try FileManager.default.removeItem(at: victim)
        try fixture.createSymlink(at: victim, target: fixture.outsideSecretURL.path)

        let report = await engine.execute(items: [scannedItem], mode: .trash)
        #expect(report.trashedCount == 0)
        #expect(report.blockedCount == 1)
        #expect(FileManager.default.fileExists(atPath: fixture.outsideSecretURL.path))
        let secretContent = try String(contentsOf: fixture.outsideSecretURL, encoding: .utf8)
        #expect(secretContent == "DO-NOT-TOUCH-OUTSIDE-SECRET")
    }

    @Test("TOCTOU content/size modification between scan and Trash move aborts safely")
    func toctouModifiedContentAborted() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let fileURL = try fixture.writeFile(relativeToHome: "Library/Caches/changing.cache", content: "ORIGINAL", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let scannedItem = engine.classifyCandidate(
            path: fileURL.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Cache file"
        )
        #expect(scannedItem.isSelectableForTrash)

        // Mutate file in-place (different length & mtime) after scan.
        try Data("MODIFIED_WITH_DIFFERENT_LENGTH_AND_TIME".utf8).write(to: fileURL)

        let report = await engine.execute(items: [scannedItem], mode: .trash)
        #expect(report.trashedCount == 0)
        #expect(report.failedCount == 1)
        if case .toctouMismatch = report.results.first?.error {
            // Expected
        } else {
            Issue.record("Expected toctouMismatch error, got \(String(describing: report.results.first?.error))")
        }
        // File remains untouched on disk.
        let current = try String(contentsOf: fileURL, encoding: .utf8)
        #expect(current == "MODIFIED_WITH_DIFFERENT_LENGTH_AND_TIME")
    }

    @Test("App launched between scan and Trash move is caught by pre-Trash running-app re-validation")
    func toctouAppLaunchedMidFlightBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let appURL = try fixture.createSyntheticApp(name: "LateStarter", bundleID: "com.example.LateStarter")
        let engine = fixture.makeSafetyEngine()

        // Scanned while app is NOT running.
        let scannedApp = engine.classifyCandidate(
            path: appURL.path,
            allowedRoot: fixture.applicationsURL.path,
            category: .appBundle,
            defaultRisk: .review,
            reason: "Application bundle",
            associatedBundleID: "com.example.LateStarter"
        )
        #expect(scannedApp.isSelectableForTrash)

        // User launches the app right before confirming Trash.
        fixture.processInspector.setRunningApplications([
            RunningAppInfo(bundleIdentifier: "com.example.LateStarter", bundlePath: appURL.path)
        ])

        let report = await engine.execute(items: [scannedApp], mode: .trash)
        #expect(report.trashedCount == 0)
        #expect(report.blockedCount == 1)
        if case .blocked(.runningApplication) = report.results.first?.error {
            // Expected
        } else {
            Issue.record("Expected runningApplication block, got \(String(describing: report.results.first?.error))")
        }
        #expect(FileManager.default.fileExists(atPath: appURL.path))
    }
}
