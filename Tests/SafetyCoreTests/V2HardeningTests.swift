import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("v2.0 Safety Hardening: Session Auth Guard, Hash-Chained Audit, and Session Undo")
struct V2HardeningTests {
    @Test("Browser, Electron, and developer session/auth stores are unconditionally blocked")
    func sessionAndAuthStoresBlocked() throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let protectedFiles = [
            "Library/Application Support/Slack/Local Storage/leveldb/00001.ldb",
            "Library/Application Support/Slack/Session Storage/00001.log",
            "Library/Application Support/Slack/IndexedDB/https_app.slack.com.indexeddb",
            "Library/Application Support/Google/Chrome/Default/Cookies",
            "Library/Application Support/Google/Chrome/Default/Login Data",
            "Library/Application Support/Firefox/Profiles/default/key4.db",
            "Library/Application Support/Firefox/Profiles/default/logins.json",
            ".npm/.npmrc",
            ".cargo/credentials.toml",
            ".gradle/gradle.properties",
        ]

        let blocklist = fixture.makeEnvironment().makeHardBlocklist(processInspector: fixture.processInspector)

        for rel in protectedFiles {
            let url = try fixture.writeFile(relativeToHome: rel, content: "SENSITIVE_SESSION_OR_CREDENTIAL")
            let reason = blocklist.evaluate(path: url.path)
            if case .sessionOrAuthData = reason {
                // Expected
            } else {
                Issue.record("Expected sessionOrAuthData block for \(rel), got \(String(describing: reason))")
            }
        }
    }

    @Test("Audit log hash chain verifies intact logs and detects single-field tampering")
    func auditHashChainDetectsTampering() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let f1 = try fixture.writeFile(relativeToHome: "Library/Caches/a.cache", content: "AAA", daysOld: 10)
        let f2 = try fixture.writeFile(relativeToHome: "Library/Caches/b.cache", content: "BBB", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let items = [f1, f2].map {
            engine.classifyCandidate(path: $0.path, allowedRoot: cachesDir.path, category: .userCache, defaultRisk: .safe, reason: "Cache")
        }

        _ = await engine.execute(items: items, mode: .dryRun)
        _ = await engine.execute(items: items, mode: .trash)

        let intact = try await fixture.auditLogger.verifyChainIntegrity()
        #expect(intact.isValid)
        #expect(intact.recordCount == 4)

        // Tamper with a single character in the persisted JSONL log.
        let logURL = fixture.auditLogger.logFileURL
        let raw = try String(contentsOf: logURL, encoding: .utf8)
        let tampered = raw.replacingOccurrences(of: "a.cache", with: "z.cache")
        try Data(tampered.utf8).write(to: logURL)

        let afterTamper = try await fixture.auditLogger.verifyChainIntegrity()
        #expect(!afterTamper.isValid)
        #expect(afterTamper.brokenAtRecordID != nil)
    }

    @Test("Batch session Undo restores all trashed items from a cleanup session with SHA-256 verification")
    func batchSessionUndoRestoresAllItems() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let f1 = try fixture.writeFile(relativeToHome: "Library/Caches/s1.cache", content: "SESSION_1", daysOld: 10)
        let f2 = try fixture.writeFile(relativeToHome: "Library/Caches/s2.cache", content: "SESSION_2", daysOld: 10)
        let f3 = try fixture.writeFile(relativeToHome: "Library/Caches/s3.cache", content: "SESSION_3", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let items = [f1, f2, f3].map {
            engine.classifyCandidate(path: $0.path, allowedRoot: cachesDir.path, category: .userCache, defaultRisk: .safe, reason: "Cache")
        }

        let report = await engine.execute(items: items, mode: .trash)
        #expect(report.trashedCount == 3)
        #expect(!FileManager.default.fileExists(atPath: f1.path))
        #expect(!FileManager.default.fileExists(atPath: f2.path))
        #expect(!FileManager.default.fileExists(atPath: f3.path))

        let undo = fixture.makeUndoService()
        let sessionUndo = try await undo.restoreSession(sessionID: report.sessionID)
        #expect(sessionUndo.restoredRecords.count == 3)
        #expect(sessionUndo.failures.isEmpty)

        #expect(try String(contentsOf: f1, encoding: .utf8) == "SESSION_1")
        #expect(try String(contentsOf: f2, encoding: .utf8) == "SESSION_2")
        #expect(try String(contentsOf: f3, encoding: .utf8) == "SESSION_3")

        let chainCheck = try await fixture.auditLogger.verifyChainIntegrity()
        #expect(chainCheck.isValid)
        #expect(chainCheck.recordCount == 6)
    }
}
