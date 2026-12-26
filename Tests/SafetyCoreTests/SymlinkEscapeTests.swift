import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("Symlink Escape & Containment Guardrails")
struct SymlinkEscapeTests {
    @Test("Direct symlink escaping allowed root to outside file is hard-blocked")
    func directSymlinkEscapeBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let escapeLink = cachesDir.appendingPathComponent("evil-escape")
        try fixture.createSymlink(at: escapeLink, target: fixture.outsideSecretURL.path)

        let engine = fixture.makeSafetyEngine()
        let item = engine.classifyCandidate(
            path: escapeLink.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Cache entry"
        )

        #expect(item.riskBadge == .protected)
        #expect(!item.isSelectableForTrash)
        if case .symlinkEscape = item.blockReason {
            // Expected
        } else {
            Issue.record("Expected symlinkEscape blockReason, got \(String(describing: item.blockReason))")
        }

        // Even if someone forces execution with a forged fingerprint, SafetyEngine must block it.
        let forged = ScanItem(
            path: escapeLink.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            riskBadge: .safe,
            sizeBytes: 10,
            reason: "Forged",
            fingerprint: try POSIXInspector.lstatPath(escapeLink.path).get().toFingerprint(canonicalPath: escapeLink.path)
        )
        let report = await engine.execute(items: [forged], mode: .trash)
        #expect(report.blockedCount == 1)
        #expect(report.trashedCount == 0)
        #expect(FileManager.default.fileExists(atPath: fixture.outsideSecretURL.path))
        #expect(FileManager.default.fileExists(atPath: escapeLink.path))
    }

    @Test("Intermediate symlink directory escaping root is hard-blocked by O_NOFOLLOW walk")
    func intermediateSymlinkDirectoryEscapeBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let dirLink = cachesDir.appendingPathComponent("linked-dir")
        try fixture.createSymlink(at: dirLink, target: fixture.outsideSecretURL.deletingLastPathComponent().path)

        let victimViaLink = dirLink.appendingPathComponent(fixture.outsideSecretURL.lastPathComponent)
        let guardResult = SymlinkGuard().validate(path: victimViaLink.path, allowedRoot: cachesDir.path)

        if case .blocked(.symlinkEscape) = guardResult {
            // Expected
        } else {
            Issue.record("Expected .blocked(.symlinkEscape), got \(guardResult)")
        }

        let engine = fixture.makeSafetyEngine()
        let item = engine.classifyCandidate(
            path: victimViaLink.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Nested via symlinked parent"
        )
        #expect(item.riskBadge == .protected)
        #expect(!item.isSelectableForTrash)
        #expect(FileManager.default.fileExists(atPath: fixture.outsideSecretURL.path))
    }

    @Test("Unresolved (dangling) symlink escaping target root via relative traversal is hard-blocked")
    func unresolvedRelativeSymlinkEscapeBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let danglingEscape = cachesDir.appendingPathComponent("dangling-escape")
        try fixture.createSymlink(at: danglingEscape, target: "../../../../OutsideSecret/does-not-exist")

        let engine = fixture.makeSafetyEngine()
        let item = engine.classifyCandidate(
            path: danglingEscape.path,
            allowedRoot: cachesDir.path,
            category: .brokenSymlink,
            defaultRisk: .review,
            reason: "Broken symlink"
        )

        #expect(item.riskBadge == .protected)
        #expect(!item.isSelectableForTrash)
        if case .symlinkEscape = item.blockReason {
            // Expected
        } else {
            Issue.record("Expected symlinkEscape for unresolved escaping symlink, got \(String(describing: item.blockReason))")
        }
    }

    @Test("Circular symlink loop and explicit '..' traversal paths are hard-blocked")
    func circularSymlinkAndDotDotBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let loopA = cachesDir.appendingPathComponent("loopA")
        let loopB = cachesDir.appendingPathComponent("loopB")
        try fixture.createSymlink(at: loopA, target: "loopB")
        try fixture.createSymlink(at: loopB, target: "loopA")

        let loopResult = SymlinkGuard().validate(path: loopA.path, allowedRoot: cachesDir.path, allowBrokenSymlink: true)
        if case .blocked(.symlinkEscape) = loopResult {
            // Expected
        } else {
            Issue.record("Expected .blocked(.symlinkEscape) for circular symlink, got \(loopResult)")
        }

        let dotDotPath = cachesDir.path + "/sub/../../Keychains/login.keychain-db"
        let traversalResult = SymlinkGuard().validate(path: dotDotPath, allowedRoot: cachesDir.path)
        if case .blocked(.symlinkEscape) = traversalResult {
            // Expected
        } else {
            Issue.record("Expected .blocked(.symlinkEscape) for '..' traversal, got \(traversalResult)")
        }
    }

    @Test("In-root broken symlink is safely flagged as Review, trashed without dereferencing, and restorable")
    func inRootBrokenSymlinkTrashedAndRestoredSafely() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let localBroken = cachesDir.appendingPathComponent("stale-broken-link")
        try fixture.createSymlink(at: localBroken, target: "./missing-cache-target")

        let engine = fixture.makeSafetyEngine()
        let item = engine.classifyCandidate(
            path: localBroken.path,
            allowedRoot: cachesDir.path,
            category: .brokenSymlink,
            defaultRisk: .review,
            reason: "In-root broken symlink"
        )

        #expect(item.riskBadge == .review)
        #expect(item.isSelectableForTrash)

        let report = await engine.execute(items: [item], mode: .trash)
        #expect(report.trashedCount == 1)
        let trashedResult = try #require(report.results.first)
        #expect(trashedResult.digest?.algorithm == .sha256SymlinkTarget)

        // Link removed from cachesDir
        if case .failure(let err) = POSIXInspector.lstatPath(localBroken.path) {
            #expect(err.isNotFound)
        } else {
            Issue.record("Expected broken symlink to be moved out of Caches")
        }

        // Undo restores the exact broken symlink
        let undo = fixture.makeUndoService()
        let recordID = try #require(trashedResult.auditRecordID)
        let restored = try await undo.restore(recordID: recordID)
        #expect(restored.outcome == .restored)
        let targetAfterRestore = try POSIXInspector.readlinkPath(localBroken.path).get()
        #expect(targetAfterRestore == "./missing-cache-target")
    }
}
