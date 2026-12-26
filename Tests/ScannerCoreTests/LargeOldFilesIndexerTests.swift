import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("Large & Old Files Read-Only Indexer")
struct LargeOldFilesIndexerTests {
    @Test("Indexes large and old files read-only, respects exclusions, ignores symlinks, and blocks Trash execution")
    func largeOldIndexerBehaviorAndReadOnlyInvariant() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let now = Date()
        let downloads = fixture.homeURL.appendingPathComponent("Downloads")
        let docs = fixture.homeURL.appendingPathComponent("Documents")

        // Large recent file (2 MB >= 1 MB threshold)
        let largeFile = try fixture.writeBytes(at: downloads.appendingPathComponent("installer.dmg"), byteCount: 2 * 1024 * 1024, daysOld: 2)
        // Small old file (100 bytes, 150 days >= 90 days threshold)
        let oldFile = try fixture.writeBytes(at: docs.appendingPathComponent("archive-2025.zip"), byteCount: 100, daysOld: 150)
        // Small recent file (should NOT match)
        _ = try fixture.writeBytes(at: downloads.appendingPathComponent("notes.txt"), byteCount: 512, daysOld: 1)
        // Excluded paths (MUST NOT appear)
        _ = try fixture.writeBytes(at: docs.appendingPathComponent("repo/.git/pack.pack"), byteCount: 2 * 1024 * 1024, daysOld: 200)
        _ = try fixture.writeBytes(at: docs.appendingPathComponent("web/node_modules/big.js"), byteCount: 2 * 1024 * 1024, daysOld: 200)
        _ = try fixture.writeBytes(at: docs.appendingPathComponent("My.photoslibrary/master.jpg"), byteCount: 2 * 1024 * 1024, daysOld: 200)
        // Symlink inside Downloads pointing outside (MUST NOT be followed or indexed)
        _ = try fixture.createSymlink(at: downloads.appendingPathComponent("link-outside"), target: fixture.outsideSecretURL.path)

        let env = fixture.makeEnvironment(
            largeFileMinSizeBytes: 1024 * 1024,
            oldFileMinAgeDays: 90,
            referenceDate: now
        )
        let engine = fixture.makeSafetyEngine(environment: env)
        let indexer = LargeOldFilesIndexer(environment: env, blocklist: engine.blocklist)

        let beforeHash = try fixture.treeSnapshotHash()
        let result = try await indexer.index()
        let afterHash = try fixture.treeSnapshotHash()

        // Strictly read-only indexing
        #expect(beforeHash == afterHash)
        #expect(result.items.count == 2)
        #expect(result.excludedCount >= 4)

        let indexedPaths = Set(result.items.map(\.path))
        #expect(indexedPaths.contains(largeFile.path))
        #expect(indexedPaths.contains(oldFile.path))

        // Every item is strictly read-only and blocked if passed to SafetyEngine.execute
        for item in result.items {
            #expect(item.isReadOnlyIndex)
            #expect(!item.isSelectableForTrash)
            #expect(item.category == .largeOrOldFile)
            #expect(!item.reason.isEmpty)
        }

        let attemptReport = await engine.execute(items: result.items, mode: .trash)
        #expect(attemptReport.trashedCount == 0)
        #expect(attemptReport.blockedCount == 2)
        #expect(attemptReport.results.allSatisfy { $0.error == .blocked(.readOnlyIndexItem) })
    }
}
