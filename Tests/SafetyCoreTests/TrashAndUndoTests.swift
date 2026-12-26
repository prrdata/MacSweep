import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("Trash Move, JSON Audit Log, and Verified Undo Restore")
struct TrashAndUndoTests {
    @Test("Regular file and directory tree move to Trash with SHA-256 audit metadata and restore cleanly via Undo")
    func trashMoveAndUndoRestoreRoundTrip() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let singleFile = try fixture.writeFile(
            relativeToHome: "Library/Caches/stale.dat",
            content: "RECOVERABLE_FILE_PAYLOAD",
            daysOld: 12
        )
        let dirChildA = try fixture.writeFile(
            relativeToHome: "Library/Caches/com.example.bundle/sub/a.bin",
            content: "NESTED_A",
            daysOld: 12
        )
        let dirChildB = try fixture.writeFile(
            relativeToHome: "Library/Caches/com.example.bundle/b.bin",
            content: "NESTED_B",
            daysOld: 12
        )
        let dirRoot = cachesDir.appendingPathComponent("com.example.bundle")

        let engine = fixture.makeSafetyEngine()
        let fileItem = engine.classifyCandidate(
            path: singleFile.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Stale cache file"
        )
        let dirItem = engine.classifyCandidate(
            path: dirRoot.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Stale cache directory"
        )

        let report = await engine.execute(items: [fileItem, dirItem], mode: .trash)
        #expect(report.trashedCount == 2)
        #expect(report.failedCount == 0)
        #expect(!FileManager.default.fileExists(atPath: singleFile.path))
        #expect(!FileManager.default.fileExists(atPath: dirRoot.path))

        // Verify JSON audit log contents on disk.
        let records = try await fixture.auditLogger.loadAllRecords()
        #expect(records.count == 2)
        let fileRecord = try #require(records.first(where: { $0.originalPath == singleFile.path }))
        let dirRecord = try #require(records.first(where: { $0.originalPath == dirRoot.path }))

        #expect(fileRecord.hashAlgorithm == .sha256)
        #expect(fileRecord.sha256?.count == 64)
        #expect(fileRecord.trashPath?.hasPrefix(fixture.syntheticTrashURL.path) == true)
        #expect(dirRecord.hashAlgorithm == .sha256DirectoryManifest)
        #expect(dirRecord.sha256?.count == 64)

        // Restore both via UndoService.
        let undo = fixture.makeUndoService()
        let restoredFile = try await undo.restore(recordID: fileRecord.id)
        let restoredDir = try await undo.restore(recordID: dirRecord.id)

        #expect(restoredFile.outcome == .restored)
        #expect(restoredFile.restoredFromRecordID == fileRecord.id)
        #expect(restoredDir.outcome == .restored)

        #expect(try String(contentsOf: singleFile, encoding: .utf8) == "RECOVERABLE_FILE_PAYLOAD")
        #expect(try String(contentsOf: dirChildA, encoding: .utf8) == "NESTED_A")
        #expect(try String(contentsOf: dirChildB, encoding: .utf8) == "NESTED_B")

        // Double restore must fail cleanly.
        await #expect(throws: SafetyError.undoAlreadyRestored(recordID: fileRecord.id)) {
            try await undo.restore(recordID: fileRecord.id)
        }
    }

    @Test("Undo refuses to overwrite a newly created file at the original path")
    func undoRefusesOverwriteExistingDestination() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let fileURL = try fixture.writeFile(relativeToHome: "Library/Caches/item.dat", content: "OLD_VERSION", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let item = engine.classifyCandidate(
            path: fileURL.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Stale cache"
        )
        let report = await engine.execute(items: [item], mode: .trash)
        let recordID = try #require(report.results.first?.auditRecordID)
        let trashPath = try #require(report.results.first?.trashPath)

        // Create a brand new file at the original location before Undo.
        try Data("NEW_USER_FILE_DO_NOT_OVERWRITE".utf8).write(to: fileURL)

        let undo = fixture.makeUndoService()
        await #expect(throws: SafetyError.undoDestinationAlreadyExists(originalPath: fileURL.path)) {
            try await undo.restore(recordID: recordID)
        }

        // New file is untouched and Trash copy is preserved.
        #expect(try String(contentsOf: fileURL, encoding: .utf8) == "NEW_USER_FILE_DO_NOT_OVERWRITE")
        #expect(FileManager.default.fileExists(atPath: trashPath))
    }

    @Test("Undo detects tampered content in Trash for both files and directories")
    func undoDetectsTamperedTrashContent() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let fileURL = try fixture.writeFile(relativeToHome: "Library/Caches/integrity.dat", content: "TRUSTED", daysOld: 10)
        let nestedURL = try fixture.writeFile(relativeToHome: "Library/Caches/dir-integrity/child.txt", content: "CLEAN", daysOld: 10)
        let dirURL = cachesDir.appendingPathComponent("dir-integrity")

        let engine = fixture.makeSafetyEngine()
        let fileItem = engine.classifyCandidate(path: fileURL.path, allowedRoot: cachesDir.path, category: .userCache, defaultRisk: .safe, reason: "Cache")
        let dirItem = engine.classifyCandidate(path: dirURL.path, allowedRoot: cachesDir.path, category: .userCache, defaultRisk: .safe, reason: "Cache dir")

        let report = await engine.execute(items: [fileItem, dirItem], mode: .trash)
        let fileRes = try #require(report.results.first(where: { $0.item.path == fileURL.path }))
        let dirRes = try #require(report.results.first(where: { $0.item.path == dirURL.path }))

        // Tamper with the trashed file and the child inside the trashed directory.
        let trashedFilePath = try #require(fileRes.trashPath)
        let trashedDirPath = try #require(dirRes.trashPath)
        try Data("TAMPERED!".utf8).write(to: URL(fileURLWithPath: trashedFilePath))
        try Data("TAMPERED_CHILD!".utf8).write(to: URL(fileURLWithPath: trashedDirPath).appendingPathComponent(nestedURL.lastPathComponent))

        let undo = fixture.makeUndoService()

        do {
            _ = try await undo.restore(recordID: try #require(fileRes.auditRecordID))
            Issue.record("Expected undoIntegrityMismatch for tampered file")
        } catch let err as SafetyError {
            if case .undoIntegrityMismatch = err {
                // Expected
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }

        do {
            _ = try await undo.restore(recordID: try #require(dirRes.auditRecordID))
            Issue.record("Expected undoIntegrityMismatch for tampered directory")
        } catch let err as SafetyError {
            if case .undoIntegrityMismatch = err {
                // Expected
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }

        #expect(!FileManager.default.fileExists(atPath: fileURL.path))
        #expect(!FileManager.default.fileExists(atPath: dirURL.path))
    }

    @Test("Undo refuses restore if original parent directory was swapped for an escaping symlink")
    func undoRefusesSymlinkEscapeOnRestore() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let subDir = cachesDir.appendingPathComponent("nested")
        let fileURL = try fixture.writeFile(relativeToHome: "Library/Caches/nested/data.bin", content: "PAYLOAD", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let item = engine.classifyCandidate(path: fileURL.path, allowedRoot: cachesDir.path, category: .userCache, defaultRisk: .safe, reason: "Nested cache")

        let report = await engine.execute(items: [item], mode: .trash)
        let recordID = try #require(report.results.first?.auditRecordID)

        // Replace `nested` directory with a symlink pointing outside the root.
        try FileManager.default.removeItem(at: subDir)
        try fixture.createSymlink(at: subDir, target: fixture.outsideSecretURL.deletingLastPathComponent().path)

        let undo = fixture.makeUndoService()
        do {
            _ = try await undo.restore(recordID: recordID)
            Issue.record("Expected symlinkEscape block on restore")
        } catch let err as SafetyError {
            if case .blocked(.symlinkEscape) = err {
                // Expected
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
    }
}
