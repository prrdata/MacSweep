import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("Interrupted, Missing-File, and Permission-Denied Edge Cases")
struct EdgeCaseResilienceTests {
    @Test("Missing file mid-batch fails cleanly without aborting remaining valid items")
    func missingFileMidExecutionHandled() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let file1 = try fixture.writeFile(relativeToHome: "Library/Caches/one.cache", content: "ONE", daysOld: 10)
        let file2 = try fixture.writeFile(relativeToHome: "Library/Caches/two.cache", content: "TWO", daysOld: 10)
        let file3 = try fixture.writeFile(relativeToHome: "Library/Caches/three.cache", content: "THREE", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let items = [file1, file2, file3].map {
            engine.classifyCandidate(path: $0.path, allowedRoot: cachesDir.path, category: .userCache, defaultRisk: .safe, reason: "Cache")
        }

        // Remove file #2 before execution begins.
        try FileManager.default.removeItem(at: file2)

        let report = await engine.execute(items: items, mode: .trash)
        #expect(report.trashedCount == 2)
        #expect(report.failedCount == 1)

        let failedResult = try #require(report.results.first(where: { $0.item.path == file2.path }))
        #expect(failedResult.status == .failed)
        if case .itemNotFound = failedResult.error {
            // Expected
        } else {
            Issue.record("Expected itemNotFound error, got \(String(describing: failedResult.error))")
        }

        // Audit log must contain all 3 entries intact.
        let records = try await fixture.auditLogger.loadAllRecords()
        #expect(records.count == 3)
        #expect(records.filter { $0.outcome == .movedToTrash }.count == 2)
        #expect(records.filter { $0.outcome == .failed && $0.errorCode == "item_not_found" }.count == 1)
    }

    @Test("Task cancellation mid-batch stops remaining items while preserving atomic audit log and undoability")
    func cancelledExecutionPreservesAuditIntegrity() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let file1 = try fixture.writeFile(relativeToHome: "Library/Caches/c1.cache", content: "ONE", daysOld: 10)
        let file2 = try fixture.writeFile(relativeToHome: "Library/Caches/c2.cache", content: "TWO", daysOld: 10)
        let file3 = try fixture.writeFile(relativeToHome: "Library/Caches/c3.cache", content: "THREE", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let items = [file1, file2, file3].map {
            engine.classifyCandidate(path: $0.path, allowedRoot: cachesDir.path, category: .userCache, defaultRisk: .safe, reason: "Cache")
        }

        let box = TaskHandleBox()
        fixture.trashMover.setBeforeMoveHook { url in
            if url.lastPathComponent == "c1.cache" {
                box.cancel()
            }
        }

        let task = Task {
            await engine.execute(items: items, mode: .trash)
        }
        box.store(task)

        let report = await task.value
        #expect(report.wasCancelled)
        #expect(report.trashedCount == 1)
        #expect(report.results.filter { $0.status == .skippedCancelled }.count == 2)

        // file2 & file3 must still exist untouched on disk.
        #expect(!FileManager.default.fileExists(atPath: file1.path))
        #expect(FileManager.default.fileExists(atPath: file2.path))
        #expect(FileManager.default.fileExists(atPath: file3.path))

        // Audit log must parse cleanly and allow Undo of file1.
        let records = try await fixture.auditLogger.loadAllRecords()
        #expect(records.count == 3)
        let movedRecord = try #require(records.first(where: { $0.outcome == .movedToTrash }))
        let undo = fixture.makeUndoService()
        _ = try await undo.restore(recordID: movedRecord.id)
        #expect(try String(contentsOf: file1, encoding: .utf8) == "ONE")
    }

    @Test("Permission-denied parent directory and unreadable scan folders degrade cleanly without crashing")
    func permissionDeniedHandledGracefully() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let readOnlySubdir = cachesDir.appendingPathComponent("readonly-parent")
        let trappedFile = try fixture.writeFile(relativeToHome: "Library/Caches/readonly-parent/locked.cache", content: "LOCKED", daysOld: 10)
        let unreadableDir = cachesDir.appendingPathComponent("unreadable-dir")
        try FileManager.default.createDirectory(at: unreadableDir, withIntermediateDirectories: true)
        try fixture.writeFile(relativeToHome: "Library/Caches/unreadable-dir/secret.log", content: "HIDDEN", daysOld: 10)
        let normalFile = try fixture.writeFile(relativeToHome: "Library/Caches/normal.cache", content: "OK", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let trappedItem = engine.classifyCandidate(
            path: trappedFile.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Cache in subdir"
        )
        #expect(trappedItem.isSelectableForTrash)

        // Make parent read-only (0o555) and sibling unreadable (0o000).
        try fixture.chmodPath(readOnlySubdir.path, mode: 0o555)
        try fixture.chmodPath(unreadableDir.path, mode: 0o000)

        // 1. Execution against read-only parent must report structured `.permissionDenied`.
        let report = await engine.execute(items: [trappedItem], mode: .trash)
        #expect(report.trashedCount == 0)
        #expect(report.failedCount == 1)
        if case .permissionDenied = report.results.first?.error {
            // Expected
        } else {
            Issue.record("Expected permissionDenied error, got \(String(describing: report.results.first?.error))")
        }

        // 2. Scanner encountering `0o000` directory must emit a non-fatal diagnostic and still find `normal.cache`.
        let env = fixture.makeEnvironment()
        let scanResult = try await SystemJunkScanner(environment: env, safetyEngine: engine).scan()
        #expect(scanResult.items.contains(where: { $0.path == normalFile.path }))
        #expect(scanResult.diagnostics.contains(where: { $0.severity == .permissionDenied }))
    }

    @Test("Unwritable audit directory fails closed BEFORE moving any file to Trash so Undo metadata is never lost")
    func unwritableAuditDirectoryFailsClosedBeforeTrashMove() async throws {
        let fixture = try SyntheticFixture()
        defer {
            try? fixture.chmodPath(fixture.auditDirectoryURL.path, mode: 0o755)
            fixture.cleanup()
        }

        let cachesDir = fixture.homeURL.appendingPathComponent("Library/Caches")
        let targetFile = try fixture.writeFile(relativeToHome: "Library/Caches/precious.cache", content: "KEEP_INTACT", daysOld: 10)

        let engine = fixture.makeSafetyEngine()
        let item = engine.classifyCandidate(
            path: targetFile.path,
            allowedRoot: cachesDir.path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Test cache file"
        )
        #expect(item.isSelectableForTrash)

        // Ensure audit directory exists, then make it read-only (0o555).
        try FileManager.default.createDirectory(at: fixture.auditDirectoryURL, withIntermediateDirectories: true)
        try fixture.chmodPath(fixture.auditDirectoryURL.path, mode: 0o555)

        let report = await engine.execute(items: [item], mode: .trash)
        #expect(report.trashedCount == 0)
        #expect(report.failedCount == 1)
        #expect(!report.auditWarnings.isEmpty)
        #expect(FileManager.default.fileExists(atPath: targetFile.path))
        #expect(try String(contentsOf: targetFile, encoding: .utf8) == "KEEP_INTACT")

        // Restoring writability allows Trash move + audit logging to proceed cleanly.
        try fixture.chmodPath(fixture.auditDirectoryURL.path, mode: 0o755)
        let retryReport = await engine.execute(items: [item], mode: .trash)
        #expect(retryReport.trashedCount == 1)
        #expect(retryReport.failedCount == 0)
        #expect(retryReport.auditWarnings.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: targetFile.path))
    }
}

private final class TaskHandleBox: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<ExecutionReport, Never>?

    func store(_ task: Task<ExecutionReport, Never>) {
        lock.lock()
        defer { lock.unlock() }
        self.task = task
    }

    func cancel() {
        lock.lock()
        let t = task
        lock.unlock()
        t?.cancel()
    }
}
