import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("Opt-In External Volume Scanning & Safety Guardrails")
struct ExternalVolumeSafetyTests {

    private func writeData(_ data: Data, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url)
    }

    @Test("External volume system metadata and mount root are unconditionally hard-blocked while user files remain selectable")
    func externalVolumeMetadataAndRootHardBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let driveURL = fixture.rootURL.appendingPathComponent("SyntheticExternalSSD", isDirectory: true)
        try FileManager.default.createDirectory(at: driveURL, withIntermediateDirectories: true)

        let metadataPaths = [
            driveURL.appendingPathComponent(".Spotlight-V100/Store-V2/index.db"),
            driveURL.appendingPathComponent(".Trashes/501/deleted.txt"),
            driveURL.appendingPathComponent(".fseventsd/0000000000000001"),
            driveURL.appendingPathComponent("Backups.backupdb/MyMac/file.dat"),
            driveURL.appendingPathComponent("EFI/BOOT/BOOTX64.EFI"),
            driveURL.appendingPathComponent(".DocumentRevisions-V100/rev.bin"),
        ]
        for url in metadataPaths {
            try writeData(Data("SYSTEM_META".utf8), to: url)
        }

        let userFileURL = driveURL.appendingPathComponent("Projects/clip.mov")
        try writeData(Data(repeating: 0x42, count: 2048), to: userFileURL)

        let volume = ExternalVolume(
            name: "SyntheticExternalSSD",
            mountURL: driveURL,
            totalCapacityBytes: 1_000_000_000,
            availableCapacityBytes: 500_000_000,
            fileSystemType: "APFS",
            isRemovable: true,
            isEjectable: true,
            isReadOnly: false,
            isLocal: true,
            isTimeMachineBackup: false
        )
        #expect(volume.canSafelyMoveToTrash == true)

        let scopedEnv = fixture.makeEnvironment().scopedToExternalVolume(volume)
        let engine = fixture.makeSafetyEngine(environment: scopedEnv)

        // Mount root itself MUST be hard-blocked.
        let rootItem = engine.classifyCandidate(
            path: driveURL.path,
            allowedRoot: driveURL.path,
            category: .duplicateFile,
            defaultRisk: .review,
            reason: "Root attempt"
        )
        #expect(rootItem.riskBadge == .protected)
        #expect(!rootItem.isSelectableForTrash)

        // Every volume metadata file MUST be hard-blocked.
        for metaURL in metadataPaths {
            let item = engine.classifyCandidate(
                path: metaURL.path,
                allowedRoot: driveURL.path,
                category: .duplicateFile,
                defaultRisk: .review,
                reason: "Metadata attempt"
            )
            #expect(item.riskBadge == .protected, "Expected \(metaURL.path) to be hard-blocked")
            #expect(!item.isSelectableForTrash)
        }

        // Normal user file inside writable external drive is selectable.
        let userItem = engine.classifyCandidate(
            path: userFileURL.path,
            allowedRoot: driveURL.path,
            category: .duplicateFile,
            defaultRisk: .review,
            reason: "User file on external drive"
        )
        #expect(userItem.isSelectableForTrash)
        #expect(userItem.riskBadge == .review)
    }

    @Test("Symlink inside external volume escaping outside drive root is hard-blocked with zero mutation")
    func symlinkEscapeFromExternalVolumeHardBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let driveURL = fixture.rootURL.appendingPathComponent("SyntheticUSB", isDirectory: true)
        try FileManager.default.createDirectory(at: driveURL, withIntermediateDirectories: true)

        let escapingLink = driveURL.appendingPathComponent("sneaky-link.txt")
        try FileManager.default.createSymbolicLink(
            atPath: escapingLink.path,
            withDestinationPath: fixture.outsideSecretURL.path
        )

        let volume = ExternalVolume(
            name: "SyntheticUSB",
            mountURL: driveURL,
            totalCapacityBytes: 1_000_000_000,
            availableCapacityBytes: 500_000_000,
            fileSystemType: "ExFAT",
            isRemovable: true,
            isEjectable: true,
            isReadOnly: false,
            isLocal: true,
            isTimeMachineBackup: false
        )

        let scopedEnv = fixture.makeEnvironment().scopedToExternalVolume(volume)
        let engine = fixture.makeSafetyEngine(environment: scopedEnv)

        let item = engine.classifyCandidate(
            path: escapingLink.path,
            allowedRoot: driveURL.path,
            category: .duplicateFile,
            defaultRisk: .review,
            reason: "Escaping symlink on USB"
        )
        #expect(item.riskBadge == .protected)
        #expect(!item.isSelectableForTrash)

        let report = await engine.execute(items: [item], mode: .trash)
        #expect(report.trashedCount == 0)
        #expect(report.blockedCount == 1)
        #expect(FileManager.default.fileExists(atPath: fixture.outsideSecretURL.path))
    }

    @Test("Time Machine backup, read-only, and network volumes enforce fail-closed read-only inspection (zero Trash)")
    func timeMachineReadOnlyAndNetworkVolumesFailClosed() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        // 1. Verify Time Machine marker detection across classic HFS+, manifest, APFS, and normal drives.
        let tmClassicDir = fixture.rootURL.appendingPathComponent("TMClassic", isDirectory: true)
        try FileManager.default.createDirectory(at: tmClassicDir.appendingPathComponent("Backups.backupdb"), withIntermediateDirectories: true)
        #expect(ExternalVolumeInspector.detectTimeMachineBackup(at: tmClassicDir) == true)

        let tmManifestDir = fixture.rootURL.appendingPathComponent("TMManifest", isDirectory: true)
        try writeData(Data("plist".utf8), to: tmManifestDir.appendingPathComponent("backup_manifest.plist"))
        #expect(ExternalVolumeInspector.detectTimeMachineBackup(at: tmManifestDir) == true)

        let tmAPFSDir = fixture.rootURL.appendingPathComponent("TMAPFS", isDirectory: true)
        try FileManager.default.createDirectory(at: tmAPFSDir.appendingPathComponent("2026-12-26-090000.backup"), withIntermediateDirectories: true)
        #expect(ExternalVolumeInspector.detectTimeMachineBackup(at: tmAPFSDir) == true)

        let normalDir = fixture.rootURL.appendingPathComponent("NormalDrive", isDirectory: true)
        try writeData(Data("hello".utf8), to: normalDir.appendingPathComponent("notes.txt"))
        #expect(ExternalVolumeInspector.detectTimeMachineBackup(at: normalDir) == false)

        // 2. Place identical duplicate files inside tmAPFSDir and confirm read-only inspection works while Trash fails closed.
        let dupPayload = Data(repeating: 0x7A, count: 4096)
        let dupA = tmAPFSDir.appendingPathComponent("Data/dupA.bin")
        let dupB = tmAPFSDir.appendingPathComponent("Data/dupB.bin")
        try writeData(dupPayload, to: dupA)
        try writeData(dupPayload, to: dupB)

        let tmVolume = ExternalVolume(
            name: "TimeMachineDisk",
            mountURL: tmAPFSDir,
            totalCapacityBytes: 2_000_000_000,
            availableCapacityBytes: 1_000_000_000,
            fileSystemType: "APFS",
            isRemovable: true,
            isEjectable: true,
            isReadOnly: false,
            isLocal: true,
            isTimeMachineBackup: true
        )
        let roVolume = ExternalVolume(
            name: "ReadOnlyNTFS",
            mountURL: normalDir,
            totalCapacityBytes: 1_000_000_000,
            availableCapacityBytes: 0,
            fileSystemType: "NTFS",
            isRemovable: true,
            isEjectable: true,
            isReadOnly: true,
            isLocal: true,
            isTimeMachineBackup: false
        )
        let smbVolume = ExternalVolume(
            name: "NASShare",
            mountURL: normalDir,
            totalCapacityBytes: 10_000_000_000,
            availableCapacityBytes: 5_000_000_000,
            fileSystemType: "SMB",
            isRemovable: false,
            isEjectable: true,
            isReadOnly: false,
            isLocal: false,
            isTimeMachineBackup: false
        )
        #expect(tmVolume.canSafelyMoveToTrash == false)
        #expect(roVolume.canSafelyMoveToTrash == false)
        #expect(smbVolume.canSafelyMoveToTrash == false)

        let scopedEnv = fixture.makeEnvironment(largeFileMinSizeBytes: 1024, duplicateMinSizeBytes: 1024)
            .scopedToExternalVolume(tmVolume)
        #expect(scopedEnv.authorizedExternalTrashRoots.isEmpty)
        #expect(scopedEnv.readOnlyExternalRoots.contains(tmVolume.mountURL))
        #expect(!scopedEnv.allowedTrashRoots.contains(tmVolume.id))

        let engine = fixture.makeSafetyEngine(environment: scopedEnv)

        // Space Lens & Large/Old Files still inspect read-only cleanly.
        let lens = try await SpaceLensAnalyzer(environment: scopedEnv).analyze()
        #expect((lens.rootNode?.sizeBytes ?? 0) >= 8192)

        let largeIndex = try await LargeOldFilesIndexer(environment: scopedEnv, blocklist: engine.blocklist).index()
        #expect(largeIndex.items.count >= 2)
        #expect(largeIndex.items.allSatisfy { $0.isReadOnlyIndex })

        // DuplicateFileFinder discovers the pair, but SafetyCore classifies ALL items as .protected (non-trashable).
        let dupResult = try await DuplicateFileFinder(environment: scopedEnv, safetyEngine: engine).scan()
        #expect(dupResult.groups.count == 1)
        let foundItems = dupResult.groups[0].items
        #expect(foundItems.count == 2)
        #expect(foundItems.allSatisfy { $0.riskBadge == .protected && !$0.isSelectableForTrash })

        let trashAttempt = await engine.execute(items: foundItems, mode: .trash)
        #expect(trashAttempt.trashedCount == 0)
        #expect(trashAttempt.blockedCount == 2)
        #expect(FileManager.default.fileExists(atPath: dupA.path))
        #expect(FileManager.default.fileExists(atPath: dupB.path))
    }

    @Test("Writable external volume supports Space Lens, Large/Old Files, Exact Duplicates, Trash move, and verified SHA-256 Undo")
    func writableExternalVolumeEndToEndScanTrashAndUndo() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let driveURL = fixture.rootURL.appendingPathComponent("WorkSSD", isDirectory: true)
        try FileManager.default.createDirectory(at: driveURL, withIntermediateDirectories: true)

        let spotlightBlob = driveURL.appendingPathComponent(".Spotlight-V100/big.idx")
        try writeData(Data(repeating: 0xFF, count: 65_536), to: spotlightBlob)

        let payload = Data("MACSWEEP-EXTERNAL-VOLUME-DUPLICATE-PAYLOAD-2026".utf8) + Data(repeating: 0x33, count: 4096)
        let copy1 = driveURL.appendingPathComponent("Archive/report-original.dat")
        let copy2 = driveURL.appendingPathComponent("Archive/report-copy.dat")
        try writeData(payload, to: copy1)
        try writeData(payload, to: copy2)

        // Ensure deterministic oldest-first ordering (copy1 older than copy2).
        let oldDate = Date(timeIntervalSinceNow: -86_400 * 10)
        try FileManager.default.setAttributes([.modificationDate: oldDate], ofItemAtPath: copy1.path)

        let volume = ExternalVolume(
            name: "WorkSSD",
            mountURL: driveURL,
            totalCapacityBytes: 500_000_000_000,
            availableCapacityBytes: 250_000_000_000,
            fileSystemType: "APFS",
            isRemovable: true,
            isEjectable: true,
            isReadOnly: false,
            isLocal: true,
            isTimeMachineBackup: false
        )

        let scopedEnv = fixture.makeEnvironment(largeFileMinSizeBytes: 2048, duplicateMinSizeBytes: 1024)
            .scopedToExternalVolume(volume)
        let engine = fixture.makeSafetyEngine(environment: scopedEnv)

        // 1. Space Lens skips .Spotlight-V100 and measures only Archive files (~8 KB, NOT 65 KB Spotlight blob).
        let lens = try await SpaceLensAnalyzer(environment: scopedEnv).analyze()
        let rootNode = try #require(lens.rootNode)
        #expect(rootNode.sizeBytes == UInt64(payload.count * 2))
        #expect(!rootNode.children.contains(where: { $0.name == ".Spotlight-V100" }))

        // 2. Large & Old Files indexes both files strictly read-only.
        let largeResult = try await LargeOldFilesIndexer(environment: scopedEnv, blocklist: engine.blocklist).index()
        #expect(largeResult.items.count == 2)
        #expect(largeResult.items.allSatisfy { $0.isReadOnlyIndex })

        // 3. Exact Duplicates finds the pair; moving copy2 to Trash + Undo restores byte-for-byte.
        let dupResult = try await DuplicateFileFinder(environment: scopedEnv, safetyEngine: engine).scan()
        #expect(dupResult.groups.count == 1)
        let group = dupResult.groups[0]
        #expect(group.items.count == 2)
        let extraCopy = try #require(group.items.first(where: { $0.path == copy2.path }))
        #expect(extraCopy.isSelectableForTrash)

        let report = await engine.execute(items: [extraCopy], mode: .trash)
        #expect(report.trashedCount == 1)
        #expect(report.failedCount == 0)
        #expect(report.auditWarnings.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: copy2.path))
        #expect(FileManager.default.fileExists(atPath: copy1.path))

        let recordID = try #require(report.results.first?.auditRecordID)
        let undo = fixture.makeUndoService(environment: scopedEnv)
        _ = try await undo.restore(recordID: recordID)

        #expect(FileManager.default.fileExists(atPath: copy2.path))
        #expect(try Data(contentsOf: copy2) == payload)
    }
}
