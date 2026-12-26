import Foundation
import SafetyCore
import TestSupport
import Testing

@Suite("FastDirectoryWalker (getattrlistbulk) Accuracy & Symlink Safety")
struct FastDirectoryWalkerTests {
    @Test("getattrlistbulk returns exact file types, byte lengths, and does not follow symlinks")
    func bulkWalkMatchesLstatAndSkipsSymlinkTargets() throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let dir = fixture.homeURL.appendingPathComponent("Downloads/bulk-test")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let fileA = try fixture.writeBytes(at: dir.appendingPathComponent("alpha.bin"), byteCount: 12_345, fill: 0x11)
        let nestedDir = dir.appendingPathComponent("nested")
        try FileManager.default.createDirectory(at: nestedDir, withIntermediateDirectories: true)
        _ = try fixture.writeBytes(at: nestedDir.appendingPathComponent("beta.bin"), byteCount: 6_789, fill: 0x22)
        _ = try fixture.createSymlink(at: dir.appendingPathComponent("escape-link"), target: fixture.outsideSecretURL.path)

        let entries = try FastDirectoryWalker.listDirectory(at: dir.path).get()
        let byName = Dictionary(uniqueKeysWithValues: entries.map { ($0.name, $0) })

        let alpha = try #require(byName["alpha.bin"])
        #expect(alpha.entryType == .regularFile)
        #expect(alpha.sizeBytes == 12_345)

        let lstatAlpha = try POSIXInspector.lstatPath(fileA.path).get()
        #expect(alpha.mtimeSeconds == lstatAlpha.mtimeSeconds)

        let nested = try #require(byName["nested"])
        #expect(nested.entryType == .directory)

        let link = try #require(byName["escape-link"])
        #expect(link.entryType == .symlink)

        // Recursive size MUST equal alpha + beta (12,345 + 6,789) and MUST NOT include outsideSecretURL via symlink.
        let measured = FastDirectoryWalker.measureSize(at: dir.path)
        #expect(measured == 12_345 + 6_789)
    }
}
