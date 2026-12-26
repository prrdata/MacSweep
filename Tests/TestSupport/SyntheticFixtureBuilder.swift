import CryptoKit
import Darwin
import Foundation
import SafetyCore
import ScannerCore

/// Ephemeral synthetic filesystem fixture builder rooted strictly inside `NSTemporaryDirectory()`.
/// Guarantees zero reads or writes against the host user's real `~/` or `~/.Trash`.
public final class SyntheticFixture: @unchecked Sendable {
    public let rootURL: URL
    public let homeURL: URL
    public let applicationsURL: URL
    public let syntheticTrashURL: URL
    public let auditDirectoryURL: URL
    public let outsideSecretURL: URL

    public let processInspector: StaticProcessInspector
    public let trashMover: SyntheticTrashMover
    public let auditLogger: AuditLogger

    private var modifiedPermissionPaths: [String] = []

    public init(
        prefix: String = "MacSweepFixture",
        runningApps: [RunningAppInfo] = []
    ) throws {
        let baseTmp = FileManager.default.temporaryDirectory
        let rawRoot = baseTmp.appendingPathComponent("\(prefix)-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: rawRoot, withIntermediateDirectories: true)

        let canonicalRootPath = PathCanonicalizer.normalizeExistingRoot(rawRoot.path)
        self.rootURL = URL(fileURLWithPath: canonicalRootPath)
        self.homeURL = rootURL.appendingPathComponent("Home")
        self.applicationsURL = rootURL.appendingPathComponent("Applications")
        self.syntheticTrashURL = rootURL.appendingPathComponent(".SyntheticTrash")
        self.auditDirectoryURL = rootURL.appendingPathComponent(".audit")
        self.outsideSecretURL = rootURL.appendingPathComponent("OutsideSecret/sensitive.txt")

        self.processInspector = StaticProcessInspector(apps: runningApps)
        self.trashMover = SyntheticTrashMover(trashDirectory: syntheticTrashURL)
        self.auditLogger = AuditLogger(auditDirectory: auditDirectoryURL)

        try createStandardLayout()
    }

    private func createStandardLayout() throws {
        let fm = FileManager.default
        let dirs: [URL] = [
            applicationsURL,
            homeURL.appendingPathComponent("Applications"),
            homeURL.appendingPathComponent("Downloads"),
            homeURL.appendingPathComponent("Documents"),
            homeURL.appendingPathComponent("Library/Caches"),
            homeURL.appendingPathComponent("Library/Logs"),
            homeURL.appendingPathComponent("Library/Application Support"),
            homeURL.appendingPathComponent("Library/Preferences/ByHost"),
            homeURL.appendingPathComponent("Library/Containers"),
            homeURL.appendingPathComponent("Library/Group Containers"),
            homeURL.appendingPathComponent("Library/Saved Application State"),
            homeURL.appendingPathComponent("Library/HTTPStorages"),
            homeURL.appendingPathComponent("Library/WebKit"),
            homeURL.appendingPathComponent("Library/Application Scripts"),
            homeURL.appendingPathComponent("Library/LaunchAgents"),
            homeURL.appendingPathComponent("Library/Keychains"),
            homeURL.appendingPathComponent("Library/Developer/Xcode/DerivedData"),
            homeURL.appendingPathComponent("Library/Developer/Xcode/Archives"),
            homeURL.appendingPathComponent(".ssh"),
            syntheticTrashURL,
            auditDirectoryURL,
            outsideSecretURL.deletingLastPathComponent(),
        ]
        for dir in dirs {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        try Data("DO-NOT-TOUCH-OUTSIDE-SECRET".utf8).write(to: outsideSecretURL)
    }

    public func makeEnvironment(
        includeXcodeDerivedData: Bool = false,
        includeXcodeArchives: Bool = false,
        includeXcodeDeviceSupport: Bool = false,
        largeFileMinSizeBytes: UInt64 = 1024 * 1024,
        oldFileMinAgeDays: Int = 90,
        duplicateMinSizeBytes: UInt64 = 64,
        orphanMinAgeDays: Int = 30,
        preferredLanguages: [String] = ["en-US", "en"],
        referenceDate: Date = Date()
    ) -> ScanEnvironment {
        ScanEnvironment.synthetic(
            root: rootURL,
            includeXcodeDerivedData: includeXcodeDerivedData,
            includeXcodeArchives: includeXcodeArchives,
            includeXcodeDeviceSupport: includeXcodeDeviceSupport,
            largeFileMinSizeBytes: largeFileMinSizeBytes,
            oldFileMinAgeDays: oldFileMinAgeDays,
            duplicateMinSizeBytes: duplicateMinSizeBytes,
            orphanMinAgeDays: orphanMinAgeDays,
            preferredLanguages: preferredLanguages,
            referenceDate: referenceDate
        )
    }

    public func makeSafetyEngine(
        environment: ScanEnvironment? = nil,
        sipProvider: any SIPStatusProvider = POSIXSIPStatusProvider(),
        selfBundlePath: String? = nil
    ) -> SafetyEngine {
        let env = environment ?? makeEnvironment()
        let blocklist = env.makeHardBlocklist(
            sipProvider: sipProvider,
            processInspector: processInspector,
            selfBundlePath: selfBundlePath
        )
        return SafetyEngine(
            blocklist: blocklist,
            trashMover: trashMover,
            auditLogger: auditLogger
        )
    }

    public func makeUndoService(
        environment: ScanEnvironment? = nil,
        sipProvider: any SIPStatusProvider = POSIXSIPStatusProvider()
    ) -> UndoService {
        let env = environment ?? makeEnvironment()
        let blocklist = env.makeHardBlocklist(
            sipProvider: sipProvider,
            processInspector: processInspector,
            selfBundlePath: nil
        )
        return UndoService(
            auditLogger: auditLogger,
            blocklist: blocklist,
            trashMover: trashMover
        )
    }

    @discardableResult
    public func writeFile(
        relativeToHome relPath: String,
        content: String,
        daysOld: Int? = nil
    ) throws -> URL {
        let url = homeURL.appendingPathComponent(relPath)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(content.utf8).write(to: url)
        if let daysOld {
            try setModifiedDaysAgo(daysOld, at: url)
        }
        return url
    }

    @discardableResult
    public func writeBytes(
        at url: URL,
        byteCount: Int,
        fill: UInt8 = 0x41,
        daysOld: Int? = nil
    ) throws -> URL {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(repeating: fill, count: byteCount).write(to: url)
        if let daysOld {
            try setModifiedDaysAgo(daysOld, at: url)
        }
        return url
    }

    public func setModifiedDaysAgo(_ days: Int, at url: URL, referenceDate: Date = Date()) throws {
        let date = referenceDate.addingTimeInterval(TimeInterval(-days * 86_400))
        try FileManager.default.setAttributes([.modificationDate: date], ofItemAtPath: url.path)
    }

    @discardableResult
    public func createSymlink(at linkURL: URL, target: String) throws -> URL {
        try FileManager.default.createDirectory(at: linkURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: linkURL.path, withDestinationPath: target)
        return linkURL
    }

    /// Creates a synthetic `.app` bundle with valid `Info.plist`, optional simulated `_CodeSignature/CodeResources`,
    /// optional `.lproj` resources, and optional associated Library artifacts.
    @discardableResult
    public func createSyntheticApp(
        name: String,
        bundleID: String,
        version: String = "1.0.0",
        inUserApplications: Bool = false,
        codeSigned: Bool = false,
        languages: [String] = ["en", "fr", "ja"],
        createAssociatedLibraryFiles: Bool = true
    ) throws -> URL {
        let parent = inUserApplications ? homeURL.appendingPathComponent("Applications") : applicationsURL
        let appURL = parent.appendingPathComponent("\(name).app")
        let contentsURL = appURL.appendingPathComponent("Contents")
        let macOSURL = contentsURL.appendingPathComponent("MacOS")
        let resourcesURL = contentsURL.appendingPathComponent("Resources")

        let fm = FileManager.default
        try fm.createDirectory(at: macOSURL, withIntermediateDirectories: true)
        try fm.createDirectory(at: resourcesURL, withIntermediateDirectories: true)

        let plist: [String: Any] = [
            "CFBundleIdentifier": bundleID,
            "CFBundleName": name,
            "CFBundleDisplayName": name,
            "CFBundleShortVersionString": version,
            "CFBundleExecutable": name,
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: contentsURL.appendingPathComponent("Info.plist"))
        try Data("#!/bin/sh\necho \(name)\n".utf8).write(to: macOSURL.appendingPathComponent(name))

        for lang in languages {
            let lproj = resourcesURL.appendingPathComponent("\(lang).lproj")
            try fm.createDirectory(at: lproj, withIntermediateDirectories: true)
            try Data("\"hello\" = \"\(lang)\";\n".utf8).write(to: lproj.appendingPathComponent("Localizable.strings"))
        }

        if codeSigned {
            let sigDir = contentsURL.appendingPathComponent("_CodeSignature")
            try fm.createDirectory(at: sigDir, withIntermediateDirectories: true)
            try Data("<plist/>".utf8).write(to: sigDir.appendingPathComponent("CodeResources"))
        }

        if createAssociatedLibraryFiles {
            try writeFile(relativeToHome: "Library/Application Support/\(bundleID)/state.json", content: "{\"ok\":true}", daysOld: 10)
            try writeFile(relativeToHome: "Library/Caches/\(bundleID)/cache.bin", content: String(repeating: "C", count: 4096), daysOld: 10)
            try writeFile(relativeToHome: "Library/Preferences/\(bundleID).plist", content: "<plist/>", daysOld: 10)
            try writeFile(relativeToHome: "Library/Containers/\(bundleID)/Data/file.txt", content: "container-data", daysOld: 10)
            try writeFile(relativeToHome: "Library/Group Containers/TEAM123.\(bundleID)/shared.db", content: "shared", daysOld: 10)
            try writeFile(relativeToHome: "Library/Saved Application State/\(bundleID).savedState/data.data", content: "state", daysOld: 10)
            try writeFile(relativeToHome: "Library/Logs/\(name)/app.log", content: "log line", daysOld: 20)
            try writeFile(relativeToHome: "Library/LaunchAgents/\(bundleID).agent.plist", content: "<plist/>", daysOld: 10)
        }

        return appURL
    }

    public func chmodPath(_ path: String, mode: mode_t) throws {
        modifiedPermissionPaths.append(path)
        let rc = path.withCString { Darwin.chmod($0, mode) }
        if rc != 0 {
            throw POSIXErrno(errno)
        }
    }

    /// Computes a deterministic hash of the entire fixture directory tree (excluding `.audit`)
    /// to prove the Dry-Run zero-mutation invariant.
    public func treeSnapshotHash(excluding excludedTopLevelNames: Set<String> = [".audit"]) throws -> String {
        var entries: [String] = []
        try collectTreeSnapshot(dirPath: rootURL.path, relPrefix: "", excludedTop: excludedTopLevelNames, out: &entries)
        entries.sort()
        let joined = entries.joined(separator: "\n")
        let digest = SHA256.hash(data: Data(joined.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func collectTreeSnapshot(
        dirPath: String,
        relPrefix: String,
        excludedTop: Set<String>,
        out: inout [String]
    ) throws {
        let names = try FileManager.default.contentsOfDirectory(atPath: dirPath).sorted()
        for name in names {
            if relPrefix.isEmpty && excludedTop.contains(name) { continue }
            let abs = dirPath + "/" + name
            let rel = relPrefix.isEmpty ? name : (relPrefix + "/" + name)
            guard case .success(let st) = POSIXInspector.lstatPath(abs) else {
                out.append("\(rel)|UNSTATABLE")
                continue
            }
            var desc = "\(rel)|\(st.entryType.rawValue)|\(st.inode)|\(st.sizeBytes)|\(st.mtimeSeconds).\(st.mtimeNanoseconds)|\(st.mode)"
            if st.entryType == .symlink {
                let target = (try? POSIXInspector.readlinkPath(abs).get()) ?? ""
                desc += "|->\(target)"
            } else if st.entryType == .regularFile {
                if let data = try? Data(contentsOf: URL(fileURLWithPath: abs)) {
                    let h = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
                    desc += "|\(h)"
                }
            }
            out.append(desc)
            if st.entryType == .directory {
                try? collectTreeSnapshot(dirPath: abs, relPrefix: rel, excludedTop: excludedTop, out: &out)
            }
        }
    }

    /// Restores any restricted permissions and deletes the temporary fixture tree cleanly.
    public func cleanup() {
        for path in modifiedPermissionPaths.reversed() {
            _ = path.withCString { Darwin.chmod($0, 0o755) }
        }
        try? FileManager.default.removeItem(at: rootURL)
    }

    deinit {
        cleanup()
    }
}
