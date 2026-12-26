import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("v2.0 Scanners: Developer Caches, App Caches, Orphans, Duplicates, Space Lens, Login Items")
struct V2ScannersTests {
    @Test("DeveloperCacheScanner discovers package caches while never touching credentials and gating Xcode DeviceSupport")
    func developerCachesDiscoveryAndProtection() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        _ = try fixture.writeFile(relativeToHome: "Library/Caches/Homebrew/downloads/pkg.tar.gz", content: String(repeating: "B", count: 2048))
        _ = try fixture.writeFile(relativeToHome: ".npm/_cacache/index-v5/entry", content: String(repeating: "N", count: 1024))
        let npmrc = try fixture.writeFile(relativeToHome: ".npm/.npmrc", content: "//registry.npmjs.org/:_authToken=SECRET")
        _ = try fixture.writeFile(relativeToHome: ".cargo/registry/cache/crate.crate", content: String(repeating: "R", count: 1024))
        let cargoCreds = try fixture.writeFile(relativeToHome: ".cargo/credentials.toml", content: "token = \"SECRET\"")
        _ = try fixture.writeFile(relativeToHome: ".gradle/caches/modules-2/dep.jar", content: String(repeating: "G", count: 1024))
        let gradleProps = try fixture.writeFile(relativeToHome: ".gradle/gradle.properties", content: "signing.password=SECRET")
        _ = try fixture.writeFile(relativeToHome: "Library/Caches/pip/wheels/a.whl", content: String(repeating: "P", count: 1024))
        _ = try fixture.writeFile(relativeToHome: "Library/Developer/Xcode/iOS DeviceSupport/18.0/Symbols", content: String(repeating: "X", count: 4096))

        // Default: DeviceSupport opt-in disabled
        let env = fixture.makeEnvironment(includeXcodeDeviceSupport: false)
        let engine = fixture.makeSafetyEngine(environment: env)
        let res = try await DeveloperCacheScanner(environment: env, safetyEngine: engine).scan()

        let paths = Set(res.items.map(\.path))
        #expect(paths.contains(where: { $0.hasSuffix("Library/Caches/Homebrew") }))
        #expect(paths.contains(where: { $0.hasSuffix(".npm/_cacache") }))
        #expect(paths.contains(where: { $0.hasSuffix(".cargo/registry/cache") }))
        #expect(paths.contains(where: { $0.hasSuffix(".gradle/caches/modules-2") }))
        #expect(paths.contains(where: { $0.hasSuffix("Library/Caches/pip") }))

        // Credentials MUST NEVER appear in scan items
        #expect(!paths.contains(npmrc.path))
        #expect(!paths.contains(cargoCreds.path))
        #expect(!paths.contains(gradleProps.path))

        // DeviceSupport excluded by default
        #expect(!res.items.contains(where: { $0.category == .xcodeDeviceSupport }))

        // Opt-in DeviceSupport enabled + Xcode running -> Protected
        let optInEnv = fixture.makeEnvironment(includeXcodeDeviceSupport: true)
        fixture.processInspector.setRunningApplications([
            RunningAppInfo(bundleIdentifier: "com.apple.dt.Xcode", bundlePath: "/Applications/Xcode.app")
        ])
        let optInEngine = fixture.makeSafetyEngine(environment: optInEnv)
        let optInRes = try await DeveloperCacheScanner(environment: optInEnv, safetyEngine: optInEngine).scan()
        let deviceSupport = try #require(optInRes.items.first(where: { $0.category == .xcodeDeviceSupport }))
        #expect(deviceSupport.riskBadge == .protected)
        #expect(!deviceSupport.isSelectableForTrash)
    }

    @Test("AppCacheProfileScanner cleans only safe sub-caches, preserves sessions, and locks running apps")
    func appSafeCacheScannerProtectsSessionsAndRunningApps() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        // Chrome profile cache + cookies
        _ = try fixture.writeFile(relativeToHome: "Library/Caches/Google/Chrome/Default/Cache/f_0001", content: String(repeating: "C", count: 4096))
        let chromeCookies = try fixture.writeFile(relativeToHome: "Library/Caches/Google/Chrome/Default/Cookies", content: "COOKIE_DATA")

        // Slack safe cache + session storage
        _ = try fixture.writeFile(relativeToHome: "Library/Application Support/Slack/Cache/data_0", content: String(repeating: "S", count: 4096))
        _ = try fixture.writeFile(relativeToHome: "Library/Application Support/Slack/Service Worker/CacheStorage/sw.bin", content: String(repeating: "W", count: 2048))
        let slackLocalStorage = try fixture.writeFile(relativeToHome: "Library/Application Support/Slack/Local Storage/leveldb/001.ldb", content: "AUTH_TOKEN")

        // Mark Slack as running, Chrome as stopped
        fixture.processInspector.setRunningApplications([
            RunningAppInfo(bundleIdentifier: "com.tinyspeck.slackmacgap", bundlePath: "/Applications/Slack.app")
        ])

        let env = fixture.makeEnvironment()
        let engine = fixture.makeSafetyEngine(environment: env)
        let res = try await AppCacheProfileScanner(environment: env, safetyEngine: engine).scan()

        let chromeCache = try #require(res.items.first(where: { $0.path.hasSuffix("Google/Chrome/Default/Cache") }))
        #expect(chromeCache.riskBadge == .safe)
        #expect(chromeCache.isSelectableForTrash)

        let slackCache = try #require(res.items.first(where: { $0.path.hasSuffix("Slack/Cache") }))
        #expect(slackCache.riskBadge == .protected)
        #expect(!slackCache.isSelectableForTrash)

        // Sessions & Cookies must never be included
        let allPaths = Set(res.items.map(\.path))
        #expect(!allPaths.contains(chromeCookies.path))
        #expect(!allPaths.contains(slackLocalStorage.path))
    }

    @Test("OrphanedLeftoversScanner flags stale uninstalled app leftovers as Review while skipping installed & Apple apps")
    func orphanedLeftoversScanner() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let now = Date()
        _ = try fixture.createSyntheticApp(name: "StillInstalled", bundleID: "com.example.StillInstalled")

        // Orphaned leftovers (> 30 days old)
        let orphanSupport = try fixture.writeFile(
            relativeToHome: "Library/Application Support/com.deleted.OldUtility/db.sqlite",
            content: "ORPHAN",
            daysOld: 60
        )
        try fixture.setModifiedDaysAgo(60, at: orphanSupport.deletingLastPathComponent(), referenceDate: now)

        // Recently modified orphan (< 30 days old -> skipped conservatively)
        let freshOrphan = try fixture.writeFile(
            relativeToHome: "Library/Application Support/com.deleted.BrandNew/temp.dat",
            content: "FRESH",
            daysOld: 2
        )
        try fixture.setModifiedDaysAgo(2, at: freshOrphan.deletingLastPathComponent(), referenceDate: now)

        // Apple entry -> always ignored
        let appleEntry = try fixture.writeFile(
            relativeToHome: "Library/Application Support/com.apple.SystemThing/data.bin",
            content: "APPLE",
            daysOld: 90
        )
        try fixture.setModifiedDaysAgo(90, at: appleEntry.deletingLastPathComponent(), referenceDate: now)

        let env = fixture.makeEnvironment(orphanMinAgeDays: 30, referenceDate: now)
        let engine = fixture.makeSafetyEngine(environment: env)
        let res = try await OrphanedLeftoversScanner(environment: env, safetyEngine: engine).scan()

        #expect(res.items.count == 1)
        let found = try #require(res.items.first)
        #expect(found.category == .orphanedLeftover)
        #expect(found.riskBadge == .review)
        #expect(found.path.hasSuffix("com.deleted.OldUtility"))
    }

    @Test("DuplicateFileFinder uses exact 3-stage SHA-256, rejects same-size non-duplicates, and enforces Keep-One invariant")
    func exactDuplicateFinderAndKeepOneGuard() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let now = Date()
        let downloads = fixture.homeURL.appendingPathComponent("Downloads")
        let docs = fixture.homeURL.appendingPathComponent("Documents")

        // Two byte-identical files (different ages so original is first)
        let orig = try fixture.writeBytes(at: docs.appendingPathComponent("photo-orig.jpg"), byteCount: 4096, fill: 0x55, daysOld: 50)
        let copy = try fixture.writeBytes(at: downloads.appendingPathComponent("photo-copy.jpg"), byteCount: 4096, fill: 0x55, daysOld: 5)
        // Same size (4096 bytes), DIFFERENT content -> MUST NOT be grouped!
        let different = try fixture.writeBytes(at: downloads.appendingPathComponent("other-4k.jpg"), byteCount: 4096, fill: 0x99, daysOld: 5)
        // Symlink to orig -> MUST NOT be counted as a duplicate!
        _ = try fixture.createSymlink(at: downloads.appendingPathComponent("photo-link.jpg"), target: orig.path)

        let env = fixture.makeEnvironment(duplicateMinSizeBytes: 1024, referenceDate: now)
        let engine = fixture.makeSafetyEngine(environment: env)
        let res = try await DuplicateFileFinder(environment: env, safetyEngine: engine).scan()

        #expect(res.groups.count == 1)
        let group = try #require(res.groups.first)
        #expect(group.items.count == 2)
        #expect(group.fileSizeBytes == 4096)
        #expect(group.reclaimableBytes == 4096)
        // Oldest copy appears first (suggested original to keep)
        #expect(group.items[0].path == orig.path)
        #expect(group.items[1].path == copy.path)
        #expect(!group.items.contains(where: { $0.path == different.path }))

        // Keep-One safety invariant check
        let allSelected = Set(group.items.map(\.id))
        #expect(DuplicateFileFinder.groupsViolatingKeepOneInvariant(selectedIDs: allSelected, groups: res.groups).count == 1)

        let onlyCopySelected: Set<UUID> = [group.items[1].id]
        #expect(DuplicateFileFinder.groupsViolatingKeepOneInvariant(selectedIDs: onlyCopySelected, groups: res.groups).isEmpty)

        // End-to-end Trash & Undo of the duplicate copy
        let report = await engine.execute(items: [group.items[1]], mode: .trash)
        #expect(report.trashedCount == 1)
        #expect(FileManager.default.fileExists(atPath: orig.path))
        #expect(!FileManager.default.fileExists(atPath: copy.path))

        let undo = fixture.makeUndoService(environment: env)
        _ = try await undo.restore(recordID: try #require(report.results.first?.auditRecordID))
        #expect(FileManager.default.fileExists(atPath: copy.path))
    }

    @Test("SpaceLensAnalyzer computes non-following directory sizes read-only with zero mutations")
    func spaceLensReadOnlyTree() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        _ = try fixture.writeBytes(at: fixture.homeURL.appendingPathComponent("Downloads/video.mp4"), byteCount: 10_000)
        _ = try fixture.writeBytes(at: fixture.homeURL.appendingPathComponent("Documents/report.pdf"), byteCount: 3_000)
        // Escaping symlink must not inflate totals or be followed
        _ = try fixture.createSymlink(at: fixture.homeURL.appendingPathComponent("Downloads/out-link"), target: fixture.outsideSecretURL.path)

        let env = fixture.makeEnvironment()
        let beforeHash = try fixture.treeSnapshotHash()
        let result = try await SpaceLensAnalyzer(environment: env).analyze()
        let afterHash = try fixture.treeSnapshotHash()

        #expect(beforeHash == afterHash)
        let root = try #require(result.rootNode)
        #expect(root.sizeBytes >= 13_000)
        let downloadsNode = try #require(root.children.first(where: { $0.name == "Downloads" }))
        #expect(downloadsNode.sizeBytes == 10_000)
        let docsNode = try #require(root.children.first(where: { $0.name == "Documents" }))
        #expect(docsNode.sizeBytes == 3_000)
    }

    @Test("LoginItemsInspector detects orphaned user LaunchAgents and keeps Apple and system daemons Protected")
    func loginItemsInspectorOrphanAndProtection() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let userAgents = fixture.homeURL.appendingPathComponent("Library/LaunchAgents")
        let sysDaemons = fixture.rootURL.appendingPathComponent("SystemLaunchDaemons")
        try FileManager.default.createDirectory(at: sysDaemons, withIntermediateDirectories: true)

        // 1. Orphaned user LaunchAgent (binary missing)
        let orphanPlist: [String: Any] = [
            "Label": "com.oldvendor.ghostagent",
            "ProgramArguments": ["/nonexistent/path/to/ghost-binary"],
            "RunAtLoad": true,
        ]
        try PropertyListSerialization.data(fromPropertyList: orphanPlist, format: .xml, options: 0)
            .write(to: userAgents.appendingPathComponent("com.oldvendor.ghostagent.plist"))

        // 2. System LaunchDaemon (read-only Protected)
        let sysPlist: [String: Any] = [
            "Label": "com.vendor.sysdaemon",
            "ProgramArguments": ["/bin/sh"],
            "KeepAlive": true,
        ]
        try PropertyListSerialization.data(fromPropertyList: sysPlist, format: .xml, options: 0)
            .write(to: sysDaemons.appendingPathComponent("com.vendor.sysdaemon.plist"))

        let env = fixture.makeEnvironment()
        let engine = fixture.makeSafetyEngine(environment: env)
        let res = try await LoginItemsInspector(environment: env, safetyEngine: engine).scan()

        #expect(res.entries.count == 2)
        let orphan = try #require(res.entries.first(where: { $0.label == "com.oldvendor.ghostagent" }))
        #expect(orphan.isOrphaned)
        #expect(orphan.scanItem.riskBadge == .review)
        #expect(orphan.scanItem.isSelectableForTrash)

        let daemon = try #require(res.entries.first(where: { $0.label == "com.vendor.sysdaemon" }))
        #expect(!daemon.isOrphaned)
        #expect(daemon.scanItem.riskBadge == .protected)
        #expect(!daemon.scanItem.isSelectableForTrash)
    }
}
