import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("System Junk Scanner Module")
struct SystemJunkScannerTests {
    @Test("Scans caches, logs, opt-in Xcode artifacts, broken symlinks, and protects signed-bundle .lproj")
    func systemJunkFullCoverage() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let now = Date()
        let oldCacheBlob = try fixture.writeFile(relativeToHome: "Library/Caches/com.example.oldapp/blob.dat", content: "STALE_CACHE", daysOld: 15)
        try fixture.setModifiedDaysAgo(15, at: oldCacheBlob.deletingLastPathComponent(), referenceDate: now)
        _ = try fixture.writeFile(relativeToHome: "Library/Caches/com.example.freshapp/blob.dat", content: "FRESH_CACHE", daysOld: 0)
        _ = try fixture.writeFile(relativeToHome: "Library/Caches/com.apple.bird/sync.db", content: "APPLE_PROTECTED", daysOld: 15)
        _ = try fixture.writeFile(relativeToHome: "Library/Logs/old-app.log", content: "OLD_LOG", daysOld: 30)
        _ = try fixture.writeFile(relativeToHome: "Library/Logs/fresh-app.log", content: "FRESH_LOG", daysOld: 0)
        _ = try fixture.writeFile(relativeToHome: "Library/Developer/Xcode/DerivedData/MyApp-abc/build.o", content: "OBJ", daysOld: 20)
        _ = try fixture.writeFile(relativeToHome: "Library/Developer/Xcode/Archives/2026-01-01/MyApp.xcarchive/dSYM", content: "DSYM", daysOld: 60)

        // Broken in-root symlink inside Logs
        let logsDir = fixture.homeURL.appendingPathComponent("Library/Logs")
        _ = try fixture.createSymlink(at: logsDir.appendingPathComponent("dangling.log"), target: "./gone.log")

        // Signed app with unused fr.lproj (MUST be Protected) vs standalone unsigned fr.lproj (Review)
        _ = try fixture.createSyntheticApp(
            name: "SignedApp",
            bundleID: "com.example.SignedApp",
            codeSigned: true,
            languages: ["en", "fr"],
            createAssociatedLibraryFiles: false
        )
        _ = try fixture.writeFile(
            relativeToHome: "Library/Application Support/StandalonePlugin/de.lproj/Localizable.strings",
            content: "\"k\" = \"v\";",
            daysOld: 10
        )

        // 1. Default scan: Xcode DerivedData & Archives MUST be excluded by default!
        let defaultEnv = fixture.makeEnvironment(
            includeXcodeDerivedData: false,
            includeXcodeArchives: false,
            preferredLanguages: ["en-US"],
            referenceDate: now
        )
        let defaultEngine = fixture.makeSafetyEngine(environment: defaultEnv)
        let defaultScan = try await SystemJunkScanner(environment: defaultEnv, safetyEngine: defaultEngine).scan()

        #expect(!defaultScan.items.contains(where: { $0.category == .xcodeDerivedData }))
        #expect(!defaultScan.items.contains(where: { $0.category == .xcodeArchive }))

        // Verify mandatory transparency fields on every ScanItem
        for item in defaultScan.items {
            #expect(!item.path.isEmpty)
            #expect(!item.reason.isEmpty)
        }

        // Apple cache is Protected
        let appleCache = try #require(defaultScan.items.first(where: { $0.path.hasSuffix("com.apple.bird") }))
        #expect(appleCache.riskBadge == .protected)
        #expect(!appleCache.isSelectableForTrash)

        // Third-party stale cache is Safe; freshly written cache is Review
        let thirdPartyCache = try #require(defaultScan.items.first(where: { $0.path.hasSuffix("com.example.oldapp") }))
        #expect(thirdPartyCache.riskBadge == .safe)
        #expect(thirdPartyCache.isSelectableForTrash)

        let freshCache = try #require(defaultScan.items.first(where: { $0.path.hasSuffix("com.example.freshapp") }))
        #expect(freshCache.riskBadge == .review)
        #expect(freshCache.isSelectableForTrash)

        // Old log is Safe; fresh log is Review
        let oldLog = try #require(defaultScan.items.first(where: { $0.path.hasSuffix("old-app.log") }))
        let freshLog = try #require(defaultScan.items.first(where: { $0.path.hasSuffix("fresh-app.log") }))
        #expect(oldLog.riskBadge == .safe)
        #expect(freshLog.riskBadge == .review)

        // Broken in-root symlink is detected as Review
        let broken = try #require(defaultScan.items.first(where: { $0.category == .brokenSymlink && $0.path.hasSuffix("dangling.log") }))
        #expect(broken.riskBadge == .review)
        #expect(broken.isSelectableForTrash)

        // Signed app's `fr.lproj` MUST be Protected (code signature guard); standalone `de.lproj` is Review
        let signedFr = try #require(defaultScan.items.first(where: { $0.path.contains("SignedApp.app") && $0.path.hasSuffix("fr.lproj") }))
        #expect(signedFr.riskBadge == .protected)
        #expect(!signedFr.isSelectableForTrash)
        if case .codeSignedBundleResource = signedFr.blockReason {
            // Expected
        } else {
            Issue.record("Expected codeSignedBundleResource block for signed app .lproj")
        }

        let standaloneDe = try #require(defaultScan.items.first(where: { $0.path.hasSuffix("de.lproj") }))
        #expect(standaloneDe.riskBadge == .review)
        #expect(standaloneDe.isSelectableForTrash)

        // Preferred language `en.lproj` must NEVER be flagged.
        #expect(!defaultScan.items.contains(where: { $0.path.hasSuffix("en.lproj") }))

        // 2. Opt-in Xcode scan: DerivedData & Archives discovered, and Protected if Xcode is running!
        let optInEnv = fixture.makeEnvironment(
            includeXcodeDerivedData: true,
            includeXcodeArchives: true,
            preferredLanguages: ["en-US"],
            referenceDate: now
        )
        let optInEngine = fixture.makeSafetyEngine(environment: optInEnv)
        let optInScan = try await SystemJunkScanner(environment: optInEnv, safetyEngine: optInEngine).scan()
        let ddItem = try #require(optInScan.items.first(where: { $0.category == .xcodeDerivedData }))
        let archiveItem = try #require(optInScan.items.first(where: { $0.category == .xcodeArchive }))
        #expect(ddItem.riskBadge == .review)
        #expect(archiveItem.riskBadge == .review)

        // Simulate Xcode running -> DerivedData & Archives become Protected!
        fixture.processInspector.setRunningApplications([
            RunningAppInfo(bundleIdentifier: "com.apple.dt.Xcode", bundlePath: "/Applications/Xcode.app")
        ])
        let whileXcodeRunning = try await SystemJunkScanner(environment: optInEnv, safetyEngine: optInEngine).scan()
        #expect(whileXcodeRunning.items.first(where: { $0.category == .xcodeDerivedData })?.riskBadge == .protected)
        #expect(whileXcodeRunning.items.first(where: { $0.category == .xcodeArchive })?.riskBadge == .protected)
    }
}
