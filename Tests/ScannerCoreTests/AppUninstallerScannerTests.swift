import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("App Uninstaller Scanner Module")
struct AppUninstallerScannerTests {
    @Test("Locates app bundle and all associated Library artifacts, protecting Apple and running apps")
    func appUninstallerDiscoveryAndProtection() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let idleAppURL = try fixture.createSyntheticApp(
            name: "SketchPad",
            bundleID: "com.example.SketchPad",
            version: "2.4.1"
        )
        let runningAppURL = try fixture.createSyntheticApp(
            name: "LivePlayer",
            bundleID: "com.example.LivePlayer",
            version: "1.2.0"
        )
        _ = try fixture.createSyntheticApp(
            name: "MockSafari",
            bundleID: "com.apple.MockSafari",
            version: "18.0"
        )

        fixture.processInspector.setRunningApplications([
            RunningAppInfo(bundleIdentifier: "com.example.LivePlayer", bundlePath: runningAppURL.path)
        ])

        let env = fixture.makeEnvironment()
        let engine = fixture.makeSafetyEngine(environment: env)
        let scanner = AppUninstallerScanner(environment: env, safetyEngine: engine)

        let result = try await scanner.scan()
        #expect(result.apps.count == 3)

        // 1. Third-party idle app: bundle + associated artifacts all discovered and selectable
        let sketchPad = try #require(result.apps.first(where: { $0.bundleIdentifier == "com.example.SketchPad" }))
        #expect(!sketchPad.isRunning)
        #expect(!sketchPad.isSystemApp)
        #expect(sketchPad.appItem.path == idleAppURL.path)
        #expect(sketchPad.appItem.riskBadge == .review)
        #expect(sketchPad.appItem.isSelectableForTrash)

        let categories = Set(sketchPad.associatedItems.map(\.category))
        #expect(categories.contains(.appSupport))
        #expect(categories.contains(.userCache))
        #expect(categories.contains(.appPreferences))
        #expect(categories.contains(.appContainer))
        #expect(categories.contains(.appGroupContainer))
        #expect(categories.contains(.appSavedState))
        #expect(categories.contains(.logFile))
        #expect(categories.contains(.appLaunchAgent))

        // 2. Running app: bundle AND all associated items are Protected
        let livePlayer = try #require(result.apps.first(where: { $0.bundleIdentifier == "com.example.LivePlayer" }))
        #expect(livePlayer.isRunning)
        #expect(livePlayer.appItem.riskBadge == .protected)
        #expect(livePlayer.allItems.allSatisfy { !$0.isSelectableForTrash && $0.riskBadge == .protected })

        // 3. Apple system app: bundle AND all associated items are Protected
        let appleApp = try #require(result.apps.first(where: { $0.bundleIdentifier == "com.apple.MockSafari" }))
        #expect(appleApp.isSystemApp)
        #expect(appleApp.allItems.allSatisfy { !$0.isSelectableForTrash && $0.riskBadge == .protected })

        // 4. Explicit user selection -> Trash -> Undo works end-to-end
        let userSelected = [sketchPad.appItem] + sketchPad.associatedItems.filter { $0.category == .appPreferences }
        let trashReport = await engine.execute(items: userSelected, mode: .trash)
        #expect(trashReport.trashedCount == userSelected.count)
        #expect(!FileManager.default.fileExists(atPath: idleAppURL.path))

        let undo = fixture.makeUndoService(environment: env)
        for res in trashReport.results {
            let recordID = try #require(res.auditRecordID)
            _ = try await undo.restore(recordID: recordID)
        }
        #expect(FileManager.default.fileExists(atPath: idleAppURL.path))
    }
}
