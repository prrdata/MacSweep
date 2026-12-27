import Foundation
import ScannerCore

/// Persistent `UserDefaults`-backed preferences so user opt-ins, exclusions, thresholds,
/// and watcher toggles survive app restarts cleanly.
public struct AppPreferences: Sendable {
    private enum Keys {
        static let includeXcodeDerivedData = "macsweep.pref.includeXcodeDerivedData"
        static let includeXcodeArchives = "macsweep.pref.includeXcodeArchives"
        static let includeXcodeDeviceSupport = "macsweep.pref.includeXcodeDeviceSupport"
        static let largeFileMinMB = "macsweep.pref.largeFileMinMB"
        static let oldFileMinDays = "macsweep.pref.oldFileMinDays"
        static let duplicateMinMB = "macsweep.pref.duplicateMinMB"
        static let excludedPatternsText = "macsweep.pref.excludedPatternsText"
        static let trashWatcherEnabled = "macsweep.pref.trashWatcherEnabled"
        static let allowOnlineKAnonymity = "macsweep.pref.allowOnlineKAnonymity"
    }

    public var includeXcodeDerivedData: Bool
    public var includeXcodeArchives: Bool
    public var includeXcodeDeviceSupport: Bool
    public var largeFileMinMB: Double
    public var oldFileMinDays: Int
    public var duplicateMinMB: Double
    public var excludedPatternsText: String
    public var trashWatcherEnabled: Bool
    public var allowOnlineKAnonymity: Bool

    public static let defaults = AppPreferences(
        includeXcodeDerivedData: false,
        includeXcodeArchives: false,
        includeXcodeDeviceSupport: false,
        largeFileMinMB: 100,
        oldFileMinDays: 90,
        duplicateMinMB: 1,
        excludedPatternsText: ScanEnvironment.defaultExcludedPatterns.joined(separator: ", "),
        trashWatcherEnabled: false,
        allowOnlineKAnonymity: false
    )

    public func sanitized() -> AppPreferences {
        let def = Self.defaults
        var copy = self
        copy.largeFileMinMB = largeFileMinMB.isFinite
            ? min(max(largeFileMinMB, 1), 1_048_576)
            : def.largeFileMinMB
        copy.duplicateMinMB = duplicateMinMB.isFinite
            ? min(max(duplicateMinMB, 1), 1_048_576)
            : def.duplicateMinMB
        copy.oldFileMinDays = min(max(oldFileMinDays, 1), 36_500)
        return copy
    }

    public static func load(from store: UserDefaults = .standard) -> AppPreferences {
        let def = AppPreferences.defaults
        return AppPreferences(
            includeXcodeDerivedData: store.object(forKey: Keys.includeXcodeDerivedData) as? Bool ?? def.includeXcodeDerivedData,
            includeXcodeArchives: store.object(forKey: Keys.includeXcodeArchives) as? Bool ?? def.includeXcodeArchives,
            includeXcodeDeviceSupport: store.object(forKey: Keys.includeXcodeDeviceSupport) as? Bool ?? def.includeXcodeDeviceSupport,
            largeFileMinMB: store.object(forKey: Keys.largeFileMinMB) as? Double ?? def.largeFileMinMB,
            oldFileMinDays: store.object(forKey: Keys.oldFileMinDays) as? Int ?? def.oldFileMinDays,
            duplicateMinMB: store.object(forKey: Keys.duplicateMinMB) as? Double ?? def.duplicateMinMB,
            excludedPatternsText: store.string(forKey: Keys.excludedPatternsText) ?? def.excludedPatternsText,
            trashWatcherEnabled: store.object(forKey: Keys.trashWatcherEnabled) as? Bool ?? def.trashWatcherEnabled,
            allowOnlineKAnonymity: store.object(forKey: Keys.allowOnlineKAnonymity) as? Bool ?? def.allowOnlineKAnonymity
        ).sanitized()
    }

    public func save(to store: UserDefaults = .standard) {
        let clean = sanitized()
        store.set(clean.includeXcodeDerivedData, forKey: Keys.includeXcodeDerivedData)
        store.set(clean.includeXcodeArchives, forKey: Keys.includeXcodeArchives)
        store.set(clean.includeXcodeDeviceSupport, forKey: Keys.includeXcodeDeviceSupport)
        store.set(clean.largeFileMinMB, forKey: Keys.largeFileMinMB)
        store.set(clean.oldFileMinDays, forKey: Keys.oldFileMinDays)
        store.set(clean.duplicateMinMB, forKey: Keys.duplicateMinMB)
        store.set(clean.excludedPatternsText, forKey: Keys.excludedPatternsText)
        store.set(clean.trashWatcherEnabled, forKey: Keys.trashWatcherEnabled)
        store.set(clean.allowOnlineKAnonymity, forKey: Keys.allowOnlineKAnonymity)
    }
}
