import Foundation
import SafetyCore

/// Curated profile describing a safe, regenerable developer tool cache directory.
public struct DeveloperCacheProfile: Sendable {
    public let name: String
    public let relativeAllowedRoot: String
    public let relativeTargetPath: String
    /// When `true`, scans children inside `relativeTargetPath` (keeping the parent container intact).
    public let scanChildren: Bool
    public let category: ScanCategory
    public let defaultRisk: RiskBadge
    public let guardedBundleIDs: [String]
    public let reason: String
    public let requiresXcodeDeviceSupportOptIn: Bool

    public init(
        name: String,
        relativeAllowedRoot: String,
        relativeTargetPath: String,
        scanChildren: Bool = false,
        category: ScanCategory = .developerCache,
        defaultRisk: RiskBadge = .safe,
        guardedBundleIDs: [String] = [],
        reason: String,
        requiresXcodeDeviceSupportOptIn: Bool = false
    ) {
        self.name = name
        self.relativeAllowedRoot = relativeAllowedRoot
        self.relativeTargetPath = relativeTargetPath
        self.scanChildren = scanChildren
        self.category = category
        self.defaultRisk = defaultRisk
        self.guardedBundleIDs = guardedBundleIDs
        self.reason = reason
        self.requiresXcodeDeviceSupportOptIn = requiresXcodeDeviceSupportOptIn
    }
}

public struct DeveloperCacheScanResult: Sendable, Equatable {
    public let items: [ScanItem]
    public let diagnostics: [ScanDiagnostic]

    public var totalSelectableBytes: UInt64 {
        items.filter(\.isSelectableForTrash).reduce(0) { $0 + $1.sizeBytes }
    }

    public init(items: [ScanItem], diagnostics: [ScanDiagnostic]) {
        self.items = items
        self.diagnostics = diagnostics
    }
}

/// Scans well-known, regenerable macOS developer tool caches (Homebrew, npm, pnpm, Yarn,
/// pip, uv, SwiftPM, CocoaPods, Cargo, Gradle, Go, CoreSimulator, opt-in Xcode DeviceSupport)
/// without ever touching tool credentials (`.npmrc`, `credentials.toml`, `gradle.properties`).
public struct DeveloperCacheScanner: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    public static let curatedProfiles: [DeveloperCacheProfile] = [
        DeveloperCacheProfile(
            name: "Homebrew Download Cache",
            relativeAllowedRoot: "Library/Caches",
            relativeTargetPath: "Library/Caches/Homebrew",
            defaultRisk: .safe,
            reason: "Homebrew downloaded formula bottles and archives (regenerated automatically on brew install)"
        ),
        DeveloperCacheProfile(
            name: "npm Package Cache",
            relativeAllowedRoot: ".npm",
            relativeTargetPath: ".npm/_cacache",
            defaultRisk: .safe,
            reason: "npm content-addressable download cache (never touches ~/.npmrc credentials)"
        ),
        DeveloperCacheProfile(
            name: "npm Debug Logs",
            relativeAllowedRoot: ".npm",
            relativeTargetPath: ".npm/_logs",
            defaultRisk: .safe,
            reason: "npm diagnostic error logs (never touches ~/.npmrc)"
        ),
        DeveloperCacheProfile(
            name: "Yarn Package Cache",
            relativeAllowedRoot: "Library/Caches",
            relativeTargetPath: "Library/Caches/Yarn",
            defaultRisk: .safe,
            reason: "Yarn global package download cache (re-fetched on install)"
        ),
        DeveloperCacheProfile(
            name: "pnpm Content Store",
            relativeAllowedRoot: "Library/pnpm",
            relativeTargetPath: "Library/pnpm/store",
            defaultRisk: .review,
            reason: "pnpm shared package store (safe to clear, though active projects will re-download hardlinked packages)"
        ),
        DeveloperCacheProfile(
            name: "pip Wheel Cache",
            relativeAllowedRoot: "Library/Caches",
            relativeTargetPath: "Library/Caches/pip",
            defaultRisk: .safe,
            reason: "Python pip downloaded wheel & source archive cache"
        ),
        DeveloperCacheProfile(
            name: "uv Package Cache",
            relativeAllowedRoot: "Library/Caches",
            relativeTargetPath: "Library/Caches/uv",
            defaultRisk: .safe,
            reason: "Python uv downloaded package & wheel cache"
        ),
        DeveloperCacheProfile(
            name: "SwiftPM Cache",
            relativeAllowedRoot: "Library/Caches",
            relativeTargetPath: "Library/Caches/org.swift.swiftpm",
            defaultRisk: .safe,
            guardedBundleIDs: ["com.apple.dt.Xcode"],
            reason: "Swift Package Manager repository clone & manifest cache"
        ),
        DeveloperCacheProfile(
            name: "SwiftPM Legacy Cache",
            relativeAllowedRoot: "Library/Caches",
            relativeTargetPath: "Library/Caches/SwiftPM",
            defaultRisk: .safe,
            guardedBundleIDs: ["com.apple.dt.Xcode"],
            reason: "Swift Package Manager cache directory"
        ),
        DeveloperCacheProfile(
            name: "CocoaPods Spec & Archive Cache",
            relativeAllowedRoot: "Library/Caches",
            relativeTargetPath: "Library/Caches/CocoaPods",
            defaultRisk: .safe,
            reason: "CocoaPods downloaded pod archives and specs cache"
        ),
        DeveloperCacheProfile(
            name: "Cargo Crate Download Cache",
            relativeAllowedRoot: ".cargo/registry",
            relativeTargetPath: ".cargo/registry/cache",
            defaultRisk: .review,
            reason: "Rust Cargo downloaded crate archives (never touches ~/.cargo/credentials.toml or config)"
        ),
        DeveloperCacheProfile(
            name: "Cargo Extracted Sources",
            relativeAllowedRoot: ".cargo/registry",
            relativeTargetPath: ".cargo/registry/src",
            defaultRisk: .review,
            reason: "Rust Cargo extracted dependency sources (regenerated on cargo build)"
        ),
        DeveloperCacheProfile(
            name: "Cargo Git Checkouts",
            relativeAllowedRoot: ".cargo/git",
            relativeTargetPath: ".cargo/git/checkouts",
            defaultRisk: .review,
            reason: "Rust Cargo git dependency checkouts (re-cloned on cargo build)"
        ),
        DeveloperCacheProfile(
            name: "Gradle Build & Dependency Caches",
            relativeAllowedRoot: ".gradle/caches",
            relativeTargetPath: ".gradle/caches",
            scanChildren: true,
            defaultRisk: .review,
            reason: "Gradle cached dependencies and transforms (never touches ~/.gradle/gradle.properties or signing keys)"
        ),
        DeveloperCacheProfile(
            name: "Go Module Download Cache",
            relativeAllowedRoot: "go/pkg/mod",
            relativeTargetPath: "go/pkg/mod/cache",
            defaultRisk: .review,
            reason: "Go module download cache (re-fetched on go build)"
        ),
        DeveloperCacheProfile(
            name: "CoreSimulator Caches",
            relativeAllowedRoot: "Library/Developer/CoreSimulator",
            relativeTargetPath: "Library/Developer/CoreSimulator/Caches",
            defaultRisk: .review,
            guardedBundleIDs: ["com.apple.dt.Xcode", "com.apple.iphonesimulator"],
            reason: "Xcode Simulator dyld/runtime caches (never touches simulator device data)"
        ),
        DeveloperCacheProfile(
            name: "Xcode iOS DeviceSupport Symbols",
            relativeAllowedRoot: "Library/Developer/Xcode",
            relativeTargetPath: "Library/Developer/Xcode/iOS DeviceSupport",
            scanChildren: true,
            category: .xcodeDeviceSupport,
            defaultRisk: .review,
            guardedBundleIDs: ["com.apple.dt.Xcode"],
            reason: "Xcode iOS DeviceSupport debug symbols (opt-in; re-extracted when reconnecting physical iOS device)",
            requiresXcodeDeviceSupportOptIn: true
        ),
        DeveloperCacheProfile(
            name: "Xcode SwiftUI Previews Cache",
            relativeAllowedRoot: "Library/Developer/Xcode",
            relativeTargetPath: "Library/Developer/Xcode/UserData/Previews",
            category: .xcodeDeviceSupport,
            defaultRisk: .review,
            guardedBundleIDs: ["com.apple.dt.Xcode"],
            reason: "Xcode SwiftUI Canvas preview simulator caches (opt-in; regenerated automatically)",
            requiresXcodeDeviceSupportOptIn: true
        ),
    ]

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    public func scan() async throws -> DeveloperCacheScanResult {
        var items: [ScanItem] = []
        var diagnostics: [ScanDiagnostic] = []
        var seen: Set<String> = []

        for profile in Self.curatedProfiles {
            try Task.checkCancellation()

            if profile.requiresXcodeDeviceSupportOptIn && !environment.includeXcodeDeviceSupport {
                diagnostics.append(
                    ScanDiagnostic(
                        path: environment.homeDirectory.appendingPathComponent(profile.relativeTargetPath).path,
                        severity: .info,
                        message: "Skipped \(profile.name) (Xcode DeviceSupport opt-in disabled)"
                    )
                )
                continue
            }

            let normRoot: String
            switch environment.safeSubdirectoryPath(relativeToHome: profile.relativeAllowedRoot) {
            case .directory(let verified):
                normRoot = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked developer cache root '\(profile.relativeAllowedRoot)' (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            let normTarget: String
            switch environment.safeSubdirectoryPath(relativeToHome: profile.relativeTargetPath) {
            case .directory(let verified):
                normTarget = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked developer cache target '\(profile.relativeTargetPath)' (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            if profile.scanChildren {
                let entries: [BulkDirEntry]
                switch FastDirectoryWalker.listDirectory(at: normTarget) {
                case .success(let list):
                    entries = list.sorted { $0.name < $1.name }
                case .failure(let err):
                    diagnostics.append(
                        ScanDiagnostic(
                            path: normTarget,
                            severity: err.isPermissionDenied ? .permissionDenied : .warning,
                            message: err.description
                        )
                    )
                    continue
                }

                for entry in entries where entry.name != ".DS_Store" {
                    let childPath = normTarget + "/" + entry.name
                    guard seen.insert(childPath).inserted else { continue }
                    let item = safetyEngine.classifyCandidate(
                        path: childPath,
                        allowedRoot: normRoot,
                        category: profile.category,
                        defaultRisk: profile.defaultRisk,
                        reason: "[\(profile.name)] \(profile.reason)",
                        associatedBundleIDs: profile.guardedBundleIDs
                    )
                    if item.sizeBytes > 0 || item.riskBadge == .protected {
                        items.append(item)
                    }
                }
            } else {
                guard seen.insert(normTarget).inserted else { continue }
                let item = safetyEngine.classifyCandidate(
                    path: normTarget,
                    allowedRoot: normRoot,
                    category: profile.category,
                    defaultRisk: profile.defaultRisk,
                    reason: "[\(profile.name)] \(profile.reason)",
                    associatedBundleIDs: profile.guardedBundleIDs
                )
                if item.sizeBytes > 0 || item.riskBadge == .protected {
                    items.append(item)
                }
            }
        }

        items.sort { $0.sizeBytes > $1.sizeBytes }
        return DeveloperCacheScanResult(items: items, diagnostics: diagnostics)
    }
}
