import Foundation
import SafetyCore

/// Curated surgical sub-cache profile for browsers and Electron/media apps.
/// Targets ONLY strictly regenerable cache folders (`Cache`, `Code Cache`, `GPUCache`, `PersistentCache`)
/// while leaving login sessions, `Cookies`, `Local Storage`, and `IndexedDB` strictly untouched.
public struct AppSafeCacheProfile: Sendable {
    public let appName: String
    public let bundleIDs: [String]
    /// Relative root under `homeDirectory` (e.g., `Library/Application Support` or `Library/Caches`).
    public let relativeAllowedRoot: String
    /// Relative directory under `homeDirectory` containing either direct cache subdirs or multi-profile dirs.
    public let relativeContainerPath: String
    /// When `true`, scans each profile subdirectory (e.g., `Default`, `Profile 1`) for `safeSubdirectories`.
    public let hasProfileSubdirectories: Bool
    /// Exact subdirectory names known to be strictly regenerable caches.
    public let safeSubdirectories: [String]

    public init(
        appName: String,
        bundleIDs: [String],
        relativeAllowedRoot: String,
        relativeContainerPath: String,
        hasProfileSubdirectories: Bool = false,
        safeSubdirectories: [String]
    ) {
        self.appName = appName
        self.bundleIDs = bundleIDs
        self.relativeAllowedRoot = relativeAllowedRoot
        self.relativeContainerPath = relativeContainerPath
        self.hasProfileSubdirectories = hasProfileSubdirectories
        self.safeSubdirectories = safeSubdirectories
    }
}

public struct AppSafeCacheScanResult: Sendable, Equatable {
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

/// Surgically discovers safe, regenerable browser and Electron app caches without logging users out.
/// Any running app automatically has its cache entries locked as `Protected`.
public struct AppCacheProfileScanner: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    public static let curatedProfiles: [AppSafeCacheProfile] = [
        AppSafeCacheProfile(
            appName: "Google Chrome",
            bundleIDs: ["com.google.Chrome", "com.google.Chrome.canary"],
            relativeAllowedRoot: "Library/Caches",
            relativeContainerPath: "Library/Caches/Google/Chrome",
            hasProfileSubdirectories: true,
            safeSubdirectories: ["Cache", "Code Cache"]
        ),
        AppSafeCacheProfile(
            appName: "Brave Browser",
            bundleIDs: ["com.brave.Browser"],
            relativeAllowedRoot: "Library/Caches",
            relativeContainerPath: "Library/Caches/BraveSoftware/Brave-Browser",
            hasProfileSubdirectories: true,
            safeSubdirectories: ["Cache", "Code Cache"]
        ),
        AppSafeCacheProfile(
            appName: "Microsoft Edge",
            bundleIDs: ["com.microsoft.edgemac"],
            relativeAllowedRoot: "Library/Caches",
            relativeContainerPath: "Library/Caches/Microsoft Edge",
            hasProfileSubdirectories: true,
            safeSubdirectories: ["Cache", "Code Cache"]
        ),
        AppSafeCacheProfile(
            appName: "Firefox",
            bundleIDs: [
                "org.mozilla.firefox",
                "org.mozilla.firefoxdeveloperedition",
                "org.mozilla.nightly",
            ],
            relativeAllowedRoot: "Library/Caches",
            relativeContainerPath: "Library/Caches/Firefox/Profiles",
            hasProfileSubdirectories: true,
            safeSubdirectories: ["cache2", "startupCache"]
        ),
        AppSafeCacheProfile(
            appName: "Arc Browser",
            bundleIDs: ["company.thebrowser.Browser"],
            relativeAllowedRoot: "Library/Application Support",
            relativeContainerPath: "Library/Application Support/Arc/User Data",
            hasProfileSubdirectories: true,
            safeSubdirectories: ["Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache"]
        ),
        AppSafeCacheProfile(
            appName: "Slack",
            bundleIDs: ["com.tinyspeck.slackmacgap"],
            relativeAllowedRoot: "Library/Application Support",
            relativeContainerPath: "Library/Application Support/Slack",
            safeSubdirectories: ["Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage"]
        ),
        AppSafeCacheProfile(
            appName: "Slack (App Store)",
            bundleIDs: ["com.tinyspeck.slackmacgap"],
            relativeAllowedRoot: "Library/Containers",
            relativeContainerPath: "Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack",
            safeSubdirectories: ["Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage"]
        ),
        AppSafeCacheProfile(
            appName: "Discord",
            bundleIDs: ["com.hnc.Discord"],
            relativeAllowedRoot: "Library/Application Support",
            relativeContainerPath: "Library/Application Support/discord",
            safeSubdirectories: ["Cache", "Code Cache", "GPUCache"]
        ),
        AppSafeCacheProfile(
            appName: "Visual Studio Code",
            bundleIDs: ["com.microsoft.VSCode"],
            relativeAllowedRoot: "Library/Application Support",
            relativeContainerPath: "Library/Application Support/Code",
            safeSubdirectories: ["Cache", "Code Cache", "GPUCache", "CachedData", "CachedExtensionVSIXs"]
        ),
        AppSafeCacheProfile(
            appName: "Cursor",
            bundleIDs: ["com.todesktop.230313mzl4w4u92"],
            relativeAllowedRoot: "Library/Application Support",
            relativeContainerPath: "Library/Application Support/Cursor",
            safeSubdirectories: ["Cache", "Code Cache", "GPUCache", "CachedData"]
        ),
        AppSafeCacheProfile(
            appName: "Spotify",
            bundleIDs: ["com.spotify.client"],
            relativeAllowedRoot: "Library/Application Support",
            relativeContainerPath: "Library/Application Support/Spotify",
            safeSubdirectories: ["PersistentCache"]
        ),
        AppSafeCacheProfile(
            appName: "Figma",
            bundleIDs: ["com.figma.Desktop"],
            relativeAllowedRoot: "Library/Application Support",
            relativeContainerPath: "Library/Application Support/Figma",
            safeSubdirectories: ["Cache", "Code Cache", "GPUCache"]
        ),
        AppSafeCacheProfile(
            appName: "Notion",
            bundleIDs: ["notion.id"],
            relativeAllowedRoot: "Library/Application Support",
            relativeContainerPath: "Library/Application Support/Notion",
            safeSubdirectories: ["Cache", "Code Cache", "GPUCache"]
        ),
    ]

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    public func scan() async throws -> AppSafeCacheScanResult {
        var items: [ScanItem] = []
        var diagnostics: [ScanDiagnostic] = []
        var seen: Set<String> = []

        for profile in Self.curatedProfiles {
            try Task.checkCancellation()

            let normRoot: String
            switch environment.safeSubdirectoryPath(relativeToHome: profile.relativeAllowedRoot) {
            case .directory(let verified):
                normRoot = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked cache root '\(profile.relativeAllowedRoot)' (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            let normContainer: String
            switch environment.safeSubdirectoryPath(relativeToHome: profile.relativeContainerPath) {
            case .directory(let verified):
                normContainer = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked app cache container '\(profile.relativeContainerPath)' (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .permissionDenied(let deniedPath, let detail):
                diagnostics.append(ScanDiagnostic(path: deniedPath, severity: .permissionDenied, message: detail))
                continue
            case .missing, .notADirectory:
                continue
            }

            var searchBases: [(label: String, path: String)] = []
            if profile.hasProfileSubdirectories {
                do {
                    let subdirs = try FileManager.default.contentsOfDirectory(atPath: normContainer).sorted()
                    for sub in subdirs where !sub.hasPrefix(".") {
                        let subPath = normContainer + "/" + sub
                        if case .success(let st) = POSIXInspector.lstatPath(subPath), st.entryType == .directory {
                            searchBases.append((label: "\(profile.appName) (\(sub))", path: subPath))
                        }
                    }
                } catch let err as NSError {
                    diagnostics.append(
                        ScanDiagnostic(
                            path: normContainer,
                            severity: (err.domain == NSCocoaErrorDomain && err.code == NSFileReadNoPermissionError) ? .permissionDenied : .warning,
                            message: err.localizedDescription
                        )
                    )
                    continue
                }
            } else {
                searchBases.append((label: profile.appName, path: normContainer))
            }

            for base in searchBases {
                for subCache in profile.safeSubdirectories {
                    let candidatePath = base.path + "/" + subCache
                    guard case .success = POSIXInspector.lstatPath(candidatePath) else { continue }
                    guard seen.insert(candidatePath).inserted else { continue }

                    let defaultRisk: RiskBadge
                    let reason: String
                    if subCache == "PersistentCache" {
                        defaultRisk = .review
                        reason = "[\(base.label)] \(subCache) — may contain Spotify offline downloaded music/podcasts (re-downloadable, review before trashing; preserves login)"
                    } else if subCache == "Service Worker/CacheStorage" {
                        defaultRisk = .review
                        reason = "[\(base.label)] \(subCache) — cached Service Worker offline assets (review before trashing; preserves Cookies, Local Storage & login sessions)"
                    } else {
                        defaultRisk = .safe
                        reason = "[\(base.label)] Regenerable \(subCache) (preserves Cookies, Local Storage, IndexedDB & login sessions)"
                    }

                    let item = safetyEngine.classifyCandidate(
                        path: candidatePath,
                        allowedRoot: normRoot,
                        category: .appSafeCache,
                        defaultRisk: defaultRisk,
                        reason: reason,
                        associatedBundleIDs: profile.bundleIDs
                    )
                    if item.sizeBytes > 0 || item.riskBadge == .protected {
                        items.append(item)
                    }
                }
            }
        }

        items.sort { $0.sizeBytes > $1.sizeBytes }
        return AppSafeCacheScanResult(items: items, diagnostics: diagnostics)
    }
}
