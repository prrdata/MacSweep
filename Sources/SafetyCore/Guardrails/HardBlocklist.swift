import Foundation
import Security

/// Enforces non-negotiable blocklist policies: OS paths, SIP/immutable items, keychains/credentials,
/// root directories, running app bundles, self-protection, and signed bundle resource integrity.
public struct HardBlocklist: Sendable {
    public let homeDirectory: String
    public let allowedRoots: Set<String>
    public let readOnlyBlockedRoots: Set<String>
    public let auditLogDirectory: String
    public let selfBundlePath: String?
    public let sipProvider: any SIPStatusProvider
    public let processInspector: any ProcessInspector

    /// Hard-coded critical macOS system path prefixes that are never actionable.
    public static let staticSystemPrefixes: [String] = [
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/private/var/db",
        "/private/etc",
        "/private/var/root",
        "/Library/Apple",
        "/cores",
        "/dev",
    ]

    /// Credential & keychain file extensions unconditionally blocked anywhere on disk.
    public static let protectedCredentialExtensions: Set<String> = [
        "keychain",
        "keychain-db",
        "keychain-db-wal",
        "keychain-db-shm",
        "msvault",
        "msrecovery",
    ]

    /// Volume-level macOS metadata & backup folders unconditionally blocked on internal and external drives.
    public static let protectedVolumeMetadataComponents: Set<String> = [
        ".spotlight-v100",
        ".trashes",
        ".fseventsd",
        ".documentrevisions-v100",
        ".temporaryitems",
        "backups.backupdb",
        ".mobilebackups",
        "efi",
        ".apdisk",
    ]

    /// Browser, Electron, and developer authentication/session components that must NEVER be cleaned by cache profiles.
    public static let protectedSessionAuthComponents: Set<String> = [
        "local storage",
        "session storage",
        "indexeddb",
        "login data",
        "login data-journal",
        "web data",
        "key4.db",
        "logins.json",
        "cert9.db",
        "cookies",
        "cookies-journal",
        ".npmrc",
        "credentials.toml",
        "gradle.properties",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
    ]

    public init(
        homeDirectory: String,
        allowedRoots: [String],
        readOnlyBlockedRoots: [String] = [],
        auditLogDirectory: String,
        selfBundlePath: String? = Bundle.main.bundleURL.pathExtension == "app" ? Bundle.main.bundlePath : nil,
        sipProvider: any SIPStatusProvider = POSIXSIPStatusProvider(),
        processInspector: any ProcessInspector = WorkspaceProcessInspector()
    ) {
        self.homeDirectory = PathCanonicalizer.normalizeExistingRoot(homeDirectory)
        self.allowedRoots = Set(allowedRoots.map { PathCanonicalizer.normalizeExistingRoot($0) })
        self.readOnlyBlockedRoots = Set(readOnlyBlockedRoots.map { PathCanonicalizer.normalizeExistingRoot($0) })
        self.auditLogDirectory = PathCanonicalizer.normalizeExistingRoot(auditLogDirectory)
        self.selfBundlePath = selfBundlePath.map { PathCanonicalizer.normalizeExistingRoot($0) }
        self.sipProvider = sipProvider
        self.processInspector = processInspector
    }

    private var protectedExactRoots: Set<String> {
        var roots: Set<String> = [
            "/",
            "/Applications",
            "/Library",
            "/Users",
            "/Volumes",
            homeDirectory,
            homeDirectory + "/Library",
            homeDirectory + "/Desktop",
            homeDirectory + "/Documents",
            homeDirectory + "/Downloads",
            homeDirectory + "/Movies",
            homeDirectory + "/Music",
            homeDirectory + "/Pictures",
        ]
        for root in allowedRoots {
            roots.insert(root)
        }
        return roots
    }

    private var protectedCredentialPrefixes: [String] {
        [
            "/Library/Keychains",
            "/System/Library/Keychains",
            homeDirectory + "/Library/Keychains",
            homeDirectory + "/Library/Accounts",
            homeDirectory + "/Library/Security",
            homeDirectory + "/Library/IdentityServices",
            homeDirectory + "/Library/Cookies",
            homeDirectory + "/.ssh",
            homeDirectory + "/.gnupg",
            homeDirectory + "/.aws",
            homeDirectory + "/.kube",
        ]
    }

    /// Evaluates a path against every hard blocklist rule. Returns `nil` only when no hard block applies.
    public func evaluate(
        path rawPath: String,
        stat: POSIXStatInfo? = nil,
        associatedBundleID: String? = nil,
        associatedBundleIDs: [String] = []
    ) -> SafetyBlockReason? {
        guard !rawPath.isEmpty, !rawPath.contains("\0"), rawPath.hasPrefix("/") else {
            return .invalidPath(detail: "Path is empty, relative, or contains NUL")
        }

        let normPath = PathCanonicalizer.normalizeSystemPrefix(rawPath)

        // 1. Static critical macOS OS prefixes
        for prefix in Self.staticSystemPrefixes {
            if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: prefix) {
                return .protectedSystemPath(prefix: prefix)
            }
        }

        // 2. Exact protected roots (never allow deleting `/`, `~`, `~/Library`, or a scan root itself)
        if protectedExactRoots.contains(normPath) {
            return .protectedRootDirectory(path: normPath)
        }

        // 2b. Read-only, network, or Time Machine external volumes (strictly inspection-only; never trashable)
        for roRoot in readOnlyBlockedRoots {
            if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: roRoot) {
                return .protectedSystemPath(prefix: "Read-only or Time Machine volume (\(roRoot))")
            }
        }

        // 3. Keychains, login stores, and sensitive user credential directories
        for credPrefix in protectedCredentialPrefixes {
            if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: credPrefix) {
                return .keychainOrCredentialStore(detail: credPrefix)
            }
        }

        let lowerName = URL(fileURLWithPath: normPath).lastPathComponent.lowercased()
        for ext in Self.protectedCredentialExtensions {
            if lowerName.hasSuffix("." + ext) {
                return .keychainOrCredentialStore(detail: "Keychain database file (\(lowerName))")
            }
        }

        // 3b. Browser / Electron / Dev tool authentication & session data + external volume metadata protection (defense in depth).
        let pathComponentsLower = normPath.split(separator: "/").map { $0.lowercased() }
        for comp in pathComponentsLower {
            if Self.protectedVolumeMetadataComponents.contains(comp) {
                return .protectedSystemPath(prefix: comp)
            }
            if Self.protectedSessionAuthComponents.contains(comp) {
                return .sessionOrAuthData(detail: "Protected auth/session component '\(comp)' in \(normPath)")
            }
        }

        // 4. Self-protection: never allow trashing MacSweep itself or its audit log directory
        if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: auditLogDirectory) {
            return .selfOrAuditProtected(detail: "Audit log storage at \(auditLogDirectory)")
        }
        if let selfBundlePath, PathCanonicalizer.isEqualOrInside(path: normPath, prefix: selfBundlePath) {
            return .selfOrAuditProtected(detail: "Active MacSweep application bundle")
        }

        // 5. Running applications (both bundle paths and all associated bundle identifiers)
        var targetBundleIDs = associatedBundleIDs
        if let associatedBundleID, !associatedBundleID.isEmpty, !targetBundleIDs.contains(associatedBundleID) {
            targetBundleIDs.append(associatedBundleID)
        }

        let runningApps = processInspector.runningApplications()
        for app in runningApps {
            if let runningBundlePath = app.bundlePath, !runningBundlePath.isEmpty {
                let normRunning = PathCanonicalizer.normalizeExistingRoot(runningBundlePath)
                if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: normRunning) {
                    return .runningApplication(bundleOrPath: app.bundleIdentifier ?? normRunning)
                }
            }
            if let execPath = app.executablePath, !execPath.isEmpty {
                let normExec = PathCanonicalizer.normalizeExistingRoot(execPath)
                if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: normExec) {
                    return .runningApplication(bundleOrPath: app.bundleIdentifier ?? normExec)
                }
            }
            if let runningID = app.bundleIdentifier {
                for targetID in targetBundleIDs where runningID.caseInsensitiveCompare(targetID) == .orderedSame {
                    return .runningApplication(bundleOrPath: runningID)
                }
            }
        }

        // 6. SIP & immutable flags (live POSIX flags + com.apple.rootless xattr + injectable overrides)
        if let flagBlock = sipProvider.blockReasonForProtectionFlags(path: normPath, stat: stat) {
            return flagBlock
        }

        return nil
    }

    /// Checks whether a `.lproj` or bundle resource resides inside a code-signed macOS bundle
    /// (`.app`, `.framework`, `.bundle`, `.plugin`, `.xpc`), where removal would invalidate code signatures.
    public static func enclosingSignedBundlePath(for path: String) -> String? {
        let normPath = PathCanonicalizer.normalizeSystemPrefix(path)
        let bundleExtensions: Set<String> = ["app", "framework", "bundle", "plugin", "xpc", "appex"]
        var url = URL(fileURLWithPath: normPath).deletingLastPathComponent()

        while url.path != "/" && !url.path.isEmpty {
            let ext = url.pathExtension.lowercased()
            if bundleExtensions.contains(ext) {
                if isBundleCodeSigned(at: url) {
                    return url.path
                }
            }
            let parent = url.deletingLastPathComponent()
            if parent.path == url.path { break }
            url = parent
        }
        return nil
    }

    /// Checks whether a bundle has a code signature via either `_CodeSignature/CodeResources` or `Security.SecStaticCode`.
    public static func isBundleCodeSigned(at bundleURL: URL) -> Bool {
        let fm = FileManager.default
        let standardSig = bundleURL.appendingPathComponent("Contents/_CodeSignature/CodeResources").path
        let flatSig = bundleURL.appendingPathComponent("_CodeSignature/CodeResources").path
        if fm.fileExists(atPath: standardSig) || fm.fileExists(atPath: flatSig) {
            return true
        }

        var staticCode: SecStaticCode?
        let status = SecStaticCodeCreateWithPath(bundleURL as CFURL, [], &staticCode)
        guard status == errSecSuccess, let code = staticCode else {
            return false
        }
        let checkStatus = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 0), nil)
        return checkStatus == errSecSuccess
    }
}
