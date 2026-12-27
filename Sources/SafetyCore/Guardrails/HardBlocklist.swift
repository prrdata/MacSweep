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
        "/private/var/vm",
        "/private/var/protected",
        "/private/var/audit",
        "/private/etc",
        "/private/var/root",
        "/Library/Apple",
        "/Library/Security",
        "/Library/Extensions",
        "/Library/System",
        "/Library/Preferences/SystemConfiguration",
        "/cores",
        "/dev",
    ]

    /// Credential, certificate, wallet, and keychain file extensions unconditionally blocked anywhere on disk.
    public static let protectedCredentialExtensions: Set<String> = [
        "keychain",
        "keychain-db",
        "keychain-db-wal",
        "keychain-db-shm",
        "msvault",
        "msrecovery",
        "pem",
        "p12",
        "pfx",
        "jks",
        "keystore",
        "ppk",
        "ovpn",
        "mobileprovision",
        "kdbx",
        "kdb",
        "opvault",
        "agilekeychain",
        "binarycookies",
    ]

    /// Volume-level macOS/cross-OS metadata & backup folders unconditionally blocked on internal and external drives.
    public static let protectedVolumeMetadataComponents: Set<String> = [
        ".spotlight-v100",
        ".trash",
        ".trashes",
        ".fseventsd",
        ".documentrevisions-v100",
        ".temporaryitems",
        "backups.backupdb",
        ".mobilebackups",
        ".timemachine",
        "com.apple.timemachine.donotpresent",
        ".volumeicon.icns",
        "$recycle.bin",
        "system volume information",
        "lost+found",
        "efi",
        ".apdisk",
    ]

    /// Browser, Electron, shell history, and developer authentication/session components that must NEVER be cleaned.
    public static let protectedSessionAuthComponents: Set<String> = [
        "local storage",
        "session storage",
        "indexeddb",
        "login data",
        "login data-journal",
        "login data-wal",
        "login data-shm",
        "web data",
        "web data-journal",
        "web data-wal",
        "web data-shm",
        "key4.db",
        "logins.json",
        "cert9.db",
        "cookies",
        "cookies-journal",
        "cookies-wal",
        "cookies-shm",
        "local state",
        "places.sqlite",
        "places.sqlite-wal",
        "formhistory.sqlite",
        ".npmrc",
        "credentials.toml",
        "gradle.properties",
        ".env",
        ".netrc",
        ".pypirc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        ".vault-token",
        "id_rsa",
        "id_dsa",
        "id_ed25519",
        "id_ed25519_sk",
        "id_ecdsa",
        "id_ecdsa_sk",
        "application_default_credentials.json",
        ".zsh_history",
        ".bash_history",
        ".fish_history",
        ".sh_history",
        ".python_history",
        ".node_repl_history",
        ".psql_history",
        ".mysql_history",
        ".sqlite_history",
    ]

    private let protectedExactRootKeys: Set<String>
    private let protectedCredentialPrefixes: [String]

    public init(
        homeDirectory: String,
        allowedRoots: [String],
        readOnlyBlockedRoots: [String] = [],
        auditLogDirectory: String,
        selfBundlePath: String? = Bundle.main.bundleURL.pathExtension == "app" ? Bundle.main.bundlePath : nil,
        sipProvider: any SIPStatusProvider = POSIXSIPStatusProvider(),
        processInspector: any ProcessInspector = WorkspaceProcessInspector()
    ) {
        let normHome = PathCanonicalizer.normalizeExistingRoot(homeDirectory)
        let normAllowed = Set(allowedRoots.map { PathCanonicalizer.normalizeExistingRoot($0) })
        let normReadOnly = Set(readOnlyBlockedRoots.map { PathCanonicalizer.normalizeExistingRoot($0) })
        let normAudit = PathCanonicalizer.normalizeExistingRoot(auditLogDirectory)
        let normSelf = selfBundlePath.map { PathCanonicalizer.normalizeExistingRoot($0) }

        self.homeDirectory = normHome
        self.allowedRoots = normAllowed
        self.readOnlyBlockedRoots = normReadOnly
        self.auditLogDirectory = normAudit
        self.selfBundlePath = normSelf
        self.sipProvider = sipProvider
        self.processInspector = processInspector

        var exactRoots: Set<String> = [
            "/",
            "/Applications",
            "/Library",
            "/Users",
            "/Volumes",
            "/private",
            "/private/var",
            "/private/tmp",
            normHome,
            normHome + "/Library",
            normHome + "/Desktop",
            normHome + "/Documents",
            normHome + "/Downloads",
            normHome + "/Movies",
            normHome + "/Music",
            normHome + "/Pictures",
        ]
        for root in normAllowed {
            exactRoots.insert(root)
        }
        self.protectedExactRootKeys = Set(exactRoots.map { PathCanonicalizer.canonicalCompareKey($0) })

        self.protectedCredentialPrefixes = [
            "/Library/Keychains",
            "/System/Library/Keychains",
            normHome + "/Library/Keychains",
            normHome + "/Library/Accounts",
            normHome + "/Library/Security",
            normHome + "/Library/IdentityServices",
            normHome + "/Library/Cookies",
            normHome + "/Library/Safari",
            normHome + "/Library/Mail",
            normHome + "/Library/Messages",
            normHome + "/Library/Calendars",
            normHome + "/Library/Contacts",
            normHome + "/Library/Passes",
            normHome + "/Library/HomeKit",
            normHome + "/Library/Mobile Documents",
            normHome + "/Library/CloudStorage",
            normHome + "/Library/Application Support/1Password",
            normHome + "/Library/Application Support/Bitwarden",
            normHome + "/Library/Application Support/AddressBook",
            normHome + "/Library/Containers/com.apple.Safari",
            normHome + "/Library/Containers/com.apple.Passwords",
            normHome + "/Library/Group Containers/group.com.apple.passwords",
            normHome + "/Library/Group Containers/2BUA8C4S2C.com.agilebits",
            normHome + "/Library/Group Containers/group.com.apple.notes",
            normHome + "/.ssh",
            normHome + "/.gnupg",
            normHome + "/.aws",
            normHome + "/.kube",
            normHome + "/.config/gcloud",
            normHome + "/.config/gh",
            normHome + "/.docker",
            normHome + "/.azure",
        ]
    }

    /// Returns `true` iff `rawRoot` is an explicitly authorized cleanup root (equals or is inside at least one entry
    /// of `allowedRoots`) and is NOT inside any read-only volume, system prefix, credential store, or self/audit path.
    public func isAuthorizedRoot(_ rawRoot: String) -> Bool {
        guard !rawRoot.isEmpty, !rawRoot.contains("\0"), rawRoot.hasPrefix("/") else {
            return false
        }
        guard !PathCanonicalizer.containsParentTraversalSegment(rawRoot) else {
            return false
        }
        guard !allowedRoots.isEmpty else {
            return false
        }

        let normRoot = PathCanonicalizer.normalizeExistingRoot(rawRoot)
        guard PathCanonicalizer.canonicalCompareKey(normRoot) != "/" else {
            return false
        }

        let matchesAllowlist = allowedRoots.contains { allowed in
            PathCanonicalizer.isEqualOrInside(path: normRoot, prefix: allowed)
        }
        guard matchesAllowlist else {
            return false
        }

        for roRoot in readOnlyBlockedRoots {
            if PathCanonicalizer.isEqualOrInside(path: normRoot, prefix: roRoot) {
                return false
            }
        }
        for sysPrefix in Self.staticSystemPrefixes {
            if PathCanonicalizer.isEqualOrInside(path: normRoot, prefix: sysPrefix) {
                return false
            }
        }
        for credPrefix in protectedCredentialPrefixes {
            if PathCanonicalizer.isEqualOrInside(path: normRoot, prefix: credPrefix) {
                return false
            }
        }
        if PathCanonicalizer.isEqualOrInside(path: normRoot, prefix: auditLogDirectory) {
            return false
        }
        if let selfBundlePath, PathCanonicalizer.isEqualOrInside(path: normRoot, prefix: selfBundlePath) {
            return false
        }

        return true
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
        if PathCanonicalizer.containsParentTraversalSegment(rawPath) {
            return .symlinkEscape(detail: "Path contains explicit parent traversal '..': \(rawPath)")
        }

        let normPath = PathCanonicalizer.normalizeSystemPrefix(rawPath)
        let normPathKey = PathCanonicalizer.canonicalCompareKey(normPath)
        let pathComponentsLower = normPath.precomposedStringWithCanonicalMapping
            .split(separator: "/")
            .map { $0.lowercased() }

        // 1. Static critical macOS OS prefixes
        for prefix in Self.staticSystemPrefixes {
            if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: prefix) {
                return .protectedSystemPath(prefix: prefix)
            }
        }

        // 2. Exact protected roots (never allow deleting `/`, `~`, `~/Library`, `/private`, or a scan root itself)
        if protectedExactRootKeys.contains(normPathKey) {
            return .protectedRootDirectory(path: normPath)
        }

        // 2a. External volume mount roots (`/Volumes/<name>`, case-insensitive) are unconditionally blocked.
        if pathComponentsLower.count == 2 && pathComponentsLower[0] == "volumes" {
            return .protectedRootDirectory(path: normPath)
        }

        // 2b. Read-only, network, or Time Machine external volumes (and their ancestors; strictly inspection-only)
        for roRoot in readOnlyBlockedRoots {
            if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: roRoot)
                || PathCanonicalizer.isEqualOrInside(path: roRoot, prefix: normPath)
            {
                return .protectedSystemPath(prefix: "Read-only or Time Machine volume (\(roRoot))")
            }
        }

        // 2c. Ancestor protection for critical macOS system prefixes
        for prefix in Self.staticSystemPrefixes {
            if PathCanonicalizer.isEqualOrInside(path: prefix, prefix: normPath) {
                return .protectedSystemPath(prefix: prefix)
            }
        }

        // 3. Keychains, login stores, sensitive user credential directories (and their ancestors)
        for credPrefix in protectedCredentialPrefixes {
            if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: credPrefix)
                || PathCanonicalizer.isEqualOrInside(path: credPrefix, prefix: normPath)
            {
                return .keychainOrCredentialStore(detail: credPrefix)
            }
        }

        for comp in pathComponentsLower {
            for ext in Self.protectedCredentialExtensions {
                if comp.hasSuffix("." + ext) {
                    return .keychainOrCredentialStore(detail: "Keychain or credential file (\(comp))")
                }
            }
        }

        // 3b. Browser / Electron / Dev tool authentication & session data + external volume metadata protection.
        for comp in pathComponentsLower {
            if Self.protectedVolumeMetadataComponents.contains(comp) {
                return .protectedSystemPath(prefix: comp)
            }
            if Self.protectedSessionAuthComponents.contains(comp) || comp.hasPrefix(".env.") {
                return .sessionOrAuthData(detail: "Protected auth/session component '\(comp)' in \(normPath)")
            }
        }

        // 4. Self-protection: never allow trashing MacSweep, its audit log directory, or any ancestor directory thereof
        if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: auditLogDirectory)
            || PathCanonicalizer.isEqualOrInside(path: auditLogDirectory, prefix: normPath)
        {
            return .selfOrAuditProtected(detail: "Audit log storage at \(auditLogDirectory)")
        }
        if let selfBundlePath,
           PathCanonicalizer.isEqualOrInside(path: normPath, prefix: selfBundlePath)
           || PathCanonicalizer.isEqualOrInside(path: selfBundlePath, prefix: normPath)
        {
            return .selfOrAuditProtected(detail: "Active MacSweep application bundle")
        }

        // 5. Running applications (bundle paths, executable paths, ancestors thereof, and all associated bundle IDs)
        var targetBundleIDs = associatedBundleIDs
        if let associatedBundleID, !associatedBundleID.isEmpty, !targetBundleIDs.contains(associatedBundleID) {
            targetBundleIDs.append(associatedBundleID)
        }

        let runningApps = processInspector.runningApplications()
        for app in runningApps {
            if let runningBundlePath = app.bundlePath, !runningBundlePath.isEmpty {
                let normRunning = PathCanonicalizer.normalizeExistingRoot(runningBundlePath)
                if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: normRunning)
                    || PathCanonicalizer.isEqualOrInside(path: normRunning, prefix: normPath)
                {
                    return .runningApplication(bundleOrPath: app.bundleIdentifier ?? normRunning)
                }
            }
            if let execPath = app.executablePath, !execPath.isEmpty {
                let normExec = PathCanonicalizer.normalizeExistingRoot(execPath)
                if PathCanonicalizer.isEqualOrInside(path: normPath, prefix: normExec)
                    || PathCanonicalizer.isEqualOrInside(path: normExec, prefix: normPath)
                {
                    return .runningApplication(bundleOrPath: app.bundleIdentifier ?? normExec)
                }
            }
            if let runningID = app.bundleIdentifier {
                for targetID in targetBundleIDs where runningID.caseInsensitiveCompare(targetID) == .orderedSame {
                    return .runningApplication(bundleOrPath: runningID)
                }
            }
        }

        // 6. SIP, DataVault, firmlink, & immutable/append-only flags (live POSIX flags + com.apple.rootless xattr)
        if let flagBlock = sipProvider.blockReasonForProtectionFlags(path: normPath, stat: stat) {
            return flagBlock
        }

        // 7. Code-signed bundle interior resource protection (only when `normPath` is strictly inside a signed bundle).
        if let signedBundle = Self.enclosingSignedBundlePath(for: normPath) {
            return .codeSignedBundleResource(detail: signedBundle)
        }

        return nil
    }

    /// Checks whether a resource resides strictly inside a code-signed macOS bundle
    /// (`.app`, `.framework`, `.bundle`, `.plugin`, `.xpc`, `.appex`, audio/system plugins, drivers),
    /// where removing an interior file would invalidate code signatures.
    public static func enclosingSignedBundlePath(for path: String) -> String? {
        let normPath = PathCanonicalizer.normalizeSystemPrefix(path)
        let bundleExtensions: Set<String> = [
            "app", "framework", "bundle", "plugin", "xpc", "appex",
            "component", "vst", "vst3", "prefpane", "qlgenerator",
            "mdimporter", "saver", "action", "driver", "dext",
        ]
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
