import Darwin
import Foundation
import SafetyCore
import ScannerCore
import TestSupport
import Testing

@Suite("Protected Path Blocklist, SIP, Keychains, and Running Apps")
struct ProtectedPathBlocklistTests {
    @Test("Critical macOS OS prefixes and canonical aliases are unconditionally blocked")
    func criticalSystemPathsBlocked() throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let blocklist = fixture.makeEnvironment().makeHardBlocklist(processInspector: fixture.processInspector)
        let systemPaths = [
            "/System",
            "/System/Library/CoreServices/Finder.app",
            "/usr",
            "/usr/bin/swift",
            "/bin/sh",
            "/sbin/mount",
            "/private/var/db/dslocal",
            "/var/db/dslocal",
            "/etc/hosts",
            "/private/etc/hosts",
            "/Library/Apple",
        ]

        for path in systemPaths {
            let reason = blocklist.evaluate(path: path)
            if case .protectedSystemPath = reason {
                // Expected
            } else {
                Issue.record("Expected protectedSystemPath for \(path), got \(String(describing: reason))")
            }
        }
    }

    @Test("Root directories themselves cannot be deleted")
    func rootDirectoriesBlocked() throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let env = fixture.makeEnvironment()
        let blocklist = env.makeHardBlocklist(processInspector: fixture.processInspector)

        let protectedRoots = [
            "/",
            "/Applications",
            env.homeDirectory.path,
            env.userLibraryDirectory.path,
            env.userCachesDirectory.path,
            env.userLogsDirectory.path,
        ]

        for rootPath in protectedRoots {
            let reason = blocklist.evaluate(path: rootPath)
            if case .protectedRootDirectory = reason {
                // Expected
            } else {
                Issue.record("Expected protectedRootDirectory for \(rootPath), got \(String(describing: reason))")
            }
        }
    }

    @Test("Keychains, login stores, and credential directories are blocked")
    func keychainsAndCredentialStoresBlocked() throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let loginKeychain = try fixture.writeFile(
            relativeToHome: "Library/Keychains/login.keychain-db",
            content: "mock-keychain"
        )
        let sshKey = try fixture.writeFile(
            relativeToHome: ".ssh/id_ed25519",
            content: "mock-ssh-key"
        )
        let strayKeychain = try fixture.writeFile(
            relativeToHome: "Library/Caches/backup.keychain-db",
            content: "stray-keychain"
        )

        let blocklist = fixture.makeEnvironment().makeHardBlocklist(processInspector: fixture.processInspector)

        for path in [
            loginKeychain.path,
            sshKey.path,
            strayKeychain.path,
            "/Library/Keychains/System.keychain",
            fixture.homeURL.appendingPathComponent("Library/Accounts/Accounts4.sqlite").path,
            fixture.homeURL.appendingPathComponent("Library/Cookies/Cookies.binarycookies").path,
        ] {
            let reason = blocklist.evaluate(path: path)
            if case .keychainOrCredentialStore = reason {
                // Expected
            } else {
                Issue.record("Expected keychainOrCredentialStore for \(path), got \(String(describing: reason))")
            }
        }
    }

    @Test("SIP-protected paths (simulated and live POSIX flags) and immutable files are blocked")
    func sipAndImmutableFilesBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let sipFile = try fixture.writeFile(relativeToHome: "Library/Caches/sip-sim.dat", content: "protected")
        let immutableFile = try fixture.writeFile(relativeToHome: "Library/Caches/locked.dat", content: "locked")

        // Lock `immutableFile` with user immutable flag (`UF_IMMUTABLE` / uchg).
        let chflagsRC = immutableFile.path.withCString { Darwin.chflags($0, UInt32(UF_IMMUTABLE)) }
        #expect(chflagsRC == 0)
        defer {
            _ = immutableFile.path.withCString { Darwin.chflags($0, 0) }
        }

        let sipOverride = TestOverrideSIPStatusProvider(simulatedSIPPrefixes: [sipFile.path])
        let engine = fixture.makeSafetyEngine(sipProvider: sipOverride)
        let cachesRoot = fixture.homeURL.appendingPathComponent("Library/Caches").path

        let sipItem = engine.classifyCandidate(
            path: sipFile.path,
            allowedRoot: cachesRoot,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Cache file"
        )
        #expect(sipItem.riskBadge == .protected)
        if case .sipProtected = sipItem.blockReason {
            // Expected
        } else {
            Issue.record("Expected sipProtected, got \(String(describing: sipItem.blockReason))")
        }

        let immItem = engine.classifyCandidate(
            path: immutableFile.path,
            allowedRoot: cachesRoot,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Locked cache file"
        )
        #expect(immItem.riskBadge == .protected)
        if case .immutableFile = immItem.blockReason {
            // Expected
        } else {
            Issue.record("Expected immutableFile, got \(String(describing: immItem.blockReason))")
        }

        // Read-only live macOS check on `/System`: confirm real POSIX `SF_RESTRICTED` or rootless detection works.
        let liveSIP = POSIXSIPStatusProvider().blockReasonForProtectionFlags(path: "/System", stat: nil)
        #expect(liveSIP != nil)
    }

    @Test("Running app bundles, their associated data, and self/audit paths are blocked")
    func runningAppAndSelfProtectionBlocked() async throws {
        let fixture = try SyntheticFixture()
        defer { fixture.cleanup() }

        let runningAppURL = try fixture.createSyntheticApp(
            name: "ActiveEditor",
            bundleID: "com.example.ActiveEditor"
        )
        let selfAppURL = try fixture.createSyntheticApp(
            name: "MacSweep",
            bundleID: "com.local.macsweep",
            createAssociatedLibraryFiles: false
        )

        fixture.processInspector.setRunningApplications([
            RunningAppInfo(
                bundleIdentifier: "com.example.ActiveEditor",
                bundlePath: runningAppURL.path,
                localizedName: "ActiveEditor"
            )
        ])

        let engine = fixture.makeSafetyEngine(selfBundlePath: selfAppURL.path)

        let runningItem = engine.classifyCandidate(
            path: runningAppURL.path,
            allowedRoot: fixture.applicationsURL.path,
            category: .appBundle,
            defaultRisk: .review,
            reason: "App bundle",
            associatedBundleID: "com.example.ActiveEditor"
        )
        #expect(runningItem.riskBadge == .protected)
        if case .runningApplication = runningItem.blockReason {
            // Expected
        } else {
            Issue.record("Expected runningApplication block, got \(String(describing: runningItem.blockReason))")
        }

        let runningCache = fixture.homeURL.appendingPathComponent("Library/Caches/com.example.ActiveEditor")
        let runningCacheItem = engine.classifyCandidate(
            path: runningCache.path,
            allowedRoot: fixture.homeURL.appendingPathComponent("Library/Caches").path,
            category: .userCache,
            defaultRisk: .safe,
            reason: "Running app cache",
            associatedBundleID: "com.example.ActiveEditor"
        )
        #expect(runningCacheItem.riskBadge == .protected)
        if case .runningApplication = runningCacheItem.blockReason {
            // Expected
        } else {
            Issue.record("Expected runningApplication block for active app cache")
        }

        // Self-protection and audit directory protection
        let selfBlock = engine.blocklist.evaluate(path: selfAppURL.path)
        if case .selfOrAuditProtected = selfBlock {
            // Expected
        } else {
            Issue.record("Expected selfOrAuditProtected for self app bundle, got \(String(describing: selfBlock))")
        }

        let auditBlock = engine.blocklist.evaluate(path: fixture.auditLogger.logFileURL.path)
        if case .selfOrAuditProtected = auditBlock {
            // Expected
        } else {
            Issue.record("Expected selfOrAuditProtected for audit log file, got \(String(describing: auditBlock))")
        }
    }
}
