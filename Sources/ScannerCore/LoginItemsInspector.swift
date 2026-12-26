import Foundation
import SafetyCore

public enum LoginItemScope: String, Sendable, Equatable {
    case userLaunchAgent = "User LaunchAgent"
    case systemLaunchAgent = "System LaunchAgent (Read-Only)"
    case systemLaunchDaemon = "System LaunchDaemon (Read-Only)"
}

/// Parsed macOS LaunchAgent / LaunchDaemon entry paired with its safety-classified `ScanItem`.
public struct LoginItemEntry: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let label: String
    public let scope: LoginItemScope
    public let executablePath: String?
    public let executableExists: Bool
    public let runAtLoad: Bool
    public let keepAlive: Bool
    public let isDisabled: Bool
    public let scanItem: ScanItem

    public var isOrphaned: Bool {
        executablePath != nil && !executableExists
    }

    public init(
        id: UUID = UUID(),
        label: String,
        scope: LoginItemScope,
        executablePath: String?,
        executableExists: Bool,
        runAtLoad: Bool,
        keepAlive: Bool,
        isDisabled: Bool,
        scanItem: ScanItem
    ) {
        self.id = id
        self.label = label
        self.scope = scope
        self.executablePath = executablePath
        self.executableExists = executableExists
        self.runAtLoad = runAtLoad
        self.keepAlive = keepAlive
        self.isDisabled = isDisabled
        self.scanItem = scanItem
    }
}

public struct LoginItemsScanResult: Sendable, Equatable {
    public let entries: [LoginItemEntry]
    public let diagnostics: [ScanDiagnostic]

    public var orphanedCount: Int {
        entries.filter(\.isOrphaned).count
    }

    public init(entries: [LoginItemEntry], diagnostics: [ScanDiagnostic]) {
        self.entries = entries
        self.diagnostics = diagnostics
    }
}

/// Inspects user LaunchAgents (`~/Library/LaunchAgents`) and system LaunchAgents/LaunchDaemons (read-only),
/// flagging broken/orphaned plists whose target executable no longer exists on disk.
public struct LoginItemsInspector: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    public func scan() async throws -> LoginItemsScanResult {
        var entries: [LoginItemEntry] = []
        var diagnostics: [ScanDiagnostic] = []

        // 1. User-owned LaunchAgents (reviewable; Apple/running agents still Protected).
        let userAgentsDir = environment.userLibraryDirectory.appendingPathComponent("LaunchAgents")
        scanLaunchDirectory(
            dirURL: userAgentsDir,
            scope: .userLaunchAgent,
            isSystemReadOnly: false,
            into: &entries,
            diagnostics: &diagnostics
        )

        // 2. System LaunchAgents & LaunchDaemons (strictly read-only informational; never actionable without root).
        for sysDir in environment.systemLaunchDirectories {
            try Task.checkCancellation()
            let scope: LoginItemScope = sysDir.lastPathComponent.localizedCaseInsensitiveContains("Daemon")
                ? .systemLaunchDaemon
                : .systemLaunchAgent
            scanLaunchDirectory(
                dirURL: sysDir,
                scope: scope,
                isSystemReadOnly: true,
                into: &entries,
                diagnostics: &diagnostics
            )
        }

        entries.sort { lhs, rhs in
            if lhs.isOrphaned != rhs.isOrphaned { return lhs.isOrphaned }
            if lhs.scope != rhs.scope { return lhs.scope.rawValue < rhs.scope.rawValue }
            return lhs.label < rhs.label
        }

        return LoginItemsScanResult(entries: entries, diagnostics: diagnostics)
    }

    private func scanLaunchDirectory(
        dirURL: URL,
        scope: LoginItemScope,
        isSystemReadOnly: Bool,
        into entries: inout [LoginItemEntry],
        diagnostics: inout [ScanDiagnostic]
    ) {
        guard FileManager.default.fileExists(atPath: dirURL.path) else { return }
        let normRoot = PathCanonicalizer.normalizeExistingRoot(dirURL.path)

        let files: [String]
        do {
            files = try FileManager.default.contentsOfDirectory(atPath: normRoot).sorted()
        } catch let err as NSError {
            diagnostics.append(
                ScanDiagnostic(
                    path: normRoot,
                    severity: (err.domain == NSCocoaErrorDomain && err.code == NSFileReadNoPermissionError) ? .permissionDenied : .warning,
                    message: err.localizedDescription
                )
            )
            return
        }

        for file in files where file.hasSuffix(".plist") {
            let fullPath = normRoot + "/" + file
            guard case .success(let st) = POSIXInspector.lstatPath(fullPath) else { continue }

            let parsed = parseLaunchPlist(at: fullPath, fallbackLabel: String(file.dropLast(".plist".count)))
            let execExists: Bool
            if let exec = parsed.executablePath, exec.hasPrefix("/") {
                execExists = FileManager.default.fileExists(atPath: exec)
            } else {
                execExists = true
            }

            let isApple = parsed.label.lowercased().hasPrefix("com.apple.")
            let scanItem: ScanItem

            if isSystemReadOnly || isApple {
                let reason = isApple
                    ? "Apple system LaunchAgent/Daemon (\(parsed.label)) is protected"
                    : "System-wide \(scope.rawValue) (\(parsed.label)); inspect read-only (no root mutation)"
                scanItem = ScanItem(
                    path: fullPath,
                    allowedRoot: normRoot,
                    category: .loginItem,
                    riskBadge: .protected,
                    sizeBytes: st.sizeBytes,
                    reason: reason,
                    fingerprint: nil,
                    associatedBundleID: parsed.label,
                    modifiedAt: st.modifiedDate,
                    blockReason: .protectedSystemPath(prefix: scope.rawValue),
                    isReadOnlyIndex: isSystemReadOnly
                )
            } else {
                let reason: String
                if let exec = parsed.executablePath, !execExists {
                    reason = "Orphaned user LaunchAgent '\(parsed.label)' — target executable no longer exists at \(exec)"
                } else if parsed.runAtLoad || parsed.keepAlive {
                    reason = "Active user LaunchAgent '\(parsed.label)' (RunAtLoad=\(parsed.runAtLoad), KeepAlive=\(parsed.keepAlive)); unload via launchctl before removing"
                } else {
                    reason = "User LaunchAgent '\(parsed.label)'; review before moving to Trash"
                }

                scanItem = safetyEngine.classifyCandidate(
                    path: fullPath,
                    allowedRoot: normRoot,
                    category: .loginItem,
                    defaultRisk: .review,
                    reason: reason,
                    associatedBundleID: parsed.label
                )
            }

            entries.append(
                LoginItemEntry(
                    label: parsed.label,
                    scope: scope,
                    executablePath: parsed.executablePath,
                    executableExists: execExists,
                    runAtLoad: parsed.runAtLoad,
                    keepAlive: parsed.keepAlive,
                    isDisabled: parsed.isDisabled,
                    scanItem: scanItem
                )
            )
        }
    }

    private struct ParsedPlist {
        let label: String
        let executablePath: String?
        let runAtLoad: Bool
        let keepAlive: Bool
        let isDisabled: Bool
    }

    private func parseLaunchPlist(at path: String, fallbackLabel: String) -> ParsedPlist {
        guard let data = FileManager.default.contents(atPath: path),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else {
            return ParsedPlist(label: fallbackLabel, executablePath: nil, runAtLoad: false, keepAlive: false, isDisabled: false)
        }

        let label = (dict["Label"] as? String) ?? fallbackLabel
        let program = dict["Program"] as? String
        let args = dict["ProgramArguments"] as? [String]
        let executable = program ?? args?.first
        let runAtLoad = (dict["RunAtLoad"] as? Bool) ?? false
        let keepAlive = (dict["KeepAlive"] as? Bool) ?? (dict["KeepAlive"] != nil)
        let isDisabled = (dict["Disabled"] as? Bool) ?? false

        return ParsedPlist(
            label: label,
            executablePath: executable,
            runAtLoad: runAtLoad,
            keepAlive: keepAlive,
            isDisabled: isDisabled
        )
    }
}
