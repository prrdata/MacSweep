import Foundation
import SafetyCore
import Security

/// Code-signature trust verdict produced by Apple `Security.framework` static verification.
public enum CodeSignatureVerdict: Sendable, Equatable {
    case appleSigned(identifier: String?)
    case developerSigned(teamID: String?, authority: String?, identifier: String?)
    case adHocSigned(identifier: String?)
    case unsigned
    case invalidSignature(status: Int32)
    case binaryMissing
    case scriptOrNonBinary

    public var label: String {
        switch self {
        case .appleSigned: return "Apple Signed"
        case .developerSigned(let team, _, _): return team.map { "Signed (\($0))" } ?? "Developer Signed"
        case .adHocSigned: return "Ad-Hoc Signed"
        case .unsigned: return "Unsigned"
        case .invalidSignature: return "Invalid Signature"
        case .binaryMissing: return "Missing Binary"
        case .scriptOrNonBinary: return "Script / Config"
        }
    }

    public var severityRank: Int {
        switch self {
        case .invalidSignature: return 0
        case .unsigned: return 1
        case .adHocSigned: return 2
        case .binaryMissing: return 3
        case .scriptOrNonBinary: return 4
        case .developerSigned: return 5
        case .appleSigned: return 6
        }
    }

    public var isSuspicious: Bool {
        switch self {
        case .invalidSignature, .unsigned, .adHocSigned:
            return true
        default:
            return false
        }
    }
}

public enum PersistenceCategory: String, Sendable, Equatable {
    case userLaunchAgent = "User LaunchAgent"
    case systemLaunchAgent = "System LaunchAgent"
    case systemLaunchDaemon = "System LaunchDaemon"
    case browserExtension = "Browser Extension"
    case shellStartupHook = "Shell Startup Hook"
    case userCronJob = "User Cron Job"
}

/// Security-audited persistence item combining LaunchAgent/Extension/Shell inspection with Apple Code-Signature verification.
public struct PersistenceAuditItem: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let name: String
    public let category: PersistenceCategory
    public let sourcePath: String
    public let targetBinaryPath: String?
    public let signature: CodeSignatureVerdict
    public let summary: String
    public let scanItem: ScanItem?

    public init(
        id: UUID = UUID(),
        name: String,
        category: PersistenceCategory,
        sourcePath: String,
        targetBinaryPath: String?,
        signature: CodeSignatureVerdict,
        summary: String,
        scanItem: ScanItem? = nil
    ) {
        self.id = id
        self.name = name
        self.category = category
        self.sourcePath = sourcePath
        self.targetBinaryPath = targetBinaryPath
        self.signature = signature
        self.summary = summary
        self.scanItem = scanItem
    }
}

public struct PersistenceSecurityAuditResult: Sendable, Equatable {
    public let items: [PersistenceAuditItem]
    public let diagnostics: [ScanDiagnostic]

    public var suspiciousCount: Int {
        items.filter(\.signature.isSuspicious).count
    }

    public var orphanedCount: Int {
        items.filter { $0.signature == .binaryMissing }.count
    }

    public init(items: [PersistenceAuditItem], diagnostics: [ScanDiagnostic]) {
        self.items = items
        self.diagnostics = diagnostics
    }
}

/// Transparent, offline KnockKnock-style macOS persistence & code-signature security auditor.
/// Verifies every LaunchAgent/LaunchDaemon target binary with Apple `SecStaticCodeCheckValidity`
/// and audits Chrome/Brave/Arc/Edge browser extensions and shell startup hooks.
public struct PersistenceSecurityAuditor: Sendable {
    public let environment: ScanEnvironment
    public let safetyEngine: SafetyEngine

    /// Apple-signed living-off-the-land (LOLBin) interpreters whose invocation via LaunchAgents
    /// requires inspecting `ProgramArguments` rather than blindly stamping `.appleSigned`.
    public static let lolBinInterpreters: Set<String> = [
        "/bin/sh",
        "/bin/zsh",
        "/bin/bash",
        "/usr/bin/osascript",
        "/usr/bin/python3",
        "/usr/bin/perl",
        "/usr/bin/ruby",
        "/usr/bin/env",
        "/usr/bin/open",
        "/usr/bin/curl",
        "/bin/launchctl",
    ]

    public init(environment: ScanEnvironment, safetyEngine: SafetyEngine) {
        self.environment = environment
        self.safetyEngine = safetyEngine
    }

    public func audit() async throws -> PersistenceSecurityAuditResult {
        var items: [PersistenceAuditItem] = []
        var diagnostics: [ScanDiagnostic] = []

        // 1. Reuse LoginItemsInspector for LaunchAgents & LaunchDaemons, then cryptographically verify each target binary.
        let loginResult = try await LoginItemsInspector(environment: environment, safetyEngine: safetyEngine).scan()
        diagnostics.append(contentsOf: loginResult.diagnostics)

        for entry in loginResult.entries {
            try Task.checkCancellation()
            let cat: PersistenceCategory = switch entry.scope {
            case .userLaunchAgent: .userLaunchAgent
            case .systemLaunchAgent: .systemLaunchAgent
            case .systemLaunchDaemon: .systemLaunchDaemon
            }

            let isSpoofedAppleUserAgent = (entry.scope == .userLaunchAgent)
                && entry.label.lowercased().hasPrefix("com.apple.")

            let verdict: CodeSignatureVerdict
            var customSummary: String?

            if isSpoofedAppleUserAgent {
                verdict = .invalidSignature(status: errSecCSReqFailed)
                customSummary = "WARNING: Impersonates com.apple.* label inside user LaunchAgents (\(entry.label)) — legitimate Apple agents reside in /System/Library"
            } else if let execPath = entry.executablePath {
                if !entry.executableExists {
                    verdict = .binaryMissing
                } else if let lolReason = Self.suspiciousLOLBinReason(
                    executablePath: execPath,
                    programArguments: entry.programArguments
                ) {
                    verdict = .unsigned
                    customSummary = "WARNING: Suspicious LOLBin persistence — Apple interpreter '\(execPath)' \(lolReason)"
                } else {
                    verdict = Self.verifyBinarySignature(at: execPath)
                }
            } else {
                verdict = .scriptOrNonBinary
            }

            let detail: String
            if let customSummary {
                detail = customSummary
            } else {
                switch verdict {
                case .invalidSignature(let code):
                    detail = "WARNING: Code signature verification failed (OSStatus \(code)) for \(entry.executablePath ?? entry.label)"
                case .unsigned:
                    detail = "WARNING: Unsigned persistence executable — verify origin carefully (\(entry.executablePath ?? entry.label))"
                case .adHocSigned:
                    detail = "Ad-hoc signed executable (no Apple Developer ID authority) — verify this is your own local tool"
                case .binaryMissing:
                    detail = "Orphaned plist: target binary does not exist at \(entry.executablePath ?? "unknown")"
                case .appleSigned(let ident):
                    detail = "Verified Apple-signed binary (\(ident ?? entry.label))"
                case .developerSigned(let team, let auth, _):
                    detail = "Valid Developer signature — \(auth ?? "Developer ID") [Team: \(team ?? "N/A")]"
                case .scriptOrNonBinary:
                    detail = "Script or plist configuration without standalone Mach-O binary"
                }
            }

            items.append(
                PersistenceAuditItem(
                    name: entry.label,
                    category: cat,
                    sourcePath: entry.scanItem.path,
                    targetBinaryPath: entry.executablePath,
                    signature: verdict,
                    summary: detail,
                    scanItem: entry.scanItem
                )
            )
        }

        // 2. Audit Chromium-based Browser Extensions (read-only manifest inspection).
        try Task.checkCancellation()
        auditBrowserExtensions(into: &items, diagnostics: &diagnostics)

        // 3. Audit Shell Startup Hooks for suspicious remote-execution patterns (strictly read-only).
        try Task.checkCancellation()
        auditShellHooks(into: &items)

        // 4. Optional live user crontab inspection (read-only, bounded subprocess).
        if environment.queryLiveSystemCommands {
            try Task.checkCancellation()
            await auditUserCrontab(into: &items)
        }

        items.sort { lhs, rhs in
            if lhs.signature.severityRank != rhs.signature.severityRank {
                return lhs.signature.severityRank < rhs.signature.severityRank
            }
            return lhs.name < rhs.name
        }

        return PersistenceSecurityAuditResult(items: items, diagnostics: diagnostics)
    }

    /// Cryptographically inspects a binary or bundle using Apple's `Security.framework`
    /// with strict multi-architecture validation and cryptographic `SecRequirement` anchor checks.
    public static func verifyBinarySignature(at path: String) -> CodeSignatureVerdict {
        guard !path.isEmpty, FileManager.default.fileExists(atPath: path) else {
            return .binaryMissing
        }

        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            return .scriptOrNonBinary
        }

        let checkFlags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate)

        // Check static cryptographic validity across all architectures (does not require network).
        let validityStatus = SecStaticCodeCheckValidity(code, checkFlags, nil)
        if validityStatus == errSecCSUnsigned {
            return .unsigned
        }
        if validityStatus != errSecSuccess {
            return .invalidSignature(status: validityStatus)
        }

        var infoCF: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF)
        guard infoStatus == errSecSuccess, let info = infoCF as? [String: Any] else {
            return .adHocSigned(identifier: nil)
        }

        let identifier = info[kSecCodeInfoIdentifier as String] as? String
        let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String
        let flags = (info[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        let isAdHoc = (flags & SecCodeSignatureFlags.adhoc.rawValue) != 0

        let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []
        var authority: String? = nil
        if let leaf = certs.first {
            var commonName: CFString?
            if SecCertificateCopyCommonName(leaf, &commonName) == errSecSuccess {
                authority = commonName as String?
            }
        }

        if isAdHoc {
            return .adHocSigned(identifier: identifier)
        }

        // Strict cryptographic Apple anchor verification (never trust authority CN or identifier prefix).
        var appleReq: SecRequirement?
        if SecRequirementCreateWithString("anchor apple" as CFString, [], &appleReq) == errSecSuccess,
           let req = appleReq,
           SecStaticCodeCheckValidity(code, checkFlags, req) == errSecSuccess
        {
            return .appleSigned(identifier: identifier)
        }

        // Strict cryptographic Apple Developer ID / Mac App Store anchor verification.
        var devReq: SecRequirement?
        let devRequirementString = "anchor apple generic and (certificate leaf[field.1.2.840.113635.100.6.1.13] or certificate leaf[field.1.2.840.113635.100.6.1.9])"
        if SecRequirementCreateWithString(devRequirementString as CFString, [], &devReq) == errSecSuccess,
           let req = devReq,
           SecStaticCodeCheckValidity(code, checkFlags, req) == errSecSuccess
        {
            return .developerSigned(teamID: teamID, authority: authority, identifier: identifier)
        }

        // Untrusted / self-signed certificate or missing chain MUST be treated as suspicious.
        if certs.isEmpty {
            return .adHocSigned(identifier: identifier)
        }
        return .invalidSignature(status: errSecCSReqFailed)
    }

    /// Inspects `ProgramArguments` when an Apple LOLBin interpreter is invoked by a persistence plist.
    /// Returns a diagnostic reason if inline command execution, remote fetch, or a non-system script is detected.
    public static func suspiciousLOLBinReason(
        executablePath: String,
        programArguments: [String]
    ) -> String? {
        let normalizedExec = resolveInterpreterPath(executablePath)
        guard lolBinInterpreters.contains(normalizedExec) else { return nil }

        let tailArgs: [String]
        if let first = programArguments.first,
           resolveInterpreterPath(first) == normalizedExec || first == executablePath
        {
            tailArgs = Array(programArguments.dropFirst())
        } else {
            tailArgs = programArguments
        }
        guard !tailArgs.isEmpty else { return nil }

        if normalizedExec == "/usr/bin/curl" {
            return "fetches remote content via curl (\(tailArgs.joined(separator: " ").prefix(80)))"
        }

        let inlineTokens = ["http://", "https://", "base64", "|", "curl ", "wget ", "$(", "`"]
        let scriptExtensions: Set<String> = [
            "sh", "zsh", "bash", "py", "pl", "rb", "scpt", "applescript", "js", "command", "app",
        ]

        for arg in tailArgs {
            let trimmed = arg.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            let lower = trimmed.lowercased()

            // Flag explicit inline execution flags (-c, -e, -E, or shell short-flag combinations like -lc).
            if trimmed == "-c" || trimmed == "-e" || trimmed == "-E" {
                return "passes inline execution flag '\(trimmed)'"
            }
            if (normalizedExec == "/bin/sh" || normalizedExec == "/bin/zsh" || normalizedExec == "/bin/bash"),
               trimmed.hasPrefix("-"), !trimmed.hasPrefix("--"), trimmed.count <= 6,
               trimmed.contains("c")
            {
                return "passes shell inline execution flag '\(trimmed)'"
            }

            if let matchedToken = inlineTokens.first(where: { lower.contains($0) }) {
                return "contains suspicious inline payload token '\(matchedToken)'"
            }

            if !trimmed.hasPrefix("-") {
                if trimmed.hasPrefix("/") {
                    let normTarget = PathCanonicalizer.normalizeSystemPrefix(trimmed)
                    let isProtectedSystemTarget =
                        PathCanonicalizer.isEqualOrInside(path: normTarget, prefix: "/System")
                        || (PathCanonicalizer.isEqualOrInside(path: normTarget, prefix: "/usr")
                            && !PathCanonicalizer.isEqualOrInside(path: normTarget, prefix: "/usr/local"))
                    if !isProtectedSystemTarget {
                        return "executes target outside /System and /usr ('\(trimmed)')"
                    }
                } else if trimmed.hasPrefix("~/") || trimmed.hasPrefix("./") || trimmed.hasPrefix("../") {
                    return "executes non-system script path ('\(trimmed)')"
                } else {
                    let ext = (trimmed as NSString).pathExtension.lowercased()
                    if scriptExtensions.contains(ext) {
                        return "executes external script ('\(trimmed)')"
                    }
                }
            }
        }

        return nil
    }

    private static func resolveInterpreterPath(_ rawPath: String) -> String {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("/") {
            return URL(fileURLWithPath: trimmed).standardizedFileURL.path
        }
        for binDir in ["/bin", "/usr/bin"] {
            let candidate = binDir + "/" + trimmed
            if lolBinInterpreters.contains(candidate) {
                return candidate
            }
        }
        return trimmed
    }

    private func auditBrowserExtensions(
        into items: inout [PersistenceAuditItem],
        diagnostics: inout [ScanDiagnostic]
    ) {
        let browserRoots: [(browser: String, relPath: String)] = [
            ("Chrome", "Library/Application Support/Google/Chrome"),
            ("Brave", "Library/Application Support/BraveSoftware/Brave-Browser"),
            ("Arc", "Library/Application Support/Arc/User Data"),
            ("Edge", "Library/Application Support/Microsoft Edge"),
        ]
        let broadHostPatterns: Set<String> = [
            "<all_urls>",
            "*://*/*",
            "http://*/*",
            "https://*/*",
            "file:///*",
        ]

        for entry in browserRoots {
            let base: String
            switch environment.safeSubdirectoryPath(relativeToHome: entry.relPath) {
            case .directory(let verified):
                base = verified
            case .symlinkBlocked(let blockedPath, let rawTarget):
                diagnostics.append(
                    ScanDiagnostic(
                        path: blockedPath,
                        severity: .warning,
                        message: "Refused to traverse symlinked browser extension directory (target: '\(rawTarget ?? "unknown")')"
                    )
                )
                continue
            case .missing, .notADirectory, .permissionDenied:
                continue
            }

            guard case .success(let profiles) = FastDirectoryWalker.listDirectory(at: base) else { continue }

            for profile in profiles where profile.entryType == .directory && !profile.name.hasPrefix(".") {
                let extRoot = base + "/" + profile.name + "/Extensions"
                guard case .success(let extIDs) = FastDirectoryWalker.listDirectory(at: extRoot) else { continue }

                for extDir in extIDs where extDir.entryType == .directory && !extDir.name.hasPrefix(".") {
                    let extPath = extRoot + "/" + extDir.name
                    guard case .success(let versions) = FastDirectoryWalker.listDirectory(at: extPath) else { continue }
                    let sortedVersions = versions
                        .filter { $0.entryType == .directory && !$0.name.hasPrefix(".") }
                        .sorted { $0.name.localizedStandardCompare($1.name) == .orderedDescending }
                    guard let latestVer = sortedVersions.first else { continue }

                    let manifestPath = extPath + "/" + latestVer.name + "/manifest.json"
                    guard let data = SafeFileReader.readRegularFile(at: manifestPath),
                          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
                    else { continue }

                    let rawName = (json["name"] as? String) ?? extDir.name
                    let extName = rawName.hasPrefix("__MSG_") ? extDir.name : rawName
                    let version = (json["version"] as? String) ?? latestVer.name
                    let perms = (json["permissions"] as? [String]) ?? []
                    let hostPerms = (json["host_permissions"] as? [String]) ?? []
                    let contentScripts = (json["content_scripts"] as? [[String: Any]]) ?? []
                    let contentMatches = contentScripts.flatMap { ($0["matches"] as? [String]) ?? [] }

                    let allScopes = perms + hostPerms + contentMatches
                    let hasBroadAccess = allScopes.contains { broadHostPatterns.contains($0) }

                    let summary = hasBroadAccess
                        ? "\(entry.browser) (\(profile.name)) v\(version) — BROAD all-website permission (\(perms.count + hostPerms.count + contentMatches.count) scopes); inspect in browser settings"
                        : "\(entry.browser) (\(profile.name)) v\(version) — \(perms.count) permission(s)"

                    items.append(
                        PersistenceAuditItem(
                            name: "\(extName) [\(entry.browser)]",
                            category: .browserExtension,
                            sourcePath: manifestPath,
                            targetBinaryPath: nil,
                            signature: hasBroadAccess ? .adHocSigned(identifier: extDir.name) : .scriptOrNonBinary,
                            summary: summary
                        )
                    )
                }
            }
        }
    }

    private func auditShellHooks(into items: inout [PersistenceAuditItem]) {
        let rcFiles = [".zshenv", ".zshrc", ".zprofile", ".bash_profile", ".bashrc", ".profile"]
        let suspiciousPatterns = [
            "curl ",
            "wget ",
            "base64 -d",
            "base64 --decode",
            "| sh",
            "| bash",
            "| zsh",
            "|sh",
            "|bash",
            "|zsh",
            "eval $(",
            "osascript -e",
            "python3 -c",
            "python -c",
        ]

        for rc in rcFiles {
            let url = environment.homeDirectory.appendingPathComponent(rc)
            guard let text = SafeFileReader.readUTF8String(at: url.path) else { continue }
            var flaggedLines: [String] = []
            for (idx, line) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("#") || trimmed.isEmpty { continue }
                let lower = trimmed.lowercased()
                if Self.isBenignShellInitLine(lower) { continue }
                if suspiciousPatterns.contains(where: { lower.contains($0) }) {
                    flaggedLines.append("Line \(idx + 1): \(trimmed.prefix(80))")
                }
            }
            if !flaggedLines.isEmpty {
                items.append(
                    PersistenceAuditItem(
                        name: "\(rc) (\(flaggedLines.count) flagged line(s))",
                        category: .shellStartupHook,
                        sourcePath: url.path,
                        targetBinaryPath: nil,
                        signature: .unsigned,
                        summary: "Review shell startup commands (read-only): \(flaggedLines.prefix(2).joined(separator: "; "))"
                    )
                )
            }
        }
    }

    private static func isBenignShellInitLine(_ lowerLine: String) -> Bool {
        // Never whitelist a line that chains additional commands or invokes network/decoding primitives.
        let disqualifiers = [
            ";", "&&", "||", "|", "curl", "wget", "base64", "osascript", "python",
        ]
        if disqualifiers.contains(where: { lowerLine.contains($0) }) {
            return false
        }

        let benignMarkers = [
            "/opt/homebrew/bin/brew shellenv",
            "/usr/local/bin/brew shellenv",
            "rbenv init",
            "pyenv init",
            "pyenv virtualenv-init",
            "starship init",
        ]
        return benignMarkers.contains(where: { lowerLine.contains($0) })
    }

    private func auditUserCrontab(into items: inout [PersistenceAuditItem]) async {
        let result = await SafeSubprocessRunner.run(
            executablePath: "/usr/bin/crontab",
            arguments: ["-l"],
            timeoutSeconds: 10
        )
        guard result.succeeded else { return }

        let suspiciousCronIndicators = [
            "curl",
            "wget",
            "base64",
            "/tmp/",
            "osascript",
            "| sh",
            "| zsh",
            "| bash",
            "|sh",
            "|zsh",
            "|bash",
            "python3 -c",
            "python -c",
            "perl -e",
            "ruby -e",
        ]

        for line in result.stdout.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let lower = trimmed.lowercased()
            let isSuspicious = suspiciousCronIndicators.contains(where: { lower.contains($0) })

            items.append(
                PersistenceAuditItem(
                    name: isSuspicious ? "Suspicious User Cron Entry" : "User Cron Entry",
                    category: .userCronJob,
                    sourcePath: "crontab -l",
                    targetBinaryPath: nil,
                    signature: isSuspicious ? .unsigned : .scriptOrNonBinary,
                    summary: isSuspicious
                        ? "WARNING: Suspicious scheduled cron command: \(trimmed)"
                        : "Scheduled cron command: \(trimmed)"
                )
            )
        }
    }
}
