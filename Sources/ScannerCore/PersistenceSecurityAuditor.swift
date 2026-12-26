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

            let verdict: CodeSignatureVerdict
            if let execPath = entry.executablePath {
                if !entry.executableExists {
                    verdict = .binaryMissing
                } else {
                    verdict = Self.verifyBinarySignature(at: execPath)
                }
            } else {
                verdict = .scriptOrNonBinary
            }

            let detail: String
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
        auditBrowserExtensions(into: &items)

        // 3. Audit Shell Startup Hooks for suspicious remote-execution patterns (strictly read-only).
        try Task.checkCancellation()
        auditShellHooks(into: &items)

        // 4. Optional live user crontab inspection (read-only).
        if environment.queryLiveSystemCommands {
            auditUserCrontab(into: &items)
        }

        items.sort { lhs, rhs in
            if lhs.signature.severityRank != rhs.signature.severityRank {
                return lhs.signature.severityRank < rhs.signature.severityRank
            }
            return lhs.name < rhs.name
        }

        return PersistenceSecurityAuditResult(items: items, diagnostics: diagnostics)
    }

    /// Cryptographically inspects a binary or bundle using Apple's `Security.framework`.
    public static func verifyBinarySignature(at path: String) -> CodeSignatureVerdict {
        guard FileManager.default.fileExists(atPath: path) else {
            return .binaryMissing
        }

        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            return .scriptOrNonBinary
        }

        // Check static validity (does not require network).
        let validityStatus = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 0), nil)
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
        let isAdHoc = (flags & 0x0002) != 0 // kSecCodeSignatureAdhoc

        let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []
        var authority: String? = nil
        if let leaf = certs.first {
            var commonName: CFString?
            if SecCertificateCopyCommonName(leaf, &commonName) == errSecSuccess {
                authority = commonName as String?
            }
        }

        if isAdHoc || (teamID == nil && certs.isEmpty) {
            return .adHocSigned(identifier: identifier)
        }

        if let authority, authority.contains("Apple") && teamID == nil {
            return .appleSigned(identifier: identifier)
        }
        if let identifier, identifier.hasPrefix("com.apple."), teamID == nil {
            return .appleSigned(identifier: identifier)
        }

        return .developerSigned(teamID: teamID, authority: authority, identifier: identifier)
    }

    private func auditBrowserExtensions(into items: inout [PersistenceAuditItem]) {
        let browserRoots: [(browser: String, relPath: String)] = [
            ("Chrome", "Library/Application Support/Google/Chrome"),
            ("Brave", "Library/Application Support/BraveSoftware/Brave-Browser"),
            ("Arc", "Library/Application Support/Arc/User Data"),
            ("Edge", "Library/Application Support/Microsoft Edge"),
        ]

        for entry in browserRoots {
            let base = environment.homeDirectory.appendingPathComponent(entry.relPath).path
            guard case .success(let profiles) = FastDirectoryWalker.listDirectory(at: base) else { continue }

            for profile in profiles where profile.entryType == .directory && !profile.name.hasPrefix(".") {
                let extRoot = base + "/" + profile.name + "/Extensions"
                guard case .success(let extIDs) = FastDirectoryWalker.listDirectory(at: extRoot) else { continue }

                for extDir in extIDs where extDir.entryType == .directory && !extDir.name.hasPrefix(".") {
                    let extPath = extRoot + "/" + extDir.name
                    guard case .success(let versions) = FastDirectoryWalker.listDirectory(at: extPath) else { continue }
                    guard let latestVer = versions.first(where: { $0.entryType == .directory }) else { continue }

                    let manifestPath = extPath + "/" + latestVer.name + "/manifest.json"
                    guard let data = FileManager.default.contents(atPath: manifestPath),
                          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
                    else { continue }

                    let rawName = (json["name"] as? String) ?? extDir.name
                    let extName = rawName.hasPrefix("__MSG_") ? extDir.name : rawName
                    let version = (json["version"] as? String) ?? latestVer.name
                    let perms = (json["permissions"] as? [String]) ?? []
                    let hostPerms = (json["host_permissions"] as? [String]) ?? []
                    let hasBroadAccess = perms.contains("<all_urls>") || hostPerms.contains("<all_urls>") || hostPerms.contains("*://*/*")

                    let summary = hasBroadAccess
                        ? "\(entry.browser) (\(profile.name)) v\(version) — BROAD all-website permission (\(perms.count + hostPerms.count) permissions); inspect in browser settings"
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
        let rcFiles = [".zshrc", ".zprofile", ".bash_profile", ".bashrc"]
        let suspiciousPatterns = [
            "curl ", "wget ", "base64 -d", "base64 --decode", "| sh", "| bash", "eval $(",
        ]

        for rc in rcFiles {
            let url = environment.homeDirectory.appendingPathComponent(rc)
            guard let text = try? String(contentsOf: url, encoding: .utf8) else { continue }
            var flaggedLines: [String] = []
            for (idx, line) in text.split(separator: "\n").enumerated() {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("#") || trimmed.isEmpty { continue }
                let lower = trimmed.lowercased()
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

    private func auditUserCrontab(into items: inout [PersistenceAuditItem]) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/crontab")
        proc.arguments = ["-l"]
        let out = Pipe()
        proc.standardOutput = out
        proc.standardError = Pipe()

        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            return
        }
        guard proc.terminationStatus == 0 else { return }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return }

        for line in text.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            items.append(
                PersistenceAuditItem(
                    name: "User Cron Entry",
                    category: .userCronJob,
                    sourcePath: "crontab -l",
                    targetBinaryPath: nil,
                    signature: .scriptOrNonBinary,
                    summary: "Scheduled cron command: \(trimmed)"
                )
            )
        }
    }
}
