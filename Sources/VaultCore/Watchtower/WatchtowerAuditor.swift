import CryptoKit
import Darwin
import Foundation

/// Watchtower credential security auditor combining offline entropy/breach-word analysis,
/// blinded password-reuse grouping, hygiene checks (HTTP, 2FA, staleness), and optional
/// opt-in HIBP k-Anonymity breach lookups.
///
/// Security invariant: Never stores plaintext passwords inside `WatchtowerSummary` or
/// `WatchtowerItemAudit`, and never makes network requests unless `allowOnlineKAnonymity == true`.
public struct WatchtowerAuditor: Sendable {
    private static let stalePasswordAgeSeconds: TimeInterval = 365.0 * 24.0 * 60.0 * 60.0
    private static let lowercaseHexDigits: [UInt8] = Array("0123456789abcdef".utf8)

    private let hibpClient: HIBPKAnonymityClient

    public init(hibpClient: HIBPKAnonymityClient = HIBPKAnonymityClient()) {
        self.hibpClient = hibpClient
    }

    /// Stateless SHA-256 fallback reuse-tag provider when an unlocked vault's keyed HMAC
    /// tag provider is not supplied. Produces a non-reversible hex digest for grouping only.
    public static func defaultSHA256ReuseTag(_ password: String) -> String {
        let digest = SHA256.hash(data: Data(password.utf8))
        var hex: [UInt8] = []
        hex.reserveCapacity(64)
        for byte in digest {
            hex.append(lowercaseHexDigits[Int(byte >> 4)])
            hex.append(lowercaseHexDigits[Int(byte & 0x0F)])
        }
        return String(decoding: hex, as: UTF8.self)
    }

    /// Computes a keyed `HMAC-SHA256` reuse tag using an ephemeral per-audit 256-bit key
    /// so `WatchtowerSummary` never carries unsalted password hashes when `reuseTagProvider == nil`.
    private static func computeEphemeralHMACReuseTag(_ password: String, key: SymmetricKey) -> String {
        let prefixBytes = Array("macsweep:v1:audit-reuse:".utf8)
        let passwordUTF8 = password.utf8
        var buffer: [UInt8] = []
        buffer.reserveCapacity(prefixBytes.count + passwordUTF8.count)
        buffer.append(contentsOf: prefixBytes)
        buffer.append(contentsOf: passwordUTF8)
        defer {
            buffer.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress, buf.count > 0 {
                    _ = Darwin.memset_s(base, buf.count, 0, buf.count)
                }
            }
        }

        let mac = HMAC<SHA256>.authenticationCode(for: buffer, using: key)
        var hex: [UInt8] = []
        hex.reserveCapacity(64)
        for byte in mac {
            hex.append(lowercaseHexDigits[Int(byte >> 4)])
            hex.append(lowercaseHexDigits[Int(byte & 0x0F)])
        }
        return String(decoding: hex, as: UTF8.self)
    }

    /// Runs a comprehensive Watchtower security audit across all provided vault items.
    ///
    /// - Parameters:
    ///   - items: Decrypted vault items held in memory while unlocked.
    ///   - reuseTagProvider: Optional blinded HMAC tag generator from the unlocked vault.
    ///     When `nil`, a fresh per-audit 256-bit ephemeral `HMAC-SHA256` key is generated
    ///     (never unsalted SHA-256).
    ///   - allowOnlineKAnonymity: Explicit opt-in flag enabling HTTPS k-Anonymity 5-char SHA-1
    ///     prefix lookups against Have I Been Pwned (`false` = 100% offline).
    ///   - referenceDate: Reference timestamp used for staleness (`> 365 days`) and `auditedAt`.
    public func audit(
        items: [VaultItem],
        reuseTagProvider: (@Sendable (String) -> String)? = nil,
        allowOnlineKAnonymity: Bool = false,
        referenceDate: Date = Date()
    ) async throws -> WatchtowerSummary {
        guard !items.isEmpty else {
            return WatchtowerSummary(
                auditedAt: referenceDate,
                totalItems: 0,
                compromisedCount: 0,
                reusedCount: 0,
                weakCount: 0,
                insecureHTTPCount: 0,
                missing2FACount: 0,
                overallScore: 100,
                itemAudits: [],
                usedOnlineKAnonymity: allowOnlineKAnonymity
            )
        }

        // 1. Optional opt-in online HIBP k-Anonymity batch lookup (5-char SHA-1 prefixes ONLY).
        let onlineBreachCounts: [String: Int]
        if allowOnlineKAnonymity {
            let nonEmptyPasswords = items.map(\.password).filter { !$0.isEmpty }
            if nonEmptyPasswords.isEmpty {
                onlineBreachCounts = [:]
            } else {
                onlineBreachCounts = try await hibpClient.checkBatch(nonEmptyPasswords)
            }
        } else {
            onlineBreachCounts = [:]
        }

        // 2. Group reused passwords strictly using keyed HMAC tags (caller-provided or fresh per-audit 256-bit key).
        let ephemeralReuseKey: SymmetricKey? = (reuseTagProvider == nil) ? SymmetricKey(size: .bits256) : nil
        var tagByItemID: [UUID: String] = [:]
        var tagPeerCounts: [String: Int] = [:]
        tagByItemID.reserveCapacity(items.count)

        for item in items where !item.password.isEmpty {
            let tag: String
            if let provider = reuseTagProvider {
                tag = provider(item.password)
            } else if let key = ephemeralReuseKey {
                tag = Self.computeEphemeralHMACReuseTag(item.password, key: key)
            } else {
                continue
            }
            tagByItemID[item.id] = tag
            tagPeerCounts[tag, default: 0] += 1
        }

        // 3. Audit every item offline + merge authoritative k-Anonymity counts if enabled.
        var audits: [WatchtowerItemAudit] = []
        audits.reserveCapacity(items.count)

        var compromisedCount = 0
        var reusedCount = 0
        var weakCount = 0
        var insecureHTTPCount = 0
        var missing2FACount = 0
        var totalItemPenalty = 0.0

        for item in items {
            let strength = PasswordStrengthAnalyzer.analyze(item.password)

            let resolvedBreachCount: Int?
            if allowOnlineKAnonymity, let onlineCount = onlineBreachCounts[item.password] {
                // Trust authoritative online k-Anonymity lookup directly, clearing stale
                // historical `item.knownBreachCount` when `onlineCount == 0`.
                resolvedBreachCount = onlineCount
            } else if allowOnlineKAnonymity, item.password.isEmpty {
                resolvedBreachCount = 0
            } else {
                resolvedBreachCount = item.knownBreachCount
            }

            let tag = tagByItemID[item.id]
            let peerCount = tag.flatMap { tagPeerCounts[$0] } ?? 0
            let isReused = peerCount >= 2
            let reuseGroupID: String? = isReused ? tag : nil

            let isCompromised = (resolvedBreachCount ?? 0) > 0 || strength.isCommonBreachedWord
            let isWeak = strength.level <= .weak
            let isInsecureHTTP = item.usesInsecureHTTP
            let isMissing2FA = !item.hasTwoFactorConfigured
            let isStale = referenceDate.timeIntervalSince(item.passwordLastChangedAt) > Self.stalePasswordAgeSeconds

            var findings: [WatchtowerFindingKind] = []
            if isCompromised {
                findings.append(.compromisedBreach)
                compromisedCount += 1
            }
            if isReused {
                findings.append(.reusedPassword)
                reusedCount += 1
            }
            if isWeak {
                findings.append(.weakPassword)
                weakCount += 1
            }
            if isInsecureHTTP {
                findings.append(.insecureHTTP)
                insecureHTTPCount += 1
            }
            if isMissing2FA {
                findings.append(.missing2FA)
                missing2FACount += 1
            }
            if isStale {
                findings.append(.stalePassword)
            }

            let resetURL = PasswordRotationAdvisor.changePasswordURL(for: item.urlString)

            let itemAudit = WatchtowerItemAudit(
                itemID: item.id,
                title: item.title,
                domain: item.normalizedDomain,
                username: item.username,
                strength: strength,
                breachCount: resolvedBreachCount,
                reuseGroupID: reuseGroupID,
                reusePeerCount: peerCount,
                findings: findings,
                recommendedResetURL: resetURL,
                rotationStatus: item.rotationStatus
            )
            audits.append(itemAudit)

            // Accumulate weighted risk penalty for this item.
            var itemPenalty = 0.0
            if isCompromised {
                itemPenalty += 70.0
            }
            if isReused {
                itemPenalty += 35.0
            }
            if isWeak {
                itemPenalty += (strength.level == .critical ? 40.0 : 30.0)
            }
            if isInsecureHTTP {
                itemPenalty += 12.0
            }
            if isMissing2FA {
                itemPenalty += 6.0
            }
            if isStale {
                itemPenalty += 5.0
            }
            totalItemPenalty += min(100.0, itemPenalty)
        }

        // 4. Sort most-urgent first: compromised -> reused -> weak -> other findings -> healthy.
        audits.sort(by: Self.isMoreUrgent)

        // 5. Compute overall posture score (0...100), penalizing compromised heavily,
        //    reused & weak moderately, and HTTP/2FA/stale lightly.
        let averagePenalty = totalItemPenalty / Double(items.count)
        let compromisedUrgencyPenalty = min(15.0, Double(compromisedCount) * 5.0)
        let rawScore = 100.0 - averagePenalty - compromisedUrgencyPenalty
        let overallScore = max(0, min(100, Int(rawScore.rounded())))

        return WatchtowerSummary(
            auditedAt: referenceDate,
            totalItems: items.count,
            compromisedCount: compromisedCount,
            reusedCount: reusedCount,
            weakCount: weakCount,
            insecureHTTPCount: insecureHTTPCount,
            missing2FACount: missing2FACount,
            overallScore: overallScore,
            itemAudits: audits,
            usedOnlineKAnonymity: allowOnlineKAnonymity
        )
    }

    // MARK: - Sorting Helpers

    private static func urgencyTier(for audit: WatchtowerItemAudit) -> Int {
        if audit.isCompromised || audit.findings.contains(.compromisedBreach) {
            return 0
        }
        if audit.findings.contains(.reusedPassword) {
            return 1
        }
        if audit.findings.contains(.weakPassword) {
            return 2
        }
        if !audit.findings.isEmpty {
            return 3
        }
        return 4
    }

    private static func isMoreUrgent(_ lhs: WatchtowerItemAudit, _ rhs: WatchtowerItemAudit) -> Bool {
        let lhsTier = urgencyTier(for: lhs)
        let rhsTier = urgencyTier(for: rhs)
        if lhsTier != rhsTier {
            return lhsTier < rhsTier
        }

        let lhsBreach = lhs.breachCount ?? 0
        let rhsBreach = rhs.breachCount ?? 0
        if lhsBreach != rhsBreach {
            return lhsBreach > rhsBreach
        }

        if lhs.findings.count != rhs.findings.count {
            return lhs.findings.count > rhs.findings.count
        }

        if lhs.reusePeerCount != rhs.reusePeerCount {
            return lhs.reusePeerCount > rhs.reusePeerCount
        }

        if lhs.strength.entropyBits != rhs.strength.entropyBits {
            return lhs.strength.entropyBits < rhs.strength.entropyBits
        }

        let titleOrder = lhs.title.localizedCaseInsensitiveCompare(rhs.title)
        if titleOrder != .orderedSame {
            return titleOrder == .orderedAscending
        }

        return lhs.itemID.uuidString < rhs.itemID.uuidString
    }
}
