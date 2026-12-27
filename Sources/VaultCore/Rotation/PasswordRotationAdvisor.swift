import Foundation

/// Resolves direct change-password endpoints (curated major services + W3C/Apple
/// `/.well-known/change-password` standard) and builds guided password rotation checklists.
public enum PasswordRotationAdvisor {
    /// Curated direct account-security / change-password HTTPS URLs for major services,
    /// keyed by canonical domain (checked from most-specific to least-specific label boundary).
    private static let curatedChangePasswordURLs: [String: String] = [
        // AWS (must precede general amazon.com via label-boundary lookup)
        "aws.amazon.com": "https://console.aws.amazon.com/iam/home#/security_credentials",
        "amazonaws.com": "https://console.aws.amazon.com/iam/home#/security_credentials",

        // Google
        "google.com": "https://myaccount.google.com/signinoptions/password",
        "gmail.com": "https://myaccount.google.com/signinoptions/password",
        "youtube.com": "https://myaccount.google.com/signinoptions/password",
        "google.co.uk": "https://myaccount.google.com/signinoptions/password",
        "google.ca": "https://myaccount.google.com/signinoptions/password",
        "google.de": "https://myaccount.google.com/signinoptions/password",

        // Apple
        "apple.com": "https://account.apple.com/account/manage/section/security",
        "icloud.com": "https://account.apple.com/account/manage/section/security",
        "me.com": "https://account.apple.com/account/manage/section/security",
        "mac.com": "https://account.apple.com/account/manage/section/security",

        // GitHub
        "github.com": "https://github.com/settings/security",

        // Microsoft
        "microsoft.com": "https://account.live.com/password/Change",
        "live.com": "https://account.live.com/password/Change",
        "outlook.com": "https://account.live.com/password/Change",
        "hotmail.com": "https://account.live.com/password/Change",
        "office.com": "https://account.live.com/password/Change",
        "xbox.com": "https://account.live.com/password/Change",

        // Amazon
        "amazon.com": "https://www.amazon.com/ap/cnep",
        "amazon.co.uk": "https://www.amazon.co.uk/ap/cnep",
        "amazon.de": "https://www.amazon.de/ap/cnep",
        "amazon.ca": "https://www.amazon.ca/ap/cnep",
        "amazon.co.jp": "https://www.amazon.co.jp/ap/cnep",

        // LinkedIn
        "linkedin.com": "https://www.linkedin.com/mypreferences/d/change-password",

        // Dropbox
        "dropbox.com": "https://www.dropbox.com/account/security",

        // X / Twitter
        "x.com": "https://x.com/settings/password",
        "twitter.com": "https://x.com/settings/password",

        // Facebook
        "facebook.com": "https://accountscenter.facebook.com/password_and_security/password/change",
        "fb.com": "https://accountscenter.facebook.com/password_and_security/password/change",
        "messenger.com": "https://accountscenter.facebook.com/password_and_security/password/change",

        // Instagram
        "instagram.com": "https://accountscenter.instagram.com/password_and_security/password/change",

        // Reddit
        "reddit.com": "https://www.reddit.com/settings/account",

        // Slack
        "slack.com": "https://my.slack.com/account/settings#password",

        // Discord
        "discord.com": "https://discord.com/settings/account",
        "discordapp.com": "https://discord.com/settings/account",

        // Netflix
        "netflix.com": "https://www.netflix.com/password",

        // Spotify
        "spotify.com": "https://www.spotify.com/account/change-password/",

        // PayPal
        "paypal.com": "https://www.paypal.com/myaccount/security/password/change",

        // Stripe
        "stripe.com": "https://dashboard.stripe.com/settings/user",

        // Cloudflare
        "cloudflare.com": "https://dash.cloudflare.com/profile/authentication",

        // Notion
        "notion.so": "https://www.notion.so/my-account",
        "notion.site": "https://www.notion.so/my-account",

        // Figma
        "figma.com": "https://www.figma.com/settings",

        // Atlassian
        "atlassian.com": "https://id.atlassian.com/manage-profile/security",
        "atlassian.net": "https://id.atlassian.com/manage-profile/security",
        "jira.com": "https://id.atlassian.com/manage-profile/security",
        "bitbucket.org": "https://id.atlassian.com/manage-profile/security",
        "trello.com": "https://id.atlassian.com/manage-profile/security",

        // Adobe
        "adobe.com": "https://account.adobe.com/security",

        // Zoom
        "zoom.us": "https://zoom.us/profile/setting",
        "zoom.com": "https://zoom.us/profile/setting",

        // OpenAI
        "openai.com": "https://auth.openai.com/reset-password",
        "chatgpt.com": "https://auth.openai.com/reset-password"
    ]

    /// Resolves the best HTTPS change-password URL for a credential's stored URL or domain.
    ///
    /// Uses curated direct account-security URLs for major services first (matched strictly on
    /// DNS label boundaries from most-specific to least-specific), falling back to the
    /// W3C / Apple standard `https://<domain>/.well-known/change-password`.
    public static func changePasswordURL(for urlString: String) -> URL? {
        guard let normalizedHost = extractSafeNormalizedHost(from: urlString) else {
            return nil
        }

        // Walk DNS label boundaries from most-specific to least-specific (e.g.
        // `console.aws.amazon.com` -> `aws.amazon.com` -> `amazon.com`) so
        // subdomains match accurately and lookalike domains like `evil-google.com` never match.
        var candidate = normalizedHost
        while !candidate.isEmpty {
            if let directURLString = curatedChangePasswordURLs[candidate],
               let directURL = URL(string: directURLString) {
                return directURL
            }
            guard let dotIndex = candidate.firstIndex(of: ".") else {
                break
            }
            candidate = String(candidate[candidate.index(after: dotIndex)...])
        }

        var components = URLComponents()
        components.scheme = "https"
        components.host = normalizedHost
        components.path = "/.well-known/change-password"
        return components.url
    }

    /// Generates a concise, actionable, step-by-step guided password rotation checklist
    /// tailored to the item's Watchtower findings.
    public static func buildRotationChecklist(for audit: WatchtowerItemAudit) -> [String] {
        var steps: [String] = []
        let targetName = audit.domain ?? audit.title

        // Step 1: Priority diagnosis
        if audit.isCompromised {
            if let count = audit.breachCount, count > 0 {
                steps.append(
                    "Urgent: This password appeared \(count) time\(count == 1 ? "" : "s") in known data breaches — rotate \(targetName) immediately."
                )
            } else {
                steps.append(
                    "Urgent: This password matches a widely breached dictionary password — rotate \(targetName) immediately."
                )
            }
        } else if audit.findings.contains(.reusedPassword) {
            steps.append(
                "Priority: This password is shared across \(audit.reusePeerCount) accounts — replace it on \(targetName) with a unique credential."
            )
        } else if audit.findings.contains(.weakPassword) {
            steps.append(
                "Strengthen: Current password strength is \(audit.strength.level.rawValue) — replace it on \(targetName) with a high-entropy password."
            )
        } else if audit.findings.contains(.stalePassword) {
            steps.append(
                "Hygiene: Password for \(targetName) has not been rotated in over a year — schedule a clean rotation."
            )
        } else {
            steps.append("Prepare a planned password rotation for \(targetName).")
        }

        // Step 2: Generate & stage safely in encrypted vault
        steps.append(
            "Generate a new unique 24-character password (or 6-word passphrase) and stage it in your encrypted vault while preserving the previous password in encrypted history."
        )

        // Step 3: Navigate to direct password reset page over HTTPS
        if audit.findings.contains(.insecureHTTP) {
            if let resetURL = audit.recommendedResetURL {
                steps.append(
                    "Upgrade the saved URL from HTTP to HTTPS and open \(resetURL.absoluteString) in your browser."
                )
            } else {
                steps.append(
                    "Upgrade the saved URL from HTTP to HTTPS and open the Account Security / Change Password page for \(targetName)."
                )
            }
        } else if let resetURL = audit.recommendedResetURL {
            steps.append("Open the direct change-password page: \(resetURL.absoluteString)")
        } else {
            steps.append("Open \(targetName) in your browser and navigate to Account Security -> Change Password.")
        }

        // Step 4: Apply update & revoke active sessions if compromised
        if audit.isCompromised {
            steps.append(
                "Sign in, apply the new password, and revoke all active sessions or unrecognized devices immediately."
            )
        } else {
            steps.append("Sign in with the current password and submit the newly generated password.")
        }

        // Step 5: 2FA recommendation if missing
        if audit.findings.contains(.missing2FA) {
            steps.append(
                "Enable Two-Factor Authentication (TOTP authenticator app or passkey) on \(targetName) and store the recovery/OTP details in your vault."
            )
        }

        // Step 6: Cascade rotation for reused peers
        if audit.findings.contains(.reusedPassword) && audit.reusePeerCount > 1 {
            let peerCount = audit.reusePeerCount - 1
            steps.append(
                "Rotate the remaining \(peerCount) account\(peerCount == 1 ? "" : "s") reusing the old password so credential stuffing is fully eliminated."
            )
        }

        // Step 7: Final verification & mark rotated
        steps.append(
            "Verify you can sign in to \(targetName) with the new password, then mark the item as Rotated in Watchtower."
        )

        return steps
    }

    // MARK: - Host Parsing & Safety Validation

    /// Extracts and validates a safe canonical DNS hostname from `urlString`, shared by
    /// `PasswordRotationAdvisor` and `VaultItem.normalizedDomain`.
    ///
    /// Rejects ASCII control characters (`< 0x20`, `0x7F`), non-ASCII/BiDi scalars, userinfo (`@`),
    /// non-standard ports (allows only `nil`, `443` on HTTPS/schemeless, or `80` on explicit HTTP),
    /// percent-encoded hosts, IPv4 / hex IPv4 literals, `.local` / `.localhost` / `.internal`,
    /// `xn--` Punycode labels, and invalid RFC-1035/1123 DNS labels.
    internal static func extractSafeNormalizedHost(from urlString: String) -> String? {
        // Trim ONLY outer ASCII spaces so control characters (\r, \n, \t, \0) are strictly rejected.
        let trimmed = urlString.trimmingCharacters(in: CharacterSet(charactersIn: " "))
        guard !trimmed.isEmpty else { return nil }

        // Reject ASCII control characters (< 0x20, 0x7F), embedded spaces (0x20), and all non-ASCII / BiDi scalars.
        guard trimmed.unicodeScalars.allSatisfy({ scalar in
            let v = scalar.value
            return v > 0x20 && v < 0x7F
        }) else {
            return nil
        }

        let explicitScheme: String?
        let candidateString: String
        let authoritySubstring: Substring

        if let schemeRange = trimmed.range(of: "://") {
            let scheme = trimmed[..<schemeRange.lowerBound].lowercased()
            guard scheme == "http" || scheme == "https" else {
                return nil
            }
            explicitScheme = scheme
            candidateString = trimmed
            let afterScheme = trimmed[schemeRange.upperBound...]
            let authorityEnd = afterScheme.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? afterScheme.endIndex
            authoritySubstring = afterScheme[..<authorityEnd]
        } else {
            // Reject protocol-relative URLs (`//host`) and non-HTTP(S) schemes (`javascript:`, `mailto:`, etc.).
            guard !trimmed.hasPrefix("//") else { return nil }
            let authorityEnd = trimmed.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? trimmed.endIndex
            authoritySubstring = trimmed[..<authorityEnd]

            if let colonIndex = authoritySubstring.firstIndex(of: ":") {
                let afterColon = authoritySubstring[authoritySubstring.index(after: colonIndex)...]
                if afterColon.isEmpty || !afterColon.allSatisfy({ $0 >= "0" && $0 <= "9" }) {
                    return nil
                }
            }
            explicitScheme = nil
            candidateString = "https://\(trimmed)"
        }

        // Reject userinfo (`@`), backslashes (`\` authority confusion), percent-encoding in authority,
        // empty authority, or dangling port separator.
        guard !authoritySubstring.isEmpty,
              !authoritySubstring.contains("@"),
              !authoritySubstring.contains("\\"),
              !authoritySubstring.contains("%"),
              !authoritySubstring.hasSuffix(":")
        else {
            return nil
        }

        guard let components = URLComponents(string: candidateString),
              components.user == nil,
              components.password == nil,
              components.percentEncodedUser == nil,
              components.percentEncodedPassword == nil,
              let rawHost = components.host,
              !rawHost.isEmpty,
              let percentEncodedHost = components.percentEncodedHost,
              percentEncodedHost == rawHost,
              !percentEncodedHost.contains("%")
        else {
            return nil
        }

        // Allow only default ports: `nil`, `443` (HTTPS/schemeless), or `80` strictly on `http`.
        if let port = components.port {
            let effectiveScheme = explicitScheme ?? "https"
            let portAllowed = (port == 443 && effectiveScheme == "https")
                || (port == 80 && effectiveScheme == "http")
            guard portAllowed else { return nil }
        }

        let lowerHost = rawHost.lowercased()
        let strippedHost: String
        if lowerHost.hasPrefix("www.") {
            let remainder = String(lowerHost.dropFirst(4))
            strippedHost = remainder.contains(".") ? remainder : lowerHost
        } else {
            strippedHost = lowerHost
        }

        // Enforce RFC-1035 / RFC-1123 host length (<= 253) and strict ASCII hostname charset.
        guard strippedHost.utf8.count <= 253,
              strippedHost.contains("."),
              !strippedHost.hasPrefix("."),
              !strippedHost.hasSuffix("."),
              !strippedHost.contains(".."),
              strippedHost.utf8.allSatisfy({ byte in
                  (byte >= 0x61 && byte <= 0x7A) // a-z
                      || (byte >= 0x30 && byte <= 0x39) // 0-9
                      || byte == 0x2D // -
                      || byte == 0x2E // .
              })
        else {
            return nil
        }

        let labels = strippedHost.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return nil }

        for label in labels {
            guard !label.isEmpty,
                  label.count <= 63,
                  !label.hasPrefix("-"),
                  !label.hasSuffix("-"),
                  !label.hasPrefix("xn--")
            else {
                return nil
            }
        }

        guard let tld = labels.last else { return nil }
        // Reject local/internal pseudo-TLDs.
        if tld == "local" || tld == "localhost" || tld == "internal" {
            return nil
        }

        // Reject all-numeric TLDs (including IPv4 dotted quads) and hex IPv4 notations (`0x7f.0.0.1`, etc.).
        func isDecimalOrHexLiteral(_ label: Substring) -> Bool {
            if label.allSatisfy({ $0 >= "0" && $0 <= "9" }) {
                return true
            }
            if label.hasPrefix("0x") && label.count > 2 {
                return label.dropFirst(2).allSatisfy { ch in
                    (ch >= "0" && ch <= "9") || (ch >= "a" && ch <= "f")
                }
            }
            return false
        }

        if isDecimalOrHexLiteral(tld) || labels.allSatisfy(isDecimalOrHexLiteral) {
            return nil
        }

        return strippedHost
    }
}
