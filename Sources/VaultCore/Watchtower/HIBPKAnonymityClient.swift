import CryptoKit
import Foundation

/// Transport abstraction for Have I Been Pwned k-Anonymity range lookups.
/// Receives ONLY the 5-character uppercase hex SHA-1 prefix (never full hashes or plaintext passwords).
public protocol RangeLookupTransport: Sendable {
    func fetchRange(prefix: String, addPadding: Bool) async throws -> String
}

/// Production HTTPS transport for `https://api.pwnedpasswords.com/range/{prefix}`
/// enforcing strict k-Anonymity prefix validation, `Add-Padding: true`, and ephemeral no-cache sessions.
public struct URLSessionHIBPTransport: RangeLookupTransport, Sendable {
    public static let endpointBaseURL = "https://api.pwnedpasswords.com/range/"
    public static let userAgent = "MacSweep-Watchtower/4.1"

    private let session: URLSession

    public init(session: URLSession = URLSessionHIBPTransport.makeEphemeralSession()) {
        self.session = session
    }

    public static func makeEphemeralSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        config.waitsForConnectivity = false
        return URLSession(configuration: config)
    }

    public func fetchRange(prefix: String, addPadding: Bool) async throws -> String {
        guard HIBPKAnonymityClient.isValidHexPrefix(prefix) else {
            throw VaultError.breachCheckFailed(
                detail: "Invalid k-Anonymity prefix: must be exactly 5 uppercase hexadecimal characters"
            )
        }

        guard let url = URL(string: Self.endpointBaseURL + prefix),
              url.scheme?.lowercased() == "https",
              url.host?.lowercased() == "api.pwnedpasswords.com" else {
            throw VaultError.breachCheckFailed(detail: "Failed to construct valid HTTPS HIBP range URL")
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("text/plain", forHTTPHeaderField: "Accept")
        if addPadding {
            request.setValue("true", forHTTPHeaderField: "Add-Padding")
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch let urlErr as URLError {
            switch urlErr.code {
            case .notConnectedToInternet, .networkConnectionLost, .dataNotAllowed:
                throw VaultError.breachCheckFailed(
                    detail: "Offline — cannot reach Have I Been Pwned. Disable Online k-Anonymity to run 100% offline Watchtower checks."
                )
            case .timedOut:
                throw VaultError.breachCheckFailed(
                    detail: "Timed out waiting for Have I Been Pwned (15s). Check your connection and try again."
                )
            default:
                throw VaultError.breachCheckFailed(
                    detail: "Network request to HIBP range API failed: \(urlErr.localizedDescription)"
                )
            }
        } catch {
            throw VaultError.breachCheckFailed(
                detail: "Network request to HIBP range API failed: \(error.localizedDescription)"
            )
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw VaultError.breachCheckFailed(detail: "Received non-HTTP response from HIBP range API")
        }

        guard httpResponse.statusCode == 200 else {
            throw VaultError.breachCheckFailed(
                detail: "HIBP range API returned HTTP status \(httpResponse.statusCode)"
            )
        }

        guard let body = String(data: data, encoding: .utf8) else {
            throw VaultError.breachCheckFailed(detail: "Unable to decode UTF-8 response from HIBP range API")
        }

        return body
    }
}

/// Privacy-preserving Have I Been Pwned k-Anonymity client.
///
/// Protocol security invariants:
/// - Computes SHA-1 locally ONLY for HIBP k-Anonymity protocol compatibility (NEVER for password storage).
/// - Sends ONLY the first 5 uppercase hex characters (`prefix`) with `Add-Padding: true` over HTTPS.
/// - Matches the remaining 35 uppercase hex characters (`suffix`) strictly locally in memory.
/// - Ignores HIBP padding rows (`count == 0`).
/// - Never logs or exposes plaintext passwords.
public struct HIBPKAnonymityClient: Sendable {
    private static let uppercaseHexDigits: [UInt8] = Array("0123456789ABCDEF".utf8)

    private let transport: any RangeLookupTransport

    public init(transport: any RangeLookupTransport = URLSessionHIBPTransport()) {
        self.transport = transport
    }

    /// Validates that a k-Anonymity prefix is strictly 5 uppercase hexadecimal characters (`0-9`, `A-F`).
    public static func isValidHexPrefix(_ prefix: String) -> Bool {
        guard prefix.utf8.count == 5 else { return false }
        return prefix.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x46)
        }
    }

    /// Computes the uppercase hexadecimal SHA-1 digest for HIBP k-Anonymity protocol lookup
    /// and splits it into the 5-character `prefix` (sent remotely) and 35-character `suffix` (matched locally).
    public static func sha1PrefixAndSuffix(for password: String) -> (prefix: String, suffix: String) {
        // Strictly for HIBP k-Anonymity range API protocol compatibility — never for credential storage.
        let digest = Insecure.SHA1.hash(data: Data(password.utf8))
        var hexBytes: [UInt8] = []
        hexBytes.reserveCapacity(40)

        for byte in digest {
            hexBytes.append(uppercaseHexDigits[Int(byte >> 4)])
            hexBytes.append(uppercaseHexDigits[Int(byte & 0x0F)])
        }

        let fullHex = String(decoding: hexBytes, as: UTF8.self)
        let splitIndex = fullHex.index(fullHex.startIndex, offsetBy: 5)
        let prefix = String(fullHex[..<splitIndex])
        let suffix = String(fullHex[splitIndex...])
        return (prefix: prefix, suffix: suffix)
    }

    /// Parses an HIBP range API response (`SUFFIX:COUNT` per line), filtering out
    /// zero-count padding rows introduced by `Add-Padding: true`.
    public static func parseRangeResponse(_ body: String) -> [String: Int] {
        var countsBySuffix: [String: Int] = [:]

        body.enumerateLines { rawLine, _ in
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty, let colonIndex = line.firstIndex(of: ":") else {
                return
            }

            let suffixPart = String(line[..<colonIndex]).uppercased()
            let countStart = line.index(after: colonIndex)
            let countPart = String(line[countStart...]).trimmingCharacters(in: .whitespaces)

            guard suffixPart.utf8.count == 35,
                  suffixPart.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x46) }),
                  let count = Int(countPart),
                  count > 0 else {
                // Ignore Add-Padding zero-count entries and malformed lines.
                return
            }

            countsBySuffix[suffixPart] = count
        }

        return countsBySuffix
    }

    /// Checks a single password against HIBP using strict k-Anonymity (`Add-Padding: true`).
    /// Returns the exact breach exposure count (`0` if not present in known breaches).
    public func checkPassword(_ password: String) async throws -> Int {
        guard !password.isEmpty else { return 0 }

        let (prefix, suffix) = Self.sha1PrefixAndSuffix(for: password)
        guard Self.isValidHexPrefix(prefix) else {
            throw VaultError.breachCheckFailed(detail: "Computed SHA-1 prefix failed validation")
        }

        let body = try await transport.fetchRange(prefix: prefix, addPadding: true)
        let bucket = Self.parseRangeResponse(body)
        return bucket[suffix] ?? 0
    }

    /// Checks a batch of passwords while caching 5-character prefix buckets in memory
    /// strictly for the duration of this single audit call so duplicate prefixes are never queried twice.
    public func checkBatch(_ passwords: [String]) async throws -> [String: Int] {
        var results: [String: Int] = [:]
        var prefixBucketCache: [String: [String: Int]] = [:]

        for password in passwords {
            if results[password] != nil {
                continue
            }

            if password.isEmpty {
                results[password] = 0
                continue
            }

            let (prefix, suffix) = Self.sha1PrefixAndSuffix(for: password)
            guard Self.isValidHexPrefix(prefix) else {
                throw VaultError.breachCheckFailed(detail: "Computed SHA-1 prefix failed validation")
            }

            let bucket: [String: Int]
            if let cached = prefixBucketCache[prefix] {
                bucket = cached
            } else {
                let body = try await transport.fetchRange(prefix: prefix, addPadding: true)
                let parsed = Self.parseRangeResponse(body)
                prefixBucketCache[prefix] = parsed
                bucket = parsed
            }

            results[password] = bucket[suffix] ?? 0
        }

        return results
    }
}
