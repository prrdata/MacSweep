import CryptoKit
import Foundation
import Security

/// Strict task delegate that blocks ALL HTTP redirects so k-Anonymity prefix requests
/// can never be redirected to a different host or downgraded to plaintext HTTP.
private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Transport abstraction for Have I Been Pwned k-Anonymity range lookups.
/// Receives ONLY the 5-character uppercase hex SHA-1 prefix (never full hashes or plaintext passwords).
public protocol RangeLookupTransport: Sendable {
    func fetchRange(prefix: String, addPadding: Bool) async throws -> String
}

/// Production HTTPS transport for `https://api.pwnedpasswords.com/range/{prefix}`
/// enforcing strict k-Anonymity prefix validation, TLS 1.2+, redirect blocking, endpoint pinning,
/// hard 512 KB streaming response bounds, `Add-Padding: true`, and a shared ephemeral no-cache session.
public struct URLSessionHIBPTransport: RangeLookupTransport, Sendable {
    public static let endpointBaseURL = "https://api.pwnedpasswords.com/range/"
    public static let userAgent = "MacSweep-Watchtower/4.3"

    private static let maxResponseBytes = 512 * 1024 // 512 KB hard streaming cap
    private static let noRedirectDelegate = NoRedirectDelegate()

    /// Shared ephemeral no-cache session preventing per-audit URLSession leaks.
    public static let sharedSession: URLSession = makeEphemeralSession()

    private let session: URLSession

    public init(session: URLSession = URLSessionHIBPTransport.sharedSession) {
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
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        return URLSession(configuration: config, delegate: noRedirectDelegate, delegateQueue: nil)
    }

    public func fetchRange(prefix: String, addPadding: Bool) async throws -> String {
        try Task.checkCancellation()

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

        let asyncBytes: URLSession.AsyncBytes
        let response: URLResponse
        do {
            (asyncBytes, response) = try await session.bytes(for: request, delegate: Self.noRedirectDelegate)
        } catch is CancellationError {
            throw CancellationError()
        } catch let urlErr as URLError {
            throw Self.mapURLError(urlErr)
        } catch {
            throw VaultError.breachCheckFailed(
                detail: "Network request to HIBP range API failed: \(error.localizedDescription)"
            )
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            asyncBytes.task.cancel()
            throw VaultError.breachCheckFailed(detail: "Received non-HTTP response from HIBP range API")
        }

        guard httpResponse.url?.scheme?.lowercased() == "https",
              httpResponse.url?.host?.lowercased() == "api.pwnedpasswords.com"
        else {
            asyncBytes.task.cancel()
            throw VaultError.breachCheckFailed(detail: "HIBP range response originated from unexpected endpoint")
        }

        guard httpResponse.statusCode == 200 else {
            asyncBytes.task.cancel()
            throw VaultError.breachCheckFailed(
                detail: "HIBP range API returned HTTP status \(httpResponse.statusCode)"
            )
        }

        if httpResponse.expectedContentLength > Int64(Self.maxResponseBytes) {
            asyncBytes.task.cancel()
            throw VaultError.breachCheckFailed(
                detail: "HIBP range response exceeded maximum allowed size (\(Self.maxResponseBytes / 1024) KB)"
            )
        }

        var collected = Data()
        if httpResponse.expectedContentLength > 0 {
            collected.reserveCapacity(min(Int(httpResponse.expectedContentLength), Self.maxResponseBytes))
        }

        do {
            for try await byte in asyncBytes {
                if collected.count >= Self.maxResponseBytes {
                    asyncBytes.task.cancel()
                    throw VaultError.breachCheckFailed(
                        detail: "HIBP range response exceeded maximum allowed size (\(Self.maxResponseBytes / 1024) KB)"
                    )
                }
                collected.append(byte)
            }
        } catch let error as VaultError {
            throw error
        } catch is CancellationError {
            asyncBytes.task.cancel()
            throw CancellationError()
        } catch let urlErr as URLError {
            throw Self.mapURLError(urlErr)
        } catch {
            throw VaultError.breachCheckFailed(
                detail: "Network request to HIBP range API failed: \(error.localizedDescription)"
            )
        }

        guard let body = String(data: collected, encoding: .utf8) else {
            throw VaultError.breachCheckFailed(detail: "Unable to decode UTF-8 response from HIBP range API")
        }

        return body
    }

    private static func mapURLError(_ urlErr: URLError) -> VaultError {
        switch urlErr.code {
        case .notConnectedToInternet, .networkConnectionLost, .dataNotAllowed:
            return VaultError.breachCheckFailed(
                detail: "Offline — cannot reach Have I Been Pwned. Disable Online k-Anonymity to run 100% offline Watchtower checks."
            )
        case .timedOut:
            return VaultError.breachCheckFailed(
                detail: "Timed out waiting for Have I Been Pwned (15s). Check your connection and try again."
            )
        default:
            return VaultError.breachCheckFailed(
                detail: "Network request to HIBP range API failed: \(urlErr.localizedDescription)"
            )
        }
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
    private static let maxResponseBytes = 512 * 1024
    private static let maxParsedLines = 25_000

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
    /// directly over the password's UTF-8 storage (avoiding extra heap `Data` copies)
    /// and splits it into the 5-character `prefix` (sent remotely) and 35-character `suffix` (matched locally).
    public static func sha1PrefixAndSuffix(for password: String) -> (prefix: String, suffix: String) {
        // Strictly for HIBP k-Anonymity range API protocol compatibility — never for credential storage.
        var hasher = Insecure.SHA1()
        var mutablePassword = password
        mutablePassword.withUTF8 { buffer in
            hasher.update(bufferPointer: UnsafeRawBufferPointer(buffer))
        }
        let digest = hasher.finalize()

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
    /// zero-count padding rows introduced by `Add-Padding: true` and bounding parsing
    /// to 512 KB and 25,000 lines.
    public static func parseRangeResponse(_ body: String) -> [String: Int] {
        var countsBySuffix: [String: Int] = [:]
        var processedLines = 0
        var processedBytes = 0

        body.enumerateLines { rawLine, stop in
            processedLines += 1
            processedBytes += rawLine.utf8.count + 1
            if processedLines > Self.maxParsedLines || processedBytes > Self.maxResponseBytes {
                stop = true
                return
            }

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
        try Task.checkCancellation()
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
            try Task.checkCancellation()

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
