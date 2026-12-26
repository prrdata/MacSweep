import AppKit
import Foundation
import LocalAuthentication
import Security

// MARK: - Biometric Authentication Provider

/// Abstraction for user-present macOS Touch ID / local owner authentication.
public protocol BiometricAuthProvider: Sendable {
    func canEvaluateBiometrics() -> Bool
    func authenticate(reason: String) async throws
}

/// Production macOS biometric authentication provider backed by `LocalAuthentication.LAContext`.
/// Prefers `.deviceOwnerAuthenticationWithBiometrics` (Touch ID) and falls back to
/// `.deviceOwnerAuthentication` (user-present macOS login password / Apple Watch) when biometrics are unavailable.
public struct LocalAuthenticationBiometricProvider: BiometricAuthProvider, Sendable {
    public init() {}

    public func canEvaluateBiometrics() -> Bool {
        let context = LAContext()
        var bioError: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioError) {
            return true
        }
        var ownerError: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &ownerError)
    }

    public func authenticate(reason: String) async throws {
        let context = LAContext()
        // Require fresh user presence; never reuse an earlier Touch ID authentication.
        context.touchIDAuthenticationAllowableReuseDuration = 0

        var bioError: NSError?
        let selectedPolicy: LAPolicy
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioError) {
            selectedPolicy = .deviceOwnerAuthenticationWithBiometrics
        } else {
            var ownerError: NSError?
            if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &ownerError) {
                selectedPolicy = .deviceOwnerAuthentication
            } else {
                let detail = (ownerError ?? bioError)?.localizedDescription
                    ?? "Neither Touch ID nor device owner authentication is available"
                throw VaultError.biometricUnavailable(detail: detail)
            }
        }

        do {
            let authenticated = try await context.evaluatePolicy(selectedPolicy, localizedReason: reason)
            guard authenticated else {
                throw VaultError.biometricDenied(detail: "Local authentication did not succeed")
            }
        } catch let error as VaultError {
            throw error
        } catch let laError as LAError {
            switch laError.code {
            case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet:
                throw VaultError.biometricUnavailable(detail: laError.localizedDescription)
            case .userCancel, .appCancel, .systemCancel, .authenticationFailed, .userFallback:
                throw VaultError.biometricDenied(detail: laError.localizedDescription)
            default:
                throw VaultError.biometricDenied(detail: laError.localizedDescription)
            }
        } catch {
            throw VaultError.biometricDenied(detail: error.localizedDescription)
        }
    }
}

/// Deterministic thread-safe mock biometric provider for hermetic unit tests.
public final class MockBiometricAuthProvider: BiometricAuthProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var _canEvaluate: Bool
    private var _shouldSucceed: Bool
    private var _failureError: VaultError?
    private var _authenticateCallCount: Int = 0
    private var _lastReason: String?

    public var canEvaluate: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _canEvaluate
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _canEvaluate = newValue
        }
    }

    public var shouldSucceed: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _shouldSucceed
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _shouldSucceed = newValue
        }
    }

    public var failureError: VaultError? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _failureError
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            _failureError = newValue
        }
    }

    public var authenticateCallCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _authenticateCallCount
    }

    public var lastReason: String? {
        lock.lock()
        defer { lock.unlock() }
        return _lastReason
    }

    public init(canEvaluate: Bool = true, shouldSucceed: Bool = true, failureError: VaultError? = nil) {
        self._canEvaluate = canEvaluate
        self._shouldSucceed = shouldSucceed
        self._failureError = failureError
    }

    public func canEvaluateBiometrics() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return _canEvaluate
    }

    public func authenticate(reason: String) async throws {
        let state: (canEval: Bool, succeed: Bool, customError: VaultError?) = {
            lock.lock()
            defer { lock.unlock() }
            _authenticateCallCount += 1
            _lastReason = reason
            return (_canEvaluate, _shouldSucceed, _failureError)
        }()

        guard state.canEval else {
            throw state.customError ?? VaultError.biometricUnavailable(detail: "Mock biometrics unavailable")
        }
        guard state.succeed else {
            throw state.customError ?? VaultError.biometricDenied(detail: "Mock biometric authentication denied")
        }
    }
}

// MARK: - Keychain Storage

/// Abstraction for device-only secret storage (Secret Key & optional biometric-protected DEK copy).
public protocol VaultKeychainStore: Sendable {
    func storeSecret(_ data: Data, account: String) throws
    func loadSecret(account: String) throws -> Data?
    func deleteSecret(account: String) throws
}

/// Production macOS Keychain store bound strictly to this device and unlocked login session:
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `kSecAttrSynchronizable = false`.
public struct MacOSDeviceOnlyKeychainStore: VaultKeychainStore, Sendable {
    public let service: String

    public init(service: String = "com.local.macsweep.vault") {
        self.service = service
    }

    public func storeSecret(_ data: Data, account: String) throws {
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecValueData as String: data,
        ]

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return
        }

        if addStatus == errSecDuplicateItem {
            let matchQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            ]
            let updateAttributes: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ]
            let updateStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttributes as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw VaultError.keychainError(
                    status: updateStatus,
                    detail: keychainErrorDetail(for: updateStatus)
                )
            }
            return
        }

        throw VaultError.keychainError(
            status: addStatus,
            detail: keychainErrorDetail(for: addStatus)
        )
    }

    public func loadSecret(account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw VaultError.keychainError(
                status: status,
                detail: keychainErrorDetail(for: status)
            )
        }
        guard let data = item as? Data else {
            throw VaultError.keychainError(
                status: errSecDecode,
                detail: "Keychain returned unexpected value type"
            )
        }
        return data
    }

    public func deleteSecret(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]

        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VaultError.keychainError(
                status: status,
                detail: keychainErrorDetail(for: status)
            )
        }
    }

    private func keychainErrorDetail(for status: OSStatus) -> String {
        if let message = SecCopyErrorMessageString(status, nil) as String? {
            return message
        }
        return "OSStatus \(status)"
    }
}

/// Thread-safe in-memory Keychain store backed by `SecureBytes` for hermetic unit tests.
/// Zero touches to the real macOS Keychain; wipes secrets with `memset_s` on overwrite, delete, or deallocation.
public final class InMemoryVaultKeychainStore: VaultKeychainStore, @unchecked Sendable {
    private let lock = NSLock()
    private var secrets: [String: SecureBytes] = [:]

    public init() {}

    public var storedAccounts: Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return Set(secrets.keys)
    }

    public func storeSecret(_ data: Data, account: String) throws {
        let wrapped = SecureBytes(data: data)
        lock.lock()
        let previous = secrets.updateValue(wrapped, forKey: account)
        lock.unlock()
        previous?.wipe()
    }

    public func loadSecret(account: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard let existing = secrets[account], !existing.isWiped else {
            return nil
        }
        return existing.copyData()
    }

    public func deleteSecret(account: String) throws {
        lock.lock()
        let removed = secrets.removeValue(forKey: account)
        lock.unlock()
        removed?.wipe()
    }

    /// Securely wipes and removes all in-memory secrets.
    public func clearAll() {
        lock.lock()
        let all = Array(secrets.values)
        secrets.removeAll()
        lock.unlock()
        for entry in all {
            entry.wipe()
        }
    }

    deinit {
        clearAll()
    }
}

// MARK: - Concealed Clipboard

/// Security-hardened clipboard helper for copying passwords and sensitive credentials on macOS.
///
/// Marks pasteboard entries with BOTH `org.nspasteboard.ConcealedType` and
/// `org.nspasteboard.TransientType` so clipboard managers skip logging them, and
/// schedules automatic clearing after `clearAfterSeconds` only if `changeCount` still matches.
public final class ConcealedClipboard: @unchecked Sendable {
    public static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    public static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")

    public static let shared = ConcealedClipboard(pasteboard: .general)

    private let lock = NSLock()
    private let pasteboard: NSPasteboard
    private var pendingClearTask: Task<Void, Never>?

    public init(pasteboard: NSPasteboard = .general) {
        self.pasteboard = pasteboard
    }

    /// Copies `secret` to the pasteboard tagged as both Concealed and Transient, and schedules
    /// automatic clearing after `clearAfterSeconds` (if `> 0`) only while `changeCount` remains unchanged.
    ///
    /// Returns the pasteboard `changeCount` recorded immediately after writing.
    @discardableResult
    public func copySecret(_ secret: String, clearAfterSeconds: TimeInterval = 30) -> Int {
        lock.lock()
        pendingClearTask?.cancel()
        pendingClearTask = nil

        pasteboard.clearContents()
        let item = NSPasteboardItem()
        item.setString(secret, forType: .string)
        item.setData(Data(), forType: Self.concealedType)
        item.setData(Data(), forType: Self.transientType)
        pasteboard.writeObjects([item])

        let expectedChangeCount = pasteboard.changeCount

        if clearAfterSeconds > 0 {
            let delayNanos = UInt64(max(clearAfterSeconds, 0) * 1_000_000_000)
            let task = Task { [weak self] in
                do {
                    try await Task.sleep(nanoseconds: delayNanos)
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                self?.clearIfUnchanged(expectedChangeCount: expectedChangeCount)
            }
            pendingClearTask = task
        }
        lock.unlock()

        return expectedChangeCount
    }

    /// Clears the pasteboard ONLY if its current `changeCount` still matches `expectedChangeCount`.
    /// Never overwrites newer unrelated content copied by the user.
    public func clearIfUnchanged(expectedChangeCount: Int) {
        lock.lock()
        defer { lock.unlock() }
        if pasteboard.changeCount == expectedChangeCount {
            pasteboard.clearContents()
        }
    }

    /// Cancels any pending scheduled clipboard clear task.
    public func cancelPendingClear() {
        lock.lock()
        pendingClearTask?.cancel()
        pendingClearTask = nil
        lock.unlock()
    }

    deinit {
        pendingClearTask?.cancel()
    }
}
