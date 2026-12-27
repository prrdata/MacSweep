import AppKit
import Darwin
import Foundation
import LocalAuthentication
import Security

// MARK: - Biometric Authentication Provider

/// Abstraction for user-present macOS Touch ID / biometric authentication.
public protocol BiometricAuthProvider: Sendable {
    func canEvaluateBiometrics() -> Bool
    func authenticate(reason: String) async throws
}

/// Production macOS biometric authentication provider backed by `LocalAuthentication.LAContext`.
/// Strictly enforces `.deviceOwnerAuthenticationWithBiometrics` (Touch ID) with zero silent
/// fallback to the macOS login password (`.deviceOwnerAuthentication`).
public struct LocalAuthenticationBiometricProvider: BiometricAuthProvider, Sendable {
    public init() {}

    public func canEvaluateBiometrics() -> Bool {
        let context = LAContext()
        var bioError: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioError)
    }

    public func authenticate(reason: String) async throws {
        let context = LAContext()
        // Require fresh biometric user presence; never reuse an earlier Touch ID authentication
        // and never silently fall back to macOS login password authentication.
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""

        var bioError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioError) else {
            let detail = bioError?.localizedDescription
                ?? "Touch ID / biometric authentication is not available on this Mac"
            throw VaultError.biometricUnavailable(detail: detail)
        }

        do {
            let authenticated = try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            )
            guard authenticated else {
                throw VaultError.biometricDenied(detail: "Biometric authentication did not succeed")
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

/// Abstraction for device-only secret storage (Secret Key, lockout state & optional biometric-protected DEK copy).
public protocol VaultKeychainStore: Sendable {
    func storeSecret(_ data: Data, account: String) throws
    func storeSecret(_ data: Data, account: String, biometricProtected: Bool) throws
    func loadSecret(account: String) throws -> Data?
    func deleteSecret(account: String) throws
    func hasSecret(account: String) throws -> Bool
}

public extension VaultKeychainStore {
    func storeSecret(_ data: Data, account: String, biometricProtected: Bool) throws {
        try storeSecret(data, account: account)
    }

    func hasSecret(account: String) throws -> Bool {
        guard var existing = try loadSecret(account: account) else {
            return false
        }
        let nonEmpty = !existing.isEmpty
        existing.withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress, buf.count > 0 {
                _ = Darwin.memset_s(base, buf.count, 0, buf.count)
            }
        }
        return nonEmpty
    }
}

/// Production macOS Keychain store bound strictly to this device and unlocked login session:
/// prefers the hardware-backed Data Protection Keychain (`kSecUseDataProtectionKeychain = true`,
/// optional `.biometryCurrentSet` access control) for signed builds, with clean fallback ONLY
/// when macOS returns `errSecMissingEntitlement (-34018)` (e.g., local ad-hoc builds).
public struct MacOSDeviceOnlyKeychainStore: VaultKeychainStore, Sendable {
    public let service: String

    public init(service: String = "com.local.macsweep.vault") {
        self.service = service
    }

    /// Non-throwing helper creating a hardware-bound `.biometryCurrentSet` `SecAccessControl`
    /// scoped strictly to `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
    public static func makeBiometricAccessControl() -> SecAccessControl? {
        var cfError: Unmanaged<CFError>?
        let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &cfError
        )
        if accessControl == nil {
            _ = cfError?.takeRetainedValue()
        }
        return accessControl
    }

    public func storeSecret(_ data: Data, account: String) throws {
        try storeSecret(data, account: account, biometricProtected: false)
    }

    public func storeSecret(_ data: Data, account: String, biometricProtected: Bool) throws {
        var dpAddQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
            kSecValueData as String: data,
        ]

        if biometricProtected, let accessControl = Self.makeBiometricAccessControl() {
            dpAddQuery[kSecAttrAccessControl as String] = accessControl
        } else {
            dpAddQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }

        let dpStatus = SecItemAdd(dpAddQuery as CFDictionary, nil)
        if dpStatus == errSecSuccess {
            return
        }

        if dpStatus == errSecDuplicateItem {
            let dpMatchQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
                kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
            ]

            if biometricProtected {
                let deleteStatus = SecItemDelete(dpMatchQuery as CFDictionary)
                guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
                    throw VaultError.keychainError(
                        status: deleteStatus,
                        detail: keychainErrorDetail(for: deleteStatus)
                    )
                }
                let reAddStatus = SecItemAdd(dpAddQuery as CFDictionary, nil)
                guard reAddStatus == errSecSuccess else {
                    throw VaultError.keychainError(
                        status: reAddStatus,
                        detail: keychainErrorDetail(for: reAddStatus)
                    )
                }
                return
            }

            let updateAttributes: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ]
            let updateStatus = SecItemUpdate(dpMatchQuery as CFDictionary, updateAttributes as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw VaultError.keychainError(
                    status: updateStatus,
                    detail: keychainErrorDetail(for: updateStatus)
                )
            }
            return
        }

        // Fall back to legacy file-based macOS Keychain ONLY when Data Protection Keychain
        // entitlements are unavailable (e.g., unsigned or ad-hoc local builds: -34018).
        if dpStatus == errSecMissingEntitlement {
            try storeSecretLegacy(data, account: account)
            return
        }

        throw VaultError.keychainError(
            status: dpStatus,
            detail: keychainErrorDetail(for: dpStatus)
        )
    }

    public func loadSecret(account: String) throws -> Data? {
        let dpQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let dpStatus = SecItemCopyMatching(dpQuery as CFDictionary, &item)
        if dpStatus == errSecMissingEntitlement {
            return try loadSecretLegacy(account: account)
        }
        if dpStatus == errSecItemNotFound {
            return nil
        }
        guard dpStatus == errSecSuccess else {
            throw VaultError.keychainError(
                status: dpStatus,
                detail: keychainErrorDetail(for: dpStatus)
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
        let dpQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
        ]

        let dpStatus = SecItemDelete(dpQuery as CFDictionary)
        if dpStatus == errSecMissingEntitlement {
            try deleteSecretLegacy(account: account)
            return
        }
        guard dpStatus == errSecSuccess || dpStatus == errSecItemNotFound else {
            throw VaultError.keychainError(
                status: dpStatus,
                detail: keychainErrorDetail(for: dpStatus)
            )
        }
    }

    public func hasSecret(account: String) throws -> Bool {
        let dpQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
            kSecReturnAttributes as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let dpStatus = SecItemCopyMatching(dpQuery as CFDictionary, &item)
        if dpStatus == errSecMissingEntitlement {
            return try hasSecretLegacy(account: account)
        }
        if dpStatus == errSecItemNotFound {
            return false
        }
        guard dpStatus == errSecSuccess else {
            throw VaultError.keychainError(
                status: dpStatus,
                detail: keychainErrorDetail(for: dpStatus)
            )
        }
        return true
    }

    private func storeSecretLegacy(_ data: Data, account: String) throws {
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

    private func loadSecretLegacy(account: String) throws -> Data? {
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

    private func deleteSecretLegacy(account: String) throws {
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

    private func hasSecretLegacy(account: String) throws -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecReturnAttributes as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return false
        }
        guard status == errSecSuccess else {
            throw VaultError.keychainError(
                status: status,
                detail: keychainErrorDetail(for: status)
            )
        }
        return true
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

    public func hasSecret(account: String) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let existing = secrets[account], !existing.isWiped else {
            return false
        }
        return existing.count > 0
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
/// Uses `prepareForNewContents(with: [.currentHostOnly])` to block Universal Clipboard / Handoff sync,
/// marks pasteboard entries with `org.nspasteboard.ConcealedType`, `org.nspasteboard.TransientType`,
/// and `org.nspasteboard.AutoGeneratedType` so clipboard managers skip logging them, and
/// schedules automatic clearing after `clearAfterSeconds` only if `changeCount` still matches.
public final class ConcealedClipboard: @unchecked Sendable {
    public static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    public static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")
    public static let autoGeneratedType = NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType")

    private static let maxAutoClearSeconds: TimeInterval = 3600.0

    public static let shared = ConcealedClipboard(pasteboard: .general)

    private let lock = NSLock()
    private let pasteboard: NSPasteboard
    private var pendingClearTask: Task<Void, Never>?
    private var lastWrittenChangeCount: Int?

    public init(pasteboard: NSPasteboard = .general) {
        self.pasteboard = pasteboard
    }

    /// Copies `secret` to the pasteboard scoped strictly to the current host (never Universal Clipboard),
    /// tagged as Concealed, Transient, and AutoGenerated, and schedules automatic clearing after
    /// `clearAfterSeconds` (clamped safely to `0 < t <= 3600`) only while `changeCount` remains unchanged.
    ///
    /// Returns the pasteboard `changeCount` recorded immediately after writing.
    @discardableResult
    public func copySecret(_ secret: String, clearAfterSeconds: TimeInterval = 30) -> Int {
        lock.lock()
        pendingClearTask?.cancel()
        pendingClearTask = nil

        _ = pasteboard.prepareForNewContents(with: [.currentHostOnly])
        let item = NSPasteboardItem()
        item.setString(secret, forType: .string)
        item.setData(Data(), forType: Self.concealedType)
        item.setData(Data(), forType: Self.transientType)
        item.setData(Data(), forType: Self.autoGeneratedType)
        pasteboard.writeObjects([item])

        let expectedChangeCount = pasteboard.changeCount
        lastWrittenChangeCount = expectedChangeCount

        if clearAfterSeconds.isFinite && clearAfterSeconds > 0 {
            let clampedSeconds = min(clearAfterSeconds, Self.maxAutoClearSeconds)
            let task = Task { [weak self] in
                do {
                    try await Task.sleep(for: .seconds(clampedSeconds))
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
            if lastWrittenChangeCount == expectedChangeCount {
                lastWrittenChangeCount = nil
            }
        }
    }

    /// Immediately cancels any pending auto-clear task and clears the pasteboard ONLY if
    /// its current `changeCount` still matches the most recent secret written by `copySecret`.
    public func clearNowIfUnchanged() {
        lock.lock()
        defer { lock.unlock() }
        pendingClearTask?.cancel()
        pendingClearTask = nil
        if let expected = lastWrittenChangeCount, pasteboard.changeCount == expected {
            pasteboard.clearContents()
        }
        lastWrittenChangeCount = nil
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
