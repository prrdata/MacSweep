import Darwin
import Foundation
import Security

/// Heap-allocated, mlock-attempted sensitive byte buffer that zeroizes its backing memory
/// using `Darwin.memset_s` upon explicit `wipe()` or deallocation.
///
/// Never prints or exposes raw byte contents in string descriptions.
public final class SecureBytes: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    private let lock = NSRecursiveLock()
    private let storage: UnsafeMutableRawBufferPointer
    private let allocatedByteCount: Int
    private let isMemoryLocked: Bool
    private var _isWiped: Bool

    /// Number of accessible bytes currently held (returns `0` once wiped).
    public var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return _isWiped ? 0 : allocatedByteCount
    }

    /// Indicates whether the backing buffer has been securely zeroized.
    public var isWiped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isWiped
    }

    /// Verification helper confirming every byte of the allocated backing buffer is `0`.
    /// Intended for unit tests verifying `memset_s` memory zeroization after `wipe()`.
    public var debugRawZeroedCheck: Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let base = storage.baseAddress, allocatedByteCount > 0 else {
            return true
        }
        let raw = UnsafeRawBufferPointer(start: base, count: allocatedByteCount)
        var diff: UInt8 = 0
        for index in 0..<allocatedByteCount {
            diff |= raw[index]
        }
        return diff == 0
    }

    /// Creates a `SecureBytes` buffer initialized with a copy of `bytes`.
    public init(bytes: [UInt8]) {
        self.allocatedByteCount = bytes.count
        if bytes.isEmpty {
            self.storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
            self.isMemoryLocked = false
            self._isWiped = false
        } else {
            let buffer = UnsafeMutableRawBufferPointer.allocate(
                byteCount: bytes.count,
                alignment: MemoryLayout<UInt8>.alignment
            )
            let locked: Bool
            if let base = buffer.baseAddress {
                locked = (Darwin.mlock(base, bytes.count) == 0)
                bytes.withUnsafeBytes { src in
                    if let srcBase = src.baseAddress {
                        base.copyMemory(from: srcBase, byteCount: bytes.count)
                    }
                }
            } else {
                locked = false
            }
            self.storage = buffer
            self.isMemoryLocked = locked
            self._isWiped = false
        }
    }

    /// Creates a `SecureBytes` buffer initialized with a copy of `data`.
    public init(data: Data) {
        self.allocatedByteCount = data.count
        if data.isEmpty {
            self.storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
            self.isMemoryLocked = false
            self._isWiped = false
        } else {
            let buffer = UnsafeMutableRawBufferPointer.allocate(
                byteCount: data.count,
                alignment: MemoryLayout<UInt8>.alignment
            )
            let locked: Bool
            if let base = buffer.baseAddress {
                locked = (Darwin.mlock(base, data.count) == 0)
                data.withUnsafeBytes { src in
                    if let srcBase = src.baseAddress {
                        base.copyMemory(from: srcBase, byteCount: data.count)
                    }
                }
            } else {
                locked = false
            }
            self.storage = buffer
            self.isMemoryLocked = locked
            self._isWiped = false
        }
    }

    /// Creates a `SecureBytes` buffer initialized directly from an `UnsafeRawBufferPointer`.
    public init(unsafeBytes: UnsafeRawBufferPointer) {
        self.allocatedByteCount = unsafeBytes.count
        if unsafeBytes.isEmpty {
            self.storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
            self.isMemoryLocked = false
            self._isWiped = false
        } else {
            let buffer = UnsafeMutableRawBufferPointer.allocate(
                byteCount: unsafeBytes.count,
                alignment: MemoryLayout<UInt8>.alignment
            )
            let locked: Bool
            if let base = buffer.baseAddress {
                locked = (Darwin.mlock(base, unsafeBytes.count) == 0)
                if let srcBase = unsafeBytes.baseAddress {
                    base.copyMemory(from: srcBase, byteCount: unsafeBytes.count)
                }
            } else {
                locked = false
            }
            self.storage = buffer
            self.isMemoryLocked = locked
            self._isWiped = false
        }
    }

    /// Private designated initializer allocating a zeroed buffer filled by `fill`.
    private init(allocating count: Int, fill: (UnsafeMutableRawBufferPointer) throws -> Void) throws {
        guard count >= 0 else {
            throw VaultError.cryptoFailure(detail: "Invalid SecureBytes length: \(count)")
        }
        self.allocatedByteCount = count
        if count == 0 {
            self.storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
            self.isMemoryLocked = false
            self._isWiped = false
            return
        }

        let buffer = UnsafeMutableRawBufferPointer.allocate(
            byteCount: count,
            alignment: MemoryLayout<UInt8>.alignment
        )
        let locked: Bool
        if let base = buffer.baseAddress {
            locked = (Darwin.mlock(base, count) == 0)
            _ = Darwin.memset_s(base, count, 0, count)
        } else {
            locked = false
        }

        do {
            try fill(buffer)
        } catch {
            if let base = buffer.baseAddress {
                _ = Darwin.memset_s(base, count, 0, count)
                if locked {
                    _ = Darwin.munlock(base, count)
                }
            }
            buffer.deallocate()
            throw error
        }

        self.storage = buffer
        self.isMemoryLocked = locked
        self._isWiped = false
    }

    /// Generates `count` cryptographically secure random bytes using `SecRandomCopyBytes`.
    public static func random(count: Int) throws -> SecureBytes {
        guard count >= 0 else {
            throw VaultError.cryptoFailure(detail: "Invalid random byte count: \(count)")
        }
        return try SecureBytes(allocating: count) { buffer in
            guard count > 0, let base = buffer.baseAddress else { return }
            let status = SecRandomCopyBytes(kSecRandomDefault, count, base)
            guard status == errSecSuccess else {
                throw VaultError.cryptoFailure(detail: "SecRandomCopyBytes failed with status \(status)")
            }
        }
    }

    /// Executes `body` with read-only access to the underlying sensitive bytes.
    /// Passes an empty buffer if this `SecureBytes` instance has already been wiped.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        lock.lock()
        defer { lock.unlock() }
        if _isWiped || allocatedByteCount == 0 {
            return try body(UnsafeRawBufferPointer(start: nil, count: 0))
        }
        return try body(UnsafeRawBufferPointer(start: storage.baseAddress, count: allocatedByteCount))
    }

    /// Returns a `Data` copy of the buffer, or empty `Data` if already wiped.
    /// Callers should zeroize any derived buffers as soon as possible.
    public func copyData() -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard !_isWiped, let base = storage.baseAddress, allocatedByteCount > 0 else {
            return Data()
        }
        return Data(bytes: base, count: allocatedByteCount)
    }

    /// Irreversibly overwrites the backing buffer with zeros using `Darwin.memset_s`
    /// (guaranteed not to be optimized away by the compiler) and marks `isWiped = true`.
    public func wipe() {
        lock.lock()
        defer { lock.unlock() }
        if let base = storage.baseAddress, allocatedByteCount > 0 {
            _ = Darwin.memset_s(base, allocatedByteCount, 0, allocatedByteCount)
        }
        _isWiped = true
    }

    deinit {
        wipe()
        if let base = storage.baseAddress, allocatedByteCount > 0 {
            if isMemoryLocked {
                _ = Darwin.munlock(base, allocatedByteCount)
            }
            storage.deallocate()
        }
    }

    public var description: String {
        "<SecureBytes: redacted (\(count) bytes, wiped: \(isWiped))>"
    }

    public var debugDescription: String {
        description
    }
}
