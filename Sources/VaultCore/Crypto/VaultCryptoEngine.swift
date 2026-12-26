import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import Security

/// Pair of independent 256-bit keys derived via 2SKD (PBKDF2-HMAC-SHA512 + HKDF-SHA256).
public struct DerivedVaultKeys: Sendable {
    /// 32-byte key used exclusively to wrap/unwrap the random Vault Data Encryption Key (DEK).
    public let vaultWrappingKey: SecureBytes
    /// 32-byte key used exclusively for blinded HMAC-SHA256 password reuse fingerprinting.
    public let reuseHMACKey: SecureBytes

    public init(vaultWrappingKey: SecureBytes, reuseHMACKey: SecureBytes) {
        self.vaultWrappingKey = vaultWrappingKey
        self.reuseHMACKey = reuseHMACKey
    }

    /// Securely wipes all derived key buffers in memory via `memset_s`.
    public func wipeAll() {
        vaultWrappingKey.wipe()
        reuseHMACKey.wipe()
    }
}

/// Authenticated AES-256-GCM ciphertext container with separate base64-encoded nonce, ciphertext, and 128-bit tag.
public struct EncryptedBlob: Codable, Sendable, Equatable {
    public var nonceBase64: String
    public var ciphertextBase64: String
    public var tagBase64: String

    public init(nonceBase64: String, ciphertextBase64: String, tagBase64: String) {
        self.nonceBase64 = nonceBase64
        self.ciphertextBase64 = ciphertextBase64
        self.tagBase64 = tagBase64
    }
}

/// Core cryptographic primitives for `VaultCore`:
/// - 128-bit CSPRNG Secret Key generation
/// - 2SKD key derivation (`PBKDF2-HMAC-SHA512` + `HKDF-SHA256`)
/// - Authenticated encryption (`AES-256-GCM` with mandatory AAD and CSPRNG 96-bit nonces)
/// - Constant-time byte comparison
/// - `RSA-4096-OAEP-SHA256` + `AES-256-GCM` hybrid emergency recovery envelopes via Apple `Security.framework`
public enum VaultCryptoEngine {
    /// Unambiguous 32-symbol Base32 alphabet (omits `0`, `1`, `I`, `O`).
    private static let secretKeyAlphabet: [Character] = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

    private static let hkdfInfoVaultWrapping = Data("macsweep.vault.wrapping.v1".utf8)
    private static let hkdfInfoReuseHMAC = Data("macsweep.vault.reuse-hmac.v1".utf8)
    private static let hkdfInfoRSARecoveryMetadata = Data("macsweep.rsa.recovery.metadata.v1".utf8)

    private static let aesKeyLength = 32
    private static let gcmNonceLength = 12
    private static let gcmTagLength = 16
    private static let minimumRSAKeySizeBits = 2048

    // MARK: - Randomness & Secret Key

    /// Generates `count` cryptographically secure random bytes via `SecRandomCopyBytes`.
    public static func generateRandomBytes(count: Int) throws -> Data {
        guard count >= 0 else {
            throw VaultError.cryptoFailure(detail: "Invalid random byte count: \(count)")
        }
        guard count > 0 else { return Data() }

        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { rawBuffer -> OSStatus in
            guard let base = rawBuffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else {
            throw VaultError.cryptoFailure(detail: "SecRandomCopyBytes failed with status \(status)")
        }
        return data
    }

    /// Generates a 128-bit CSPRNG Secret Key formatted in 1Password-style uppercase Base32 groups:
    /// `MS1-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX` (26 Base32 symbols encoding all 128 random bits).
    public static func generateSecretKey() throws -> String {
        var rawBytes = [UInt8](repeating: 0, count: 16)
        defer {
            rawBytes.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress {
                    _ = Darwin.memset_s(base, buf.count, 0, buf.count)
                }
            }
        }

        let status = rawBytes.withUnsafeMutableBytes { buf -> OSStatus in
            guard let base = buf.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, buf.count, base)
        }
        guard status == errSecSuccess else {
            throw VaultError.cryptoFailure(detail: "SecRandomCopyBytes failed while generating Secret Key (\(status))")
        }

        var encoded: [Character] = []
        encoded.reserveCapacity(26)
        var bitBuffer: UInt32 = 0
        var bitCount = 0

        for byte in rawBytes {
            bitBuffer = (bitBuffer << 8) | UInt32(byte)
            bitCount += 8
            while bitCount >= 5 {
                bitCount -= 5
                let idx = Int((bitBuffer >> bitCount) & 0x1F)
                encoded.append(secretKeyAlphabet[idx])
            }
        }
        if bitCount > 0 {
            let idx = Int((bitBuffer << (5 - bitCount)) & 0x1F)
            encoded.append(secretKeyAlphabet[idx])
        }

        let g1 = String(encoded[0..<6])
        let g2 = String(encoded[6..<11])
        let g3 = String(encoded[11..<16])
        let g4 = String(encoded[16..<21])
        let g5 = String(encoded[21..<26])
        return "MS1-\(g1)-\(g2)-\(g3)-\(g4)-\(g5)"
    }

    /// Normalizes a user-entered Secret Key (Unicode NFC, uppercased, whitespace & hyphens removed).
    public static func normalizeSecretKey(_ secretKey: String) -> String {
        let canonical = secretKey
            .precomposedStringWithCanonicalMapping
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()
        return canonical.filter { $0 != "-" && !$0.isWhitespace }
    }

    // MARK: - 2SKD Key Derivation (PBKDF2-HMAC-SHA512 + HKDF-SHA256)

    /// Two-Secret Key Derivation (2SKD):
    /// Combines Unicode-NFC Master Password + normalized 128-bit Secret Key + salt through
    /// `PBKDF2-HMAC-SHA512` to produce a 256-bit IKM, then expands independent 256-bit keys
    /// via `HKDF-SHA256` with domain-separated info strings.
    ///
    /// All intermediate password and IKM buffers are explicitly zeroized via `memset_s`.
    public static func deriveKeys2SKD(
        masterPassword: String,
        secretKey: String,
        salt: Data,
        iterations: UInt32
    ) throws -> DerivedVaultKeys {
        guard !masterPassword.isEmpty else {
            throw VaultError.invalidMasterPassword(detail: "Master password must not be empty")
        }
        let normalizedSecret = normalizeSecretKey(secretKey)
        guard !normalizedSecret.isEmpty else {
            throw VaultError.cryptoFailure(detail: "Secret Key must not be empty")
        }
        guard salt.count >= 16 else {
            throw VaultError.cryptoFailure(detail: "Salt must be at least 16 bytes (32 bytes / 256-bit recommended)")
        }
        guard iterations >= 1 else {
            throw VaultError.cryptoFailure(detail: "PBKDF2 iteration count must be >= 1")
        }

        let normalizedPassword = masterPassword.precomposedStringWithCanonicalMapping
        var combinedInput = Array("MacSweep-2SKD-v1:\(normalizedSecret):\(normalizedPassword)".utf8)
        defer {
            combinedInput.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress, buf.count > 0 {
                    _ = Darwin.memset_s(base, buf.count, 0, buf.count)
                }
            }
        }

        var ikmBytes = [UInt8](repeating: 0, count: 32)
        defer {
            ikmBytes.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress, buf.count > 0 {
                    _ = Darwin.memset_s(base, buf.count, 0, buf.count)
                }
            }
        }

        let pbkdfStatus: Int32 = combinedInput.withUnsafeBytes { passRaw in
            salt.withUnsafeBytes { saltRaw in
                ikmBytes.withUnsafeMutableBytes { outRaw in
                    let passPtr = passRaw.baseAddress?.assumingMemoryBound(to: CChar.self)
                    let saltPtr = saltRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    let outPtr = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    return CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passPtr,
                        passRaw.count,
                        saltPtr,
                        saltRaw.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512),
                        iterations,
                        outPtr,
                        outRaw.count
                    )
                }
            }
        }

        guard pbkdfStatus == kCCSuccess else {
            throw VaultError.cryptoFailure(detail: "PBKDF2-HMAC-SHA512 failed with status \(pbkdfStatus)")
        }

        let ikm = SymmetricKey(data: ikmBytes)

        let wrappingSymKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: hkdfInfoVaultWrapping,
            outputByteCount: aesKeyLength
        )
        let reuseSymKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: hkdfInfoReuseHMAC,
            outputByteCount: aesKeyLength
        )

        let wrappingKey = wrappingSymKey.withUnsafeBytes { SecureBytes(unsafeBytes: $0) }
        let reuseKey = reuseSymKey.withUnsafeBytes { SecureBytes(unsafeBytes: $0) }

        return DerivedVaultKeys(vaultWrappingKey: wrappingKey, reuseHMACKey: reuseKey)
    }

    // MARK: - Authenticated Encryption (AES-256-GCM with AAD)

    /// Encrypts `plaintext` with AES-256-GCM using a fresh 96-bit CSPRNG nonce and mandatory AAD.
    public static func sealAESGCM(plaintext: Data, key: SecureBytes, aad: Data) throws -> EncryptedBlob {
        guard !key.isWiped else {
            throw VaultError.cryptoFailure(detail: "Cannot encrypt with wiped key material")
        }
        guard key.count == aesKeyLength else {
            throw VaultError.cryptoFailure(detail: "AES-256-GCM requires a 32-byte key (got \(key.count) bytes)")
        }

        let nonceData = try generateRandomBytes(count: gcmNonceLength)
        let nonce: AES.GCM.Nonce
        do {
            nonce = try AES.GCM.Nonce(data: nonceData)
        } catch {
            throw VaultError.cryptoFailure(detail: "Failed to construct AES-GCM nonce")
        }

        let sealedBox: AES.GCM.SealedBox = try key.withUnsafeBytes { keyBuffer in
            guard keyBuffer.count == aesKeyLength else {
                throw VaultError.cryptoFailure(detail: "AES-256-GCM key unavailable or wiped")
            }
            let symmetricKey = SymmetricKey(data: keyBuffer)
            do {
                return try AES.GCM.seal(plaintext, using: symmetricKey, nonce: nonce, authenticating: aad)
            } catch {
                throw VaultError.cryptoFailure(detail: "AES-256-GCM encryption failed")
            }
        }

        return EncryptedBlob(
            nonceBase64: nonceData.base64EncodedString(),
            ciphertextBase64: sealedBox.ciphertext.base64EncodedString(),
            tagBase64: sealedBox.tag.base64EncodedString()
        )
    }

    /// Decrypts and authenticates `blob` with AES-256-GCM bound to `aad`.
    /// Throws `VaultError.authenticationFailed` on ANY decoding, length, nonce, tag, AAD, or ciphertext failure.
    public static func openAESGCM(blob: EncryptedBlob, key: SecureBytes, aad: Data) throws -> Data {
        guard !key.isWiped, key.count == aesKeyLength else {
            throw VaultError.authenticationFailed
        }

        guard let nonceData = Data(base64Encoded: blob.nonceBase64),
              let ciphertextData = Data(base64Encoded: blob.ciphertextBase64),
              let tagData = Data(base64Encoded: blob.tagBase64),
              nonceData.count == gcmNonceLength,
              tagData.count == gcmTagLength
        else {
            throw VaultError.authenticationFailed
        }

        let sealedBox: AES.GCM.SealedBox
        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertextData, tag: tagData)
        } catch {
            throw VaultError.authenticationFailed
        }

        return try key.withUnsafeBytes { keyBuffer in
            guard keyBuffer.count == aesKeyLength else {
                throw VaultError.authenticationFailed
            }
            let symmetricKey = SymmetricKey(data: keyBuffer)
            do {
                return try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: aad)
            } catch {
                throw VaultError.authenticationFailed
            }
        }
    }

    // MARK: - Constant-Time Comparison & Blinded HMAC

    /// Constant-time byte comparison that never short-circuits on content differences.
    public static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        a.withUnsafeBytes { aBuf in
            b.withUnsafeBytes { bBuf in
                for index in 0..<a.count {
                    diff |= aBuf[index] ^ bBuf[index]
                }
            }
        }
        return diff == 0
    }

    /// Computes a domain-separated blinded `HMAC-SHA256` hex digest using a 32-byte `SecureBytes` key.
    internal static func computeBlindedHMAC(data: Data, key: SecureBytes) throws -> String {
        guard !key.isWiped, key.count == aesKeyLength else {
            throw VaultError.vaultLocked
        }
        return try key.withUnsafeBytes { keyBuffer in
            guard keyBuffer.count == aesKeyLength else {
                throw VaultError.vaultLocked
            }
            let symmetricKey = SymmetricKey(data: keyBuffer)
            let mac = HMAC<SHA256>.authenticationCode(for: data, using: symmetricKey)
            return hexEncode(mac)
        }
    }

    // MARK: - RSA-4096-OAEP-SHA256 Hybrid Key-Wrapping & Recovery Envelope

    /// In-memory RSA keypair (never persisted to the macOS Keychain) for offline Emergency Recovery Kit export.
    public struct RSAKeyPair: @unchecked Sendable {
        public let publicKey: SecKey
        public let privateKey: SecKey
        public let publicKeyPEM: String
        public let privateKeyPEM: String
        public let publicKeyFingerprintSHA256: String

        public init(
            publicKey: SecKey,
            privateKey: SecKey,
            publicKeyPEM: String,
            privateKeyPEM: String,
            publicKeyFingerprintSHA256: String
        ) {
            self.publicKey = publicKey
            self.privateKey = privateKey
            self.publicKeyPEM = publicKeyPEM
            self.privateKeyPEM = privateKeyPEM
            self.publicKeyFingerprintSHA256 = publicKeyFingerprintSHA256
        }
    }

    /// Generates an ephemeral, non-permanent RSA keypair via Apple `Security.framework`.
    /// Defaults to 4096-bit RSA; rejects key sizes below 2048 bits.
    public static func generateRSAKeyPair(keySizeBits: Int = 4096) throws -> RSAKeyPair {
        guard keySizeBits >= minimumRSAKeySizeBits, keySizeBits % 1024 == 0 else {
            throw VaultError.rsaKeyGenerationFailed(
                detail: "Unsupported RSA key size: \(keySizeBits) bits (must be >= 2048 and a multiple of 1024)"
            )
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: keySizeBits,
            kSecAttrIsPermanent as String: false,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false,
            ],
            kSecPublicKeyAttrs as String: [
                kSecAttrIsPermanent as String: false,
            ],
        ]

        var cfError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &cfError) else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateRandomKey failed"
            throw VaultError.rsaKeyGenerationFailed(detail: detail)
        }

        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw VaultError.rsaKeyGenerationFailed(detail: "Failed to derive RSA public key from generated private key")
        }

        let publicKeyDER = try exportKeyDER(publicKey, isPrivate: false)
        var privateKeyDER = try exportKeyDER(privateKey, isPrivate: true)
        defer {
            privateKeyDER.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress, buf.count > 0 {
                    _ = Darwin.memset_s(base, buf.count, 0, buf.count)
                }
            }
        }

        let publicPEM = formatPEM(der: publicKeyDER, label: "RSA PUBLIC KEY")
        let privatePEM = formatPEM(der: privateKeyDER, label: "RSA PRIVATE KEY")
        let fingerprint = hexEncode(SHA256.hash(data: publicKeyDER))

        return RSAKeyPair(
            publicKey: publicKey,
            privateKey: privateKey,
            publicKeyPEM: publicPEM,
            privateKeyPEM: privatePEM,
            publicKeyFingerprintSHA256: fingerprint
        )
    }

    /// Hybrid-encrypts `vaultDEK` with `RSA-OAEP-SHA256` and seals `metadata` with `AES-256-GCM`
    /// using an HKDF-derived metadata key bound to `vaultID`, `version`, `keySizeBits`, and `publicKeyFingerprintSHA256` AAD.
    public static func wrapVaultKeyWithRSA(
        vaultDEK: SecureBytes,
        vaultID: UUID,
        metadata: Data,
        publicKey: SecKey,
        keySizeBits: Int = 4096
    ) throws -> RSARecoveryEnvelope {
        guard !vaultDEK.isWiped, vaultDEK.count == aesKeyLength else {
            throw VaultError.rsaEncryptionFailed(detail: "Vault DEK must be an active 32-byte key")
        }

        let actualKeySizeBits = SecKeyGetBlockSize(publicKey) * 8
        guard actualKeySizeBits >= minimumRSAKeySizeBits else {
            throw VaultError.rsaEncryptionFailed(
                detail: "RSA public key size \(actualKeySizeBits) bits is below minimum \(minimumRSAKeySizeBits) bits"
            )
        }
        guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, .rsaEncryptionOAEPSHA256) else {
            throw VaultError.rsaEncryptionFailed(detail: "Public key does not support RSA-OAEP-SHA256 encryption")
        }

        let effectiveKeySizeBits = actualKeySizeBits == keySizeBits ? keySizeBits : actualKeySizeBits
        let publicKeyDER = try exportKeyDER(publicKey, isPrivate: false)
        let fingerprint = hexEncode(SHA256.hash(data: publicKeyDER))

        let wrappedDEKData: Data = try vaultDEK.withUnsafeBytes { dekBuffer in
            guard dekBuffer.count == aesKeyLength, let base = dekBuffer.baseAddress else {
                throw VaultError.rsaEncryptionFailed(detail: "Vault DEK unavailable")
            }
            guard let noCopyCFData = CFDataCreateWithBytesNoCopy(
                kCFAllocatorDefault,
                base.assumingMemoryBound(to: UInt8.self),
                dekBuffer.count,
                kCFAllocatorNull
            ) else {
                throw VaultError.rsaEncryptionFailed(detail: "Failed to create CFData view for DEK")
            }

            var cfError: Unmanaged<CFError>?
            guard let encrypted = SecKeyCreateEncryptedData(
                publicKey,
                .rsaEncryptionOAEPSHA256,
                noCopyCFData,
                &cfError
            ) as Data? else {
                let detail = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateEncryptedData failed"
                throw VaultError.rsaEncryptionFailed(detail: detail)
            }
            return encrypted
        }

        let version = 1
        let algorithm = "RSA-\(effectiveKeySizeBits)-OAEP-SHA256+AES-256-GCM"
        let recoveryAAD = rsaRecoveryMetadataAAD(
            version: version,
            keySizeBits: effectiveKeySizeBits,
            vaultID: vaultID,
            fingerprint: fingerprint
        )

        let metadataKey = try deriveRSARecoveryMetadataKey(from: vaultDEK, vaultID: vaultID)
        defer { metadataKey.wipe() }

        let metadataBlob = try sealAESGCM(plaintext: metadata, key: metadataKey, aad: recoveryAAD)
        guard let nonce = Data(base64Encoded: metadataBlob.nonceBase64),
              let ciphertext = Data(base64Encoded: metadataBlob.ciphertextBase64),
              let tag = Data(base64Encoded: metadataBlob.tagBase64)
        else {
            throw VaultError.rsaEncryptionFailed(detail: "Failed to encode AES-GCM metadata envelope")
        }

        var combinedMetadata = Data(capacity: nonce.count + ciphertext.count + tag.count)
        combinedMetadata.append(nonce)
        combinedMetadata.append(ciphertext)
        combinedMetadata.append(tag)

        return RSARecoveryEnvelope(
            version: version,
            algorithm: algorithm,
            keySizeBits: effectiveKeySizeBits,
            vaultID: vaultID,
            createdAt: Date(),
            rsaWrappedKeyBase64: wrappedDEKData.base64EncodedString(),
            publicKeyFingerprintSHA256: fingerprint,
            encryptedMetadataBase64: combinedMetadata.base64EncodedString()
        )
    }

    /// Unwraps the Vault DEK from `envelope` via `RSA-OAEP-SHA256` and authenticates + decrypts
    /// its recovery metadata using `AES-256-GCM` bound to `envelope.vaultID` AAD.
    public static func unwrapVaultKeyWithRSA(
        envelope: RSARecoveryEnvelope,
        privateKey: SecKey
    ) throws -> (vaultDEK: SecureBytes, metadata: Data) {
        guard envelope.version == 1 else {
            throw VaultError.unsupportedVaultVersion(envelope.version)
        }
        guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, .rsaEncryptionOAEPSHA256) else {
            throw VaultError.rsaDecryptionFailed(detail: "Private key does not support RSA-OAEP-SHA256 decryption")
        }
        guard let wrappedKeyData = Data(base64Encoded: envelope.rsaWrappedKeyBase64), !wrappedKeyData.isEmpty else {
            throw VaultError.rsaDecryptionFailed(detail: "Invalid base64 encoding in RSA-wrapped key")
        }

        var cfError: Unmanaged<CFError>?
        guard var decryptedDEKData = SecKeyCreateDecryptedData(
            privateKey,
            .rsaEncryptionOAEPSHA256,
            wrappedKeyData as CFData,
            &cfError
        ) as Data? else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "RSA-OAEP-SHA256 decryption failed"
            throw VaultError.rsaDecryptionFailed(detail: detail)
        }
        defer {
            decryptedDEKData.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress, buf.count > 0 {
                    _ = Darwin.memset_s(base, buf.count, 0, buf.count)
                }
            }
        }

        guard decryptedDEKData.count == aesKeyLength else {
            throw VaultError.rsaDecryptionFailed(
                detail: "Unwrapped vault DEK length invalid (\(decryptedDEKData.count) bytes; expected \(aesKeyLength))"
            )
        }

        let vaultDEK = SecureBytes(data: decryptedDEKData)
        var succeeded = false
        defer {
            if !succeeded {
                vaultDEK.wipe()
            }
        }

        // Verify public key fingerprint matches the supplied private key (when derivable).
        if let derivedPublicKey = SecKeyCopyPublicKey(privateKey),
           let publicDER = try? exportKeyDER(derivedPublicKey, isPrivate: false) {
            let actualFingerprint = hexEncode(SHA256.hash(data: publicDER))
            guard constantTimeEqual(
                Data(actualFingerprint.utf8),
                Data(envelope.publicKeyFingerprintSHA256.lowercased().utf8)
            ) else {
                throw VaultError.authenticationFailed
            }
        }

        guard let combinedMetadata = Data(base64Encoded: envelope.encryptedMetadataBase64),
              combinedMetadata.count >= (gcmNonceLength + gcmTagLength)
        else {
            throw VaultError.authenticationFailed
        }

        let nonce = combinedMetadata.prefix(gcmNonceLength)
        let tag = combinedMetadata.suffix(gcmTagLength)
        let ciphertext = combinedMetadata.dropFirst(gcmNonceLength).dropLast(gcmTagLength)
        let metadataBlob = EncryptedBlob(
            nonceBase64: nonce.base64EncodedString(),
            ciphertextBase64: ciphertext.base64EncodedString(),
            tagBase64: tag.base64EncodedString()
        )

        let recoveryAAD = rsaRecoveryMetadataAAD(
            version: envelope.version,
            keySizeBits: envelope.keySizeBits,
            vaultID: envelope.vaultID,
            fingerprint: envelope.publicKeyFingerprintSHA256
        )

        let metadataKey = try deriveRSARecoveryMetadataKey(from: vaultDEK, vaultID: envelope.vaultID)
        defer { metadataKey.wipe() }

        let metadata = try openAESGCM(blob: metadataBlob, key: metadataKey, aad: recoveryAAD)
        succeeded = true
        return (vaultDEK: vaultDEK, metadata: metadata)
    }

    /// Parses a PKCS#1 RSA private key from a PEM-armored string into an in-memory `SecKey`.
    public static func parseRSAPrivateKey(fromPEM pem: String) throws -> SecKey {
        var derData = try decodePEM(
            pem,
            allowedHeaders: ["RSA PRIVATE KEY", "PRIVATE KEY"],
            isPrivate: true
        )
        defer {
            derData.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress, buf.count > 0 {
                    _ = Darwin.memset_s(base, buf.count, 0, buf.count)
                }
            }
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]

        var cfError: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(derData as CFData, attributes as CFDictionary, &cfError) else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateWithData failed"
            throw VaultError.rsaDecryptionFailed(detail: "Invalid RSA private key PEM: \(detail)")
        }

        let keySizeBits = SecKeyGetBlockSize(key) * 8
        guard keySizeBits >= minimumRSAKeySizeBits else {
            throw VaultError.rsaDecryptionFailed(
                detail: "RSA private key size \(keySizeBits) bits is below minimum \(minimumRSAKeySizeBits) bits"
            )
        }
        return key
    }

    /// Parses a PKCS#1 (or X.509 SPKI) RSA public key from a PEM-armored string into an in-memory `SecKey`.
    public static func parseRSAPublicKey(fromPEM pem: String) throws -> SecKey {
        let derData = try decodePEM(
            pem,
            allowedHeaders: ["RSA PUBLIC KEY", "PUBLIC KEY"],
            isPrivate: false
        )

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]

        var cfError: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(derData as CFData, attributes as CFDictionary, &cfError) else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateWithData failed"
            throw VaultError.rsaEncryptionFailed(detail: "Invalid RSA public key PEM: \(detail)")
        }

        let keySizeBits = SecKeyGetBlockSize(key) * 8
        guard keySizeBits >= minimumRSAKeySizeBits else {
            throw VaultError.rsaEncryptionFailed(
                detail: "RSA public key size \(keySizeBits) bits is below minimum \(minimumRSAKeySizeBits) bits"
            )
        }
        return key
    }

    // MARK: - Private Helpers

    private static func deriveRSARecoveryMetadataKey(from vaultDEK: SecureBytes, vaultID: UUID) throws -> SecureBytes {
        guard !vaultDEK.isWiped, vaultDEK.count == aesKeyLength else {
            throw VaultError.cryptoFailure(detail: "Vault DEK unavailable for recovery metadata key derivation")
        }
        return try vaultDEK.withUnsafeBytes { dekBuffer in
            guard dekBuffer.count == aesKeyLength else {
                throw VaultError.cryptoFailure(detail: "Vault DEK unavailable")
            }
            let derived = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: dekBuffer),
                salt: Data(vaultID.uuidString.utf8),
                info: hkdfInfoRSARecoveryMetadata,
                outputByteCount: aesKeyLength
            )
            return derived.withUnsafeBytes { SecureBytes(unsafeBytes: $0) }
        }
    }

    private static func rsaRecoveryMetadataAAD(
        version: Int,
        keySizeBits: Int,
        vaultID: UUID,
        fingerprint: String
    ) -> Data {
        Data("macsweep:v\(version):rsa-\(keySizeBits)-recovery:\(vaultID.uuidString):\(fingerprint.lowercased())".utf8)
    }

    private static func exportKeyDER(_ key: SecKey, isPrivate: Bool) throws -> Data {
        var cfError: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &cfError) as Data? else {
            let detail = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCopyExternalRepresentation failed"
            if isPrivate {
                throw VaultError.rsaKeyGenerationFailed(detail: "Failed to export RSA private key: \(detail)")
            } else {
                throw VaultError.rsaEncryptionFailed(detail: "Failed to export RSA public key: \(detail)")
            }
        }
        return data
    }

    private static func formatPEM(der: Data, label: String) -> String {
        let base64 = der.base64EncodedString()
        var lines: [String] = ["-----BEGIN \(label)-----"]
        var index = base64.startIndex
        while index < base64.endIndex {
            let nextIndex = base64.index(index, offsetBy: 64, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<nextIndex]))
            index = nextIndex
        }
        lines.append("-----END \(label)-----")
        return lines.joined(separator: "\n")
    }

    private static func decodePEM(_ pem: String, allowedHeaders: [String], isPrivate: Bool) throws -> Data {
        let normalized = pem
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let lines = normalized
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map { $0.trimmingCharacters(in: .whitespaces) }

        guard lines.count >= 3,
              let firstLine = lines.first,
              let lastLine = lines.last
        else {
            if isPrivate {
                throw VaultError.rsaDecryptionFailed(detail: "Malformed PEM structure for RSA private key")
            } else {
                throw VaultError.rsaEncryptionFailed(detail: "Malformed PEM structure for RSA public key")
            }
        }

        var matchedHeader: String?
        for header in allowedHeaders {
            if firstLine == "-----BEGIN \(header)-----" && lastLine == "-----END \(header)-----" {
                matchedHeader = header
                break
            }
        }

        guard matchedHeader != nil else {
            if isPrivate {
                throw VaultError.rsaDecryptionFailed(detail: "Unexpected PEM header/footer for RSA private key")
            } else {
                throw VaultError.rsaEncryptionFailed(detail: "Unexpected PEM header/footer for RSA public key")
            }
        }

        let body = lines.dropFirst().dropLast().joined()
        guard let der = Data(base64Encoded: body, options: [.ignoreUnknownCharacters]), !der.isEmpty else {
            if isPrivate {
                throw VaultError.rsaDecryptionFailed(detail: "Invalid base64 payload in RSA private key PEM")
            } else {
                throw VaultError.rsaEncryptionFailed(detail: "Invalid base64 payload in RSA public key PEM")
            }
        }
        return der
    }

    private static func hexEncode<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        var result = ""
        result.reserveCapacity(64)
        for byte in bytes {
            let hi = byte >> 4
            let lo = byte & 0x0F
            result.append(hexChar(hi))
            result.append(hexChar(lo))
        }
        return result
    }

    private static func hexChar(_ nibble: UInt8) -> Character {
        switch nibble {
        case 0...9: return Character(UnicodeScalar(48 + UInt32(nibble))!)
        default: return Character(UnicodeScalar(87 + UInt32(nibble))!)
        }
    }
}
