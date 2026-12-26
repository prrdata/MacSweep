import Foundation

/// Performs pre-Trash TOCTOU (Time-of-Check to Time-of-Use) re-validation right before any mutation.
public struct TOCTOUValidator: Sendable {
    public let blocklist: HardBlocklist
    public let symlinkGuard: SymlinkGuard

    public init(blocklist: HardBlocklist, symlinkGuard: SymlinkGuard = SymlinkGuard()) {
        self.blocklist = blocklist
        self.symlinkGuard = symlinkGuard
    }

    /// Re-verifies blocklist rules, symlink containment, parent writability, and POSIX identity
    /// (`dev`, `ino`, `entryType`, `size`, `mtime`) against the item's scan-time fingerprint.
    public func revalidateForTrash(item: ScanItem) -> Result<ValidatedPathInfo, SafetyError> {
        if item.isReadOnlyIndex {
            return .failure(.blocked(.readOnlyIndexItem))
        }

        if let existingBlock = item.blockReason {
            return .failure(.blocked(existingBlock))
        }

        guard let expected = item.fingerprint else {
            return .failure(.missingFingerprint(path: item.path))
        }

        // 1. Pre-traversal static/running-app blocklist check.
        if let preBlock = blocklist.evaluate(
            path: item.path,
            stat: nil,
            associatedBundleID: item.associatedBundleID,
            associatedBundleIDs: item.associatedBundleIDs
        ) {
            return .failure(.blocked(preBlock))
        }

        // 2. Full O_NOFOLLOW component walk & symlink-escape check from allowedRoot.
        let allowBrokenSymlink = (item.category == .brokenSymlink)
        let validated: ValidatedPathInfo
        switch symlinkGuard.validate(
            path: item.path,
            allowedRoot: item.allowedRoot,
            allowBrokenSymlink: allowBrokenSymlink
        ) {
        case .valid(let info):
            validated = info
        case .blocked(let reason):
            return .failure(.blocked(reason))
        case .missing(let missingPath):
            return .failure(.itemNotFound(path: missingPath))
        case .permissionDenied(let deniedPath, let detail):
            return .failure(.permissionDenied(path: deniedPath, detail: detail))
        }

        // 3. Post-lstat blocklist check (catches SIP/immutable flags and canonicalized path checks).
        if let postBlock = blocklist.evaluate(
            path: validated.canonicalPath,
            stat: validated.stat,
            associatedBundleID: item.associatedBundleID,
            associatedBundleIDs: item.associatedBundleIDs
        ) {
            return .failure(.blocked(postBlock))
        }

        // If item itself is a symlink pointing inside root, ensure its target is also not blocklisted.
        if let targetPath = validated.symlinkResolvedTarget,
           let targetBlock = blocklist.evaluate(path: targetPath, stat: nil, associatedBundleID: nil) {
            return .failure(.blocked(targetBlock))
        }

        // 4. Verify parent directory writability so read-only dirs report structured permissionDenied.
        guard validated.parentWritable else {
            return .failure(.permissionDenied(
                path: validated.canonicalPath,
                detail: "Parent directory lacks write/execute permission"
            ))
        }

        // 5. TOCTOU fingerprint identity verification.
        let actual = validated.stat
        if actual.deviceID != expected.deviceID || actual.inode != expected.inode {
            return .failure(.toctouMismatch(
                path: validated.canonicalPath,
                detail: "Inode/device changed since scan (expected dev=\(expected.deviceID)/ino=\(expected.inode), got dev=\(actual.deviceID)/ino=\(actual.inode))"
            ))
        }

        if actual.entryType != expected.entryType {
            return .failure(.toctouMismatch(
                path: validated.canonicalPath,
                detail: "Entry type changed since scan (expected \(expected.entryType.rawValue), got \(actual.entryType.rawValue))"
            ))
        }

        if actual.mtimeSeconds != expected.mtimeSeconds || actual.mtimeNanoseconds != expected.mtimeNanoseconds {
            return .failure(.toctouMismatch(
                path: validated.canonicalPath,
                detail: "Modification timestamp changed since scan"
            ))
        }

        if expected.entryType == .regularFile || expected.entryType == .symlink {
            if actual.sizeBytes != expected.statSizeBytes {
                return .failure(.toctouMismatch(
                    path: validated.canonicalPath,
                    detail: "Byte size changed since scan (expected \(expected.statSizeBytes), got \(actual.sizeBytes))"
                ))
            }
        }

        return .success(validated)
    }
}
