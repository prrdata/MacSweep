import Foundation

/// Normalizes macOS filesystem paths lexically without blindly dereferencing user symlinks.
public enum PathCanonicalizer {
    /// Normalizes top-level macOS system symlinks (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`),
    /// strips APFS firmlink data-volume prefix `/System/Volumes/Data` ONLY for user/app data roots (`/Users`, `/Applications`),
    /// and collapses redundant slashes without following symlinks inside target roots.
    public static func normalizeSystemPrefix(_ rawPath: String) -> String {
        guard !rawPath.isEmpty else { return rawPath }

        let standardized = URL(fileURLWithPath: rawPath).standardizedFileURL.path
        var trimmed: String
        if standardized.count > 1 && standardized.hasSuffix("/") {
            trimmed = String(standardized.dropLast())
        } else {
            trimmed = standardized
        }

        // Strip `/System/Volumes/Data` ONLY when pointing to firmlinked user/app data paths
        // (`/Users`, `/Applications`), keeping `/System` and `/System/Volumes/...` itself protected.
        if let dataPrefixRange = trimmed.range(
            of: "/System/Volumes/Data/",
            options: [.anchored, .caseInsensitive]
        ) {
            let remainder = "/" + String(trimmed[dataPrefixRange.upperBound...])
            let isUserOrAppData =
                remainder.caseInsensitiveCompare("/Users") == .orderedSame
                || remainder.range(of: "/Users/", options: [.anchored, .caseInsensitive]) != nil
                || remainder.caseInsensitiveCompare("/Applications") == .orderedSame
                || remainder.range(of: "/Applications/", options: [.anchored, .caseInsensitive]) != nil
            if isUserOrAppData {
                trimmed = remainder
            }
        }

        // Case-insensitively normalize macOS top-level symlinks `/var`, `/tmp`, `/etc` -> `/private/...`.
        if trimmed.caseInsensitiveCompare("/var") == .orderedSame {
            return "/private/var"
        }
        if let range = trimmed.range(of: "/var/", options: [.anchored, .caseInsensitive]) {
            return "/private/var/" + trimmed[range.upperBound...]
        }
        if trimmed.caseInsensitiveCompare("/tmp") == .orderedSame {
            return "/private/tmp"
        }
        if let range = trimmed.range(of: "/tmp/", options: [.anchored, .caseInsensitive]) {
            return "/private/tmp/" + trimmed[range.upperBound...]
        }
        if trimmed.caseInsensitiveCompare("/etc") == .orderedSame {
            return "/private/etc"
        }
        if let range = trimmed.range(of: "/etc/", options: [.anchored, .caseInsensitive]) {
            return "/private/etc/" + trimmed[range.upperBound...]
        }

        return trimmed
    }

    /// Returns a Unicode-normalized (NFC), lowercased comparison key matching APFS case-insensitive semantics.
    public static func canonicalCompareKey(_ path: String) -> String {
        normalizeSystemPrefix(path).precomposedStringWithCanonicalMapping.lowercased()
    }

    /// Resolves a declared scan root directory using `realpath` if it exists on disk,
    /// falling back to `normalizeSystemPrefix` if it does not yet exist.
    public static func normalizeExistingRoot(_ rawRoot: String) -> String {
        if let real = POSIXInspector.realpathString(rawRoot) {
            return normalizeSystemPrefix(real)
        }
        return normalizeSystemPrefix(rawRoot)
    }

    /// Returns `true` if `rawPath` contains explicit parent-traversal (`..`) path segments.
    public static func containsParentTraversalSegment(_ rawPath: String) -> Bool {
        rawPath.split(separator: "/").contains("..")
    }

    /// Returns `true` iff `candidate` is strictly inside `root` (never equal to `root`, never sibling prefix match),
    /// using APFS case-insensitive canonical comparison.
    public static func isStrictlyInside(path candidate: String, root: String) -> Bool {
        let normCandidate = canonicalCompareKey(candidate)
        let normRoot = canonicalCompareKey(root)
        guard !normRoot.isEmpty, normRoot != "/" else { return false }
        return normCandidate.hasPrefix(normRoot + "/") && normCandidate != normRoot
    }

    /// Returns `true` if `candidate` equals `prefix` or is strictly inside `prefix`,
    /// using APFS case-insensitive canonical comparison.
    public static func isEqualOrInside(path candidate: String, prefix: String) -> Bool {
        let normCandidate = canonicalCompareKey(candidate)
        let normPrefix = canonicalCompareKey(prefix)
        if normPrefix == "/" { return normCandidate == "/" }
        return normCandidate == normPrefix || normCandidate.hasPrefix(normPrefix + "/")
    }

    /// Lexically resolves a symlink's raw `readlink` target relative to its parent directory without touching the filesystem.
    public static func resolveLexicalSymlinkTarget(rawTarget: String, parentCanonicalPath: String) -> String {
        let combined: String
        if rawTarget.hasPrefix("/") {
            combined = rawTarget
        } else {
            let cleanParent = parentCanonicalPath.hasSuffix("/") ? String(parentCanonicalPath.dropLast()) : parentCanonicalPath
            combined = cleanParent + "/" + rawTarget
        }
        return normalizeSystemPrefix(combined)
    }
}
