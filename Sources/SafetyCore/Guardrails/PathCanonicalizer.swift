import Foundation

/// Normalizes macOS filesystem paths lexically without blindly dereferencing user symlinks.
public enum PathCanonicalizer {
    /// Normalizes top-level macOS system symlinks (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`)
    /// and collapses redundant slashes without following symlinks inside target roots.
    public static func normalizeSystemPrefix(_ rawPath: String) -> String {
        guard !rawPath.isEmpty else { return rawPath }

        let standardized = URL(fileURLWithPath: rawPath).standardizedFileURL.path
        let trimmed: String
        if standardized.count > 1 && standardized.hasSuffix("/") {
            trimmed = String(standardized.dropLast())
        } else {
            trimmed = standardized
        }

        if trimmed == "/var" { return "/private/var" }
        if trimmed.hasPrefix("/var/") { return "/private" + trimmed }
        if trimmed == "/tmp" { return "/private/tmp" }
        if trimmed.hasPrefix("/tmp/") { return "/private" + trimmed }
        if trimmed == "/etc" { return "/private/etc" }
        if trimmed.hasPrefix("/etc/") { return "/private" + trimmed }

        return trimmed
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

    /// Returns `true` iff `candidate` is strictly inside `root` (never equal to `root`, never sibling prefix match).
    public static func isStrictlyInside(path candidate: String, root: String) -> Bool {
        let normCandidate = normalizeSystemPrefix(candidate)
        let normRoot = normalizeSystemPrefix(root)
        guard !normRoot.isEmpty, normRoot != "/" else { return false }
        return normCandidate.hasPrefix(normRoot + "/") && normCandidate != normRoot
    }

    /// Returns `true` if `candidate` equals `prefix` or is strictly inside `prefix`.
    public static func isEqualOrInside(path candidate: String, prefix: String) -> Bool {
        let normCandidate = normalizeSystemPrefix(candidate)
        let normPrefix = normalizeSystemPrefix(prefix)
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
