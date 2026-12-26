import Darwin
import Foundation

/// Verified result produced by `SymlinkGuard` after a full `O_NOFOLLOW` component walk.
public struct ValidatedPathInfo: Sendable, Equatable {
    public let canonicalPath: String
    public let allowedRoot: String
    public let stat: POSIXStatInfo
    public let parentWritable: Bool
    public let isBrokenSymlink: Bool
    public let symlinkRawTarget: String?
    public let symlinkResolvedTarget: String?

    public init(
        canonicalPath: String,
        allowedRoot: String,
        stat: POSIXStatInfo,
        parentWritable: Bool,
        isBrokenSymlink: Bool,
        symlinkRawTarget: String? = nil,
        symlinkResolvedTarget: String? = nil
    ) {
        self.canonicalPath = canonicalPath
        self.allowedRoot = allowedRoot
        self.stat = stat
        self.parentWritable = parentWritable
        self.isBrokenSymlink = isBrokenSymlink
        self.symlinkRawTarget = symlinkRawTarget
        self.symlinkResolvedTarget = symlinkResolvedTarget
    }
}

/// Outcome of validating a filesystem path against symlink escapes and root containment.
public enum SymlinkValidationResult: Sendable, Equatable {
    case valid(ValidatedPathInfo)
    case blocked(SafetyBlockReason)
    case missing(path: String)
    case permissionDenied(path: String, detail: String)
}

/// Enforces strict root containment and prevents symlink escape attacks via component-by-component
/// `openat(..., O_NOFOLLOW | O_DIRECTORY)` and `fstatat(..., AT_SYMLINK_NOFOLLOW)` traversal.
public struct SymlinkGuard: Sendable {
    public init() {}

    /// Validates that `rawPath` lies strictly inside `allowedRoot` with zero intermediate symlinks
    /// and zero symlink escapes (resolved or unresolved).
    public func validate(
        path rawPath: String,
        allowedRoot rawRoot: String,
        allowBrokenSymlink: Bool = false
    ) -> SymlinkValidationResult {
        guard !rawPath.isEmpty, !rawPath.contains("\0"), rawPath.hasPrefix("/") else {
            return .blocked(.invalidPath(detail: "Path must be a non-empty absolute path"))
        }
        guard !rawRoot.isEmpty, !rawRoot.contains("\0"), rawRoot.hasPrefix("/") else {
            return .blocked(.invalidPath(detail: "Allowed root must be a non-empty absolute path"))
        }
        if PathCanonicalizer.containsParentTraversalSegment(rawPath) {
            return .blocked(.symlinkEscape(detail: "Path contains explicit parent traversal '..': \(rawPath)"))
        }

        let normRoot = PathCanonicalizer.normalizeExistingRoot(rawRoot)
        guard normRoot != "/" else {
            return .blocked(.protectedRootDirectory(path: "/"))
        }

        let normPath = PathCanonicalizer.normalizeSystemPrefix(rawPath)
        if normPath == normRoot {
            return .blocked(.protectedRootDirectory(path: normRoot))
        }
        guard PathCanonicalizer.isStrictlyInside(path: normPath, root: normRoot) else {
            return .blocked(.outsideAllowedRoot(path: normPath))
        }

        let relative = String(normPath.dropFirst(normRoot.count + 1))
        let components = relative.split(separator: "/").map(String.init)
        guard let finalComponent = components.last, !finalComponent.isEmpty else {
            return .blocked(.invalidPath(detail: "Empty relative path inside root \(normRoot)"))
        }

        let rootOpen = POSIXInspector.openDirectory(path: normRoot)
        let rootFD: Int32
        switch rootOpen {
        case .success(let fd):
            rootFD = fd
        case .failure(let err):
            if err.isNotFound { return .missing(path: normPath) }
            if err.isPermissionDenied { return .permissionDenied(path: normRoot, detail: err.description) }
            return .blocked(.invalidPath(detail: "Cannot open allowed root \(normRoot): \(err.description)"))
        }

        var currentFD = rootFD
        var currentPath = normRoot
        defer { Darwin.close(currentFD) }

        // Walk intermediate parent directories strictly with O_NOFOLLOW.
        for component in components.dropLast() {
            let nextPath = currentPath + "/" + component
            switch POSIXInspector.fstatatNoFollow(dirFD: currentFD, name: component) {
            case .failure(let err):
                if err.isNotFound { return .missing(path: normPath) }
                if err.isPermissionDenied { return .permissionDenied(path: nextPath, detail: err.description) }
                return .blocked(.invalidPath(detail: "lstat failed on intermediate component \(nextPath): \(err.description)"))
            case .success(let st):
                if st.entryType == .symlink {
                    return .blocked(.symlinkEscape(detail: "Intermediate directory component '\(nextPath)' is a symlink"))
                }
                if st.entryType != .directory {
                    return .blocked(.invalidPath(detail: "Intermediate component '\(nextPath)' is not a directory"))
                }
            }

            switch POSIXInspector.openDirectoryNoFollow(dirFD: currentFD, name: component) {
            case .failure(let err):
                if err.isSymlinkLoopOrNoFollow {
                    return .blocked(.symlinkEscape(detail: "O_NOFOLLOW rejected symlink at intermediate directory '\(nextPath)'"))
                }
                if err.isNotFound { return .missing(path: normPath) }
                if err.isPermissionDenied { return .permissionDenied(path: nextPath, detail: err.description) }
                return .blocked(.invalidPath(detail: "Cannot open intermediate directory '\(nextPath)': \(err.description)"))
            case .success(let nextFD):
                Darwin.close(currentFD)
                currentFD = nextFD
                currentPath = nextPath
            }
        }

        // Now `currentFD` is pinned to the immediate parent directory with zero intermediate symlinks.
        let parentWritable = POSIXInspector.isDirectoryWritableAndSearchable(dirFD: currentFD)

        let targetStat: POSIXStatInfo
        switch POSIXInspector.fstatatNoFollow(dirFD: currentFD, name: finalComponent) {
        case .success(let st):
            targetStat = st
        case .failure(let err):
            if err.isNotFound { return .missing(path: normPath) }
            if err.isPermissionDenied { return .permissionDenied(path: normPath, detail: err.description) }
            return .blocked(.invalidPath(detail: "fstatat failed for \(normPath): \(err.description)"))
        }

        switch targetStat.entryType {
        case .other:
            return .blocked(.unsupportedEntryType(detail: "Special file type at \(normPath)"))

        case .regularFile, .directory:
            return .valid(
                ValidatedPathInfo(
                    canonicalPath: normPath,
                    allowedRoot: normRoot,
                    stat: targetStat,
                    parentWritable: parentWritable,
                    isBrokenSymlink: false
                )
            )

        case .symlink:
            let rawTarget: String
            switch POSIXInspector.readlinkAt(dirFD: currentFD, name: finalComponent) {
            case .success(let target):
                rawTarget = target
            case .failure(let err):
                if err.isPermissionDenied { return .permissionDenied(path: normPath, detail: err.description) }
                return .blocked(.symlinkEscape(detail: "Cannot readlink \(normPath): \(err.description)"))
            }

            let lexicalTarget = PathCanonicalizer.resolveLexicalSymlinkTarget(
                rawTarget: rawTarget,
                parentCanonicalPath: currentPath
            )

            // Probe whether the symlink target resolves cleanly or is dangling / circular.
            switch POSIXInspector.fstatatFollow(dirFD: currentFD, name: finalComponent) {
            case .success:
                // Target exists: resolve full chain and enforce strict root containment.
                guard let realTarget = POSIXInspector.realpathString(normPath).map({ PathCanonicalizer.normalizeSystemPrefix($0) }) else {
                    return .blocked(.symlinkEscape(detail: "Unable to resolve symlink target for \(normPath) -> \(rawTarget)"))
                }
                guard PathCanonicalizer.isStrictlyInside(path: lexicalTarget, root: normRoot),
                      PathCanonicalizer.isStrictlyInside(path: realTarget, root: normRoot)
                else {
                    return .blocked(.symlinkEscape(detail: "Symlink '\(normPath)' -> '\(rawTarget)' escapes allowed root '\(normRoot)'"))
                }
                return .valid(
                    ValidatedPathInfo(
                        canonicalPath: normPath,
                        allowedRoot: normRoot,
                        stat: targetStat,
                        parentWritable: parentWritable,
                        isBrokenSymlink: false,
                        symlinkRawTarget: rawTarget,
                        symlinkResolvedTarget: realTarget
                    )
                )

            case .failure(let err):
                if err.isSymlinkLoopOrNoFollow {
                    return .blocked(.symlinkEscape(detail: "Circular symlink loop at '\(normPath)' -> '\(rawTarget)'"))
                }
                if err.isPermissionDenied {
                    return .permissionDenied(path: normPath, detail: err.description)
                }
                if err.isNotFound {
                    // Dangling / unresolved symlink.
                    // Unresolved symlinks whose target escapes the allowed root are ALWAYS hard-blocked.
                    guard PathCanonicalizer.isStrictlyInside(path: lexicalTarget, root: normRoot) else {
                        return .blocked(
                            .symlinkEscape(
                                detail: "Unresolved symlink '\(normPath)' -> '\(rawTarget)' escapes target root '\(normRoot)'"
                            )
                        )
                    }
                    guard allowBrokenSymlink else {
                        return .blocked(
                            .symlinkEscape(
                                detail: "Unresolved symlink '\(normPath)' -> '\(rawTarget)' is not permitted for this action"
                            )
                        )
                    }
                    return .valid(
                        ValidatedPathInfo(
                            canonicalPath: normPath,
                            allowedRoot: normRoot,
                            stat: targetStat,
                            parentWritable: parentWritable,
                            isBrokenSymlink: true,
                            symlinkRawTarget: rawTarget,
                            symlinkResolvedTarget: lexicalTarget
                        )
                    )
                }
                return .blocked(.symlinkEscape(detail: "Symlink resolution failed for \(normPath): \(err.description)"))
            }
        }
    }

    /// Validates that `destinationPath`'s parent chain inside `allowedRoot` contains zero symlinks,
    /// is writable, and that `destinationPath` itself does NOT currently exist (safe Undo target).
    public func validateRestoreDestination(
        path rawDestination: String,
        allowedRoot rawRoot: String
    ) -> Result<String, SafetyError> {
        guard !rawDestination.isEmpty, !rawDestination.contains("\0"), rawDestination.hasPrefix("/") else {
            return .failure(.blocked(.invalidPath(detail: "Invalid restore destination path")))
        }
        if PathCanonicalizer.containsParentTraversalSegment(rawDestination) {
            return .failure(.blocked(.symlinkEscape(detail: "Restore path contains '..': \(rawDestination)")))
        }

        let normRoot = PathCanonicalizer.normalizeExistingRoot(rawRoot)
        let normDest = PathCanonicalizer.normalizeSystemPrefix(rawDestination)
        guard PathCanonicalizer.isStrictlyInside(path: normDest, root: normRoot) else {
            return .failure(.blocked(.outsideAllowedRoot(path: normDest)))
        }

        let relative = String(normDest.dropFirst(normRoot.count + 1))
        let components = relative.split(separator: "/").map(String.init)
        guard let finalComponent = components.last, !finalComponent.isEmpty else {
            return .failure(.blocked(.invalidPath(detail: "Empty restore target name")))
        }

        let rootFD: Int32
        switch POSIXInspector.openDirectory(path: normRoot) {
        case .success(let fd):
            rootFD = fd
        case .failure(let err):
            if err.isPermissionDenied { return .failure(.permissionDenied(path: normRoot, detail: err.description)) }
            return .failure(.undoRestoreFailed(detail: "Allowed root '\(normRoot)' is unavailable: \(err.description)"))
        }

        var currentFD = rootFD
        var currentPath = normRoot
        defer { Darwin.close(currentFD) }

        for component in components.dropLast() {
            let nextPath = currentPath + "/" + component
            switch POSIXInspector.fstatatNoFollow(dirFD: currentFD, name: component) {
            case .failure(let err):
                if err.isPermissionDenied { return .failure(.permissionDenied(path: nextPath, detail: err.description)) }
                return .failure(.undoRestoreFailed(detail: "Parent directory missing at '\(nextPath)': \(err.description)"))
            case .success(let st):
                if st.entryType == .symlink {
                    return .failure(.blocked(.symlinkEscape(detail: "Restore parent '\(nextPath)' is a symlink")))
                }
                if st.entryType != .directory {
                    return .failure(.undoRestoreFailed(detail: "Restore parent '\(nextPath)' is not a directory"))
                }
            }

            switch POSIXInspector.openDirectoryNoFollow(dirFD: currentFD, name: component) {
            case .failure(let err):
                if err.isSymlinkLoopOrNoFollow {
                    return .failure(.blocked(.symlinkEscape(detail: "Restore parent '\(nextPath)' is a symlink")))
                }
                if err.isPermissionDenied { return .failure(.permissionDenied(path: nextPath, detail: err.description)) }
                return .failure(.undoRestoreFailed(detail: "Cannot open restore parent '\(nextPath)': \(err.description)"))
            case .success(let nextFD):
                Darwin.close(currentFD)
                currentFD = nextFD
                currentPath = nextPath
            }
        }

        guard POSIXInspector.isDirectoryWritableAndSearchable(dirFD: currentFD) else {
            return .failure(.permissionDenied(path: currentPath, detail: "Restore parent directory is not writable"))
        }

        // Destination MUST NOT exist (never overwrite a file created after Trash move).
        switch POSIXInspector.fstatatNoFollow(dirFD: currentFD, name: finalComponent) {
        case .success:
            return .failure(.undoDestinationAlreadyExists(originalPath: normDest))
        case .failure(let err) where err.isNotFound:
            return .success(normDest)
        case .failure(let err):
            if err.isPermissionDenied {
                return .failure(.permissionDenied(path: normDest, detail: err.description))
            }
            return .failure(.undoRestoreFailed(detail: "Cannot inspect restore destination: \(err.description)"))
        }
    }
}
