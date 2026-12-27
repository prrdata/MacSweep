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
        if PathCanonicalizer.containsParentTraversalSegment(rawRoot) {
            return .blocked(.symlinkEscape(detail: "Allowed root contains explicit parent traversal '..': \(rawRoot)"))
        }

        let normRoot = PathCanonicalizer.normalizeExistingRoot(rawRoot)
        guard PathCanonicalizer.canonicalCompareKey(normRoot) != "/" else {
            return .blocked(.protectedRootDirectory(path: "/"))
        }

        let normPath = PathCanonicalizer.normalizeSystemPrefix(rawPath)
        if PathCanonicalizer.canonicalCompareKey(normPath) == PathCanonicalizer.canonicalCompareKey(normRoot) {
            return .blocked(.protectedRootDirectory(path: normRoot))
        }
        guard PathCanonicalizer.isStrictlyInside(path: normPath, root: normRoot),
              let components = Self.relativeComponents(of: normPath, inside: normRoot),
              let finalComponent = components.last, !finalComponent.isEmpty
        else {
            return .blocked(.outsideAllowedRoot(path: normPath))
        }

        let rootOpen = POSIXInspector.openDirectory(path: normRoot)
        let rootFD: Int32
        switch rootOpen {
        case .success(let fd):
            rootFD = fd
        case .failure(let err):
            if err.isSymlinkLoopOrNoFollow {
                return .blocked(.symlinkEscape(detail: "O_NOFOLLOW rejected symlink at allowed root '\(normRoot)'"))
            }
            if err.isNotFound { return .missing(path: normPath) }
            if err.isPermissionDenied { return .permissionDenied(path: normRoot, detail: err.description) }
            return .blocked(.invalidPath(detail: "Cannot open allowed root \(normRoot): \(err.description)"))
        }

        let canonicalRoot = POSIXInspector.pathForFD(rootFD).map { PathCanonicalizer.normalizeSystemPrefix($0) } ?? normRoot

        var currentFD = rootFD
        var currentPath = canonicalRoot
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
                currentPath = POSIXInspector.pathForFD(currentFD).map { PathCanonicalizer.normalizeSystemPrefix($0) } ?? nextPath
            }
        }

        // Now `currentFD` is pinned to the immediate parent directory with zero intermediate symlinks.
        let canonicalParent = POSIXInspector.pathForFD(currentFD).map { PathCanonicalizer.normalizeSystemPrefix($0) } ?? currentPath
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
            return .blocked(.unsupportedEntryType(detail: "Special file type at \(canonicalParent)/\(finalComponent)"))

        case .regularFile, .directory:
            let resolvedCanonical = Self.canonicalPathForDirectChild(
                dirFD: currentFD,
                canonicalParent: canonicalParent,
                name: finalComponent,
                isDataless: targetStat.isDataless
            )
            guard PathCanonicalizer.isStrictlyInside(path: resolvedCanonical, root: canonicalRoot) else {
                return .blocked(.symlinkEscape(detail: "Canonical path '\(resolvedCanonical)' escaped allowed root '\(canonicalRoot)'"))
            }
            return .valid(
                ValidatedPathInfo(
                    canonicalPath: resolvedCanonical,
                    allowedRoot: canonicalRoot,
                    stat: targetStat,
                    parentWritable: parentWritable,
                    isBrokenSymlink: false
                )
            )

        case .symlink:
            let canonicalLinkPath = canonicalParent + "/" + finalComponent
            let rawTarget: String
            switch POSIXInspector.readlinkAt(dirFD: currentFD, name: finalComponent) {
            case .success(let target):
                rawTarget = target
            case .failure(let err):
                if err.isPermissionDenied { return .permissionDenied(path: canonicalLinkPath, detail: err.description) }
                return .blocked(.symlinkEscape(detail: "Cannot readlink \(canonicalLinkPath): \(err.description)"))
            }

            let lexicalTarget = PathCanonicalizer.resolveLexicalSymlinkTarget(
                rawTarget: rawTarget,
                parentCanonicalPath: canonicalParent
            )

            // Probe whether the symlink target resolves cleanly or is dangling / circular.
            switch POSIXInspector.fstatatFollow(dirFD: currentFD, name: finalComponent) {
            case .success:
                // Target exists: resolve full chain and enforce strict root containment.
                guard let realTarget = POSIXInspector.realpathString(canonicalLinkPath).map({ PathCanonicalizer.normalizeSystemPrefix($0) }) else {
                    return .blocked(.symlinkEscape(detail: "Unable to resolve symlink target for \(canonicalLinkPath) -> \(rawTarget)"))
                }
                guard PathCanonicalizer.isStrictlyInside(path: lexicalTarget, root: canonicalRoot),
                      PathCanonicalizer.isStrictlyInside(path: realTarget, root: canonicalRoot)
                else {
                    return .blocked(.symlinkEscape(detail: "Symlink '\(canonicalLinkPath)' -> '\(rawTarget)' escapes allowed root '\(canonicalRoot)'"))
                }
                return .valid(
                    ValidatedPathInfo(
                        canonicalPath: canonicalLinkPath,
                        allowedRoot: canonicalRoot,
                        stat: targetStat,
                        parentWritable: parentWritable,
                        isBrokenSymlink: false,
                        symlinkRawTarget: rawTarget,
                        symlinkResolvedTarget: realTarget
                    )
                )

            case .failure(let err):
                if err.isSymlinkLoopOrNoFollow {
                    return .blocked(.symlinkEscape(detail: "Circular symlink loop at '\(canonicalLinkPath)' -> '\(rawTarget)'"))
                }
                if err.isPermissionDenied {
                    return .permissionDenied(path: canonicalLinkPath, detail: err.description)
                }
                if err.isNotFound {
                    // Dangling / unresolved symlink.
                    // Unresolved symlinks whose lexical target escapes the allowed root are ALWAYS hard-blocked.
                    guard PathCanonicalizer.isStrictlyInside(path: lexicalTarget, root: canonicalRoot) else {
                        return .blocked(
                            .symlinkEscape(
                                detail: "Unresolved symlink '\(canonicalLinkPath)' -> '\(rawTarget)' escapes target root '\(canonicalRoot)'"
                            )
                        )
                    }
                    // Resolve any existing intermediate parent segments of `lexicalTarget` via O_NOFOLLOW
                    // so `escape_dir/missing` where `escape_dir -> /etc` is hard-blocked even when dangling.
                    if let parentBlock = Self.verifyDanglingTargetParents(
                        lexicalTarget: lexicalTarget,
                        canonicalRoot: canonicalRoot,
                        linkPath: canonicalLinkPath
                    ) {
                        return parentBlock
                    }
                    guard allowBrokenSymlink else {
                        return .blocked(
                            .symlinkEscape(
                                detail: "Unresolved symlink '\(canonicalLinkPath)' -> '\(rawTarget)' is not permitted for this action"
                            )
                        )
                    }
                    return .valid(
                        ValidatedPathInfo(
                            canonicalPath: canonicalLinkPath,
                            allowedRoot: canonicalRoot,
                            stat: targetStat,
                            parentWritable: parentWritable,
                            isBrokenSymlink: true,
                            symlinkRawTarget: rawTarget,
                            symlinkResolvedTarget: lexicalTarget
                        )
                    )
                }
                return .blocked(.symlinkEscape(detail: "Symlink resolution failed for \(canonicalLinkPath): \(err.description)"))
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
        guard !rawRoot.isEmpty, !rawRoot.contains("\0"), rawRoot.hasPrefix("/") else {
            return .failure(.blocked(.invalidPath(detail: "Allowed root must be a non-empty absolute path")))
        }
        if PathCanonicalizer.containsParentTraversalSegment(rawDestination) {
            return .failure(.blocked(.symlinkEscape(detail: "Restore path contains '..': \(rawDestination)")))
        }
        if PathCanonicalizer.containsParentTraversalSegment(rawRoot) {
            return .failure(.blocked(.symlinkEscape(detail: "Allowed root contains '..': \(rawRoot)")))
        }

        let normRoot = PathCanonicalizer.normalizeExistingRoot(rawRoot)
        guard PathCanonicalizer.canonicalCompareKey(normRoot) != "/" else {
            return .failure(.blocked(.protectedRootDirectory(path: "/")))
        }

        let normDest = PathCanonicalizer.normalizeSystemPrefix(rawDestination)
        guard PathCanonicalizer.isStrictlyInside(path: normDest, root: normRoot),
              let components = Self.relativeComponents(of: normDest, inside: normRoot),
              let finalComponent = components.last, !finalComponent.isEmpty
        else {
            return .failure(.blocked(.outsideAllowedRoot(path: normDest)))
        }

        let rootFD: Int32
        switch POSIXInspector.openDirectory(path: normRoot) {
        case .success(let fd):
            rootFD = fd
        case .failure(let err):
            if err.isSymlinkLoopOrNoFollow {
                return .failure(.blocked(.symlinkEscape(detail: "Allowed root '\(normRoot)' is a symlink")))
            }
            if err.isPermissionDenied { return .failure(.permissionDenied(path: normRoot, detail: err.description)) }
            return .failure(.undoRestoreFailed(detail: "Allowed root '\(normRoot)' is unavailable: \(err.description)"))
        }

        let canonicalRoot = POSIXInspector.pathForFD(rootFD).map { PathCanonicalizer.normalizeSystemPrefix($0) } ?? normRoot

        var currentFD = rootFD
        var currentPath = canonicalRoot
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
                currentPath = POSIXInspector.pathForFD(currentFD).map { PathCanonicalizer.normalizeSystemPrefix($0) } ?? nextPath
            }
        }

        let canonicalParent = POSIXInspector.pathForFD(currentFD).map { PathCanonicalizer.normalizeSystemPrefix($0) } ?? currentPath
        let canonicalDest = canonicalParent + "/" + finalComponent

        guard POSIXInspector.isDirectoryWritableAndSearchable(dirFD: currentFD) else {
            return .failure(.permissionDenied(path: canonicalParent, detail: "Restore parent directory is not writable"))
        }

        // Destination MUST NOT exist (never overwrite a file created after Trash move).
        switch POSIXInspector.fstatatNoFollow(dirFD: currentFD, name: finalComponent) {
        case .success:
            return .failure(.undoDestinationAlreadyExists(originalPath: canonicalDest))
        case .failure(let err) where err.isNotFound:
            return .success(canonicalDest)
        case .failure(let err):
            if err.isPermissionDenied {
                return .failure(.permissionDenied(path: canonicalDest, detail: err.description))
            }
            return .failure(.undoRestoreFailed(detail: "Cannot inspect restore destination: \(err.description)"))
        }
    }

    // MARK: - Private Helpers

    /// Splits `path` relative to `root` by path component arrays (APFS case- and Unicode-normalization safe,
    /// avoiding brittle UTF-8/Character count slicing).
    private static func relativeComponents(of path: String, inside root: String) -> [String]? {
        let rootParts = root.split(separator: "/").map(String.init)
        let pathParts = path.split(separator: "/").map(String.init)
        guard pathParts.count > rootParts.count else { return nil }
        for idx in 0..<rootParts.count {
            let rKey = rootParts[idx].precomposedStringWithCanonicalMapping.lowercased()
            let pKey = pathParts[idx].precomposedStringWithCanonicalMapping.lowercased()
            guard rKey == pKey else { return nil }
        }
        return Array(pathParts.dropFirst(rootParts.count))
    }

    /// Queries the kernel for the true on-disk casing of a direct regular-file or directory child using
    /// `openat(O_EVTONLY | O_NOFOLLOW | O_CLOEXEC)` + `F_GETPATH` without triggering cloud file hydration.
    private static func canonicalPathForDirectChild(
        dirFD: Int32,
        canonicalParent: String,
        name: String,
        isDataless: Bool
    ) -> String {
        let fallback = canonicalParent + "/" + name
        guard !isDataless else { return fallback }
        let fd: Int32 = name.withCString { cName in
            Darwin.openat(dirFD, cName, O_EVTONLY | O_NOFOLLOW | O_CLOEXEC)
        }
        guard fd >= 0 else { return fallback }
        defer { Darwin.close(fd) }
        guard let kernelPath = POSIXInspector.pathForFD(fd) else { return fallback }
        return PathCanonicalizer.normalizeSystemPrefix(kernelPath)
    }

    /// Walks existing path segments of a dangling symlink's `lexicalTarget` inside `canonicalRoot` using `O_NOFOLLOW`.
    /// Blocks immediately if any existing intermediate or target segment is itself a symlink (e.g., `escape_dir/missing` where `escape_dir -> /etc`).
    private static func verifyDanglingTargetParents(
        lexicalTarget: String,
        canonicalRoot: String,
        linkPath: String
    ) -> SymlinkValidationResult? {
        guard let targetComponents = relativeComponents(of: lexicalTarget, inside: canonicalRoot),
              !targetComponents.isEmpty
        else {
            return .blocked(.symlinkEscape(detail: "Unresolved symlink '\(linkPath)' target falls outside '\(canonicalRoot)'"))
        }

        let startFD: Int32
        switch POSIXInspector.openDirectory(path: canonicalRoot) {
        case .success(let fd):
            startFD = fd
        case .failure(let err):
            return .blocked(.symlinkEscape(detail: "Cannot verify dangling symlink root '\(canonicalRoot)': \(err.description)"))
        }

        var walkFD = startFD
        var walkPath = canonicalRoot
        defer { Darwin.close(walkFD) }

        for (index, comp) in targetComponents.enumerated() {
            let stepPath = walkPath + "/" + comp
            switch POSIXInspector.fstatatNoFollow(dirFD: walkFD, name: comp) {
            case .failure(let err) where err.isNotFound:
                // Reached the first non-existent segment without traversing any symlink: safe within root.
                return nil
            case .failure(let err):
                return .blocked(
                    .symlinkEscape(
                        detail: "Cannot verify intermediate segment '\(stepPath)' of dangling symlink '\(linkPath)': \(err.description)"
                    )
                )
            case .success(let st):
                if st.entryType == .symlink {
                    return .blocked(
                        .symlinkEscape(
                            detail: "Unresolved symlink '\(linkPath)' traverses symlink component '\(stepPath)'"
                        )
                    )
                }
                if st.entryType == .directory {
                    let isLast = (index == targetComponents.count - 1)
                    if isLast { return nil }
                    switch POSIXInspector.openDirectoryNoFollow(dirFD: walkFD, name: comp) {
                    case .success(let nextFD):
                        Darwin.close(walkFD)
                        walkFD = nextFD
                        walkPath = stepPath
                    case .failure(let err) where err.isNotFound:
                        return nil
                    case .failure(let err):
                        return .blocked(
                            .symlinkEscape(
                                detail: "O_NOFOLLOW rejected intermediate directory '\(stepPath)' for dangling symlink '\(linkPath)': \(err.description)"
                            )
                        )
                    }
                } else {
                    // Non-directory existing file cannot redirect traversal outside root.
                    return nil
                }
            }
        }
        return nil
    }
}
