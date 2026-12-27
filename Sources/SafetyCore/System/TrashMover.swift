import Darwin
import Foundation

/// Abstraction for moving items to Trash and restoring them during Undo.
/// Never implements permanent deletion (`removeItem`).
public protocol TrashMover: Sendable {
    func moveToTrash(at url: URL) throws -> URL
    func restoreFromTrash(trashURL: URL, to originalURL: URL) throws
}

/// Atomically restores an item from Trash without ever silently overwriting an existing destination,
/// using macOS `renamex_np(..., RENAME_EXCL)` with a safe cross-volume (`EXDEV`) fallback.
private func atomicRestoreNoOverwrite(from trashURL: URL, to originalURL: URL) throws {
    let srcPath = trashURL.path
    let dstPath = originalURL.path

    let (rc, err): (Int32, Int32) = srcPath.withCString { cSrc in
        dstPath.withCString { cDst in
            let r = Darwin.renamex_np(cSrc, cDst, UInt32(RENAME_EXCL))
            return (r, r == 0 ? 0 : errno)
        }
    }
    if rc == 0 {
        return
    }
    if err == EEXIST {
        throw SafetyError.undoDestinationAlreadyExists(originalPath: dstPath)
    }
    if err == ENOENT {
        if case .failure(let statErr) = POSIXInspector.lstatPath(srcPath), statErr.isNotFound {
            throw SafetyError.undoTrashItemMissing(trashPath: srcPath)
        }
        throw SafetyError.undoRestoreFailed(detail: "Restore destination parent directory is missing for \(dstPath)")
    }
    if err == EACCES || err == EPERM {
        throw SafetyError.permissionDenied(path: dstPath, detail: POSIXErrno(err).description)
    }
    if err == EXDEV || err == ENOTSUP {
        // Cross-volume (or filesystem lacking RENAME_EXCL): ensure destination does not exist before moving.
        if case .success = POSIXInspector.lstatPath(dstPath) {
            throw SafetyError.undoDestinationAlreadyExists(originalPath: dstPath)
        }
        guard !FileManager.default.fileExists(atPath: dstPath) else {
            throw SafetyError.undoDestinationAlreadyExists(originalPath: dstPath)
        }
        try FileManager.default.moveItem(at: trashURL, to: originalURL)
        return
    }
    throw SafetyError.undoRestoreFailed(detail: "Atomic restore failed: \(POSIXErrno(err).description)")
}

/// Production macOS Trash implementation using `FileManager.trashItem(at:resultingItemURL:)`.
public struct SystemTrashMover: TrashMover, Sendable {
    public init() {}

    public func moveToTrash(at url: URL) throws -> URL {
        var resultingURL: NSURL?
        try FileManager.default.trashItem(at: url, resultingItemURL: &resultingURL)
        guard let destination = resultingURL as URL? else {
            throw SafetyError.trashMoveFailed(
                path: url.path,
                detail: "FileManager.trashItem did not return a resulting Trash URL"
            )
        }
        return destination
    }

    public func restoreFromTrash(trashURL: URL, to originalURL: URL) throws {
        try atomicRestoreNoOverwrite(from: trashURL, to: originalURL)
    }
}

/// Isolated test/sandbox Trash implementation moving items into a fixture-local Trash directory.
/// Guarantees zero writes to the user's real `~/.Trash`.
public final class SyntheticTrashMover: TrashMover, @unchecked Sendable {
    public let trashDirectory: URL
    private let lock = NSLock()
    private var beforeMoveHook: (@Sendable (URL) throws -> Void)?

    public init(trashDirectory: URL, onBeforeMove: (@Sendable (URL) throws -> Void)? = nil) {
        self.trashDirectory = trashDirectory
        self.beforeMoveHook = onBeforeMove
    }

    public func setBeforeMoveHook(_ hook: (@Sendable (URL) throws -> Void)?) {
        lock.lock()
        defer { lock.unlock() }
        self.beforeMoveHook = hook
    }

    public func moveToTrash(at url: URL) throws -> URL {
        lock.lock()
        let hook = beforeMoveHook
        lock.unlock()

        if let hook {
            try hook(url)
        }

        let fm = FileManager.default
        if !fm.fileExists(atPath: trashDirectory.path) {
            try fm.createDirectory(
                at: trashDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }

        let uniqueName = "\(UUID().uuidString)__\(url.lastPathComponent)"
        let destination = trashDirectory.appendingPathComponent(uniqueName)
        try fm.moveItem(at: url, to: destination)
        return destination
    }

    public func restoreFromTrash(trashURL: URL, to originalURL: URL) throws {
        try atomicRestoreNoOverwrite(from: trashURL, to: originalURL)
    }
}
