import Foundation

/// Abstraction for moving items to Trash and restoring them during Undo.
/// Never implements permanent deletion (`removeItem`).
public protocol TrashMover: Sendable {
    func moveToTrash(at url: URL) throws -> URL
    func restoreFromTrash(trashURL: URL, to originalURL: URL) throws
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
        try FileManager.default.moveItem(at: trashURL, to: originalURL)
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
            try fm.createDirectory(at: trashDirectory, withIntermediateDirectories: true)
        }

        let uniqueName = "\(UUID().uuidString)__\(url.lastPathComponent)"
        let destination = trashDirectory.appendingPathComponent(uniqueName)
        try fm.moveItem(at: url, to: destination)
        return destination
    }

    public func restoreFromTrash(trashURL: URL, to originalURL: URL) throws {
        try FileManager.default.moveItem(at: trashURL, to: originalURL)
    }
}
