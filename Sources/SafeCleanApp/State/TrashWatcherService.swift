import Darwin
import Foundation

/// Detected `.app` bundle newly moved into `~/.Trash`, triggering a non-destructive leftover check.
public struct TrashedAppNotice: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let appName: String
    public let bundleID: String
    public let trashAppPath: String
    public let detectedAt: Date

    public init(
        id: UUID = UUID(),
        appName: String,
        bundleID: String,
        trashAppPath: String,
        detectedAt: Date = Date()
    ) {
        self.id = id
        self.appName = appName
        self.bundleID = bundleID
        self.trashAppPath = trashAppPath
        self.detectedAt = detectedAt
    }
}

/// Lightweight, opt-in kernel `DispatchSource` watcher on `~/.Trash` (zero background daemon when app exits).
/// Notifies MacSweep whenever the user drags an `.app` into Trash so its orphaned Library leftovers can be reviewed.
@MainActor
public final class TrashWatcherService {
    private var source: DispatchSourceFileSystemObject?
    private var fileDescriptor: Int32 = -1
    private var knownTrashedApps: Set<String> = []
    private var onNewTrashedApp: ((TrashedAppNotice) -> Void)?

    public private(set) var isRunning: Bool = false

    public init() {}

    public func start(onNewTrashedApp: @escaping (TrashedAppNotice) -> Void) {
        stop()
        let trashURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".Trash")
        let fd = trashURL.path.withCString { Darwin.open($0, O_EVTONLY) }
        guard fd >= 0 else { return }

        self.fileDescriptor = fd
        self.onNewTrashedApp = onNewTrashedApp
        self.knownTrashedApps = currentTrashedAppNames(at: trashURL)

        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .extend],
            queue: .main
        )
        src.setEventHandler { [weak self] in
            self?.handleTrashChange(trashURL: trashURL)
        }
        src.setCancelHandler { [weak self] in
            guard let self, self.fileDescriptor >= 0 else { return }
            Darwin.close(self.fileDescriptor)
            self.fileDescriptor = -1
        }
        self.source = src
        self.isRunning = true
        src.resume()
    }

    public func stop() {
        source?.cancel()
        source = nil
        isRunning = false
        onNewTrashedApp = nil
    }

    private func handleTrashChange(trashURL: URL) {
        let current = currentTrashedAppNames(at: trashURL)
        let newlyAdded = current.subtracting(knownTrashedApps)
        knownTrashedApps = current

        for appFile in newlyAdded.sorted() {
            let fullPath = trashURL.appendingPathComponent(appFile).path
            let infoPath = fullPath + "/Contents/Info.plist"
            guard let data = FileManager.default.contents(atPath: infoPath),
                  let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                  let bundleID = dict["CFBundleIdentifier"] as? String
            else {
                continue
            }
            let displayName = (dict["CFBundleDisplayName"] as? String)
                ?? (dict["CFBundleName"] as? String)
                ?? String(appFile.dropLast(".app".count))
            onNewTrashedApp?(
                TrashedAppNotice(
                    appName: displayName,
                    bundleID: bundleID,
                    trashAppPath: fullPath
                )
            )
        }
    }

    private func currentTrashedAppNames(at trashURL: URL) -> Set<String> {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: trashURL.path)) ?? []
        return Set(names.filter { $0.hasSuffix(".app") })
    }
}
