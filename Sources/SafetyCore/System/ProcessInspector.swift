import Darwin
import Foundation
#if canImport(AppKit)
import AppKit
#endif

/// Snapshot of a currently running macOS application process.
public struct RunningAppInfo: Sendable, Equatable, Hashable {
    public let bundleIdentifier: String?
    public let bundlePath: String?
    public let executablePath: String?
    public let localizedName: String?

    public init(
        bundleIdentifier: String?,
        bundlePath: String?,
        executablePath: String? = nil,
        localizedName: String? = nil
    ) {
        self.bundleIdentifier = bundleIdentifier
        self.bundlePath = bundlePath.map { PathCanonicalizer.normalizeSystemPrefix($0) }
        self.executablePath = executablePath.map { PathCanonicalizer.normalizeSystemPrefix($0) }
        self.localizedName = localizedName
    }
}

/// Abstraction for querying currently running applications (injectable for deterministic testing).
public protocol ProcessInspector: Sendable {
    func runningApplications() -> [RunningAppInfo]
}

/// Production macOS implementation combining `NSWorkspace.shared.runningApplications` with kernel
/// `proc_listallpids` + `proc_pidpath` inspection so background daemons and nested `.app` helpers are caught thread-safely.
public struct WorkspaceProcessInspector: ProcessInspector, Sendable {
    public init() {}

    public func runningApplications() -> [RunningAppInfo] {
        var results: [RunningAppInfo] = []
        var seenExecKeys: Set<String> = []

        #if canImport(AppKit)
        for app in NSWorkspace.shared.runningApplications {
            let info = RunningAppInfo(
                bundleIdentifier: app.bundleIdentifier,
                bundlePath: app.bundleURL?.path,
                executablePath: app.executableURL?.path,
                localizedName: app.localizedName
            )
            results.append(info)
            if let execPath = info.executablePath {
                seenExecKeys.insert(PathCanonicalizer.canonicalCompareKey(execPath))
            }
        }
        #endif

        // Supplement with POSIX/libproc process list to catch background daemons, agents, and nested `.app/Contents/Helpers`.
        for procInfo in Self.liveProcessExecutables() {
            if let execPath = procInfo.executablePath {
                let key = PathCanonicalizer.canonicalCompareKey(execPath)
                guard seenExecKeys.insert(key).inserted else { continue }
            }
            results.append(procInfo)
        }

        return results
    }

    private static func liveProcessExecutables() -> [RunningAppInfo] {
        let estimatedCount = Darwin.proc_listallpids(nil, 0)
        guard estimatedCount > 0 else { return [] }

        let capacity = Int(estimatedCount) + 128
        var pids = [pid_t](repeating: 0, count: capacity)
        let byteCapacity = Int32(clamping: pids.count * MemoryLayout<pid_t>.stride)
        let actualCount = pids.withUnsafeMutableBytes { rawBuf in
            Darwin.proc_listallpids(rawBuf.baseAddress, byteCapacity)
        }
        guard actualCount > 0 else { return [] }

        let validCount = min(Int(actualCount), pids.count)
        let maxPathSize = 4 * Int(MAXPATHLEN)
        var pathBuffer = [CChar](repeating: 0, count: maxPathSize)
        var entries: [RunningAppInfo] = []

        for idx in 0..<validCount {
            let pid = pids[idx]
            guard pid > 0 else { continue }

            let pathLen = pathBuffer.withUnsafeMutableBytes { rawBuf in
                Darwin.proc_pidpath(pid, rawBuf.baseAddress, UInt32(rawBuf.count))
            }
            guard pathLen > 0 else { continue }

            let boundedLen = min(Int(pathLen), pathBuffer.count)
            let bytes = pathBuffer.prefix(boundedLen).prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
            guard !bytes.isEmpty else { continue }

            let execPath = PathCanonicalizer.normalizeSystemPrefix(String(decoding: bytes, as: UTF8.self))
            guard execPath.hasPrefix("/") else { continue }

            let enclosingApp = enclosingAppBundlePath(for: execPath)
            entries.append(
                RunningAppInfo(
                    bundleIdentifier: nil,
                    bundlePath: enclosingApp,
                    executablePath: execPath,
                    localizedName: nil
                )
            )
        }

        return entries
    }

    /// Extracts the outermost `.app` bundle path enclosing `executablePath` (e.g. catches nested `.app/Contents/Helpers`).
    private static func enclosingAppBundlePath(for executablePath: String) -> String? {
        let components = executablePath.split(separator: "/")
        var built = ""
        for comp in components {
            built += "/" + comp
            if comp.lowercased().hasSuffix(".app") {
                return built
            }
        }
        return nil
    }
}

/// Deterministic process inspector for unit tests and simulations.
public final class StaticProcessInspector: ProcessInspector, @unchecked Sendable {
    private let lock = NSLock()
    private var apps: [RunningAppInfo]

    public init(apps: [RunningAppInfo] = []) {
        self.apps = apps
    }

    public func setRunningApplications(_ apps: [RunningAppInfo]) {
        lock.lock()
        defer { lock.unlock() }
        self.apps = apps
    }

    public func runningApplications() -> [RunningAppInfo] {
        lock.lock()
        defer { lock.unlock() }
        return apps
    }
}
