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

/// Production macOS implementation backed by `NSWorkspace.shared.runningApplications`.
public struct WorkspaceProcessInspector: ProcessInspector, Sendable {
    public init() {}

    public func runningApplications() -> [RunningAppInfo] {
        #if canImport(AppKit)
        return NSWorkspace.shared.runningApplications.map { app in
            RunningAppInfo(
                bundleIdentifier: app.bundleIdentifier,
                bundlePath: app.bundleURL?.path,
                executablePath: app.executableURL?.path,
                localizedName: app.localizedName
            )
        }
        #else
        return []
        #endif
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
