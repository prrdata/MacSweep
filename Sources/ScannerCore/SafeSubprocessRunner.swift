import Darwin
import Foundation

/// Outcome of executing an external macOS utility through `SafeSubprocessRunner`.
public struct SafeSubprocessResult: Sendable, Equatable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String
    public let timedOut: Bool
    public let cancelled: Bool
    public let stdoutTruncated: Bool
    public let stderrTruncated: Bool
    public let launchError: String?

    public var truncated: Bool {
        stdoutTruncated || stderrTruncated
    }

    public var succeeded: Bool {
        launchError == nil && !timedOut && !cancelled && exitCode == 0
    }

    public var combinedOutput: String {
        [stdout, stderr]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "\n")
    }

    public init(
        exitCode: Int32,
        stdout: String,
        stderr: String,
        timedOut: Bool = false,
        cancelled: Bool = false,
        stdoutTruncated: Bool = false,
        stderrTruncated: Bool = false,
        launchError: String? = nil
    ) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
        self.timedOut = timedOut
        self.cancelled = cancelled
        self.stdoutTruncated = stdoutTruncated
        self.stderrTruncated = stderrTruncated
        self.launchError = launchError
    }
}

/// Hardened subprocess runner for macOS system utilities.
///
/// Guarantees:
/// - Explicit sanitized environment (strips inherited `DYLD_*`, custom `PATH`, etc.).
/// - `standardInput` redirected to `FileHandle.nullDevice` (never blocks waiting on stdin).
/// - Concurrent `stdout` and `stderr` draining BEFORE `waitUntilExit()` (zero 64 KB pipe-buffer deadlocks).
/// - Hard per-stream memory cap (default 256 KB) while still draining overflow so child never blocks.
/// - Deterministic wall-clock timeout and cooperative Swift `Task` cancellation (`SIGTERM` -> grace -> `SIGKILL`).
public enum SafeSubprocessRunner {
    public static let defaultMaxOutputBytes: Int = 262_144

    /// Minimal, explicit environment passed to child processes.
    public static func sanitizedEnvironment() -> [String: String] {
        [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": NSHomeDirectory(),
            "LANG": "en_US.UTF-8",
            "HOMEBREW_NO_AUTO_UPDATE": "1",
            "HOMEBREW_NO_ENV_HINTS": "1",
            "HOMEBREW_NO_ANALYTICS": "1",
        ]
    }

    public static func run(
        executablePath: String,
        arguments: [String],
        timeoutSeconds: TimeInterval = 30,
        maxOutputBytes: Int = 262_144
    ) async -> SafeSubprocessResult {
        guard !executablePath.isEmpty,
              executablePath.hasPrefix("/"),
              !executablePath.contains("\0")
        else {
            return SafeSubprocessResult(
                exitCode: 127,
                stdout: "",
                stderr: "",
                launchError: "Invalid executable path: '\(executablePath)'"
            )
        }

        guard FileManager.default.isExecutableFile(atPath: executablePath) else {
            return SafeSubprocessResult(
                exitCode: 127,
                stdout: "",
                stderr: "",
                launchError: "Executable not found or not executable at \(executablePath)."
            )
        }

        if Task.isCancelled {
            return SafeSubprocessResult(
                exitCode: -2,
                stdout: "",
                stderr: "",
                cancelled: true
            )
        }

        let clampedMaxBytes = max(0, maxOutputBytes)
        let clampedTimeout = max(0.05, timeoutSeconds)
        let state = SubprocessState()

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let proc = Process()
                    proc.executableURL = URL(fileURLWithPath: executablePath)
                    proc.arguments = arguments
                    proc.environment = sanitizedEnvironment()
                    proc.standardInput = FileHandle.nullDevice

                    let outPipe = Pipe()
                    let errPipe = Pipe()
                    proc.standardOutput = outPipe
                    proc.standardError = errPipe

                    if state.isAlreadyCancelled() {
                        try? outPipe.fileHandleForReading.close()
                        try? outPipe.fileHandleForWriting.close()
                        try? errPipe.fileHandleForReading.close()
                        try? errPipe.fileHandleForWriting.close()
                        if state.claimResume() {
                            continuation.resume(
                                returning: SafeSubprocessResult(
                                    exitCode: -2,
                                    stdout: "",
                                    stderr: "",
                                    cancelled: true
                                )
                            )
                        }
                        return
                    }

                    do {
                        try proc.run()
                    } catch {
                        try? outPipe.fileHandleForReading.close()
                        try? outPipe.fileHandleForWriting.close()
                        try? errPipe.fileHandleForReading.close()
                        try? errPipe.fileHandleForWriting.close()
                        if state.claimResume() {
                            continuation.resume(
                                returning: SafeSubprocessResult(
                                    exitCode: -1,
                                    stdout: "",
                                    stderr: "",
                                    launchError: error.localizedDescription
                                )
                            )
                        }
                        return
                    }

                    // Close parent's write ends so pipe readers immediately observe EOF when child terminates.
                    try? outPipe.fileHandleForWriting.close()
                    try? errPipe.fileHandleForWriting.close()

                    let stdoutAcc = BoundedPipeCollector(maxBytes: clampedMaxBytes)
                    let stderrAcc = BoundedPipeCollector(maxBytes: clampedMaxBytes)
                    let readerGroup = DispatchGroup()

                    let outReadBox = UncheckedBox(outPipe.fileHandleForReading)
                    let errReadBox = UncheckedBox(errPipe.fileHandleForReading)

                    readerGroup.enter()
                    DispatchQueue.global(qos: .utility).async {
                        Self.drainFileHandle(outReadBox.value, into: stdoutAcc)
                        readerGroup.leave()
                    }

                    readerGroup.enter()
                    DispatchQueue.global(qos: .utility).async {
                        Self.drainFileHandle(errReadBox.value, into: stderrAcc)
                        readerGroup.leave()
                    }

                    let procBox = UncheckedBox(proc)
                    let alreadyCancelled = state.attachProcess(procBox)
                    if alreadyCancelled {
                        DispatchQueue.global(qos: .userInitiated).async {
                            Self.terminateProcess(procBox)
                        }
                    }

                    let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
                    timer.schedule(deadline: .now() + clampedTimeout)
                    timer.setEventHandler {
                        if let toKill = state.markTimedOut() {
                            Self.terminateProcess(toKill)
                        }
                    }
                    state.attachTimer(timer)
                    timer.resume()

                    // Wait for child completion while pipes drain concurrently on sibling queues.
                    proc.waitUntilExit()

                    let (didTimeout, didCancel, attachedTimer) = state.markExited()
                    attachedTimer?.cancel()

                    // Allow pipe readers to drain remaining buffered bytes; force-close if a rogue grandchild holds fds.
                    let drainGrace: DispatchTimeInterval = (didTimeout || didCancel) ? .milliseconds(150) : .seconds(2)
                    if readerGroup.wait(timeout: .now() + drainGrace) == .timedOut {
                        try? outReadBox.value.close()
                        try? errReadBox.value.close()
                        _ = readerGroup.wait(timeout: .now() + .milliseconds(150))
                    } else {
                        try? outReadBox.value.close()
                        try? errReadBox.value.close()
                    }

                    let outSnap = stdoutAcc.snapshot()
                    let errSnap = stderrAcc.snapshot()
                    let rawStatus = proc.terminationStatus
                    let finalExitCode: Int32 = (didTimeout || didCancel)
                        ? (rawStatus == 0 ? -1 : rawStatus)
                        : rawStatus

                    if state.claimResume() {
                        continuation.resume(
                            returning: SafeSubprocessResult(
                                exitCode: finalExitCode,
                                stdout: outSnap.text,
                                stderr: errSnap.text,
                                timedOut: didTimeout,
                                cancelled: didCancel,
                                stdoutTruncated: outSnap.truncated,
                                stderrTruncated: errSnap.truncated
                            )
                        )
                    }
                }
            }
        } onCancel: {
            if let procBox = state.markCancelled() {
                DispatchQueue.global(qos: .userInitiated).async {
                    Self.terminateProcess(procBox)
                }
            }
        }
    }

    // MARK: - Private Helpers

    private static func drainFileHandle(_ handle: FileHandle, into collector: BoundedPipeCollector) {
        while true {
            do {
                guard let chunk = try handle.read(upToCount: 8_192), !chunk.isEmpty else {
                    break
                }
                collector.append(chunk)
            } catch let err as NSError where err.domain == NSPOSIXErrorDomain && err.code == Int(EINTR) {
                continue
            } catch {
                break
            }
        }
    }

    private static func terminateProcess(_ procBox: UncheckedBox<Process>) {
        let proc = procBox.value
        guard proc.isRunning else { return }
        let pid = proc.processIdentifier
        guard pid > 0 else { return }

        _ = Darwin.kill(pid, SIGTERM)
        for _ in 0..<10 {
            if !proc.isRunning { return }
            Thread.sleep(forTimeInterval: 0.025)
        }
        if proc.isRunning {
            _ = Darwin.kill(pid, SIGKILL)
        }
    }

    private static func truncationNotice(for maxBytes: Int) -> String {
        if maxBytes == 262_144 {
            return "\n[output truncated at 256 KB]"
        }
        if maxBytes > 0 && maxBytes % 1024 == 0 {
            return "\n[output truncated at \(maxBytes / 1024) KB]"
        }
        return "\n[output truncated at \(maxBytes) bytes]"
    }

    private final class UncheckedBox<T>: @unchecked Sendable {
        let value: T
        init(_ value: T) { self.value = value }
    }

    private final class BoundedPipeCollector: @unchecked Sendable {
        private let lock = NSLock()
        private let maxBytes: Int
        private var buffer = Data()
        private var truncated = false

        init(maxBytes: Int) {
            self.maxBytes = maxBytes
        }

        func append(_ chunk: Data) {
            guard !chunk.isEmpty else { return }
            lock.lock()
            defer { lock.unlock() }

            if buffer.count < maxBytes {
                let remaining = maxBytes - buffer.count
                if chunk.count <= remaining {
                    buffer.append(chunk)
                } else {
                    buffer.append(chunk.prefix(remaining))
                    truncated = true
                }
            } else {
                truncated = true
            }
        }

        func snapshot() -> (text: String, truncated: Bool) {
            lock.lock()
            defer { lock.unlock() }
            var text = String(decoding: buffer, as: UTF8.self)
            if truncated {
                text += SafeSubprocessRunner.truncationNotice(for: maxBytes)
            }
            return (text, truncated)
        }
    }

    private final class SubprocessState: @unchecked Sendable {
        private let lock = NSLock()
        private var processBox: UncheckedBox<Process>?
        private var timer: DispatchSourceTimer?
        private var exited = false
        private var timedOut = false
        private var cancelled = false
        private var resumed = false

        func isAlreadyCancelled() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return cancelled
        }

        func attachProcess(_ box: UncheckedBox<Process>) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            processBox = box
            return cancelled || timedOut
        }

        func attachTimer(_ source: DispatchSourceTimer) {
            lock.lock()
            defer { lock.unlock() }
            if exited {
                source.cancel()
            } else {
                timer = source
            }
        }

        func markCancelled() -> UncheckedBox<Process>? {
            lock.lock()
            defer { lock.unlock() }
            guard !exited else { return nil }
            cancelled = true
            return processBox
        }

        func markTimedOut() -> UncheckedBox<Process>? {
            lock.lock()
            defer { lock.unlock() }
            guard !exited else { return nil }
            timedOut = true
            return processBox
        }

        func markExited() -> (timedOut: Bool, cancelled: Bool, timer: DispatchSourceTimer?) {
            lock.lock()
            defer { lock.unlock() }
            exited = true
            let activeTimer = timer
            timer = nil
            return (timedOut, cancelled, activeTimer)
        }

        func claimResume() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard !resumed else { return false }
            resumed = true
            return true
        }
    }
}
