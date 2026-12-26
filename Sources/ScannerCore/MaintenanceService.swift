import Foundation

/// Safe, transparent macOS maintenance task definition.
/// User-space tasks can be run directly without `sudo`; admin tasks are explicitly copyable commands.
public struct MaintenanceTask: Identifiable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let commandPreview: String
    public let executablePath: String
    public let arguments: [String]
    public let requiresAdminCopyOnly: Bool
    public let category: String

    public init(
        id: String,
        title: String,
        subtitle: String,
        commandPreview: String,
        executablePath: String,
        arguments: [String],
        requiresAdminCopyOnly: Bool,
        category: String
    ) {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.commandPreview = commandPreview
        self.executablePath = executablePath
        self.arguments = arguments
        self.requiresAdminCopyOnly = requiresAdminCopyOnly
        self.category = category
    }
}

public struct MaintenanceRunResult: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let taskID: String
    public let taskTitle: String
    public let succeeded: Bool
    public let exitCode: Int32
    public let output: String
    public let ranAt: Date

    public init(
        id: UUID = UUID(),
        taskID: String,
        taskTitle: String,
        succeeded: Bool,
        exitCode: Int32,
        output: String,
        ranAt: Date = Date()
    ) {
        self.id = id
        self.taskID = taskID
        self.taskTitle = taskTitle
        self.succeeded = succeeded
        self.exitCode = exitCode
        self.output = output
        self.ranAt = ranAt
    }
}

/// Curated, non-destructive macOS maintenance & optimization runner with live command logs.
/// Zero hidden `sudo` escalation: admin commands are explicitly presented as copyable Terminal commands.
public enum MaintenanceService {
    public static let standardTasks: [MaintenanceTask] = [
        MaintenanceTask(
            id: "rebuild-launchservices",
            title: "Rebuild LaunchServices Database",
            subtitle: "Fixes duplicate apps in Finder's 'Open With' menu and stale file associations (zero sudo).",
            commandPreview: "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -kill -r -domain local -domain user",
            executablePath: "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
            arguments: ["-kill", "-r", "-domain", "local", "-domain", "user"],
            requiresAdminCopyOnly: false,
            category: "System Services"
        ),
        MaintenanceTask(
            id: "clear-quicklook-cache",
            title: "Reset QuickLook Thumbnail Cache",
            subtitle: "Clears corrupted Finder preview thumbnails and reloads QuickLook generators (zero sudo).",
            commandPreview: "/usr/bin/qlmanage -r cache",
            executablePath: "/usr/bin/qlmanage",
            arguments: ["-r", "cache"],
            requiresAdminCopyOnly: false,
            category: "System Services"
        ),
        MaintenanceTask(
            id: "purge-unavailable-simulators",
            title: "Delete Unavailable Xcode Simulators",
            subtitle: "Removes orphaned iOS/watchOS/tvOS simulator devices from uninstalled Xcode runtimes (zero sudo).",
            commandPreview: "/usr/bin/xcrun simctl delete unavailable",
            executablePath: "/usr/bin/xcrun",
            arguments: ["simctl", "delete", "unavailable"],
            requiresAdminCopyOnly: false,
            category: "Developer Tools"
        ),
        MaintenanceTask(
            id: "brew-cleanup-dryrun",
            title: "Homebrew Cleanup Dry-Run Preview",
            subtitle: "Safely previews outdated Homebrew bottles & downloads without deleting anything.",
            commandPreview: "/opt/homebrew/bin/brew cleanup -n",
            executablePath: "/opt/homebrew/bin/brew",
            arguments: ["cleanup", "-n"],
            requiresAdminCopyOnly: false,
            category: "Developer Tools"
        ),
        MaintenanceTask(
            id: "list-apfs-snapshots",
            title: "Inspect Local Time Machine APFS Snapshots",
            subtitle: "Lists hidden APFS local snapshots consuming purgeable disk space (read-only).",
            commandPreview: "/usr/bin/tmutil listlocalsnapshots /",
            executablePath: "/usr/bin/tmutil",
            arguments: ["listlocalsnapshots", "/"],
            requiresAdminCopyOnly: false,
            category: "Storage"
        ),
        MaintenanceTask(
            id: "thin-apfs-snapshots",
            title: "Thin Local APFS Time Machine Snapshots (Admin)",
            subtitle: "Requests macOS to reclaim up to 10 GB of local purgeable Time Machine snapshots safely.",
            commandPreview: "sudo tmutil thinlocalsnapshots / 10000000000 4",
            executablePath: "/usr/bin/tmutil",
            arguments: [],
            requiresAdminCopyOnly: true,
            category: "Storage"
        ),
        MaintenanceTask(
            id: "flush-dns-cache",
            title: "Flush macOS DNS Cache (Admin)",
            subtitle: "Clears stale DNS records and restarts mDNSResponder to resolve stale hostname lookups.",
            commandPreview: "sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder",
            executablePath: "/usr/bin/dscacheutil",
            arguments: [],
            requiresAdminCopyOnly: true,
            category: "Network"
        ),
        MaintenanceTask(
            id: "reindex-spotlight",
            title: "Rebuild Spotlight Index (Admin)",
            subtitle: "Triggers a fresh Spotlight metadata index if macOS search results are missing or stale.",
            commandPreview: "sudo mdutil -E /",
            executablePath: "/usr/bin/mdutil",
            arguments: [],
            requiresAdminCopyOnly: true,
            category: "System Services"
        ),
    ]

    public static func runUserTask(_ task: MaintenanceTask) async -> MaintenanceRunResult {
        guard !task.requiresAdminCopyOnly else {
            return MaintenanceRunResult(
                taskID: task.id,
                taskTitle: task.title,
                succeeded: false,
                exitCode: -1,
                output: "This task requires administrator privileges. Copy the command and run it explicitly in Terminal:\n\(task.commandPreview)"
            )
        }

        guard FileManager.default.isExecutableFile(atPath: task.executablePath) else {
            return MaintenanceRunResult(
                taskID: task.id,
                taskTitle: task.title,
                succeeded: false,
                exitCode: 127,
                output: "Tool not installed at \(task.executablePath)."
            )
        }

        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: task.executablePath)
                proc.arguments = task.arguments

                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe

                do {
                    try proc.run()
                    proc.waitUntilExit()
                    let stdout = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    let stderr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    let combined = [stdout, stderr]
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty }
                        .joined(separator: "\n")

                    continuation.resume(
                        returning: MaintenanceRunResult(
                            taskID: task.id,
                            taskTitle: task.title,
                            succeeded: proc.terminationStatus == 0,
                            exitCode: proc.terminationStatus,
                            output: combined.isEmpty ? "Completed cleanly (exit 0)." : combined
                        )
                    )
                } catch {
                    continuation.resume(
                        returning: MaintenanceRunResult(
                            taskID: task.id,
                            taskTitle: task.title,
                            succeeded: false,
                            exitCode: -1,
                            output: "Failed to launch task: \(error.localizedDescription)"
                        )
                    )
                }
            }
        }
    }
}
