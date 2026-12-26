import ScannerCore
import SwiftUI

struct MaintenanceView: View {
    @Bindable var viewModel: AppViewModel

    private var userTasks: [MaintenanceTask] {
        MaintenanceService.standardTasks.filter { !$0.requiresAdminCopyOnly }
    }

    private var adminTasks: [MaintenanceTask] {
        MaintenanceService.standardTasks.filter(\.requiresAdminCopyOnly)
    }

    var body: some View {
        HSplitView {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("Safe macOS Maintenance & Optimization", systemImage: "wrench.and.screwdriver.fill")
                            .font(.title2).fontWeight(.bold)
                        Text("Transparent, exact commands with live output logs. User-space tasks run without sudo; admin tasks are copyable Terminal commands (zero hidden privilege escalation).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    GroupBox("User-Space Tasks (Run Directly — Zero Sudo)") {
                        VStack(spacing: 10) {
                            ForEach(userTasks) { task in
                                MaintenanceTaskRow(
                                    task: task,
                                    isRunning: viewModel.runningMaintenanceTaskID == task.id,
                                    onAction: { viewModel.runMaintenanceTask(task) }
                                )
                                if task.id != userTasks.last?.id { Divider() }
                            }
                        }
                        .padding(6)
                    }

                    GroupBox("Administrator Tasks (Copyable Terminal Commands — Zero Auto-Sudo)") {
                        VStack(spacing: 10) {
                            ForEach(adminTasks) { task in
                                MaintenanceTaskRow(
                                    task: task,
                                    isRunning: false,
                                    onAction: { viewModel.runMaintenanceTask(task) }
                                )
                                if task.id != adminTasks.last?.id { Divider() }
                            }
                        }
                        .padding(6)
                    }
                }
                .padding(20)
            }
            .frame(minWidth: 460)

            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Label("Live Maintenance Console", systemImage: "terminal")
                        .font(.headline)
                    Spacer()
                    if !viewModel.maintenanceLogs.isEmpty {
                        Button("Clear") {
                            viewModel.maintenanceLogs.removeAll()
                        }
                        .controlSize(.small)
                    }
                }
                .padding(12)

                Divider()

                if viewModel.maintenanceLogs.isEmpty {
                    ContentUnavailableView(
                        "No Tasks Run Yet",
                        systemImage: "terminal",
                        description: Text("Run any user-space maintenance task to inspect its exact stdout/stderr output here.")
                    )
                } else {
                    List(viewModel.maintenanceLogs) { log in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Image(systemName: log.succeeded ? "checkmark.circle.fill" : "xmark.octagon.fill")
                                    .foregroundStyle(log.succeeded ? .green : .red)
                                Text(log.taskTitle).fontWeight(.semibold)
                                Spacer()
                                Text("exit \(log.exitCode) • \(log.ranAt.formatted(date: .omitted, time: .standard))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            Text(log.output)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .frame(minWidth: 320, idealWidth: 380)
        }
    }
}

private struct MaintenanceTaskRow: View {
    let task: MaintenanceTask
    let isRunning: Bool
    let onAction: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(task.title).font(.headline)
                    Text(task.category)
                        .font(.caption2)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(.quaternary, in: Capsule())
                }
                Text(task.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(task.commandPreview)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.blue)
                    .textSelection(.enabled)
            }
            Spacer()
            Button {
                onAction()
            } label: {
                if isRunning {
                    ProgressView().controlSize(.small)
                } else if task.requiresAdminCopyOnly {
                    Label("Copy Command", systemImage: "doc.on.doc")
                } else {
                    Label("Run", systemImage: "play.fill")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isRunning)
        }
    }
}
