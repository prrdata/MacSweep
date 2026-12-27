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
                    HStack(spacing: 12) {
                        AppleIconBadge(
                            systemImage: "wrench.and.screwdriver.fill",
                            tint: CalmTheme.accent,
                            size: 32
                        )
                        CalmPageHeader(
                            title: "Safe Maintenance",
                            subtitle: "Transparent commands with live output logs · Zero hidden privilege escalation"
                        )
                    }

                    AppleGroupedSection(
                        title: "User-Space Tasks",
                        trailingText: "Runs directly · No sudo"
                    ) {
                        VStack(spacing: 12) {
                            ForEach(userTasks) { task in
                                MaintenanceTaskRow(
                                    task: task,
                                    isRunning: viewModel.runningMaintenanceTaskID == task.id,
                                    isDisabled: viewModel.runningMaintenanceTaskID != nil,
                                    onAction: { viewModel.runMaintenanceTask(task) }
                                )
                                if task.id != userTasks.last?.id {
                                    Divider()
                                }
                            }
                        }
                    }

                    AppleGroupedSection(
                        title: "Administrator Tasks",
                        trailingText: "Copyable Terminal commands · Zero auto-sudo"
                    ) {
                        VStack(spacing: 12) {
                            ForEach(adminTasks) { task in
                                MaintenanceTaskRow(
                                    task: task,
                                    isRunning: false,
                                    isDisabled: false,
                                    onAction: { viewModel.runMaintenanceTask(task) }
                                )
                                if task.id != adminTasks.last?.id {
                                    Divider()
                                }
                            }
                        }
                    }
                }
                .padding(20)
            }
            .background(CalmTheme.canvas)
            .frame(minWidth: 460)

            consolePane
                .frame(minWidth: 320, idealWidth: 380)
        }
    }

    private var consolePane: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                AppleIconBadge(
                    systemImage: "terminal",
                    tint: CalmTheme.muted,
                    size: 24
                )
                Text("Live Maintenance Console")
                    .font(CalmTheme.Typography.sectionHeader)
                    .foregroundStyle(.primary)
                Spacer()
                if !viewModel.maintenanceLogs.isEmpty {
                    Button("Clear") {
                        viewModel.maintenanceLogs.removeAll()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(CalmTheme.surface)

            Divider()

            if viewModel.maintenanceLogs.isEmpty {
                ContentUnavailableView(
                    "No Tasks Run Yet",
                    systemImage: "terminal",
                    description: Text("Run any user-space maintenance task to inspect its exact stdout/stderr output here.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        ForEach(viewModel.maintenanceLogs) { log in
                            CalmCard(padding: 12) {
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack(spacing: 8) {
                                        Image(systemName: log.succeeded ? "checkmark.circle.fill" : "xmark.octagon.fill")
                                            .foregroundStyle(log.succeeded ? CalmTheme.safe : CalmTheme.alert)
                                        Text(log.taskTitle)
                                            .font(CalmTheme.Typography.rowTitle)
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Spacer()
                                        CalmBadge(
                                            text: "exit \(log.exitCode)",
                                            tint: log.succeeded ? CalmTheme.safe : CalmTheme.alert
                                        )
                                        Text(log.ranAt.formatted(date: .omitted, time: .standard))
                                            .font(CalmTheme.Typography.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }

                                    Text(log.output)
                                        .font(CalmTheme.Typography.mono)
                                        .foregroundStyle(.primary)
                                        .textSelection(.enabled)
                                        .padding(10)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(
                                            CalmTheme.heroSurface,
                                            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        )
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                                .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                                        )
                                }
                            }
                        }
                    }
                    .padding(14)
                }
                .background(CalmTheme.canvas)
            }
        }
    }
}

private struct MaintenanceTaskRow: View {
    let task: MaintenanceTask
    let isRunning: Bool
    let isDisabled: Bool
    let onAction: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(task.title)
                        .font(CalmTheme.Typography.rowTitle)
                        .foregroundStyle(.primary)
                    CalmBadge(text: task.category, tint: CalmTheme.muted)
                }

                Text(task.subtitle)
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)

                Text(task.commandPreview)
                    .font(CalmTheme.Typography.mono)
                    .foregroundStyle(CalmTheme.accent)
                    .textSelection(.enabled)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        CalmTheme.heroSurface,
                        in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                    )
            }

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
            .disabled(isRunning || isDisabled)
            .padding(.top, 2)
        }
    }
}
