import SafetyCore
import SwiftUI

struct DryRunPreviewSheet: View {
    @Bindable var viewModel: AppViewModel
    @State private var acknowledgeTrashMove: Bool = false

    private var report: ExecutionReport? {
        viewModel.lastExecutionReport ?? viewModel.activePreviewReport
    }

    private var isCompletedTrashRun: Bool {
        viewModel.lastExecutionReport != nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                AppleIconBadge(
                    systemImage: isCompletedTrashRun ? "checkmark.circle" : "eye",
                    tint: isCompletedTrashRun ? CalmTheme.safe : CalmTheme.accent,
                    size: 32
                )
                CalmPageHeader(
                    title: isCompletedTrashRun ? "Trash Execution Summary" : "Dry-Run Preview Diff",
                    subtitle: isCompletedTrashRun
                        ? "All moved items were logged with SHA-256 metadata and can be restored from the Activity & Undo Log."
                        : "No files have been touched yet. Review every planned Trash move and safety check before confirming."
                )
                Spacer()
                Button("Close") {
                    viewModel.showPreviewSheet = false
                }
                .keyboardShortcut(.cancelAction)
            }
            .padding(18)
            .background(CalmTheme.surface)

            Divider()

            if let report {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 12) {
                        if isCompletedTrashRun {
                            StatTile(label: "Moved to Trash", value: "\(report.trashedCount)", color: CalmTheme.safe)
                        } else {
                            StatTile(label: "Will Move to Trash", value: "\(report.eligibleCount)", color: CalmTheme.accent)
                        }
                        StatTile(
                            label: "Blocked by Safety",
                            value: "\(report.blockedCount)",
                            color: report.blockedCount > 0 ? CalmTheme.alert : CalmTheme.muted
                        )
                        StatTile(
                            label: "Failed Pre-Check",
                            value: "\(report.failedCount)",
                            color: report.failedCount > 0 ? CalmTheme.caution : CalmTheme.muted
                        )
                        StatTile(
                            label: "Total Size",
                            value: ByteCountFormatter.string(
                                fromByteCount: Int64(min(report.totalReclaimableBytes, UInt64(Int64.max))),
                                countStyle: .file
                            ),
                            color: Color.primary
                        )
                    }

                    if !report.auditWarnings.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(CalmTheme.alert)
                                .accessibilityHidden(true)
                            Text(report.auditWarnings.joined(separator: " · "))
                                .font(CalmTheme.Typography.caption)
                                .foregroundStyle(CalmTheme.alert)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(CalmTheme.alert.opacity(0.09), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(CalmTheme.alert.opacity(0.20), lineWidth: 0.75)
                        )
                    }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 14)
                .background(CalmTheme.canvas)

                Divider()

                List(report.results) { res in
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 8) {
                            statusBadge(res.status)
                            Text(res.item.displayName)
                                .font(CalmTheme.Typography.rowTitle)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            RiskBadgePill(badge: res.item.riskBadge)
                            Spacer()
                            Text(res.item.formattedSize)
                                .font(CalmTheme.Typography.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        Text("- Original: \(res.item.path)")
                            .font(CalmTheme.Typography.mono)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        if let trashPath = res.trashPath {
                            Text("+ Trashed:  \(trashPath)")
                                .font(CalmTheme.Typography.mono)
                                .foregroundStyle(CalmTheme.safe)
                                .textSelection(.enabled)
                        } else if res.status == .previewEligible {
                            Text("+ Planned:  Move to Trash (recoverable via Undo Log)")
                                .font(CalmTheme.Typography.mono)
                                .foregroundStyle(CalmTheme.accent)
                        }
                        if let err = res.error {
                            Text("! \(err.description)")
                                .font(CalmTheme.Typography.caption)
                                .foregroundStyle(CalmTheme.alert)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }

            Divider()

            HStack(spacing: 12) {
                if isCompletedTrashRun {
                    Button("View Activity & Undo Log") {
                        viewModel.showPreviewSheet = false
                        viewModel.selectedSection = .activityLog
                    }
                    Spacer()
                    Button("Done") {
                        viewModel.showPreviewSheet = false
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                } else {
                    Toggle(
                        "I have reviewed the diff and want to move eligible items to Trash (TOCTOU re-validated)",
                        isOn: $acknowledgeTrashMove
                    )
                    .font(CalmTheme.Typography.caption)
                    .tint(CalmTheme.accent)
                    Spacer()
                    Button("Cancel") {
                        viewModel.showPreviewSheet = false
                    }
                    Button {
                        viewModel.confirmMoveToTrashFromPreview()
                    } label: {
                        Label(
                            "Move \(viewModel.activePreviewReport?.eligibleCount ?? 0) Item(s) to Trash",
                            systemImage: "trash"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.caution)
                    .disabled(
                        !acknowledgeTrashMove
                            || (viewModel.activePreviewReport?.eligibleCount ?? 0) == 0
                            || viewModel.isExecuting
                    )
                }
            }
            .padding(16)
            .background(CalmTheme.surface)
        }
        .tint(CalmTheme.accent)
        .onDisappear {
            viewModel.activePreviewItems = []
        }
    }

    @ViewBuilder
    private func statusBadge(_ status: ItemExecutionStatus) -> some View {
        let (title, color): (String, Color) = switch status {
        case .previewEligible: ("Dry-Run OK", CalmTheme.accent)
        case .movedToTrash: ("Trashed", CalmTheme.safe)
        case .restored: ("Restored", CalmTheme.safe)
        case .blocked: ("Blocked", CalmTheme.alert)
        case .failed: ("Failed", CalmTheme.caution)
        case .skippedCancelled: ("Cancelled", CalmTheme.muted)
        }
        CalmBadge(text: title, tint: color)
    }
}

private struct StatTile: View {
    let label: String
    let value: String
    let color: Color

    var body: some View {
        CalmCard(padding: 10, surfaceColor: CalmTheme.surface) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(CalmTheme.Typography.cardMetric.monospacedDigit())
                    .foregroundStyle(color)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(label): \(value)")
    }
}
