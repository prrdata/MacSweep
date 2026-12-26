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
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(isCompletedTrashRun ? "Trash Execution Summary" : "Dry-Run Preview Diff (Zero Mutations Made)")
                        .font(.title2)
                        .fontWeight(.bold)
                    Text(isCompletedTrashRun
                         ? "All moved items were logged with SHA-256 metadata and can be restored from the Activity & Undo Log."
                         : "No files have been touched yet. Review every planned Trash move and safety check before confirming.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Close") {
                    viewModel.showPreviewSheet = false
                }
            }
            .padding(18)

            Divider()

            if let report {
                HStack(spacing: 16) {
                    if isCompletedTrashRun {
                        StatBadge(label: "Moved to Trash", value: "\(report.trashedCount)", color: .green)
                    } else {
                        StatBadge(label: "Will Move to Trash", value: "\(report.eligibleCount)", color: .blue)
                    }
                    StatBadge(label: "Blocked by Safety", value: "\(report.blockedCount)", color: .red)
                    StatBadge(label: "Failed Pre-Check", value: "\(report.failedCount)", color: .orange)
                    StatBadge(
                        label: "Total Size",
                        value: ByteCountFormatter.string(
                            fromByteCount: Int64(min(report.totalReclaimableBytes, UInt64(Int64.max))),
                            countStyle: .file
                        ),
                        color: .secondary
                    )
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 12)

                Divider()

                List(report.results) { res in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            statusBadge(res.status)
                            Text(res.item.displayName).fontWeight(.semibold)
                            RiskBadgePill(badge: res.item.riskBadge)
                            Spacer()
                            Text(res.item.formattedSize).font(.caption.monospacedDigit())
                        }
                        Text("- Original: \(res.item.path)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                        if let trashPath = res.trashPath {
                            Text("+ Trashed:  \(trashPath)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.green)
                        } else if res.status == .previewEligible {
                            Text("+ Planned:  Move to Trash (recoverable via Undo Log)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.blue)
                        }
                        if let err = res.error {
                            Text("! \(err.description)")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                    }
                    .padding(.vertical, 3)
                }
            }

            Divider()

            HStack {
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
                } else {
                    Toggle("I have reviewed the diff and want to move eligible items to Trash (TOCTOU re-validated)", isOn: $acknowledgeTrashMove)
                        .font(.caption)
                    Spacer()
                    Button("Cancel") {
                        viewModel.showPreviewSheet = false
                    }
                    Button {
                        viewModel.confirmMoveToTrashFromPreview()
                    } label: {
                        Label("Move \(viewModel.activePreviewReport?.eligibleCount ?? 0) Item(s) to Trash", systemImage: "trash")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .disabled(!acknowledgeTrashMove || (viewModel.activePreviewReport?.eligibleCount ?? 0) == 0 || viewModel.isExecuting)
                }
            }
            .padding(16)
            .background(.bar)
        }
    }

    @ViewBuilder
    private func statusBadge(_ status: ItemExecutionStatus) -> some View {
        let (title, color): (String, Color) = switch status {
        case .previewEligible: ("DRY-RUN OK", .blue)
        case .movedToTrash: ("TRASHED", .green)
        case .restored: ("RESTORED", .teal)
        case .blocked: ("BLOCKED", .red)
        case .failed: ("FAILED", .orange)
        case .skippedCancelled: ("CANCELLED", .gray)
        }
        Text(title)
            .font(.caption2).fontWeight(.bold)
            .foregroundStyle(color)
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
    }
}

private struct StatBadge: View {
    let label: String
    let value: String
    let color: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            Text(value).font(.headline).foregroundStyle(color)
        }
    }
}
