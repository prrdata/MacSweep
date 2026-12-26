import SafetyCore
import SwiftUI

struct ActivityLogView: View {
    @Bindable var viewModel: AppViewModel
    @State private var filter: LogFilter = .all

    enum LogFilter: String, CaseIterable, Identifiable {
        case all = "All Events"
        case restorable = "Restorable"
        case dryRun = "Dry-Run"
        case trashed = "Moved to Trash"
        case restored = "Restored"
        case blockedOrFailed = "Blocked / Failed"

        var id: String { rawValue }
    }

    private var filteredRecords: [AuditRecord] {
        viewModel.auditRecords.filter { rec in
            switch filter {
            case .all:
                return true
            case .restorable:
                return rec.outcome == .movedToTrash && rec.trashPath != nil && !viewModel.restoredRecordIDs.contains(rec.id)
            case .dryRun:
                return rec.mode == .dryRun
            case .trashed:
                return rec.outcome == .movedToTrash
            case .restored:
                return rec.outcome == .restored
            case .blockedOrFailed:
                return rec.outcome == .blocked || rec.outcome == .failed
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    if let chain = viewModel.chainVerification {
                        Label(
                            chain.isValid ? "Tamper-Evident Audit Chain: \(chain.detail)" : "Audit Chain Alert: \(chain.detail)",
                            systemImage: chain.isValid ? "checkmark.seal.fill" : "exclamationmark.triangle.fill"
                        )
                        .font(.callout)
                        .foregroundStyle(chain.isValid ? .teal : .red)
                    }
                    Spacer()
                    if let sessionID = viewModel.latestRestorableSessionID {
                        Button {
                            viewModel.restoreSession(sessionID)
                        } label: {
                            Label("Undo Entire Latest Session", systemImage: "arrow.uturn.backward.circle.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.teal)
                        .disabled(viewModel.isExecuting)
                    }
                }

                HStack {
                    Picker("Filter", selection: $filter) {
                        ForEach(LogFilter.allCases) { f in
                            Text(f.rawValue).tag(f)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 560)

                    Spacer()

                    Button {
                        Task { await viewModel.refreshAuditLog() }
                    } label: {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }

                    Button("Reveal Audit JSONL") {
                        viewModel.revealInFinder(path: viewModel.currentEnvironment.auditLogDirectory.path)
                    }
                }
            }
            .padding(14)

            Divider()

            if filteredRecords.isEmpty {
                ContentUnavailableView(
                    "No Audit Activity Recorded",
                    systemImage: "clock.arrow.circlepath",
                    description: Text("Dry-Run previews, Trash moves, Safety blocks, and Undo restores are persisted atomically as hash-chained JSON Lines with SHA-256 undo metadata.")
                )
            } else {
                List(filteredRecords) { record in
                    AuditRecordRow(
                        record: record,
                        isAlreadyRestored: viewModel.restoredRecordIDs.contains(record.id),
                        isBusy: viewModel.isExecuting,
                        onUndo: { viewModel.restoreRecord(record) },
                        onCopyHash: {
                            if let hash = record.sha256 {
                                viewModel.copyToPasteboard(hash)
                            }
                        }
                    )
                }
            }
        }
        .task {
            await viewModel.refreshAuditLog()
        }
    }
}

private struct AuditRecordRow: View {
    let record: AuditRecord
    let isAlreadyRestored: Bool
    let isBusy: Bool
    let onUndo: () -> Void
    let onCopyHash: () -> Void

    private var canRestore: Bool {
        record.outcome == .movedToTrash && record.trashPath != nil && !isAlreadyRestored
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    outcomeBadge
                    Text(record.category.displayName)
                        .font(.caption2)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(.quaternary, in: Capsule())
                    RiskBadgePill(badge: record.riskBadge)
                    Text(record.timestamp.formatted(date: .abbreviated, time: .standard))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text(ByteCountFormatter.string(fromByteCount: Int64(min(record.sizeBytes, UInt64(Int64.max))), countStyle: .file))
                        .font(.caption.monospacedDigit())
                        .fontWeight(.semibold)
                }

                Text("Original: \(record.originalPath)")
                    .font(.caption.monospaced())
                    .textSelection(.enabled)

                if let trashPath = record.trashPath {
                    Text("Trash:    \(trashPath)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }

                if let sha256 = record.sha256, let alg = record.hashAlgorithm {
                    HStack(spacing: 6) {
                        Text("\(alg.rawValue): \(sha256.prefix(20))...")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                        Button("Copy Digest", action: onCopyHash)
                            .buttonStyle(.link)
                            .font(.caption2)
                    }
                }

                if let err = record.errorMessage {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }

            if canRestore {
                Button {
                    onUndo()
                } label: {
                    Label("Undo Restore", systemImage: "arrow.uturn.backward")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(isBusy)
            } else if isAlreadyRestored && record.outcome == .movedToTrash {
                Text("Restored")
                    .font(.caption2)
                    .foregroundStyle(.teal)
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(Color.teal.opacity(0.14), in: Capsule())
            }
        }
        .padding(.vertical, 4)
    }

    @ViewBuilder
    private var outcomeBadge: some View {
        let (label, color): (String, Color) = switch record.outcome {
        case .previewEligible: ("DRY-RUN", .blue)
        case .movedToTrash: ("TRASHED", .orange)
        case .restored: ("RESTORED", .teal)
        case .blocked: ("BLOCKED", .red)
        case .failed: ("FAILED", .red)
        case .skippedCancelled: ("CANCELLED", .gray)
        }
        Text(label)
            .font(.caption2).fontWeight(.bold)
            .foregroundStyle(color)
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
    }
}
