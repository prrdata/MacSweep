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
            headerBar
            Divider()

            if filteredRecords.isEmpty {
                ContentUnavailableView(
                    "No Audit Activity Recorded",
                    systemImage: "clock.arrow.circlepath",
                    description: Text("Dry-Run previews, Trash moves, Safety blocks, and Undo restores are persisted atomically as hash-chained JSON Lines with SHA-256 undo metadata.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        ForEach(filteredRecords) { record in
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
                    .padding(20)
                }
                .background(CalmTheme.canvas)
            }
        }
        .task {
            await viewModel.refreshAuditLog()
        }
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                AppleIconBadge(
                    systemImage: "clock.arrow.circlepath",
                    tint: CalmTheme.accent,
                    size: 30
                )
                CalmPageHeader(
                    title: "Activity & Undo Log",
                    subtitle: "Hash-chained JSONL audit ledger with SHA-256 restore verification"
                )
                Spacer()
                if let sessionID = viewModel.latestRestorableSessionID {
                    Button {
                        viewModel.restoreSession(sessionID)
                    } label: {
                        Label("Undo Entire Latest Session", systemImage: "arrow.uturn.backward.circle.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .controlSize(.small)
                    .disabled(viewModel.isExecuting)
                }
            }

            HStack(spacing: 10) {
                if let chain = viewModel.chainVerification {
                    CalmBadge(
                        text: chain.isValid ? "Tamper-Evident Chain · \(chain.detail)" : "Audit Chain Alert · \(chain.detail)",
                        systemImage: chain.isValid ? "checkmark.seal.fill" : "exclamationmark.triangle.fill",
                        tint: chain.isValid ? CalmTheme.safe : CalmTheme.alert
                    )
                }

                Spacer()

                Button {
                    Task { await viewModel.refreshAuditLog() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Reveal Audit JSONL") {
                    viewModel.revealInFinder(path: viewModel.currentEnvironment.auditLogDirectory.path)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            Picker("Filter", selection: $filter) {
                ForEach(LogFilter.allCases) { f in
                    Text(f.rawValue).tag(f)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .frame(maxWidth: 560)
            .accessibilityLabel("Filter audit events")
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .background(CalmTheme.surface)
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
        CalmCard(padding: 14) {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        outcomeBadge

                        CalmBadge(
                            text: record.category.displayName,
                            tint: CalmTheme.muted
                        )

                        RiskBadgePill(badge: record.riskBadge)

                        Text(record.timestamp.formatted(date: .abbreviated, time: .standard))
                            .font(CalmTheme.Typography.caption.monospacedDigit())
                            .foregroundStyle(.secondary)

                        Spacer()

                        Text(ByteCountFormatter.string(fromByteCount: Int64(min(record.sizeBytes, UInt64(Int64.max))), countStyle: .file))
                            .font(CalmTheme.Typography.rowTitle.monospacedDigit())
                            .foregroundStyle(.primary)
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        Text("Original: \(record.originalPath)")
                            .font(CalmTheme.Typography.mono)
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)

                        if let trashPath = record.trashPath {
                            Text("Trash:    \(trashPath)")
                                .font(CalmTheme.Typography.mono)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        CalmTheme.heroSurface,
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                    )

                    if let sha256 = record.sha256, let alg = record.hashAlgorithm {
                        HStack(spacing: 8) {
                            Text("\(alg.rawValue): \(sha256.prefix(20))…")
                                .font(CalmTheme.Typography.mono)
                                .foregroundStyle(.secondary)
                            Button("Copy Digest", action: onCopyHash)
                                .buttonStyle(.plain)
                                .font(CalmTheme.Typography.caption)
                                .foregroundStyle(CalmTheme.accent)
                        }
                    }

                    if let err = record.errorMessage {
                        Text(err)
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(CalmTheme.alert)
                    }
                }

                if canRestore {
                    Button {
                        onUndo()
                    } label: {
                        Label("Undo Restore", systemImage: "arrow.uturn.backward")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .controlSize(.small)
                    .disabled(isBusy)
                } else if isAlreadyRestored && record.outcome == .movedToTrash {
                    CalmBadge(
                        text: "Restored",
                        systemImage: "checkmark.circle.fill",
                        tint: CalmTheme.safe
                    )
                }
            }
        }
    }

    @ViewBuilder
    private var outcomeBadge: some View {
        let (label, color): (String, Color) = switch record.outcome {
        case .previewEligible: ("Dry-Run", CalmTheme.accent)
        case .movedToTrash: ("Trashed", CalmTheme.caution)
        case .restored: ("Restored", CalmTheme.safe)
        case .blocked: ("Blocked", CalmTheme.alert)
        case .failed: ("Failed", CalmTheme.alert)
        case .skippedCancelled: ("Cancelled", CalmTheme.muted)
        }
        CalmBadge(text: label, tint: color)
    }
}
