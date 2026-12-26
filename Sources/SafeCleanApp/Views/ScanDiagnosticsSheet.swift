import ScannerCore
import SwiftUI

/// Surfaces non-fatal scan diagnostics (macOS TCC permission-denied folders, skipped iCloud placeholders,
/// and opt-in skips) so nothing is ever silently omitted without user visibility.
struct ScanDiagnosticsSheet: View {
    @Bindable var viewModel: AppViewModel
    @State private var filter: DiagFilter = .all

    enum DiagFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case permissionDenied = "TCC / Permission Denied"
        case warning = "Warnings"
        case info = "Info / Skipped"
        var id: String { rawValue }
    }

    private var diagnostics: [ScanDiagnostic] {
        let all = viewModel.snapshot?.allDiagnostics ?? []
        switch filter {
        case .all: return all
        case .permissionDenied: return all.filter { $0.severity == .permissionDenied }
        case .warning: return all.filter { $0.severity == .warning }
        case .info: return all.filter { $0.severity == .info }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                AppleIconBadge(systemImage: "doc.text.magnifyingglass", tint: CalmTheme.accent, size: 32)
                CalmPageHeader(
                    title: "Scan Diagnostics & Skipped Paths",
                    subtitle: "Transparent log of macOS TCC permission denials, skipped dataless iCloud placeholders, and disabled opt-ins."
                )
                Spacer()
                Button("Close") {
                    viewModel.showDiagnosticsSheet = false
                }
                .keyboardShortcut(.cancelAction)
            }
            .padding(18)
            .background(CalmTheme.surface)

            Divider()

            HStack(spacing: 12) {
                Picker("Severity", selection: $filter) {
                    ForEach(DiagFilter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(maxWidth: 460)
                .accessibilityLabel("Diagnostic severity filter")

                Spacer()

                if !viewModel.hasFullDiskAccess {
                    Button("Grant Optional Full Disk Access…") {
                        viewModel.openFullDiskAccessSettings()
                    }
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
            .background(CalmTheme.canvas)

            Divider()

            if diagnostics.isEmpty {
                ContentUnavailableView(
                    "No Diagnostics Recorded",
                    systemImage: "checkmark.circle",
                    description: Text("No permission denials or warnings were encountered for this filter.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                List(diagnostics) { diag in
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 8) {
                            severityBadge(diag.severity)
                            Text(diag.path)
                                .font(CalmTheme.Typography.mono)
                                .foregroundStyle(.primary)
                                .textSelection(.enabled)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            if diag.path.hasPrefix("/") {
                                Button("Reveal") {
                                    viewModel.revealInFinder(path: diag.path)
                                }
                                .controlSize(.mini)
                                .accessibilityLabel("Reveal \(diag.path) in Finder")
                            }
                        }
                        Text(diag.message)
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .frame(minWidth: 700, minHeight: 460)
        .tint(CalmTheme.accent)
    }

    @ViewBuilder
    private func severityBadge(_ sev: ScanDiagnostic.Severity) -> some View {
        let (title, icon, color): (String, String, Color) = switch sev {
        case .permissionDenied: ("Permission Denied", "hand.raised", CalmTheme.caution)
        case .warning: ("Warning", "exclamationmark.triangle", CalmTheme.caution)
        case .info: ("Info", "info.circle", CalmTheme.accent)
        }
        CalmBadge(text: title, systemImage: icon, tint: color)
    }
}
