import SafetyCore
import ScannerCore
import SwiftUI

struct SecurityAuditView: View {
    @Bindable var viewModel: AppViewModel
    @State private var filter: SecurityFilter = .all

    enum SecurityFilter: String, CaseIterable, Identifiable {
        case all = "All Persistence"
        case reviewNeeded = "Unsigned / Review"
        case orphaned = "Orphaned"
        case extensions = "Browser Extensions"
        var id: String { rawValue }
    }

    private var items: [PersistenceAuditItem] {
        let all = viewModel.snapshot?.securityAudit.items ?? []
        switch filter {
        case .all: return all
        case .reviewNeeded: return all.filter(\.signature.isSuspicious)
        case .orphaned: return all.filter { $0.signature == .binaryMissing }
        case .extensions: return all.filter { $0.category == .browserExtension }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if !viewModel.scannedSections.contains(.securityAudit) {
                ContentUnavailableView {
                    Label("Audit macOS Persistence & Code Signatures", systemImage: "checkmark.shield")
                } description: {
                    Text("Verifies Apple & Developer ID signatures on background agents, flags unsigned/ad-hoc/orphaned persistence, and inspects browser extension permissions.")
                } actions: {
                    Button("Run Security Audit") {
                        viewModel.scanModule(.securityAudit)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if items.isEmpty {
                ContentUnavailableView(
                    "No Matching Persistence Items",
                    systemImage: "checkmark.seal",
                    description: Text("No items matched the selected security filter.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        ForEach(items) { item in
                            auditRowCard(item)
                        }
                    }
                    .padding(20)
                }
                .background(CalmTheme.canvas)
            }

            Divider()
            actionFooter
        }
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                AppleIconBadge(
                    systemImage: "checkmark.shield.fill",
                    tint: CalmTheme.safe,
                    size: 30
                )
                CalmPageHeader(
                    title: "Security & Persistence Audit",
                    subtitle: "Offline Apple Security.framework verification of LaunchAgents, Daemons, Browser Extensions, Shell hooks & Crontab"
                )
                Spacer()
                Button("Run Security Audit") {
                    viewModel.scanModule(.securityAudit)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isScanning)
            }

            HStack(spacing: 12) {
                Picker("Filter", selection: $filter) {
                    ForEach(SecurityFilter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(maxWidth: 520)
                .accessibilityLabel("Filter persistence items")

                Spacer()

                if viewModel.scannedSections.contains(.securityAudit) {
                    CalmBadge(
                        text: "\(items.count) item(s)",
                        tint: CalmTheme.muted
                    )
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .background(CalmTheme.surface)
    }

    private func auditRowCard(_ item: PersistenceAuditItem) -> some View {
        CalmCard(padding: 14) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    if let scanItem = item.scanItem {
                        Toggle(isOn: Binding(
                            get: { viewModel.isSelected(scanItem) },
                            set: { _ in viewModel.toggleSelection(for: scanItem) }
                        )) {
                            EmptyView()
                        }
                        .toggleStyle(.checkbox)
                        .labelsHidden()
                        .disabled(!scanItem.isSelectableForTrash)
                        .accessibilityLabel("Select \(item.name)")
                    }

                    Text(item.name)
                        .font(CalmTheme.Typography.rowTitle)
                        .foregroundStyle(.primary)

                    CalmBadge(
                        text: item.category.rawValue,
                        tint: CalmTheme.muted
                    )

                    signatureBadge(item.signature)

                    Spacer()

                    if item.sourcePath.hasPrefix("/") {
                        Button("Reveal") {
                            viewModel.revealInFinder(path: item.sourcePath)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text("Source: \(item.sourcePath)")
                        .font(CalmTheme.Typography.mono)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)

                    if let bin = item.targetBinaryPath {
                        Text("Target Binary: \(bin)")
                            .font(CalmTheme.Typography.mono)
                            .foregroundStyle(item.signature == .binaryMissing ? CalmTheme.caution : Color.secondary)
                            .textSelection(.enabled)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(CalmTheme.heroSurface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                )

                Text(item.summary)
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(item.signature.isSuspicious ? CalmTheme.caution : Color.primary)
            }
        }
    }

    private var actionFooter: some View {
        HStack {
            Text("System daemons, browser extensions & shell hooks are read-only; user LaunchAgents can be queued safely · \(viewModel.selectedItems.count) selected")
                .font(CalmTheme.Typography.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Button {
                viewModel.runDryRunPreview()
            } label: {
                Label("Dry-Run Preview...", systemImage: "eye")
            }
            .buttonStyle(.borderedProminent)
            .tint(CalmTheme.accent)
            .disabled(viewModel.selectedItems.isEmpty || viewModel.isExecuting)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(CalmTheme.surface)
    }

    @ViewBuilder
    private func signatureBadge(_ verdict: CodeSignatureVerdict) -> some View {
        let (color, icon): (Color, String) = switch verdict {
        case .appleSigned: (CalmTheme.safe, "checkmark.seal.fill")
        case .developerSigned: (CalmTheme.accent, "checkmark.shield.fill")
        case .adHocSigned: (CalmTheme.caution, "exclamationmark.shield.fill")
        case .unsigned: (CalmTheme.alert, "xmark.shield.fill")
        case .invalidSignature: (CalmTheme.alert, "exclamationmark.octagon.fill")
        case .binaryMissing: (CalmTheme.caution, "questionmark.folder.fill")
        case .scriptOrNonBinary: (CalmTheme.muted, "doc.plaintext")
        }
        CalmBadge(text: verdict.label, systemImage: icon, tint: color)
    }
}
