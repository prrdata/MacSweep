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
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Label("Code-Signature Persistence & Security Auditor", systemImage: "checkmark.shield.fill")
                            .font(.headline)
                            .foregroundStyle(.teal)
                        Text("Cryptographically audits LaunchAgents, LaunchDaemons, Browser Extensions, Shell hooks, and Crontab using Apple's Security.framework (100% offline).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Run Security Audit") {
                        viewModel.scanModule(.securityAudit)
                    }
                    .disabled(viewModel.isScanning)
                }

                Picker("Filter", selection: $filter) {
                    ForEach(SecurityFilter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 520)
            }
            .padding(14)

            Divider()

            if viewModel.snapshot == nil {
                ContentUnavailableView {
                    Label("Audit macOS Persistence & Code Signatures", systemImage: "checkmark.shield")
                } description: {
                    Text("Verifies Apple & Developer ID signatures on background agents, flags unsigned/ad-hoc/orphaned persistence, and inspects browser extension permissions.")
                } actions: {
                    Button("Run Security Audit") {
                        viewModel.scanModule(.securityAudit)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if items.isEmpty {
                ContentUnavailableView(
                    "No Matching Persistence Items",
                    systemImage: "checkmark.seal",
                    description: Text("No items matched the selected security filter.")
                )
            } else {
                List(items) { item in
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 8) {
                            if let scanItem = item.scanItem {
                                Toggle(isOn: Binding(
                                    get: { viewModel.isSelected(scanItem) },
                                    set: { _ in viewModel.toggleSelection(for: scanItem) }
                                )) {
                                    EmptyView()
                                }
                                .toggleStyle(.checkbox)
                                .disabled(!scanItem.isSelectableForTrash)
                            }

                            Text(item.name)
                                .font(.headline)
                            Text(item.category.rawValue)
                                .font(.caption2)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(.quaternary, in: Capsule())
                            signatureBadge(item.signature)
                            Spacer()
                            if item.sourcePath.hasPrefix("/") {
                                Button("Reveal") {
                                    viewModel.revealInFinder(path: item.sourcePath)
                                }
                                .controlSize(.small)
                            }
                        }

                        Text("Source: \(item.sourcePath)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                        if let bin = item.targetBinaryPath {
                            Text("Target Binary: \(bin)")
                                .font(.caption.monospaced())
                                .foregroundStyle(item.signature == .binaryMissing ? Color.orange : Color.secondary)
                        }
                        Text(item.summary)
                            .font(.caption)
                            .foregroundStyle(item.signature.isSuspicious ? Color.orange : Color.primary)
                    }
                    .padding(.vertical, 4)
                }
            }

            Divider()
            HStack {
                Text("System daemons, browser extensions & shell hooks are read-only; user LaunchAgents can be queued safely • \(viewModel.selectedItems.count) selected")
                    .font(.caption)
                Spacer()
                Button {
                    viewModel.runDryRunPreview()
                } label: {
                    Label("Dry-Run Preview...", systemImage: "eye")
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.selectedItems.isEmpty || viewModel.isExecuting)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(.bar)
        }
    }

    @ViewBuilder
    private func signatureBadge(_ verdict: CodeSignatureVerdict) -> some View {
        let (color, icon): (Color, String) = switch verdict {
        case .appleSigned: (.green, "checkmark.seal.fill")
        case .developerSigned: (.blue, "checkmark.shield.fill")
        case .adHocSigned: (.orange, "exclamationmark.shield.fill")
        case .unsigned: (.red, "xmark.shield.fill")
        case .invalidSignature: (.red, "exclamationmark.octagon.fill")
        case .binaryMissing: (.orange, "questionmark.folder.fill")
        case .scriptOrNonBinary: (.secondary, "doc.plaintext")
        }
        Label(verdict.label, systemImage: icon)
            .font(.caption2).fontWeight(.bold)
            .foregroundStyle(color)
            .padding(.horizontal, 7).padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
    }
}
