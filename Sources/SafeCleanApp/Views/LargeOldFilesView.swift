import SafetyCore
import SwiftUI

struct LargeOldFilesView: View {
    @Bindable var viewModel: AppViewModel
    @State private var searchText: String = ""

    private var items: [ScanItem] {
        let all = viewModel.snapshot?.largeOldFiles.items ?? []
        guard !searchText.isEmpty else { return all }
        let q = searchText.lowercased()
        return all.filter {
            $0.path.lowercased().contains(q) || $0.reason.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("Strictly Read-Only Size & Age Index", systemImage: "eye.circle.fill")
                        .font(.headline)
                        .foregroundStyle(.teal)
                    Spacer()
                    if let res = viewModel.snapshot?.largeOldFiles {
                        Text("Scanned \(res.scannedFileCount) files • \(res.excludedCount) excluded")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 12) {
                    HStack(spacing: 6) {
                        Text("Min Size (MB):").font(.caption)
                        TextField("100", value: $viewModel.largeFileMinMB, format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 72)
                    }
                    HStack(spacing: 6) {
                        Text("Min Age (Days):").font(.caption)
                        TextField("90", value: $viewModel.oldFileMinDays, format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 64)
                    }
                    HStack(spacing: 6) {
                        Text("Exclusions:").font(.caption)
                        TextField(".git, node_modules, .photoslibrary", text: $viewModel.excludedPatternsText)
                            .textFieldStyle(.roundedBorder)
                    }
                    Button("Re-Index") {
                        viewModel.scanModule(.largeOldFiles)
                    }
                }

                TextField("Filter indexed files...", text: $searchText)
                    .textFieldStyle(.roundedBorder)
            }
            .padding(14)

            Divider()

            if items.isEmpty && (viewModel.snapshot?.largeOldFiles.scannedFileCount ?? 0) == 0 {
                ContentUnavailableView {
                    Label("Index Large & Old Files (Read-Only)", systemImage: "doc.text.magnifyingglass")
                } description: {
                    Text("Uses getattrlistbulk(2) to index large or old files strictly read-only without downloading iCloud placeholders.")
                } actions: {
                    Button("Build Read-Only Index") {
                        viewModel.scanModule(.largeOldFiles)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if items.isEmpty {
                ContentUnavailableView(
                    "No Files Matched Thresholds",
                    systemImage: "checkmark.circle",
                    description: Text("No files exceeded the size or age criteria outside excluded paths.")
                )
            } else {
                List(items) { item in
                    HStack(alignment: .top, spacing: 12) {
                        FileIconView(path: item.path, size: 26)
                            .padding(.top, 2)

                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 8) {
                                Text(item.displayName).font(.headline)
                                RiskBadgePill(badge: item.riskBadge)
                                Text("Read-Only")
                                    .font(.caption2)
                                    .padding(.horizontal, 6).padding(.vertical, 2)
                                    .background(Color.teal.opacity(0.14), in: Capsule())
                                Spacer()
                                Text(item.formattedSize)
                                    .font(.callout.monospacedDigit())
                                    .fontWeight(.semibold)
                            }
                            Text(item.path)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                            Text(item.reason)
                                .font(.caption)
                        }

                        Button("Reveal") {
                            viewModel.revealInFinder(path: item.path)
                        }
                        .controlSize(.small)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }
}
