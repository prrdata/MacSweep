import SafetyCore
import SwiftUI

struct OrphanedLeftoversView: View {
    @Bindable var viewModel: AppViewModel
    @State private var searchText: String = ""

    private var items: [ScanItem] {
        let all = viewModel.snapshot?.orphanedLeftovers.items ?? []
        guard !searchText.isEmpty else { return all }
        let q = searchText.lowercased()
        return all.filter {
            $0.path.lowercased().contains(q) || $0.reason.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("Orphaned Library Leftovers (Uninstalled Apps)", systemImage: "tray.and.arrow.up")
                        .font(.headline)
                        .foregroundStyle(.orange)
                    Spacer()
                    Text("Always marked Review • Conservative 30+ day heuristic • Apple & installed apps excluded")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("Scan Orphans") {
                        viewModel.scanModule(.orphanedLeftovers)
                    }
                    .disabled(viewModel.isScanning)
                }

                TextField("Filter orphaned bundle IDs or paths...", text: $searchText)
                    .textFieldStyle(.roundedBorder)
            }
            .padding(14)

            Divider()

            if viewModel.snapshot == nil {
                ContentUnavailableView {
                    Label("Detect Orphaned App Leftovers", systemImage: "tray.and.arrow.up")
                } description: {
                    Text("Cross-references reverse-DNS entries in ~/Library against installed .app bundles to find stale leftovers from deleted apps.")
                } actions: {
                    Button("Scan Orphaned Leftovers") {
                        viewModel.scanModule(.orphanedLeftovers)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if items.isEmpty {
                ContentUnavailableView(
                    "No Orphaned Leftovers Detected",
                    systemImage: "checkmark.seal",
                    description: Text("Your ~/Library folders look clean of stale uninstalled-app remnants.")
                )
            } else {
                List(items) { item in
                    ScanItemRow(
                        item: item,
                        isSelected: viewModel.isSelected(item),
                        onToggle: { viewModel.toggleSelection(for: item) },
                        onReveal: { viewModel.revealInFinder(path: item.path) },
                        onCopyPath: { viewModel.copyToPasteboard(item.path) }
                    )
                }
            }

            Divider()
            HStack {
                Text("Verify every orphan before moving to Trash — \(viewModel.selectedItems.count) item(s) queued")
                    .font(.callout)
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
}
