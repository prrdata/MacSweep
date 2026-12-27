import SafetyCore
import SwiftUI

struct OrphanedLeftoversView: View {
    @Bindable var viewModel: AppViewModel
    @State private var searchText: String = ""

    private var allItems: [ScanItem] {
        viewModel.snapshot?.orphanedLeftovers.items ?? []
    }

    private var items: [ScanItem] {
        guard !searchText.isEmpty else { return allItems }
        let q = searchText.lowercased()
        return allItems.filter {
            $0.path.lowercased().contains(q) || $0.reason.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if !viewModel.scannedSections.contains(.orphanedLeftovers) {
                ContentUnavailableView {
                    Label("Orphaned Leftovers", systemImage: "tray.and.arrow.up")
                } description: {
                    Text("Checks your Library folders against installed apps to spot stale remnants from uninstalled apps.")
                } actions: {
                    Button("Scan Orphaned Leftovers") {
                        viewModel.scanModule(.orphanedLeftovers)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if items.isEmpty {
                ContentUnavailableView {
                    Label(
                        searchText.isEmpty ? "No Orphaned Leftovers Found" : "No Matching Leftovers",
                        systemImage: searchText.isEmpty ? "checkmark.seal" : "line.3.horizontal.decrease.circle"
                    )
                } description: {
                    Text(searchText.isEmpty
                        ? "Your Library folders look clean of stale files from uninstalled apps."
                        : "Try adjusting your search.")
                } actions: {
                    if !searchText.isEmpty {
                        Button("Clear Search") {
                            searchText = ""
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                List(items) { item in
                    ScanItemRow(
                        item: item,
                        isSelected: viewModel.isSelected(item),
                        onToggle: { viewModel.toggleSelection(for: item) },
                        onReveal: { viewModel.revealInFinder(path: item.path) },
                        onCopyPath: { viewModel.copyToPasteboard(item.path) },
                        onQuitRunningApp: { bid in viewModel.quitRunningApp(bundleIdentifier: bid) }
                    )
                }
            }

            Divider()
            actionFooter
        }
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                AppleIconBadge(systemImage: "tray.and.arrow.up", tint: CalmTheme.caution, size: 30)
                CalmPageHeader(
                    title: "Orphaned Leftovers",
                    subtitle: "Stale Library files from removed apps. Apple and installed apps are excluded."
                )
                Spacer()
                CalmBadge(text: "30+ days inactive", systemImage: "clock", tint: CalmTheme.caution)
                Button("Scan Leftovers") {
                    viewModel.scanModule(.orphanedLeftovers)
                }
                .disabled(viewModel.isScanning)
            }

            HStack(spacing: 10) {
                TextField("Search bundle ID or path", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 360)

                Spacer()

                Button("Clear") {
                    viewModel.clearSelection()
                }
                .disabled(viewModel.selectedItems.isEmpty)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    private var actionFooter: some View {
        let count = viewModel.selectedItems.count
        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(count) \(count == 1 ? "item" : "items") selected • \(formattedBytes(viewModel.selectedTotalBytes))")
                    .font(CalmTheme.Typography.rowTitle.monospacedDigit())
                    .foregroundStyle(.primary)
                Text("Every leftover is marked Review. Verify each item before moving to Trash.")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
            }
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
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    private func formattedBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(
            fromByteCount: Int64(min(bytes, UInt64(Int64.max))),
            countStyle: .file
        )
    }
}
