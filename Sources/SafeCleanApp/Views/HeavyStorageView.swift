import SafetyCore
import ScannerCore
import SwiftUI

struct HeavyStorageView: View {
    @Bindable var viewModel: AppViewModel
    @State private var searchText: String = ""

    private var result: HeavyStorageScanResult? {
        viewModel.snapshot?.heavyStorage
    }

    private var filteredItems: [ScanItem] {
        guard let items = result?.items else { return [] }
        guard !searchText.isEmpty else { return items }
        let q = searchText.lowercased()
        return items.filter {
            $0.path.lowercased().contains(q)
                || $0.reason.lowercased().contains(q)
                || $0.category.displayName.lowercased().contains(q)
        }
    }

    private var filteredSnapshots: [APFSSnapshotInfo] {
        guard let snapshots = result?.localSnapshots else { return [] }
        guard !searchText.isEmpty else { return snapshots }
        let q = searchText.lowercased()
        return snapshots.filter {
            $0.name.lowercased().contains(q) || $0.timestampLabel.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if !viewModel.scannedSections.contains(.heavyStorage) {
                ContentUnavailableView {
                    Label("Heavy Storage", systemImage: "externaldrive.badge.timemachine")
                } description: {
                    Text("Find large device backups, VM disk images, Mail downloads, old installers, simulators, and local snapshots.")
                } actions: {
                    Button("Scan Heavy Storage") {
                        viewModel.scanModule(.heavyStorage)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if let result, result.items.isEmpty && result.localSnapshots.isEmpty {
                ContentUnavailableView(
                    "No Heavy Storage Found",
                    systemImage: "checkmark.circle",
                    description: Text("No large device backups, VM images, old installers, or local snapshots were detected.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if filteredItems.isEmpty && filteredSnapshots.isEmpty {
                ContentUnavailableView {
                    Label("No Matching Items", systemImage: "line.3.horizontal.decrease.circle")
                } description: {
                    Text("No heavy storage items or local snapshots match your search.")
                } actions: {
                    Button("Clear Search") {
                        searchText = ""
                    }
                    .buttonStyle(.bordered)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                List {
                    if !filteredSnapshots.isEmpty {
                        Section {
                            ForEach(filteredSnapshots) { snap in
                                snapshotRow(snap)
                            }
                        } header: {
                            HStack(spacing: 8) {
                                Text("Local Time Machine Snapshots")
                                    .font(CalmTheme.Typography.sectionHeader)
                                    .foregroundStyle(.secondary)
                                CalmBadge(text: "APFS • Read-Only", tint: CalmTheme.muted)
                            }
                        }
                    }

                    if !filteredItems.isEmpty {
                        Section {
                            ForEach(filteredItems) { item in
                                ScanItemRow(
                                    item: item,
                                    isSelected: viewModel.isSelected(item),
                                    onToggle: { viewModel.toggleSelection(for: item) },
                                    onReveal: { viewModel.revealInFinder(path: item.path) },
                                    onCopyPath: { viewModel.copyToPasteboard(item.path) },
                                    onQuitRunningApp: { bid in viewModel.quitRunningApp(bundleIdentifier: bid) }
                                )
                            }
                        } header: {
                            Text("Large Storage Items (\(filteredItems.count))")
                                .font(CalmTheme.Typography.sectionHeader)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Divider()
            actionFooter
        }
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                AppleIconBadge(systemImage: "externaldrive.badge.timemachine", tint: CalmTheme.accent, size: 30)
                CalmPageHeader(
                    title: "Heavy Storage",
                    subtitle: "Device backups, VM disks, Mail downloads, old installers, and local APFS snapshots."
                )
                Spacer()
                if let result, !result.items.isEmpty {
                    CalmBadge(text: formattedBytes(result.totalSelectableBytes), tint: CalmTheme.caution)
                }
                Button("Scan Heavy Storage") {
                    viewModel.scanModule(.heavyStorage)
                }
                .disabled(viewModel.isScanning)
            }

            if let result, !(result.items.isEmpty && result.localSnapshots.isEmpty) {
                HStack(spacing: 10) {
                    TextField("Search backups, VM disks, installers, or snapshots", text: $searchText)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 360)

                    Spacer()

                    Button("Clear") {
                        viewModel.clearSelection()
                    }
                    .disabled(viewModel.selectedItems.isEmpty)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    private func snapshotRow(_ snap: APFSSnapshotInfo) -> some View {
        HStack(spacing: 12) {
            AppleIconBadge(systemImage: "clock.arrow.2.circlepath", tint: CalmTheme.accent, size: 28)

            VStack(alignment: .leading, spacing: 3) {
                Text(snap.name)
                    .font(CalmTheme.Typography.rowTitle)
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                Text("Captured \(snap.timestampLabel) • Thin safely from Maintenance")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 12)

            Button("Open Maintenance") {
                viewModel.selectedSection = .maintenance
            }
            .controlSize(.small)
            .buttonStyle(.bordered)
        }
        .padding(.vertical, 4)
    }

    private var actionFooter: some View {
        let count = viewModel.selectedItems.count
        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(count) \(count == 1 ? "item" : "items") selected • \(formattedBytes(viewModel.selectedTotalBytes))")
                    .font(CalmTheme.Typography.rowTitle.monospacedDigit())
                    .foregroundStyle(.primary)
                Text("All heavy storage items are marked Review so you decide what stays.")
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
