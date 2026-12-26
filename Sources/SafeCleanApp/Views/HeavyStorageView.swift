import SafetyCore
import ScannerCore
import SwiftUI

struct HeavyStorageView: View {
    @Bindable var viewModel: AppViewModel

    private var result: HeavyStorageScanResult? {
        viewModel.snapshot?.heavyStorage
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Label("Heavy Storage: Backups, VM Disks, Installers & APFS Snapshots", systemImage: "externaldrive.badge.timemachine")
                        .font(.headline)
                        .foregroundStyle(.indigo)
                    Text("Targets multi-gigabyte iOS Backups, Docker/OrbStack/Colima disk images, Mail Downloads, old .dmg/.pkg installers, Simulator devices, and local Time Machine snapshots.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Scan Heavy Storage") {
                    viewModel.scanModule(.heavyStorage)
                }
                .disabled(viewModel.isScanning)
            }
            .padding(14)

            Divider()

            if viewModel.snapshot == nil {
                ContentUnavailableView {
                    Label("Scan for Multi-GB Disk Hogs", systemImage: "externaldrive.badge.timemachine")
                } description: {
                    Text("Finds forgotten iOS backups, VM disk images, Mail downloads, old installers, and local APFS snapshots.")
                } actions: {
                    Button("Scan Heavy Storage") {
                        viewModel.scanModule(.heavyStorage)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if let result, result.items.isEmpty && result.localSnapshots.isEmpty {
                ContentUnavailableView(
                    "No Heavy Storage Hogs Found",
                    systemImage: "checkmark.circle",
                    description: Text("No large local iOS backups, VM images, forgotten installers, or APFS snapshots were detected.")
                )
            } else if let result {
                List {
                    if !result.localSnapshots.isEmpty {
                        Section("Local Time Machine APFS Snapshots (Read-Only Audit)") {
                            ForEach(result.localSnapshots) { snap in
                                HStack {
                                    Image(systemName: "clock.arrow.2.circlepath")
                                        .foregroundStyle(.indigo)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(snap.name).font(.caption.monospaced())
                                        Text("Snapshot timestamp: \(snap.timestampLabel) — thin safely via Maintenance tab")
                                            .font(.caption2).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Button("Open Maintenance") {
                                        viewModel.selectedSection = .maintenance
                                    }
                                    .controlSize(.small)
                                }
                            }
                        }
                    }

                    if !result.items.isEmpty {
                        Section("Reviewable Heavy Storage Items (\(result.items.count))") {
                            ForEach(result.items) { item in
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
                    }
                }
            }

            Divider()
            HStack {
                Text("All heavy storage items are conservatively marked Review • \(viewModel.selectedItems.count) item(s) selected")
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
