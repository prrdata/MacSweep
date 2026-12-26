import SafetyCore
import ScannerCore
import SwiftUI

struct AppUninstallerView: View {
    @Bindable var viewModel: AppViewModel
    @State private var searchText: String = ""

    private var apps: [InstalledAppGroup] {
        let all = viewModel.snapshot?.appUninstaller.apps ?? []
        guard !searchText.isEmpty else { return all }
        let q = searchText.lowercased()
        return all.filter {
            $0.displayName.lowercased().contains(q)
                || $0.bundleIdentifier.lowercased().contains(q)
        }
    }

    private var selectedGroup: InstalledAppGroup? {
        apps.first(where: { $0.id == viewModel.selectedAppID }) ?? apps.first
    }

    var body: some View {
        VStack(spacing: 0) {
            if apps.isEmpty && (viewModel.snapshot?.appUninstaller.apps.isEmpty ?? true) {
                ContentUnavailableView {
                    Label("Inspect Installed Applications", systemImage: "shippingbox")
                } description: {
                    Text("Discovers .app bundles alongside support, cache, preference, container, and LaunchAgent files. Supports both Uninstall and App Reset (clear state while keeping the app).")
                } actions: {
                    Button("Scan Applications") {
                        viewModel.scanModule(.appUninstaller)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else {
                HSplitView {
                    VStack(spacing: 0) {
                        HStack {
                            TextField("Search apps...", text: $searchText)
                                .textFieldStyle(.roundedBorder)
                            Button {
                                viewModel.scanModule(.appUninstaller)
                            } label: {
                                Image(systemName: "arrow.clockwise")
                            }
                            .help("Rescan Applications")
                        }
                        .padding(10)

                        List(apps, selection: $viewModel.selectedAppID) { app in
                            HStack(spacing: 10) {
                                FileIconView(path: app.appItem.path, size: 28)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(app.displayName).fontWeight(.medium)
                                        if app.isRunning {
                                            Text("Running")
                                                .font(.caption2)
                                                .foregroundStyle(.red)
                                                .padding(.horizontal, 5).padding(.vertical, 1)
                                                .background(Color.red.opacity(0.14), in: Capsule())
                                        } else if app.isSystemApp {
                                            Text("System")
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                                .padding(.horizontal, 5).padding(.vertical, 1)
                                                .background(.quaternary, in: Capsule())
                                        }
                                    }
                                    Text(app.bundleIdentifier)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Text(app.formattedTotalSize)
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            .tag(app.id)
                        }
                    }
                    .frame(minWidth: 280, idealWidth: 320)

                    if let group = selectedGroup {
                        VStack(alignment: .leading, spacing: 0) {
                            HStack(spacing: 12) {
                                FileIconView(path: group.appItem.path, size: 42)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text("\(group.displayName) \(group.version.map { "v\($0)" } ?? "")")
                                        .font(.title3).fontWeight(.bold)
                                    Text("\(group.bundleIdentifier) • \(group.allItems.count) item(s) • \(group.formattedTotalSize)")
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if group.isRunning {
                                    Button("Quit App to Unlock") {
                                        viewModel.quitRunningApp(bundleIdentifier: group.bundleIdentifier)
                                    }
                                    .buttonStyle(.bordered)
                                    .tint(.red)
                                } else if !group.isSystemApp && !group.associatedItems.isEmpty {
                                    Button {
                                        viewModel.selectAppReset(for: group)
                                    } label: {
                                        Label("App Reset (Keep App)", systemImage: "arrow.counterclockwise")
                                    }
                                    .controlSize(.small)
                                }
                            }
                            .padding(14)

                            Divider()

                            List(group.allItems) { item in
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
                        .frame(minWidth: 440)
                    } else {
                        ContentUnavailableView("Select an Application", systemImage: "app.dashed")
                    }
                }
            }

            Divider()
            HStack {
                Text("Explicit per-item selection required • \(viewModel.selectedItems.count) item(s) queued")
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
