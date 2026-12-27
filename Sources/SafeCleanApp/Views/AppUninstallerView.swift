import SafetyCore
import ScannerCore
import SwiftUI

struct AppUninstallerView: View {
    @Bindable var viewModel: AppViewModel
    @State private var searchText: String = ""

    private var allApps: [InstalledAppGroup] {
        viewModel.snapshot?.appUninstaller.apps ?? []
    }

    private var apps: [InstalledAppGroup] {
        guard !searchText.isEmpty else { return allApps }
        let q = searchText.lowercased()
        return allApps.filter {
            $0.displayName.lowercased().contains(q)
                || $0.bundleIdentifier.lowercased().contains(q)
        }
    }

    private var selectedGroup: InstalledAppGroup? {
        apps.first(where: { $0.id == viewModel.selectedAppID }) ?? apps.first
    }

    var body: some View {
        VStack(spacing: 0) {
            if allApps.isEmpty {
                ContentUnavailableView {
                    Label("App Uninstaller", systemImage: "shippingbox")
                } description: {
                    Text("Inspect installed apps alongside their support files, caches, preferences, and containers. Uninstall cleanly or reset an app while keeping it installed.")
                } actions: {
                    Button("Scan Applications") {
                        viewModel.scanModule(.appUninstaller)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                HSplitView {
                    appSidebar
                        .frame(minWidth: 270, idealWidth: 310)

                    appDetailPane
                        .frame(minWidth: 440)
                }
            }

            Divider()
            actionFooter
        }
    }

    private var appSidebar: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                TextField("Search apps", text: $searchText)
                    .textFieldStyle(.roundedBorder)

                Button {
                    viewModel.scanModule(.appUninstaller)
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .help("Rescan Applications")
                .accessibilityLabel("Rescan Applications")
                .disabled(viewModel.isScanning)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(.bar)

            Divider()

            if apps.isEmpty {
                ContentUnavailableView(
                    "No Matching Apps",
                    systemImage: "magnifyingglass",
                    description: Text("Try a different app name or bundle ID.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                List(apps, selection: $viewModel.selectedAppID) { app in
                    HStack(spacing: 10) {
                        FileIconView(path: app.appItem.path, size: 30)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(app.displayName)
                                    .font(CalmTheme.Typography.rowTitle)
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)

                                if app.isRunning {
                                    CalmBadge(text: "Running", tint: CalmTheme.alert)
                                } else if app.isSystemApp {
                                    CalmBadge(text: "System", tint: CalmTheme.muted)
                                }
                            }

                            Text(app.bundleIdentifier)
                                .font(CalmTheme.Typography.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }

                        Spacer(minLength: 8)

                        Text(app.formattedTotalSize)
                            .font(CalmTheme.Typography.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 3)
                    .tag(app.id)
                }
            }
        }
    }

    @ViewBuilder
    private var appDetailPane: some View {
        if let group = selectedGroup {
            let itemCount = group.allItems.count
            let titleText = group.version.flatMap { $0.isEmpty ? nil : "\(group.displayName) v\($0)" } ?? group.displayName
            let subtitleText = "\(group.bundleIdentifier) • \(itemCount) \(itemCount == 1 ? "item" : "items") • \(group.formattedTotalSize)"

            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 14) {
                    FileIconView(path: group.appItem.path, size: 42)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(alignment: .center, spacing: 8) {
                            CalmPageHeader(title: titleText)
                            if group.isRunning {
                                CalmBadge(text: "Running", tint: CalmTheme.alert)
                            } else if group.isSystemApp {
                                CalmBadge(text: "System", tint: CalmTheme.muted)
                            }
                        }
                        Text(subtitleText)
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer(minLength: 12)

                    if group.isRunning {
                        Button("Quit App to Unlock") {
                            viewModel.quitRunningApp(bundleIdentifier: group.bundleIdentifier)
                        }
                        .buttonStyle(.bordered)
                        .tint(CalmTheme.alert)
                    } else if !group.isSystemApp && !group.associatedItems.isEmpty {
                        Button {
                            viewModel.selectAppReset(for: group)
                        } label: {
                            Label("App Reset (Keep App)", systemImage: "arrow.counterclockwise")
                        }
                        .controlSize(.small)
                        .buttonStyle(.bordered)
                        .tint(CalmTheme.accent)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(.bar)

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
        } else {
            ContentUnavailableView(
                "Select an Application",
                systemImage: "app.dashed",
                description: Text("Choose an app on the left to inspect its bundle and support files.")
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(CalmTheme.canvas)
        }
    }

    private var actionFooter: some View {
        let count = viewModel.selectedItems.count
        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(count) \(count == 1 ? "item" : "items") selected • \(formattedBytes(viewModel.selectedTotalBytes))")
                    .font(CalmTheme.Typography.rowTitle.monospacedDigit())
                    .foregroundStyle(.primary)
                Text("Select individual files to uninstall or reset an app. Nothing is pre-selected.")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Clear") {
                viewModel.clearSelection()
            }
            .disabled(viewModel.selectedItems.isEmpty)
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
