import SafetyCore
import ScannerCore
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

    private var headerSubtitle: String {
        if let vol = viewModel.activeExternalVolume {
            return "Strictly read-only size & age index on \(vol.name) · Never downloads iCloud placeholders"
        }
        return "Strictly read-only size & age index · Never downloads iCloud placeholders"
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            VolumeTargetPickerBar(viewModel: viewModel, section: .largeOldFiles)
            Divider()

            if items.isEmpty && !viewModel.scannedSections.contains(.largeOldFiles) {
                ContentUnavailableView {
                    Label(
                        viewModel.activeExternalVolume.map { "Index Large & Old Files on \($0.name)" }
                            ?? "Index Large & Old Files (Read-Only)",
                        systemImage: "doc.text.magnifyingglass"
                    )
                } description: {
                    if let vol = viewModel.activeExternalVolume {
                        Text("Uses getattrlistbulk(2) to index large or old files on \(vol.name) strictly read-only without modifying files or downloading iCloud placeholders.")
                    } else {
                        Text("Uses getattrlistbulk(2) to index large or old files strictly read-only without downloading iCloud placeholders.")
                    }
                } actions: {
                    Button(viewModel.activeExternalVolume.map { "Scan \($0.name)" } ?? "Build Read-Only Index") {
                        viewModel.scanModule(.largeOldFiles)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if items.isEmpty {
                if !searchText.isEmpty {
                    ContentUnavailableView {
                        Label("No Matching Files", systemImage: "line.3.horizontal.decrease.circle")
                    } description: {
                        Text("No indexed files matched your search query.")
                    } actions: {
                        Button("Clear Search") {
                            searchText = ""
                        }
                        .buttonStyle(.bordered)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(CalmTheme.canvas)
                } else {
                    ContentUnavailableView(
                        "No Files Matched Thresholds",
                        systemImage: "checkmark.circle",
                        description: Text(
                            viewModel.activeExternalVolume.map {
                                "No files on \($0.name) exceeded the size or age criteria outside excluded paths."
                            } ?? "No files exceeded the size or age criteria outside excluded paths."
                        )
                    )
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(CalmTheme.canvas)
                }
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        AppleGroupedSection(
                            title: viewModel.activeExternalVolume.map { "Indexed Files — \($0.name)" } ?? "Indexed Files",
                            trailingText: "\(items.count) shown"
                        ) {
                            LazyVStack(spacing: 0) {
                                ForEach(Array(items.enumerated()), id: \.element.id) { idx, item in
                                    fileRow(item)
                                    if idx < items.count - 1 {
                                        Divider()
                                            .padding(.leading, 38)
                                    }
                                }
                            }
                        }
                    }
                    .padding(20)
                }
                .background(CalmTheme.canvas)
            }
        }
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                AppleIconBadge(
                    systemImage: "eye.circle.fill",
                    tint: CalmTheme.accent,
                    size: 30
                )
                CalmPageHeader(
                    title: "Large & Old Files",
                    subtitle: headerSubtitle
                )
                Spacer()
                if let res = viewModel.snapshot?.largeOldFiles {
                    CalmBadge(
                        text: "\(res.scannedFileCount) scanned · \(res.excludedCount) excluded",
                        tint: CalmTheme.muted
                    )
                }
            }

            HStack(spacing: 12) {
                HStack(spacing: 6) {
                    Text("Min Size (MB)")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                    TextField("100", value: $viewModel.largeFileMinMB, format: .number)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .frame(width: 68)
                        .accessibilityLabel("Minimum large file size in megabytes")
                        .onChange(of: viewModel.largeFileMinMB) { _, _ in
                            viewModel.persistPreferences()
                        }
                }

                HStack(spacing: 6) {
                    Text("Min Age (Days)")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                    TextField("90", value: $viewModel.oldFileMinDays, format: .number)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .frame(width: 60)
                        .accessibilityLabel("Minimum old file age in days")
                        .onChange(of: viewModel.oldFileMinDays) { _, _ in
                            viewModel.persistPreferences()
                        }
                }

                HStack(spacing: 6) {
                    Text("Exclusions")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                    TextField(".git, node_modules, .photoslibrary", text: $viewModel.excludedPatternsText)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .accessibilityLabel("Excluded path patterns")
                        .onChange(of: viewModel.excludedPatternsText) { _, _ in
                            viewModel.persistPreferences()
                        }
                }

                Button("Re-Index") {
                    viewModel.scanModule(.largeOldFiles)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isScanning)
            }

            TextField("Filter indexed files by path or reason...", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
                .accessibilityLabel("Filter indexed files")
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .background(CalmTheme.surface)
    }

    private func fileRow(_ item: ScanItem) -> some View {
        HStack(alignment: .top, spacing: 12) {
            FileIconView(path: item.path, size: 26)
                .padding(.top, 2)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(item.displayName)
                        .font(CalmTheme.Typography.rowTitle)
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    RiskBadgePill(badge: item.riskBadge)

                    CalmBadge(
                        text: "Read-Only",
                        systemImage: "eye",
                        tint: CalmTheme.muted
                    )

                    Spacer()

                    Text(item.formattedSize)
                        .font(CalmTheme.Typography.rowTitle.monospacedDigit())
                        .foregroundStyle(.primary)
                }

                Text(item.path)
                    .font(CalmTheme.Typography.mono)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)

                Text(item.reason)
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
            }

            Button("Reveal") {
                viewModel.revealInFinder(path: item.path)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .padding(.top, 2)
        }
        .padding(.vertical, 8)
    }
}
