import SafetyCore
import SwiftUI

struct DevAndAppCachesView: View {
    @Bindable var viewModel: AppViewModel
    @State private var segment: CacheSegment = .all
    @State private var searchText: String = ""

    enum CacheSegment: String, CaseIterable, Identifiable {
        case all = "All Caches"
        case developer = "Developer Tools"
        case browsersAndApps = "Browsers & Apps"
        var id: String { rawValue }
    }

    private var combinedItems: [ScanItem] {
        guard let snap = viewModel.snapshot else { return [] }
        let base: [ScanItem]
        switch segment {
        case .all:
            base = snap.developerCaches.items + snap.appSafeCaches.items
        case .developer:
            base = snap.developerCaches.items
        case .browsersAndApps:
            base = snap.appSafeCaches.items
        }

        let sorted = base.sorted { $0.sizeBytes > $1.sizeBytes }
        guard !searchText.isEmpty else { return sorted }
        let q = searchText.lowercased()
        return sorted.filter {
            $0.path.lowercased().contains(q)
                || $0.reason.lowercased().contains(q)
                || $0.category.displayName.lowercased().contains(q)
        }
    }

    private var selectableCacheBytes: UInt64 {
        combinedItems.filter(\.isSelectableForTrash).reduce(0) { $0 + $1.sizeBytes }
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if !viewModel.scannedSections.contains(.devAndAppCaches) {
                ContentUnavailableView {
                    Label("Developer & App Caches", systemImage: "hammer.circle")
                } description: {
                    Text("Find safe-to-clear caches for Homebrew, npm, SwiftPM, Cargo, Gradle, browsers, and desktop apps without signing you out.")
                } actions: {
                    Button("Scan Dev & App Caches") {
                        viewModel.scanModule(.devAndAppCaches)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if combinedItems.isEmpty {
                ContentUnavailableView {
                    Label(
                        searchText.isEmpty ? "No Reclaimable Caches" : "No Matching Caches",
                        systemImage: searchText.isEmpty ? "checkmark.circle" : "line.3.horizontal.decrease.circle"
                    )
                } description: {
                    Text(searchText.isEmpty
                        ? "Your developer tools, browsers, and desktop apps have no reclaimable cache folders right now."
                        : "Try clearing or adjusting your search.")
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
                List(combinedItems) { item in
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
                AppleIconBadge(systemImage: "checkmark.shield", tint: CalmTheme.safe, size: 30)
                CalmPageHeader(
                    title: "Dev & App Caches",
                    subtitle: "Session-safe caches only. Cookies, sign-ins, and credentials are never touched."
                )
                Spacer()
                CalmBadge(text: "Running apps locked", systemImage: "lock.fill", tint: CalmTheme.safe)
                if viewModel.scannedSections.contains(.devAndAppCaches) && !combinedItems.isEmpty {
                    CalmBadge(text: formattedBytes(selectableCacheBytes), tint: CalmTheme.muted)
                }
                Button("Scan Caches") {
                    viewModel.scanModule(.devAndAppCaches)
                }
                .disabled(viewModel.isScanning)
            }

            HStack(spacing: 10) {
                Picker("Cache Category", selection: $segment) {
                    ForEach(CacheSegment.allCases) { seg in
                        Text(seg.rawValue).tag(seg)
                    }
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(maxWidth: 340)
                .accessibilityLabel("Cache category filter")

                TextField("Search tool, app, or path", text: $searchText)
                    .textFieldStyle(.roundedBorder)

                Button("Select Safe Only") {
                    viewModel.selectSafeDevAndAppCaches()
                }
                .disabled(combinedItems.isEmpty)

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
                Text("Cookies, local storage, and credentials stay untouched. Quit running apps to unlock their caches.")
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
