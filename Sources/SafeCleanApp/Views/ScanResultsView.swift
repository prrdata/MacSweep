import SafetyCore
import SwiftUI

struct ScanResultsView: View {
    @Bindable var viewModel: AppViewModel
    @State private var searchText: String = ""
    @State private var selectedRiskFilter: RiskBadge? = nil
    @State private var selectedCategoryFilter: ScanCategory? = nil

    private var allItems: [ScanItem] {
        viewModel.snapshot?.systemJunk.items ?? []
    }

    private var filteredItems: [ScanItem] {
        allItems.filter { item in
            if let risk = selectedRiskFilter, item.riskBadge != risk { return false }
            if let cat = selectedCategoryFilter, item.category != cat { return false }
            if !searchText.isEmpty {
                let q = searchText.lowercased()
                return item.path.lowercased().contains(q)
                    || item.reason.lowercased().contains(q)
                    || item.category.displayName.lowercased().contains(q)
            }
            return true
        }
    }

    private var hasActiveFilters: Bool {
        !searchText.isEmpty || selectedRiskFilter != nil || selectedCategoryFilter != nil
    }

    private var selectableJunkBytes: UInt64 {
        allItems.filter(\.isSelectableForTrash).reduce(0) { $0 + $1.sizeBytes }
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if !viewModel.scannedSections.contains(.systemJunk) {
                ContentUnavailableView {
                    Label("System Junk", systemImage: "sparkles")
                } description: {
                    Text("Find user caches, logs, broken links, unused languages, and optional Xcode files.")
                } actions: {
                    Button("Scan System Junk") {
                        viewModel.scanModule(.systemJunk)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if filteredItems.isEmpty {
                ContentUnavailableView {
                    Label("No Matching Items", systemImage: "line.3.horizontal.decrease.circle")
                } description: {
                    Text(hasActiveFilters
                        ? "No items match your current search or filter."
                        : "No reclaimable system junk was found.")
                } actions: {
                    if hasActiveFilters {
                        Button("Reset Filters") {
                            searchText = ""
                            selectedRiskFilter = nil
                            selectedCategoryFilter = nil
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                List(filteredItems) { item in
                    ScanItemRow(
                        item: item,
                        isSelected: viewModel.isSelected(item),
                        onToggle: { viewModel.toggleSelection(for: item) },
                        onReveal: { viewModel.revealInFinder(path: item.path) },
                        onCopyPath: { viewModel.copyToPasteboard(item.path) },
                        onQuitRunningApp: { bundleID in viewModel.quitRunningApp(bundleIdentifier: bundleID) }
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
                AppleIconBadge(systemImage: "sparkles", tint: CalmTheme.accent, size: 30)
                CalmPageHeader(
                    title: "System Junk",
                    subtitle: "Caches, logs, broken links, and optional Xcode build files."
                )
                Spacer()
                if viewModel.scannedSections.contains(.systemJunk) && !allItems.isEmpty {
                    CalmBadge(
                        text: "\(filteredItems.count) of \(allItems.count) • \(formattedBytes(selectableJunkBytes))",
                        tint: CalmTheme.muted
                    )
                }
                Button("Scan") {
                    viewModel.scanModule(.systemJunk)
                }
                .disabled(viewModel.isScanning)
            }

            HStack(spacing: 10) {
                TextField("Search path, category, or reason", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 300)

                Picker("Risk", selection: $selectedRiskFilter) {
                    Text("All Risks").tag(RiskBadge?.none)
                    ForEach(RiskBadge.allCases, id: \.self) { badge in
                        Text(badge.rawValue).tag(RiskBadge?.some(badge))
                    }
                }
                .labelsHidden()
                .accessibilityLabel("Filter by Risk")
                .frame(width: 120)

                Picker("Category", selection: $selectedCategoryFilter) {
                    Text("All Categories").tag(ScanCategory?.none)
                    ForEach(
                        [ScanCategory.userCache, .brokenSymlink, .xcodeDerivedData, .xcodeArchive, .unusedLanguage, .logFile],
                        id: \.self
                    ) { cat in
                        Text(cat.displayName).tag(ScanCategory?.some(cat))
                    }
                }
                .labelsHidden()
                .accessibilityLabel("Filter by Category")
                .frame(width: 165)

                Spacer()

                Button("Select Safe Only") {
                    viewModel.selectSafeJunkOnly()
                }
                .disabled(allItems.isEmpty)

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
                Text("Protected items stay locked. Review a dry-run preview before moving anything to Trash.")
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

struct ScanItemRow: View {
    let item: ScanItem
    let isSelected: Bool
    let onToggle: () -> Void
    let onReveal: () -> Void
    let onCopyPath: () -> Void
    var onQuitRunningApp: ((String) -> Void)? = nil

    private var lockedRunningBundleID: String? {
        if case .runningApplication(let bid) = item.blockReason {
            return bid
        }
        return nil
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Toggle(isOn: Binding(
                get: { isSelected },
                set: { _ in onToggle() }
            )) {
                EmptyView()
            }
            .toggleStyle(.checkbox)
            .labelsHidden()
            .disabled(!item.isSelectableForTrash)
            .padding(.top, 4)
            .accessibilityLabel("Select \(item.displayName)")

            FileIconView(path: item.path, size: 28)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 5) {
                HStack(alignment: .center, spacing: 8) {
                    Text(item.displayName)
                        .font(CalmTheme.Typography.rowTitle)
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    CalmBadge(text: item.category.displayName, tint: CalmTheme.muted)
                    RiskBadgePill(badge: item.riskBadge)

                    Spacer(minLength: 8)

                    if let runningID = lockedRunningBundleID, let onQuitRunningApp {
                        Button("Quit App to Unlock") {
                            onQuitRunningApp(runningID)
                        }
                        .controlSize(.small)
                        .buttonStyle(.bordered)
                        .tint(CalmTheme.alert)
                    }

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
                    .foregroundStyle(item.riskBadge == .protected ? CalmTheme.alert : .secondary)
            }

            Menu {
                Button("Reveal in Finder", action: onReveal)
                Button("Copy Exact Path", action: onCopyPath)
            } label: {
                Image(systemName: "ellipsis.circle")
                    .font(.system(size: 14, weight: .regular))
                    .foregroundStyle(.secondary)
            }
            .menuStyle(.borderlessButton)
            .frame(width: 24, height: 24)
            .accessibilityLabel("Actions for \(item.displayName)")
        }
        .padding(.vertical, 6)
        .opacity(item.isSelectableForTrash ? 1.0 : 0.78)
    }
}
