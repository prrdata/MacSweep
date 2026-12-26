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

    var body: some View {
        VStack(spacing: 0) {
            filterHeader
            Divider()

            if viewModel.snapshot == nil {
                ContentUnavailableView {
                    Label("No System Junk Scan Yet", systemImage: "sparkles")
                } description: {
                    Text("Scan user caches, broken symlinks, logs, unused languages, and opt-in Xcode artifacts.")
                } actions: {
                    Button("Scan System Junk") {
                        viewModel.scanModule(.systemJunk)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if filteredItems.isEmpty {
                ContentUnavailableView(
                    "No Matching Items",
                    systemImage: "line.3.horizontal.decrease.circle",
                    description: Text("Adjust your filter or opt-in settings to view additional items.")
                )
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

    private var filterHeader: some View {
        HStack(spacing: 12) {
            TextField("Filter by exact path, category, or reason...", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 320)

            Picker("Risk", selection: $selectedRiskFilter) {
                Text("All Risks").tag(RiskBadge?.none)
                ForEach(RiskBadge.allCases, id: \.self) { badge in
                    Text(badge.rawValue).tag(RiskBadge?.some(badge))
                }
            }
            .frame(width: 140)

            Picker("Category", selection: $selectedCategoryFilter) {
                Text("All Categories").tag(ScanCategory?.none)
                ForEach([ScanCategory.userCache, .brokenSymlink, .xcodeDerivedData, .xcodeArchive, .unusedLanguage, .logFile], id: \.self) { cat in
                    Text(cat.displayName).tag(ScanCategory?.some(cat))
                }
            }
            .frame(width: 180)

            Spacer()

            Button("Select Safe Only") {
                viewModel.selectSafeJunkOnly()
            }
            .disabled(allItems.isEmpty)

            Button("Clear") {
                viewModel.clearSelection()
            }
            .disabled(viewModel.selectedItemIDs.isEmpty)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var actionFooter: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(viewModel.selectedItems.count) item(s) selected • \(ByteCountFormatter.string(fromByteCount: Int64(min(viewModel.selectedTotalBytes, UInt64(Int64.max))), countStyle: .file))")
                    .font(.callout)
                    .fontWeight(.medium)
                Text("Protected items are locked by the Safety Engine. All actions require Dry-Run Preview first.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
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
        HStack(alignment: .top, spacing: 10) {
            Toggle(isOn: Binding(
                get: { isSelected },
                set: { _ in onToggle() }
            )) {
                EmptyView()
            }
            .toggleStyle(.checkbox)
            .disabled(!item.isSelectableForTrash)
            .padding(.top, 3)

            FileIconView(path: item.path, size: 26)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(item.displayName)
                        .font(.headline)
                    Text(item.category.displayName)
                        .font(.caption2)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.quaternary, in: Capsule())
                    RiskBadgePill(badge: item.riskBadge)
                    Spacer()
                    if let runningID = lockedRunningBundleID, let onQuitRunningApp {
                        Button("Quit App to Unlock") {
                            onQuitRunningApp(runningID)
                        }
                        .controlSize(.small)
                        .buttonStyle(.bordered)
                    }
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
                    .foregroundStyle(item.riskBadge == .protected ? .red : .primary)
            }

            Menu {
                Button("Reveal in Finder", action: onReveal)
                Button("Copy Exact Path", action: onCopyPath)
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .frame(width: 24)
        }
        .padding(.vertical, 4)
        .opacity(item.isSelectableForTrash ? 1.0 : 0.76)
    }
}
