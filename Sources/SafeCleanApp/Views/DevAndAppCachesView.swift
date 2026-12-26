import SafetyCore
import SwiftUI

struct DevAndAppCachesView: View {
    @Bindable var viewModel: AppViewModel
    @State private var segment: CacheSegment = .all
    @State private var searchText: String = ""

    enum CacheSegment: String, CaseIterable, Identifiable {
        case all = "All Curated"
        case developer = "Developer Tools"
        case browsersAndApps = "Browsers & Electron"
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
            $0.path.lowercased().contains(q) || $0.reason.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Label("Surgical Session-Safe Caches", systemImage: "checkmark.shield.fill")
                        .font(.headline)
                        .foregroundStyle(.green)
                    Text("Never touches Cookies, Local Storage, IndexedDB, .npmrc, credentials.toml, or gradle.properties. Running apps are automatically locked.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }

                HStack(spacing: 12) {
                    Picker("Source", selection: $segment) {
                        ForEach(CacheSegment.allCases) { seg in
                            Text(seg.rawValue).tag(seg)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 380)

                    TextField("Filter by tool, app, or path...", text: $searchText)
                        .textFieldStyle(.roundedBorder)

                    Button("Scan Caches") {
                        viewModel.scanModule(.devAndAppCaches)
                    }
                    .disabled(viewModel.isScanning)

                    Button("Select Safe Caches") {
                        viewModel.selectSafeDevAndAppCaches()
                    }
                    .disabled(combinedItems.isEmpty)

                    Button("Clear") {
                        viewModel.clearSelection()
                    }
                    .disabled(viewModel.selectedItemIDs.isEmpty)
                }
            }
            .padding(14)

            Divider()

            if viewModel.snapshot == nil {
                ContentUnavailableView {
                    Label("Inspect Curated Developer & App Caches", systemImage: "hammer.circle")
                } description: {
                    Text("Scans Homebrew, npm, pnpm, Yarn, pip, uv, SwiftPM, CocoaPods, Cargo, Gradle, Go, CoreSimulator, Chrome, Brave, Arc, Firefox, Slack, Discord, VS Code, Cursor, Spotify, Figma, and Notion.")
                } actions: {
                    Button("Scan Dev & App Caches") {
                        viewModel.scanModule(.devAndAppCaches)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if combinedItems.isEmpty {
                ContentUnavailableView(
                    "No Matching Caches Found",
                    systemImage: "checkmark.circle",
                    description: Text("None of the curated developer or browser/Electron cache folders currently contain reclaimable data.")
                )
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
            HStack {
                Text("\(viewModel.selectedItems.count) item(s) selected • \(ByteCountFormatter.string(fromByteCount: Int64(min(viewModel.selectedTotalBytes, UInt64(Int64.max))), countStyle: .file))")
                    .font(.callout).fontWeight(.medium)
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
