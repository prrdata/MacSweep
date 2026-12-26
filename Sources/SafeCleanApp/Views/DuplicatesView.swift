import SafetyCore
import ScannerCore
import SwiftUI

struct DuplicatesView: View {
    @Bindable var viewModel: AppViewModel

    private var groups: [DuplicateGroup] {
        viewModel.snapshot?.duplicates.groups ?? []
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("Exact Duplicate Files (3-Stage SHA-256 Verified)", systemImage: "doc.on.doc.fill")
                        .font(.headline)
                        .foregroundStyle(.purple)
                    Spacer()
                    if let dup = viewModel.snapshot?.duplicates {
                        Text("\(dup.groups.count) group(s) • \(ByteCountFormatter.string(fromByteCount: Int64(min(dup.totalReclaimableBytes, UInt64(Int64.max))), countStyle: .file)) reclaimable")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 12) {
                    Text("Keep-One Guardrail: MacSweep blocks selecting all copies in any duplicate group.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    HStack(spacing: 6) {
                        Text("Min Size (MB):").font(.caption)
                        TextField("1", value: $viewModel.duplicateMinMB, format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 60)
                    }
                    Button("Scan Duplicates") {
                        viewModel.scanModule(.duplicates)
                    }
                    .disabled(viewModel.isScanning)
                    Button("Select Extra Copies (Keep Oldest)") {
                        viewModel.selectDuplicateCopiesKeepingOldest()
                    }
                    .disabled(groups.isEmpty)
                    Button("Clear") {
                        viewModel.clearSelection()
                    }
                    .disabled(viewModel.selectedItemIDs.isEmpty)
                }
            }
            .padding(14)

            Divider()

            if groups.isEmpty && (viewModel.snapshot?.duplicates.scannedFileCount ?? 0) == 0 {
                ContentUnavailableView {
                    Label("Find Byte-Identical Duplicates", systemImage: "doc.on.doc")
                } description: {
                    Text("Uses size grouping → fast 64 KB head/tail hash → full streaming SHA-256 (O_NOFOLLOW) for zero false positives.")
                } actions: {
                    Button("Scan Exact Duplicates") {
                        viewModel.scanModule(.duplicates)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if groups.isEmpty {
                ContentUnavailableView(
                    "No Exact Duplicates Found",
                    systemImage: "checkmark.circle",
                    description: Text("No files >= \(Int(viewModel.duplicateMinMB)) MB shared identical SHA-256 digests.")
                )
            } else {
                List {
                    ForEach(groups) { group in
                        Section {
                            ForEach(Array(group.items.enumerated()), id: \.element.id) { idx, item in
                                HStack(spacing: 8) {
                                    ScanItemRow(
                                        item: item,
                                        isSelected: viewModel.isSelected(item),
                                        onToggle: { viewModel.toggleSelection(for: item) },
                                        onReveal: { viewModel.revealInFinder(path: item.path) },
                                        onCopyPath: { viewModel.copyToPasteboard(item.path) }
                                    )
                                    if idx == 0 {
                                        Text("Original")
                                            .font(.caption2).fontWeight(.bold)
                                            .foregroundStyle(.green)
                                            .padding(.horizontal, 6).padding(.vertical, 2)
                                            .background(Color.green.opacity(0.14), in: Capsule())
                                    }
                                }
                            }
                        } header: {
                            HStack {
                                Text("\(group.items.count) identical copies • \(group.formattedFileSize) each • \(group.formattedReclaimable) reclaimable")
                                    .font(.caption).fontWeight(.semibold)
                                Spacer()
                                Text("SHA-256: \(group.sha256.prefix(16))...")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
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
