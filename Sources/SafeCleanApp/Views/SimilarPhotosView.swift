import SafetyCore
import ScannerCore
import SwiftUI

struct SimilarPhotosView: View {
    @Bindable var viewModel: AppViewModel

    private var groups: [SimilarPhotoGroup] {
        viewModel.snapshot?.similarPhotos.groups ?? []
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("Similar Photos (On-Device Apple Vision Neural Engine)", systemImage: "photo.stack.fill")
                        .font(.headline)
                        .foregroundStyle(.pink)
                    Spacer()
                    if let res = viewModel.snapshot?.similarPhotos, res.analyzedImageCount > 0 {
                        Text("Analyzed \(res.analyzedImageCount) photos • \(res.groups.count) cluster(s) • \(ByteCountFormatter.string(fromByteCount: Int64(min(res.totalReclaimableBytes, UInt64(Int64.max))), countStyle: .file)) reclaimable")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 12) {
                    Text("100% offline Apple Neural Engine feature prints. Keep-One Guardrail prevents deleting every photo in a cluster.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Scan Photos") {
                        viewModel.scanModule(.similarPhotos)
                    }
                    .disabled(viewModel.isScanning)
                    Button("Select Non-Best Shots") {
                        viewModel.selectSimilarPhotosKeepingBest()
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

            if groups.isEmpty && (viewModel.snapshot?.similarPhotos.analyzedImageCount ?? 0) == 0 {
                ContentUnavailableView {
                    Label("Find Burst & Visually Similar Photos", systemImage: "photo.stack")
                } description: {
                    Text("Clusters visually similar shots in Pictures, Downloads, and Desktop using Apple Vision without touching Photos Library internals.")
                } actions: {
                    Button("Scan Photos (Neural Engine)") {
                        viewModel.scanModule(.similarPhotos)
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if groups.isEmpty {
                ContentUnavailableView(
                    "No Visually Similar Clusters Found",
                    systemImage: "checkmark.circle",
                    description: Text("No near-identical or burst photos exceeded the Vision similarity threshold.")
                )
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 16) {
                        ForEach(groups) { group in
                            GroupBox {
                                ScrollView(.horizontal, showsIndicators: true) {
                                    HStack(spacing: 14) {
                                        ForEach(group.photos) { photo in
                                            SimilarPhotoCard(
                                                photo: photo,
                                                isSelected: viewModel.isSelected(photo.scanItem),
                                                onToggle: { viewModel.toggleSelection(for: photo.scanItem) },
                                                onReveal: { viewModel.revealInFinder(path: photo.scanItem.path) }
                                            )
                                        }
                                    }
                                    .padding(6)
                                }
                            } label: {
                                HStack {
                                    Text("\(group.photos.count) visually similar photos • ~\(group.averageSimilarityPercent)% match • \(group.formattedReclaimable) reclaimable")
                                        .font(.caption).fontWeight(.semibold)
                                    Spacer()
                                }
                            }
                        }
                    }
                    .padding(16)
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

private struct SimilarPhotoCard: View {
    let photo: SimilarPhotoItem
    let isSelected: Bool
    let onToggle: () -> Void
    let onReveal: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ZStack(alignment: .topLeading) {
                PhotoThumbnailView(path: photo.scanItem.path, size: 132)
                if photo.isSuggestedBest {
                    Text("Best Shot")
                        .font(.caption2).fontWeight(.bold)
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Color.green.opacity(0.9), in: Capsule())
                        .padding(6)
                } else {
                    Text("\(photo.similarityPercent)% match")
                        .font(.caption2).fontWeight(.bold)
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Color.black.opacity(0.65), in: Capsule())
                        .padding(6)
                }
            }

            HStack(spacing: 6) {
                Toggle(isOn: Binding(get: { isSelected }, set: { _ in onToggle() })) {
                    Text(photo.scanItem.displayName)
                        .font(.caption).fontWeight(.medium)
                        .lineLimit(1)
                }
                .toggleStyle(.checkbox)
                .disabled(!photo.scanItem.isSelectableForTrash)
            }

            HStack {
                Text("\(photo.resolutionLabel) • \(photo.scanItem.formattedSize)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Reveal", action: onReveal)
                    .buttonStyle(.link)
                    .font(.caption2)
            }
        }
        .frame(width: 146)
        .padding(8)
        .background(isSelected ? Color.accentColor.opacity(0.12) : Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(isSelected ? Color.accentColor : Color.clear, lineWidth: 1.5)
        )
    }
}
