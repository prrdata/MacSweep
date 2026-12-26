import SafetyCore
import ScannerCore
import SwiftUI

struct SimilarPhotosView: View {
    @Bindable var viewModel: AppViewModel

    private var groups: [SimilarPhotoGroup] {
        viewModel.snapshot?.similarPhotos.groups ?? []
    }

    private var isActiveVolumeReadOnly: Bool {
        if let vol = viewModel.activeExternalVolume {
            return !vol.canSafelyMoveToTrash
        }
        return false
    }

    private var headerSubtitle: String {
        if let vol = viewModel.activeExternalVolume {
            return "Scanning \(vol.name) · 100% offline Apple Vision Neural Engine · Keep-One Guardrail active"
        }
        return "100% offline Apple Vision Neural Engine · Keep-One Guardrail prevents emptying any cluster"
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            VolumeTargetPickerBar(viewModel: viewModel, section: .similarPhotos)
            Divider()

            if groups.isEmpty && (viewModel.snapshot?.similarPhotos.analyzedImageCount ?? 0) == 0 {
                ContentUnavailableView {
                    Label(
                        viewModel.activeExternalVolume.map { "Find Similar Photos on \($0.name)" }
                            ?? "Find Burst & Visually Similar Photos",
                        systemImage: "photo.stack"
                    )
                } description: {
                    if let vol = viewModel.activeExternalVolume {
                        Text("Clusters visually similar shots on \(vol.name) using on-device Apple Vision without modifying files or touching Photos Library internals.")
                    } else {
                        Text("Clusters visually similar shots in Pictures, Downloads, and Desktop using Apple Vision without touching Photos Library internals.")
                    }
                } actions: {
                    Button(viewModel.activeExternalVolume.map { "Scan \($0.name)" } ?? "Scan Photos (Neural Engine)") {
                        viewModel.scanModule(.similarPhotos)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if groups.isEmpty {
                ContentUnavailableView(
                    "No Visually Similar Clusters Found",
                    systemImage: "checkmark.circle",
                    description: Text(
                        viewModel.activeExternalVolume.map {
                            "No near-identical or burst photos on \($0.name) exceeded the Vision similarity threshold."
                        } ?? "No near-identical or burst photos exceeded the Vision similarity threshold."
                    )
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 14) {
                        ForEach(groups) { group in
                            CalmCard(padding: 14) {
                                VStack(alignment: .leading, spacing: 12) {
                                    HStack(spacing: 8) {
                                        Text("\(group.photos.count) visually similar photos")
                                            .font(CalmTheme.Typography.sectionHeader)
                                            .foregroundStyle(.primary)

                                        CalmBadge(
                                            text: "~\(group.averageSimilarityPercent)% match",
                                            tint: CalmTheme.muted
                                        )

                                        Spacer()

                                        CalmBadge(
                                            text: "\(group.formattedReclaimable) reclaimable",
                                            tint: CalmTheme.accent
                                        )
                                    }

                                    ScrollView(.horizontal, showsIndicators: true) {
                                        HStack(spacing: 12) {
                                            ForEach(group.photos) { photo in
                                                SimilarPhotoCard(
                                                    photo: photo,
                                                    isSelected: viewModel.isSelected(photo.scanItem),
                                                    onToggle: { viewModel.toggleSelection(for: photo.scanItem) },
                                                    onReveal: { viewModel.revealInFinder(path: photo.scanItem.path) }
                                                )
                                            }
                                        }
                                        .padding(.bottom, 4)
                                    }
                                }
                            }
                        }
                    }
                    .padding(20)
                }
                .background(CalmTheme.canvas)
            }

            Divider()
            actionFooter
        }
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                AppleIconBadge(
                    systemImage: "photo.stack.fill",
                    tint: CalmTheme.accent,
                    size: 30
                )
                CalmPageHeader(
                    title: "Similar Photos",
                    subtitle: headerSubtitle
                )
                Spacer()
                if let res = viewModel.snapshot?.similarPhotos, res.analyzedImageCount > 0 {
                    let reclaimable = ByteCountFormatter.string(
                        fromByteCount: Int64(min(res.totalReclaimableBytes, UInt64(Int64.max))),
                        countStyle: .file
                    )
                    CalmBadge(
                        text: "\(res.analyzedImageCount) photos · \(res.groups.count) cluster(s) · \(reclaimable) reclaimable",
                        tint: CalmTheme.accent
                    )
                }
            }

            HStack(spacing: 10) {
                CalmBadge(
                    text: "Keep-One Guardrail Active",
                    systemImage: "checkmark.shield",
                    tint: CalmTheme.safe
                )

                if let vol = viewModel.activeExternalVolume, !vol.canSafelyMoveToTrash {
                    CalmBadge(
                        text: "Read-Only · Trash Disabled",
                        systemImage: "lock.shield",
                        tint: CalmTheme.caution
                    )
                    .help(vol.safetyNote)
                }

                Spacer()

                Button("Scan Photos") {
                    viewModel.scanModule(.similarPhotos)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isScanning)

                Button("Select Non-Best Shots") {
                    viewModel.selectSimilarPhotosKeepingBest()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(groups.isEmpty || isActiveVolumeReadOnly)

                Button("Clear") {
                    viewModel.clearSelection()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.selectedItemIDs.isEmpty)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .background(CalmTheme.surface)
    }

    private var actionFooter: some View {
        HStack(spacing: 12) {
            if let vol = viewModel.activeExternalVolume, !vol.canSafelyMoveToTrash {
                HStack(spacing: 8) {
                    CalmBadge(
                        text: "Trash Disabled",
                        systemImage: "lock.shield",
                        tint: CalmTheme.caution
                    )
                    Text("\(vol.name): \(vol.safetyNote)")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            } else {
                Text("\(viewModel.selectedItems.count) item(s) selected · \(ByteCountFormatter.string(fromByteCount: Int64(min(viewModel.selectedTotalBytes, UInt64(Int64.max))), countStyle: .file))")
                    .font(CalmTheme.Typography.rowTitle.monospacedDigit())
                    .foregroundStyle(.primary)
            }
            Spacer()
            Button {
                viewModel.runDryRunPreview()
            } label: {
                Label("Dry-Run Preview...", systemImage: "eye")
            }
            .buttonStyle(.borderedProminent)
            .tint(CalmTheme.accent)
            .disabled(viewModel.selectedItems.isEmpty || viewModel.isExecuting || isActiveVolumeReadOnly)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(CalmTheme.surface)
    }
}

private struct SimilarPhotoCard: View {
    let photo: SimilarPhotoItem
    let isSelected: Bool
    let onToggle: () -> Void
    let onReveal: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ZStack(alignment: .topLeading) {
                PhotoThumbnailView(path: photo.scanItem.path, size: 136)

                if photo.isSuggestedBest {
                    CalmBadge(
                        text: "Best Shot",
                        systemImage: "sparkles",
                        tint: CalmTheme.safe
                    )
                    .background(CalmTheme.surface.opacity(0.92), in: Capsule())
                    .overlay(Capsule().strokeBorder(CalmTheme.border, lineWidth: 0.5))
                    .padding(6)
                } else {
                    CalmBadge(
                        text: "\(photo.similarityPercent)% match",
                        tint: CalmTheme.muted
                    )
                    .background(CalmTheme.surface.opacity(0.92), in: Capsule())
                    .overlay(Capsule().strokeBorder(CalmTheme.border, lineWidth: 0.5))
                    .padding(6)
                }
            }

            HStack(spacing: 6) {
                Toggle(isOn: Binding(get: { isSelected }, set: { _ in onToggle() })) {
                    Text(photo.scanItem.displayName)
                        .font(CalmTheme.Typography.caption)
                        .fontWeight(.medium)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                }
                .toggleStyle(.checkbox)
                .disabled(!photo.scanItem.isSelectableForTrash)
            }

            HStack(spacing: 6) {
                Text("\(photo.resolutionLabel) · \(photo.scanItem.formattedSize)")
                    .font(CalmTheme.Typography.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer()
                Button("Reveal", action: onReveal)
                    .buttonStyle(.plain)
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(CalmTheme.accent)
            }
        }
        .frame(width: 152)
        .padding(8)
        .background(
            isSelected ? CalmTheme.accent.opacity(0.08) : CalmTheme.heroSurface,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(isSelected ? CalmTheme.accent : CalmTheme.border, lineWidth: isSelected ? 1.5 : 0.75)
        )
    }
}
