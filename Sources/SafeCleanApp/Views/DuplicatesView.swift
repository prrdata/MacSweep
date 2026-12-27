import SafetyCore
import ScannerCore
import SwiftUI

struct DuplicatesView: View {
    @Bindable var viewModel: AppViewModel

    private var groups: [DuplicateGroup] {
        viewModel.snapshot?.duplicates.groups ?? []
    }

    private var isActiveVolumeReadOnly: Bool {
        if let vol = viewModel.activeExternalVolume {
            return !vol.canSafelyMoveToTrash
        }
        return false
    }

    private var headerSubtitle: String {
        if let vol = viewModel.activeExternalVolume {
            return "Scanning \(vol.name) · 3-stage SHA-256 verified · Keep-One Guardrail blocks selecting all copies"
        }
        return "3-stage SHA-256 verified · Keep-One Guardrail blocks selecting all copies in any group"
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            VolumeTargetPickerBar(viewModel: viewModel, section: .duplicates)
            Divider()

            if groups.isEmpty && !viewModel.scannedSections.contains(.duplicates) {
                ContentUnavailableView {
                    Label(
                        viewModel.activeExternalVolume.map { "Find Exact Duplicates on \($0.name)" }
                            ?? "Find Byte-Identical Duplicates",
                        systemImage: "doc.on.doc"
                    )
                } description: {
                    if let vol = viewModel.activeExternalVolume {
                        Text("Scans \(vol.name) using size grouping → fast 64 KB head/tail hash → full streaming SHA-256 (O_NOFOLLOW) for zero false positives.")
                    } else {
                        Text("Uses size grouping → fast 64 KB head/tail hash → full streaming SHA-256 (O_NOFOLLOW) for zero false positives.")
                    }
                } actions: {
                    Button(viewModel.activeExternalVolume.map { "Scan \($0.name)" } ?? "Scan Exact Duplicates") {
                        viewModel.scanModule(.duplicates)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(CalmTheme.accent)
                    .disabled(viewModel.isScanning)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else if groups.isEmpty {
                let minMB = Int(min(max(viewModel.duplicateMinMB.isFinite ? viewModel.duplicateMinMB : 1, 1), 1_048_576))
                ContentUnavailableView(
                    "No Exact Duplicates Found",
                    systemImage: "checkmark.circle",
                    description: Text(
                        viewModel.activeExternalVolume.map {
                            "No files >= \(minMB) MB on \($0.name) shared identical SHA-256 digests."
                        } ?? "No files >= \(minMB) MB shared identical SHA-256 digests."
                    )
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(CalmTheme.canvas)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 14) {
                        ForEach(groups) { group in
                            CalmCard(padding: 14) {
                                VStack(alignment: .leading, spacing: 0) {
                                    HStack(spacing: 8) {
                                        Text("\(group.items.count) identical copies · \(group.formattedFileSize) each")
                                            .font(CalmTheme.Typography.sectionHeader)
                                            .foregroundStyle(.primary)

                                        CalmBadge(
                                            text: "\(group.formattedReclaimable) reclaimable",
                                            tint: CalmTheme.accent
                                        )

                                        Spacer()

                                        Text("SHA-256: \(group.sha256.prefix(16))…")
                                            .font(CalmTheme.Typography.mono)
                                            .foregroundStyle(.secondary)
                                    }
                                    .padding(.bottom, 10)

                                    Divider()

                                    ForEach(Array(group.items.enumerated()), id: \.element.id) { idx, item in
                                        HStack(alignment: .top, spacing: 10) {
                                            ScanItemRow(
                                                item: item,
                                                isSelected: viewModel.isSelected(item),
                                                onToggle: { viewModel.toggleSelection(for: item) },
                                                onReveal: { viewModel.revealInFinder(path: item.path) },
                                                onCopyPath: { viewModel.copyToPasteboard(item.path) }
                                            )

                                            if idx == 0 {
                                                CalmBadge(
                                                    text: "Keep Original",
                                                    systemImage: "checkmark.shield.fill",
                                                    tint: CalmTheme.safe
                                                )
                                                .padding(.top, 6)
                                            }
                                        }
                                        .padding(.vertical, 4)

                                        if idx < group.items.count - 1 {
                                            Divider()
                                        }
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
                    systemImage: "doc.on.doc.fill",
                    tint: CalmTheme.accent,
                    size: 30
                )
                CalmPageHeader(
                    title: "Exact Duplicates",
                    subtitle: headerSubtitle
                )
                Spacer()
                if let dup = viewModel.snapshot?.duplicates {
                    let reclaimable = ByteCountFormatter.string(
                        fromByteCount: Int64(min(dup.totalReclaimableBytes, UInt64(Int64.max))),
                        countStyle: .file
                    )
                    CalmBadge(
                        text: "\(dup.groups.count) group(s) · \(reclaimable) reclaimable",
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

                HStack(spacing: 6) {
                    Text("Min Size (MB)")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                    TextField("1", value: $viewModel.duplicateMinMB, format: .number)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .frame(width: 58)
                        .accessibilityLabel("Minimum duplicate size in megabytes")
                        .onChange(of: viewModel.duplicateMinMB) { _, _ in
                            viewModel.persistPreferences()
                        }
                }

                Button("Scan Duplicates") {
                    viewModel.scanModule(.duplicates)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isScanning)

                Button("Select Extra Copies (Keep Oldest)") {
                    viewModel.selectDuplicateCopiesKeepingOldest()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(groups.isEmpty || isActiveVolumeReadOnly)

                Button("Clear") {
                    viewModel.clearSelection()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.selectedItems.isEmpty)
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
