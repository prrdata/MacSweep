import ScannerCore
import SwiftUI

struct VolumeTargetPickerBar: View {
    @Bindable var viewModel: AppViewModel
    let section: SidebarSection

    private var isSandboxDemo: Bool {
        viewModel.workspaceMode.isSandboxDemo
    }

    private var activeVolume: ExternalVolume? {
        viewModel.activeExternalVolume
    }

    private var iconTint: Color {
        if isSandboxDemo {
            return CalmTheme.accent
        }
        if let vol = activeVolume {
            return vol.canSafelyMoveToTrash ? CalmTheme.accent : CalmTheme.caution
        }
        return CalmTheme.muted
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                AppleIconBadge(
                    systemImage: activeVolume?.symbolName ?? "internaldrive",
                    tint: iconTint,
                    size: 22
                )

                Text("Location:")
                    .font(CalmTheme.Typography.caption)
                    .fontWeight(.medium)
                    .foregroundStyle(.secondary)

                Menu {
                    Button {
                        guard !isSandboxDemo else { return }
                        viewModel.selectExternalVolume(nil, andScan: section)
                    } label: {
                        Label(
                            "Macintosh HD (Home)",
                            systemImage: activeVolume == nil ? "checkmark" : "internaldrive"
                        )
                    }

                    if !viewModel.mountedExternalVolumes.isEmpty {
                        Divider()
                        ForEach(viewModel.mountedExternalVolumes) { vol in
                            let isSelected = activeVolume?.id == vol.id
                            let badgeSuffix = vol.safetyBadgeText.map { " · \($0)" } ?? ""
                            Button {
                                guard !isSandboxDemo else { return }
                                viewModel.selectExternalVolume(vol, andScan: section)
                            } label: {
                                Label(
                                    "\(vol.name) — \(vol.formattedCapacitySummary)\(badgeSuffix)",
                                    systemImage: isSelected ? "checkmark" : vol.symbolName
                                )
                            }
                        }
                    }
                } label: {
                    Text(activeVolume?.name ?? "Macintosh HD (Home)")
                        .font(CalmTheme.Typography.rowTitle)
                        .lineLimit(1)
                }
                .controlSize(.small)
                .fixedSize()
                .disabled(isSandboxDemo || viewModel.isScanning || viewModel.isExecuting)
                .accessibilityLabel("Scan location")

                if isSandboxDemo {
                    CalmBadge(text: "Demo Sandbox", systemImage: "testtube.2", tint: CalmTheme.accent)
                    Spacer(minLength: 0)
                } else if let vol = activeVolume {
                    Text("\(vol.fileSystemType) · \(vol.formattedCapacitySummary)")
                        .font(CalmTheme.Typography.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    if let badge = vol.safetyBadgeText {
                        CalmBadge(text: badge, systemImage: "lock.fill", tint: CalmTheme.caution)
                    }

                    Spacer(minLength: 8)

                    Button {
                        viewModel.revealInFinder(path: vol.mountURL.path)
                    } label: {
                        Label("Reveal Drive", systemImage: "folder")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    refreshButton
                } else {
                    if viewModel.mountedExternalVolumes.isEmpty {
                        Text("No external drives connected")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                    } else {
                        let count = viewModel.mountedExternalVolumes.count
                        Text("\(count) external \(count == 1 ? "drive" : "drives") available")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }

                    Spacer(minLength: 8)

                    refreshButton
                }
            }

            if !isSandboxDemo, let vol = activeVolume, !vol.canSafelyMoveToTrash {
                HStack(spacing: 6) {
                    Image(systemName: "info.circle")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(CalmTheme.caution)
                        .accessibilityHidden(true)
                    Text(vol.safetyNote)
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                }
                .padding(.leading, 32)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(.bar)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(CalmTheme.border)
                .frame(height: 0.75)
        }
    }

    private var refreshButton: some View {
        Button {
            viewModel.refreshMountedExternalVolumes()
        } label: {
            Image(systemName: "arrow.clockwise")
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(.secondary)
        }
        .buttonStyle(.borderless)
        .controlSize(.small)
        .disabled(viewModel.isScanning || viewModel.isExecuting)
        .help("Refresh mounted external drives")
        .accessibilityLabel("Refresh mounted external drives")
    }
}
