import SafetyCore
import ScannerCore
import SwiftUI

struct DashboardView: View {
    @Bindable var viewModel: AppViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                heroHeader
                systemHealthSection
                if !viewModel.workspaceMode.isSandboxDemo && !viewModel.mountedExternalVolumes.isEmpty {
                    externalDrivesSection
                }
                summarySection
                safetyPrivacySection
                sandboxRow
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(CalmTheme.canvas)
    }

    private var heroHeader: some View {
        CalmCard(padding: 20, surfaceColor: CalmTheme.surface) {
            HStack(alignment: .center, spacing: 24) {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 10) {
                            AppleIconBadge(systemImage: "shield.lefthalf.filled", tint: CalmTheme.accent, size: 32)
                            Text("MacSweep")
                                .font(CalmTheme.Typography.pageTitle)
                                .foregroundStyle(.primary)
                        }
                        Text("Keep your Mac clean, organized, and private.")
                            .font(CalmTheme.Typography.body)
                            .foregroundStyle(.secondary)
                    }

                    HStack(spacing: 10) {
                        Button {
                            viewModel.startSmartScan()
                        } label: {
                            Label("Smart Scan", systemImage: "sparkles")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(CalmTheme.accent)
                        .controlSize(.large)
                        .disabled(viewModel.isScanning)

                        Button {
                            viewModel.startFullScan()
                        } label: {
                            Label("Full Scan", systemImage: "magnifyingglass")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.large)
                        .disabled(viewModel.isScanning)
                    }
                }

                Spacer(minLength: 16)

                VStack(alignment: .trailing, spacing: 4) {
                    Text("Reclaimable")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                    Text(formattedBytes(viewModel.snapshot?.totalReclaimableEstimateBytes ?? 0))
                        .font(CalmTheme.Typography.heroMetric.monospacedDigit())
                        .foregroundStyle(.primary)
                    if let snap = viewModel.snapshot {
                        Text("\(snap.protectedItemCount) protected items locked")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(CalmTheme.safe)
                    } else {
                        Text("Ready for read-only scan")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.tertiary)
                    }
                }
                .accessibilityElement(children: .combine)
                .accessibilityLabel(
                    "Reclaimable estimate: \(formattedBytes(viewModel.snapshot?.totalReclaimableEstimateBytes ?? 0))"
                )
            }
        }
    }

    private var systemHealthSection: some View {
        let health = viewModel.systemHealth
        let diskTint: Color = health.diskUsedFraction > 0.85
            ? CalmTheme.alert
            : (health.diskUsedFraction > 0.70 ? CalmTheme.caution : CalmTheme.accent)
        let memoryTint: Color = health.memoryUsedFraction > 0.90
            ? CalmTheme.alert
            : (health.memoryUsedFraction > 0.80 ? CalmTheme.caution : CalmTheme.accent)

        return AppleGroupedSection(title: "System Health", trailingText: health.osVersionString) {
            HStack(alignment: .top, spacing: 20) {
                VStack(alignment: .leading, spacing: 7) {
                    HStack {
                        Label("Macintosh HD", systemImage: "internaldrive")
                            .font(CalmTheme.Typography.rowTitle)
                            .foregroundStyle(.primary)
                        Spacer()
                        Text("\(formattedBytes(health.usedDiskBytes)) / \(formattedBytes(health.totalDiskBytes))")
                            .font(CalmTheme.Typography.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }

                    AppleUsageBar(fraction: health.diskUsedFraction, tint: diskTint)

                    HStack(spacing: 6) {
                        Text("\(formattedBytes(health.importantAvailableDiskBytes)) available")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                        if health.purgeableEstimateBytes > 0 {
                            Text("· ~\(formattedBytes(health.purgeableEstimateBytes)) purgeable")
                                .font(CalmTheme.Typography.caption)
                                .foregroundStyle(.tertiary)
                        }
                    }
                }

                Divider()
                    .frame(height: 50)

                VStack(alignment: .leading, spacing: 7) {
                    HStack {
                        Label("Memory", systemImage: "memorychip")
                            .font(CalmTheme.Typography.rowTitle)
                            .foregroundStyle(.primary)
                        Spacer()
                        Text("\(health.processorCount) cores · \(health.thermalStateLabel)")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }

                    AppleUsageBar(fraction: health.memoryUsedFraction, tint: memoryTint)

                    Text("\(formattedBytes(health.activeMemoryBytes)) active of \(formattedBytes(health.physicalMemoryBytes))")
                        .font(CalmTheme.Typography.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: 280)

                if let battery = health.batteryPercent {
                    Divider()
                        .frame(height: 50)

                    VStack(alignment: .leading, spacing: 4) {
                        Label("Battery", systemImage: batterySymbolName(percent: battery, isCharging: health.isCharging))
                            .font(CalmTheme.Typography.rowTitle)
                            .foregroundStyle(.primary)
                        Text("\(battery)%")
                            .font(CalmTheme.Typography.cardMetric.monospacedDigit())
                            .foregroundStyle(battery <= 20 && !health.isCharging ? CalmTheme.alert : Color.primary)
                        Text(health.isCharging ? "Charging" : "On Battery")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(width: 96, alignment: .leading)
                }
            }
        }
    }

    private var externalDrivesSection: some View {
        AppleGroupedSection(title: "External Drives", trailingText: "Opt-In Only") {
            VStack(alignment: .leading, spacing: 12) {
                ForEach(Array(viewModel.mountedExternalVolumes.enumerated()), id: \.element.id) { idx, vol in
                    externalDriveRow(vol)
                    if idx < viewModel.mountedExternalVolumes.count - 1 {
                        Divider()
                    }
                }
            }
        }
    }

    private func externalDriveRow(_ vol: ExternalVolume) -> some View {
        let usageTint: Color
        if !vol.canSafelyMoveToTrash {
            usageTint = CalmTheme.caution
        } else if vol.usedFraction > 0.85 {
            usageTint = CalmTheme.alert
        } else if vol.usedFraction > 0.70 {
            usageTint = CalmTheme.caution
        } else {
            usageTint = CalmTheme.accent
        }

        return HStack(alignment: .center, spacing: 12) {
            AppleIconBadge(
                systemImage: vol.symbolName,
                tint: vol.canSafelyMoveToTrash ? CalmTheme.accent : CalmTheme.caution,
                size: 28
            )

            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(vol.name)
                        .font(CalmTheme.Typography.rowTitle)
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    Text(vol.fileSystemType)
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    if let badge = vol.safetyBadgeText {
                        CalmBadge(text: badge, tint: CalmTheme.caution)
                    }

                    Spacer(minLength: 8)

                    Text(vol.formattedCapacitySummary)
                        .font(CalmTheme.Typography.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                AppleUsageBar(fraction: vol.usedFraction, tint: usageTint, height: 5)
            }

            HStack(spacing: 6) {
                Button("Space Lens") {
                    viewModel.selectExternalVolume(vol, andScan: .spaceLens)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isScanning || viewModel.isExecuting)

                Button("Duplicates") {
                    viewModel.selectExternalVolume(vol, andScan: .duplicates)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isScanning || viewModel.isExecuting)
            }
        }
    }

    private var summarySection: some View {
        let cachesBytes = (viewModel.snapshot?.systemJunk.items.filter(\.isSelectableForTrash).reduce(0) { $0 + $1.sizeBytes } ?? 0)
            + (viewModel.snapshot?.developerCaches.totalSelectableBytes ?? 0)
            + (viewModel.snapshot?.appSafeCaches.totalSelectableBytes ?? 0)
        let suspiciousCount = viewModel.snapshot?.securityAudit.suspiciousCount ?? 0
        let vaultUnlocked = viewModel.vaultViewModel.isUnlocked
        let compromisedCount = vaultUnlocked ? (viewModel.vaultViewModel.watchtowerSummary?.compromisedCount ?? 0) : 0

        return VStack(alignment: .leading, spacing: 8) {
            Text("Overview")
                .font(CalmTheme.Typography.sectionHeader)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)

            LazyVGrid(columns: [GridItem(.adaptive(minimum: 220, maximum: 340), spacing: 12)], spacing: 12) {
                MetricCardButton(
                    title: "System, Dev & App Caches",
                    value: formattedBytes(cachesBytes),
                    subtitle: "Session-safe caches & logs",
                    systemImage: "sparkles",
                    tint: CalmTheme.accent
                ) { viewModel.selectedSection = .devAndAppCaches }

                MetricCardButton(
                    title: "Heavy Storage & Backups",
                    value: formattedBytes(viewModel.snapshot?.heavyStorage.totalSelectableBytes ?? 0),
                    subtitle: "\(viewModel.snapshot?.heavyStorage.items.count ?? 0) item(s) · \(viewModel.snapshot?.heavyStorage.localSnapshots.count ?? 0) APFS snapshots",
                    systemImage: "externaldrive.badge.timemachine",
                    tint: CalmTheme.muted
                ) { viewModel.selectedSection = .heavyStorage }

                MetricCardButton(
                    title: "Exact Duplicates",
                    value: formattedBytes(viewModel.snapshot?.duplicates.totalReclaimableBytes ?? 0),
                    subtitle: "\(viewModel.snapshot?.duplicates.groups.count ?? 0) SHA-256 verified groups",
                    systemImage: "doc.on.doc",
                    tint: CalmTheme.muted
                ) { viewModel.selectedSection = .duplicates }

                MetricCardButton(
                    title: "Similar Photos",
                    value: formattedBytes(viewModel.snapshot?.similarPhotos.totalReclaimableBytes ?? 0),
                    subtitle: "\(viewModel.snapshot?.similarPhotos.groups.count ?? 0) Vision clusters",
                    systemImage: "photo.stack",
                    tint: CalmTheme.muted
                ) { viewModel.selectedSection = .similarPhotos }

                MetricCardButton(
                    title: "Persistence Security",
                    value: "\(viewModel.snapshot?.securityAudit.items.count ?? 0)",
                    subtitle: "\(suspiciousCount) review · \(viewModel.snapshot?.securityAudit.orphanedCount ?? 0) orphaned",
                    systemImage: "checkmark.shield",
                    tint: suspiciousCount > 0 ? CalmTheme.caution : CalmTheme.muted
                ) { viewModel.selectedSection = .securityAudit }

                MetricCardButton(
                    title: "Password Vault",
                    value: vaultUnlocked
                        ? "\(viewModel.vaultViewModel.watchtowerSummary?.overallScore ?? 100)/100"
                        : (viewModel.vaultViewModel.isInitialized ? "Locked" : "Set Up"),
                    subtitle: vaultUnlocked
                        ? "\(compromisedCount) compromised · \(viewModel.vaultViewModel.items.count) logins"
                        : "AES-256-GCM · Watchtower",
                    systemImage: "key.viewfinder",
                    tint: (vaultUnlocked && compromisedCount > 0) ? CalmTheme.alert : CalmTheme.accent
                ) { viewModel.selectedSection = .passwordVault }

                MetricCardButton(
                    title: "Orphaned Leftovers",
                    value: "\(viewModel.snapshot?.orphanedLeftovers.items.count ?? 0)",
                    subtitle: formattedBytes(viewModel.snapshot?.orphanedLeftovers.totalSelectableBytes ?? 0),
                    systemImage: "tray.and.arrow.up",
                    tint: CalmTheme.muted
                ) { viewModel.selectedSection = .orphanedLeftovers }
            }
        }
    }

    private var safetyPrivacySection: some View {
        let chainIsValid = viewModel.chainVerification?.isValid ?? true

        return AppleGroupedSection(title: "Safety & Privacy") {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    AppleIconBadge(
                        systemImage: chainIsValid ? "checkmark.shield" : "exclamationmark.shield",
                        tint: chainIsValid ? CalmTheme.safe : CalmTheme.alert,
                        size: 28
                    )
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Dry-Run first · Trash only · Signed audit log")
                            .font(CalmTheme.Typography.rowTitle)
                            .foregroundStyle(.primary)
                        Text("System paths, Keychains, browser sessions, running apps, and escaping symlinks stay locked.")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if let chain = viewModel.chainVerification {
                        CalmBadge(
                            text: chain.isValid ? "Audit Valid (\(chain.recordCount))" : "Audit Alert",
                            systemImage: chain.isValid ? "checkmark.seal" : "exclamationmark.triangle",
                            tint: chain.isValid ? CalmTheme.safe : CalmTheme.alert
                        )
                    }
                }

                Divider()

                HStack(spacing: 12) {
                    AppleIconBadge(
                        systemImage: viewModel.hasFullDiskAccess ? "checkmark.circle" : "lock.shield",
                        tint: viewModel.hasFullDiskAccess ? CalmTheme.safe : CalmTheme.caution,
                        size: 28
                    )
                    VStack(alignment: .leading, spacing: 2) {
                        Text(viewModel.hasFullDiskAccess ? "Full Disk Access Granted" : "Standard User Permissions")
                            .font(CalmTheme.Typography.rowTitle)
                            .foregroundStyle(.primary)
                        Text(
                            viewModel.hasFullDiskAccess
                                ? "Scans remain strictly bounded by the safety blocklist."
                                : "TCC-protected folders degrade gracefully without interrupting scans."
                        )
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if !viewModel.hasFullDiskAccess {
                        Button("Privacy Settings…") {
                            viewModel.openFullDiskAccessSettings()
                        }
                        .controlSize(.small)
                    }
                    Button("Re-check") {
                        viewModel.refreshFullDiskAccessStatus()
                    }
                    .controlSize(.small)
                }

                Divider()

                HStack(spacing: 12) {
                    AppleIconBadge(systemImage: "slider.horizontal.3", tint: CalmTheme.muted, size: 28)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Scan & Watcher Preferences")
                            .font(CalmTheme.Typography.rowTitle)
                            .foregroundStyle(.primary)
                        Text("Thresholds, path exclusions, Xcode opt-ins, and ~/.Trash watcher live in Settings.")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    SettingsLink {
                        Label("Scan Preferences…", systemImage: "slider.horizontal.3")
                    }
                    .controlSize(.small)
                }
            }
        }
    }

    private var sandboxRow: some View {
        CalmCard(padding: 14, surfaceColor: CalmTheme.surface) {
            HStack(spacing: 12) {
                AppleIconBadge(
                    systemImage: "testtube.2",
                    tint: viewModel.workspaceMode.isSandboxDemo ? CalmTheme.accent : CalmTheme.muted,
                    size: 28
                )
                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        viewModel.workspaceMode.isSandboxDemo
                            ? "Safe Demo Sandbox Active"
                            : "Safe Demo Sandbox"
                    )
                    .font(CalmTheme.Typography.rowTitle)
                    .foregroundStyle(.primary)

                    if case .sandboxDemo(let root) = viewModel.workspaceMode {
                        Text(root.path)
                            .font(CalmTheme.Typography.mono)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    } else {
                        Text("Try every scan, Dry-Run diff, and Undo flow in an isolated temporary folder.")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if viewModel.workspaceMode.isSandboxDemo {
                    Button("Return to Live Home") {
                        viewModel.switchToLiveUserHome()
                    }
                    .controlSize(.small)
                    .disabled(viewModel.isScanning || viewModel.isExecuting)
                } else {
                    Button("Launch Demo Sandbox") {
                        viewModel.switchToSandboxDemo()
                    }
                    .controlSize(.small)
                    .disabled(viewModel.isScanning || viewModel.isExecuting)
                }
            }
        }
    }

    private func batterySymbolName(percent: Int, isCharging: Bool) -> String {
        if isCharging { return "battery.100.bolt" }
        switch percent {
        case 88...: return "battery.100"
        case 63..<88: return "battery.75"
        case 38..<63: return "battery.50"
        case 13..<38: return "battery.25"
        default: return "battery.0"
        }
    }

    private func formattedBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(min(bytes, UInt64(Int64.max))), countStyle: .file)
    }
}

private struct AppleUsageBar: View {
    let fraction: Double
    let tint: Color
    var height: CGFloat = 7

    private var clamped: Double {
        min(max(fraction, 0), 1)
    }

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .leading) {
                Capsule()
                    .fill(Color.primary.opacity(0.08))
                Capsule()
                    .fill(tint)
                    .frame(width: min(geo.size.width, max(clamped > 0 ? height : 0, geo.size.width * clamped)))
            }
        }
        .frame(height: height)
        .accessibilityElement(children: .ignore)
        .accessibilityValue("\(Int((clamped * 100).rounded())) percent")
    }
}

private struct MetricCardButton: View {
    let title: String
    let value: String
    let subtitle: String
    let systemImage: String
    let tint: Color
    let action: () -> Void

    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center) {
                    AppleIconBadge(systemImage: systemImage, tint: tint, size: 28)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Color.primary.opacity(isHovered ? 0.45 : 0.22))
                        .accessibilityHidden(true)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(value)
                        .font(CalmTheme.Typography.cardMetric.monospacedDigit())
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(title)
                        .font(CalmTheme.Typography.rowTitle)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(subtitle)
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                CalmTheme.surface,
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(
                        isHovered ? CalmTheme.accent.opacity(0.28) : CalmTheme.border,
                        lineWidth: 0.75
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title): \(value). \(subtitle)")
        .accessibilityHint("Opens \(title)")
    }
}
