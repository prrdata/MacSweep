import AppKit
import ScannerCore
import SwiftUI

/// Lightweight live macOS Menu Bar health popover showing APFS Disk, RAM, Thermal, Battery,
/// and opt-in Trash Watcher controls without any persistent root daemon.
struct MenuBarHealthView: View {
    @Bindable var viewModel: AppViewModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let health = viewModel.systemHealth
        let diskTint: Color = health.diskUsedFraction > 0.85
            ? CalmTheme.alert
            : (health.diskUsedFraction > 0.70 ? CalmTheme.caution : CalmTheme.accent)
        let memoryTint: Color = health.memoryUsedFraction > 0.90
            ? CalmTheme.alert
            : (health.memoryUsedFraction > 0.80 ? CalmTheme.caution : CalmTheme.accent)
        let thermalTint: Color = health.thermalStateLabel.lowercased() == "nominal"
            ? CalmTheme.muted
            : CalmTheme.caution

        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                AppleIconBadge(systemImage: "shield.lefthalf.filled", tint: CalmTheme.accent, size: 24)
                VStack(alignment: .leading, spacing: 1) {
                    Text("MacSweep")
                        .font(CalmTheme.Typography.rowTitle)
                        .foregroundStyle(.primary)
                    Text("v4.3")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.tertiary)
                }
                Spacer()
                CalmBadge(text: health.thermalStateLabel, tint: thermalTint)
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("APFS Storage", systemImage: "internaldrive")
                        .font(CalmTheme.Typography.caption)
                        .fontWeight(.medium)
                        .foregroundStyle(.primary)
                    Spacer()
                    Text("\(fmt(health.importantAvailableDiskBytes)) free")
                        .font(CalmTheme.Typography.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                MenuBarUsageBar(fraction: health.diskUsedFraction, tint: diskTint)
                if health.purgeableEstimateBytes > 0 {
                    Text("Includes ~\(fmt(health.purgeableEstimateBytes)) macOS purgeable")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.tertiary)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("Memory", systemImage: "memorychip")
                        .font(CalmTheme.Typography.caption)
                        .fontWeight(.medium)
                        .foregroundStyle(.primary)
                    Spacer()
                    Text("\(fmt(health.activeMemoryBytes)) / \(fmt(health.physicalMemoryBytes))")
                        .font(CalmTheme.Typography.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                MenuBarUsageBar(fraction: health.memoryUsedFraction, tint: memoryTint)
            }

            if let battery = health.batteryPercent {
                HStack {
                    Label(
                        "Battery: \(battery)%\(health.isCharging ? " (Charging)" : "")",
                        systemImage: batterySymbolName(percent: battery, isCharging: health.isCharging)
                    )
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.primary)
                    Spacer()
                    Text("\(health.processorCount) CPU cores")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            Toggle("Watch ~/.Trash for Uninstalled Apps", isOn: Binding(
                get: { viewModel.trashWatcherEnabled },
                set: { viewModel.setTrashWatcherEnabled($0) }
            ))
            .font(CalmTheme.Typography.caption)
            .tint(CalmTheme.accent)

            HStack(spacing: 8) {
                Button {
                    openMainWindow()
                    viewModel.startSmartScan()
                } label: {
                    Label("Smart Scan", systemImage: "sparkles")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(CalmTheme.accent)
                .controlSize(.small)
                .disabled(viewModel.isScanning || viewModel.isExecuting)

                Button {
                    openMainWindow()
                } label: {
                    Text("Open App")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            HStack {
                Button("Refresh Stats") {
                    viewModel.refreshSystemHealth()
                }
                .buttonStyle(.plain)
                .font(CalmTheme.Typography.caption)
                .foregroundStyle(CalmTheme.accent)
                Spacer()
                Button("Quit MacSweep") {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.plain)
                .font(CalmTheme.Typography.caption)
                .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .frame(width: 296)
        .onAppear {
            viewModel.refreshSystemHealth()
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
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

    private func fmt(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(min(bytes, UInt64(Int64.max))), countStyle: .file)
    }
}

private struct MenuBarUsageBar: View {
    let fraction: Double
    let tint: Color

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
                    .frame(width: max(clamped > 0 ? 5 : 0, geo.size.width * clamped))
            }
        }
        .frame(height: 6)
        .accessibilityElement(children: .ignore)
        .accessibilityValue("\(Int((clamped * 100).rounded())) percent")
    }
}
