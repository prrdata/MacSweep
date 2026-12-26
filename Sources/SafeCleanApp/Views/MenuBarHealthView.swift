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
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("MacSweep v3.0", systemImage: "shield.lefthalf.filled")
                    .font(.headline)
                Spacer()
                Text(health.thermalStateLabel)
                    .font(.caption2)
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(Color.teal.opacity(0.15), in: Capsule())
            }

            Divider()

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Label("APFS Storage", systemImage: "internaldrive")
                        .font(.caption).fontWeight(.semibold)
                    Spacer()
                    Text("\(fmt(health.importantAvailableDiskBytes)) free")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                ProgressView(value: health.diskUsedFraction)
                    .tint(health.diskUsedFraction > 0.85 ? .red : .blue)
                if health.purgeableEstimateBytes > 0 {
                    Text("Includes ~\(fmt(health.purgeableEstimateBytes)) macOS purgeable")
                        .font(.caption2).foregroundStyle(.secondary)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Label("Memory", systemImage: "memorychip")
                        .font(.caption).fontWeight(.semibold)
                    Spacer()
                    Text("\(fmt(health.activeMemoryBytes)) / \(fmt(health.physicalMemoryBytes))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                ProgressView(value: health.memoryUsedFraction)
                    .tint(health.memoryUsedFraction > 0.85 ? .orange : .teal)
            }

            if let battery = health.batteryPercent {
                HStack {
                    Label(
                        "Battery: \(battery)%\(health.isCharging ? " (Charging)" : "")",
                        systemImage: health.isCharging ? "battery.100.bolt" : "battery.75"
                    )
                    .font(.caption)
                    Spacer()
                    Text("\(health.processorCount) CPU cores")
                        .font(.caption2).foregroundStyle(.secondary)
                }
            }

            Divider()

            Toggle("Watch ~/.Trash for Uninstalled Apps", isOn: Binding(
                get: { viewModel.trashWatcherEnabled },
                set: { viewModel.setTrashWatcherEnabled($0) }
            ))
            .font(.caption)

            HStack(spacing: 8) {
                Button {
                    openMainWindow()
                    viewModel.startSmartScan()
                } label: {
                    Label("Smart Scan", systemImage: "sparkles")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Button {
                    openMainWindow()
                } label: {
                    Text("Open App")
                        .frame(maxWidth: .infinity)
                }
                .controlSize(.small)
            }

            HStack {
                Button("Refresh Stats") {
                    viewModel.refreshSystemHealth()
                }
                .buttonStyle(.link)
                .font(.caption2)
                Spacer()
                Button("Quit MacSweep") {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.link)
                .font(.caption2)
                .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .frame(width: 290)
        .onAppear {
            viewModel.refreshSystemHealth()
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }

    private func fmt(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(min(bytes, UInt64(Int64.max))), countStyle: .file)
    }
}
