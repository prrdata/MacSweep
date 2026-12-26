import SafetyCore
import ScannerCore
import SwiftUI

struct DashboardView: View {
    @Bindable var viewModel: AppViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                heroCard
                systemHealthCard
                summaryGrid
                safetyPostureCard
                scanOptionsCard
                sandboxDemoCard
            }
            .padding(24)
        }
    }

    private var heroCard: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 16)
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.08, green: 0.16, blue: 0.36),
                            Color(red: 0.09, green: 0.34, blue: 0.54),
                            Color(red: 0.07, green: 0.54, blue: 0.56),
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )

            HStack(spacing: 24) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.title2)
                            .foregroundStyle(.mint)
                        Text("MacSweep v4.0 — Smart Care & Vault")
                            .font(.title)
                            .fontWeight(.bold)
                            .foregroundStyle(.white)
                    }
                    Text("Kernel-speed APFS scanner, Apple Vision photo clustering, cryptographic signature auditing, 2SKD+AES-256-GCM+RSA-4096 Password Vault & Watchtower, Dry-Run diffs, and SHA-256 Undo.")
                        .font(.callout)
                        .foregroundStyle(.white.opacity(0.86))
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 10) {
                        Button {
                            viewModel.startSmartScan()
                        } label: {
                            Label("Fast Smart Care Scan", systemImage: "sparkles")
                                .fontWeight(.semibold)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.mint)
                        .foregroundStyle(.black)
                        .controlSize(.large)
                        .disabled(viewModel.isScanning)

                        Button {
                            viewModel.startFullScan()
                        } label: {
                            Label("Deep Full Sweep (All 12 Modules)", systemImage: "magnifyingglass.circle")
                        }
                        .buttonStyle(.bordered)
                        .tint(.white)
                        .controlSize(.large)
                        .disabled(viewModel.isScanning)
                    }
                    .padding(.top, 4)
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 4) {
                    Text("RECLAIMABLE ESTIMATE")
                        .font(.caption2).fontWeight(.bold)
                        .foregroundStyle(.white.opacity(0.75))
                    Text(formattedBytes(viewModel.snapshot?.totalReclaimableEstimateBytes ?? 0))
                        .font(.system(size: 36, weight: .bold, design: .rounded))
                        .monospacedDigit()
                        .foregroundStyle(.white)
                    if let snap = viewModel.snapshot {
                        Text("\(snap.protectedItemCount) protected items locked")
                            .font(.caption)
                            .foregroundStyle(.mint.opacity(0.95))
                    } else {
                        Text("Ready for read-only scan")
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.75))
                    }
                }
            }
            .padding(22)
        }
    }

    private var systemHealthCard: some View {
        let health = viewModel.systemHealth
        return GroupBox {
            HStack(spacing: 24) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Label("Macintosh HD (APFS)", systemImage: "internaldrive.fill")
                            .font(.callout).fontWeight(.semibold)
                        Spacer()
                        Text("\(formattedBytes(health.usedDiskBytes)) / \(formattedBytes(health.totalDiskBytes))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    ProgressView(value: health.diskUsedFraction)
                        .tint(health.diskUsedFraction > 0.85 ? .red : (health.diskUsedFraction > 0.7 ? .orange : .blue))
                    HStack {
                        Text("Available: \(formattedBytes(health.importantAvailableDiskBytes))")
                            .font(.caption2).foregroundStyle(.secondary)
                        if health.purgeableEstimateBytes > 0 {
                            Text("• Purgeable: ~\(formattedBytes(health.purgeableEstimateBytes))")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }

                Divider().frame(height: 48)

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Label("Memory", systemImage: "memorychip")
                            .font(.callout).fontWeight(.semibold)
                        Spacer()
                        Text("\(health.processorCount) cores • \(health.thermalStateLabel)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    ProgressView(value: health.memoryUsedFraction)
                        .tint(health.memoryUsedFraction > 0.85 ? .orange : .teal)
                    Text("\(formattedBytes(health.activeMemoryBytes)) active / \(formattedBytes(health.physicalMemoryBytes)) RAM")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: 270)

                if let battery = health.batteryPercent {
                    Divider().frame(height: 48)
                    VStack(alignment: .leading, spacing: 4) {
                        Label("Battery", systemImage: health.isCharging ? "battery.100.bolt" : "battery.75")
                            .font(.callout).fontWeight(.semibold)
                        Text("\(battery)%")
                            .font(.title2).fontWeight(.bold)
                        Text(health.isCharging ? "Charging" : "On Battery")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                    .frame(width: 96, alignment: .leading)
                }
            }
            .padding(6)
        } label: {
            HStack {
                Label("Local System Telemetry (100% Offline • Menu Bar Active)", systemImage: "waveform.path.ecg")
                    .font(.headline)
                Spacer()
                Text(health.osVersionString)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var summaryGrid: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 195), spacing: 14)], spacing: 14) {
            MetricCard(
                title: "System, Dev & App Caches",
                value: formattedBytes(
                    (viewModel.snapshot?.systemJunk.items.filter(\.isSelectableForTrash).reduce(0) { $0 + $1.sizeBytes } ?? 0)
                        + (viewModel.snapshot?.developerCaches.totalSelectableBytes ?? 0)
                        + (viewModel.snapshot?.appSafeCaches.totalSelectableBytes ?? 0)
                ),
                subtitle: "Session-safe caches & logs",
                systemImage: "sparkles",
                tint: .blue
            )
            .onTapGesture { viewModel.selectedSection = .devAndAppCaches }

            MetricCard(
                title: "Heavy Storage & Backups",
                value: formattedBytes(viewModel.snapshot?.heavyStorage.totalSelectableBytes ?? 0),
                subtitle: "\(viewModel.snapshot?.heavyStorage.items.count ?? 0) item(s) • \(viewModel.snapshot?.heavyStorage.localSnapshots.count ?? 0) APFS snapshots",
                systemImage: "externaldrive.badge.timemachine",
                tint: .indigo
            )
            .onTapGesture { viewModel.selectedSection = .heavyStorage }

            MetricCard(
                title: "Exact Duplicates",
                value: formattedBytes(viewModel.snapshot?.duplicates.totalReclaimableBytes ?? 0),
                subtitle: "\(viewModel.snapshot?.duplicates.groups.count ?? 0) SHA-256 verified groups",
                systemImage: "doc.on.doc",
                tint: .purple
            )
            .onTapGesture { viewModel.selectedSection = .duplicates }

            MetricCard(
                title: "Similar Photos (Vision)",
                value: formattedBytes(viewModel.snapshot?.similarPhotos.totalReclaimableBytes ?? 0),
                subtitle: "\(viewModel.snapshot?.similarPhotos.groups.count ?? 0) Neural Engine clusters",
                systemImage: "photo.stack",
                tint: .pink
            )
            .onTapGesture { viewModel.selectedSection = .similarPhotos }

            MetricCard(
                title: "Persistence Security",
                value: "\(viewModel.snapshot?.securityAudit.items.count ?? 0)",
                subtitle: "\(viewModel.snapshot?.securityAudit.suspiciousCount ?? 0) review • \(viewModel.snapshot?.securityAudit.orphanedCount ?? 0) orphaned",
                systemImage: "checkmark.shield",
                tint: (viewModel.snapshot?.securityAudit.suspiciousCount ?? 0) > 0 ? .orange : .teal
            )
            .onTapGesture { viewModel.selectedSection = .securityAudit }

            MetricCard(
                title: "Password Vault & Watchtower",
                value: viewModel.vaultViewModel.isUnlocked
                    ? "\(viewModel.vaultViewModel.watchtowerSummary?.overallScore ?? 100)/100"
                    : (viewModel.vaultViewModel.isInitialized ? "Locked" : "Setup"),
                subtitle: viewModel.vaultViewModel.isUnlocked
                    ? "\(viewModel.vaultViewModel.watchtowerSummary?.compromisedCount ?? 0) compromised • \(viewModel.vaultViewModel.items.count) logins"
                    : "2SKD + AES-256-GCM + RSA-4096",
                systemImage: "key.viewfinder",
                tint: .teal
            )
            .onTapGesture { viewModel.selectedSection = .passwordVault }

            MetricCard(
                title: "Orphaned Leftovers",
                value: "\(viewModel.snapshot?.orphanedLeftovers.items.count ?? 0)",
                subtitle: formattedBytes(viewModel.snapshot?.orphanedLeftovers.totalSelectableBytes ?? 0),
                systemImage: "tray.and.arrow.up",
                tint: .orange
            )
            .onTapGesture { viewModel.selectedSection = .orphanedLeftovers }
        }
    }

    private var safetyPostureCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    pill("DRY-RUN DEFAULT", icon: "eye.fill", color: .blue)
                    pill("TRASH-ONLY", icon: "trash.circle.fill", color: .green)
                    pill("SESSION-AUTH GUARD", icon: "key.slash.fill", color: .indigo)
                    pill("TOCTOU + O_NOFOLLOW", icon: "lock.shield.fill", color: .purple)
                    if let chain = viewModel.chainVerification {
                        pill(
                            chain.isValid ? "AUDIT CHAIN VALID (\(chain.recordCount))" : "AUDIT CHAIN ALERT",
                            icon: chain.isValid ? "checkmark.seal.fill" : "exclamationmark.triangle.fill",
                            color: chain.isValid ? .teal : .red
                        )
                    }
                    Spacer()
                }

                Divider()

                HStack {
                    Image(systemName: viewModel.hasFullDiskAccess ? "checkmark.circle.fill" : "exclamationmark.shield")
                        .foregroundStyle(viewModel.hasFullDiskAccess ? .green : .orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(viewModel.hasFullDiskAccess
                             ? "Full Disk Access: Granted (Still Strictly Bounded by Hard Blocklist)"
                             : "Standard User Permissions (TCC-Protected Folders Degrade Gracefully)")
                            .font(.callout).fontWeight(.medium)
                        Text("Hard-blocked: /System, /usr, /bin, /sbin, /private/var/db, SIP, Keychains, Cookies/Local Storage/IndexedDB, running apps, signed .lproj, and escaping symlinks.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if !viewModel.hasFullDiskAccess {
                        Button("Open Privacy Settings") {
                            viewModel.openFullDiskAccessSettings()
                        }
                        .controlSize(.small)
                    }
                    Button("Re-check") {
                        viewModel.refreshFullDiskAccessStatus()
                    }
                    .controlSize(.small)
                }
            }
            .padding(6)
        } label: {
            Label("Active Safety Invariants", systemImage: "shield.checkered")
                .font(.headline)
        }
    }

    private var scanOptionsCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                Toggle("Include Xcode DerivedData (Opt-In)", isOn: $viewModel.includeXcodeDerivedData)
                Toggle("Include Xcode Archives / dSYMs (Opt-In)", isOn: $viewModel.includeXcodeArchives)
                Toggle("Include Xcode iOS DeviceSupport & SwiftUI Previews (Opt-In)", isOn: $viewModel.includeXcodeDeviceSupport)
                Divider()
                Toggle("Watch ~/.Trash for Uninstalled .app Bundles (Suggest Leftover Cleanup)", isOn: Binding(
                    get: { viewModel.trashWatcherEnabled },
                    set: { viewModel.setTrashWatcherEnabled($0) }
                ))
            }
            .padding(6)
        } label: {
            Label("Opt-In Developer & Watcher Settings", systemImage: "slider.horizontal.3")
                .font(.headline)
        }
    }

    private var sandboxDemoCard: some View {
        GroupBox {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(viewModel.workspaceMode.isSandboxDemo
                         ? "Currently inspecting an isolated temp-dir sandbox fixture (zero impact on real ~/)."
                         : "Test every v3.0 feature (Vision Similar Photos, Heavy Storage, Quit-to-Unlock, Space Lens, Security Audit, Dry-Run, Undo) with zero risk to your real Mac.")
                        .font(.callout).fontWeight(.medium)
                    if case .sandboxDemo(let root) = viewModel.workspaceMode {
                        Text(root.path)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if viewModel.workspaceMode.isSandboxDemo {
                    Button("Return to Live Home") {
                        viewModel.switchToLiveUserHome()
                    }
                } else {
                    Button("Launch Safe Demo Sandbox") {
                        viewModel.switchToSandboxDemo()
                    }
                }
            }
            .padding(6)
        } label: {
            Label("Safe Verification Sandbox", systemImage: "testtube.2")
                .font(.headline)
        }
    }

    private func pill(_ title: String, icon: String, color: Color) -> some View {
        Label(title, systemImage: icon)
            .font(.caption2).fontWeight(.bold)
            .foregroundStyle(color)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(color.opacity(0.14), in: Capsule())
    }

    private func formattedBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(min(bytes, UInt64(Int64.max))), countStyle: .file)
    }
}

private struct MetricCard: View {
    let title: String
    let value: String
    let subtitle: String
    let systemImage: String
    let tint: Color

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Image(systemName: systemImage)
                        .foregroundStyle(tint)
                    Text(title)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Text(value)
                    .font(.title2)
                    .fontWeight(.bold)
                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(4)
        }
    }
}
