import SafetyCore
import SwiftUI

struct ContentView: View {
    @Bindable var viewModel: AppViewModel

    var body: some View {
        NavigationSplitView {
            List(selection: $viewModel.selectedSection) {
                Section("Smart Care") {
                    sidebarRow(.dashboard)
                }
                Section("Cleanup") {
                    sidebarRow(.systemJunk)
                    sidebarRow(.devAndAppCaches)
                    sidebarRow(.heavyStorage)
                    sidebarRow(.orphanedLeftovers)
                    sidebarRow(.appUninstaller)
                }
                Section("Storage & Media") {
                    sidebarRow(.spaceLens)
                    sidebarRow(.duplicates)
                    sidebarRow(.similarPhotos)
                    sidebarRow(.largeOldFiles)
                }
                Section("Protection & System") {
                    sidebarRow(.passwordVault)
                    sidebarRow(.securityAudit)
                    sidebarRow(.maintenance)
                    sidebarRow(.activityLog)
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 220, ideal: 245)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 6) {
                    Divider()
                    HStack(spacing: 7) {
                        Circle()
                            .fill(viewModel.workspaceMode.isSandboxDemo ? CalmTheme.accent : CalmTheme.safe)
                            .frame(width: 7, height: 7)
                            .accessibilityHidden(true)
                        CalmBadge(
                            text: viewModel.workspaceMode.badgeTitle,
                            tint: viewModel.workspaceMode.isSandboxDemo ? CalmTheme.accent : CalmTheme.muted
                        )
                        Spacer(minLength: 0)
                    }
                    Text("MacSweep 4.3")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.tertiary)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
            }
        } detail: {
            VStack(spacing: 0) {
                if let trashNotice = viewModel.pendingTrashedAppNotice {
                    HStack(spacing: 10) {
                        Image(systemName: "trash.circle.fill")
                            .font(.system(size: 14, weight: .medium))
                            .foregroundStyle(CalmTheme.accent)
                            .accessibilityHidden(true)
                        Text("'\(trashNotice.appName).app' was moved to Trash. Check for leftover ~/Library files?")
                            .font(CalmTheme.Typography.body)
                            .foregroundStyle(.primary)
                        Spacer()
                        Button("Scan Leftovers") {
                            viewModel.pendingTrashedAppNotice = nil
                            viewModel.selectedSection = .orphanedLeftovers
                            viewModel.scanModule(.orphanedLeftovers)
                        }
                        .controlSize(.small)
                        .buttonStyle(.borderedProminent)
                        .tint(CalmTheme.accent)
                        Button {
                            viewModel.pendingTrashedAppNotice = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Dismiss leftover notice")
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 9)
                    .background(CalmTheme.accent.opacity(0.09))
                    .overlay(alignment: .bottom) {
                        Rectangle()
                            .fill(CalmTheme.border)
                            .frame(height: 0.75)
                    }
                }

                if let errorBanner = viewModel.errorBanner {
                    BannerStrip(text: errorBanner, tint: CalmTheme.alert, systemImage: "exclamationmark.triangle.fill") {
                        viewModel.errorBanner = nil
                    }
                } else if let statusBanner = viewModel.statusBanner {
                    BannerStrip(text: statusBanner, tint: CalmTheme.accent, systemImage: "info.circle.fill") {
                        viewModel.statusBanner = nil
                    }
                }

                if viewModel.isScanning {
                    HStack(spacing: 12) {
                        ProgressView()
                            .controlSize(.small)
                        if let p = viewModel.scanProgress {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("Scanning \(p.moduleName) (\(p.completedModules)/\(p.totalModules))…")
                                        .font(CalmTheme.Typography.caption)
                                        .fontWeight(.medium)
                                        .foregroundStyle(.primary)
                                    Spacer()
                                    Text("\(ByteCountFormatter.string(fromByteCount: Int64(min(p.discoveredBytes, UInt64(Int64.max))), countStyle: .file)) found so far")
                                        .font(CalmTheme.Typography.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                                ProgressView(value: p.fraction)
                                    .tint(CalmTheme.accent)
                            }
                        } else {
                            Text("Scanning \(viewModel.activeScanModuleLabel)…")
                                .font(CalmTheme.Typography.caption)
                                .fontWeight(.medium)
                                .foregroundStyle(.primary)
                            Spacer()
                        }
                        Button("Cancel") {
                            viewModel.cancelScan()
                        }
                        .controlSize(.small)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 9)
                    .background(CalmTheme.heroSurface)
                    .overlay(alignment: .bottom) {
                        Rectangle()
                            .fill(CalmTheme.border)
                            .frame(height: 0.75)
                    }
                }

                Group {
                    switch viewModel.selectedSection {
                    case .dashboard:
                        DashboardView(viewModel: viewModel)
                    case .systemJunk:
                        ScanResultsView(viewModel: viewModel)
                    case .devAndAppCaches:
                        DevAndAppCachesView(viewModel: viewModel)
                    case .heavyStorage:
                        HeavyStorageView(viewModel: viewModel)
                    case .orphanedLeftovers:
                        OrphanedLeftoversView(viewModel: viewModel)
                    case .appUninstaller:
                        AppUninstallerView(viewModel: viewModel)
                    case .spaceLens:
                        SpaceLensView(viewModel: viewModel)
                    case .duplicates:
                        DuplicatesView(viewModel: viewModel)
                    case .similarPhotos:
                        SimilarPhotosView(viewModel: viewModel)
                    case .largeOldFiles:
                        LargeOldFilesView(viewModel: viewModel)
                    case .passwordVault:
                        PasswordVaultView(
                            vaultVM: viewModel.vaultViewModel,
                            onPreferencesChanged: { viewModel.persistPreferences() }
                        )
                    case .securityAudit:
                        SecurityAuditView(viewModel: viewModel)
                    case .maintenance:
                        MaintenanceView(viewModel: viewModel)
                    case .activityLog:
                        ActivityLogView(viewModel: viewModel)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    let diagCount = viewModel.snapshot?.allDiagnostics.count ?? 0
                    if diagCount > 0 {
                        let deniedCount = viewModel.snapshot?.allDiagnostics.filter { $0.severity == .permissionDenied }.count ?? 0
                        Button {
                            viewModel.showDiagnosticsSheet = true
                        } label: {
                            Label(
                                deniedCount > 0 ? "Diagnostics (\(deniedCount) TCC)" : "Diagnostics (\(diagCount))",
                                systemImage: deniedCount > 0 ? "exclamationmark.triangle" : "info.circle"
                            )
                        }
                        .help("Inspect TCC permission-denied folders and skipped paths")
                    }

                    if viewModel.isScanning {
                        Button("Cancel Scan") {
                            viewModel.cancelScan()
                        }
                    } else {
                        Button {
                            viewModel.scanModule(viewModel.selectedSection)
                        } label: {
                            Label(
                                viewModel.selectedSection == .dashboard ? "Smart Scan" : "Scan \(viewModel.selectedSection.rawValue)",
                                systemImage: "magnifyingglass"
                            )
                        }
                    }

                    if !viewModel.selectedItems.isEmpty {
                        Button {
                            viewModel.runDryRunPreview()
                        } label: {
                            Label("Dry-Run Preview (\(viewModel.selectedItems.count))", systemImage: "eye")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(CalmTheme.accent)
                        .disabled(viewModel.isExecuting)
                    }
                }
            }
        }
        .sheet(isPresented: $viewModel.showPreviewSheet) {
            DryRunPreviewSheet(viewModel: viewModel)
                .frame(minWidth: 780, minHeight: 540)
        }
        .sheet(isPresented: $viewModel.showDiagnosticsSheet) {
            ScanDiagnosticsSheet(viewModel: viewModel)
        }
    }

    private func sidebarRow(_ section: SidebarSection) -> some View {
        Label {
            HStack(spacing: 6) {
                Text(section.rawValue)
                    .font(CalmTheme.Typography.body)
                Spacer(minLength: 4)
                badgeCount(for: section)
            }
        } icon: {
            Image(systemName: section.systemImage)
        }
        .tag(section)
    }

    @ViewBuilder
    private func badgeCount(for section: SidebarSection) -> some View {
        switch section {
        case .dashboard, .spaceLens, .maintenance:
            EmptyView()
        case .systemJunk:
            pillCount(viewModel.snapshot?.systemJunk.items.count ?? 0)
        case .devAndAppCaches:
            let count = (viewModel.snapshot?.developerCaches.items.count ?? 0)
                + (viewModel.snapshot?.appSafeCaches.items.count ?? 0)
            pillCount(count)
        case .heavyStorage:
            pillCount(viewModel.snapshot?.heavyStorage.items.count ?? 0)
        case .orphanedLeftovers:
            pillCount(viewModel.snapshot?.orphanedLeftovers.items.count ?? 0)
        case .appUninstaller:
            pillCount(viewModel.snapshot?.appUninstaller.apps.count ?? 0)
        case .duplicates:
            pillCount(viewModel.snapshot?.duplicates.groups.count ?? 0)
        case .similarPhotos:
            pillCount(viewModel.snapshot?.similarPhotos.groups.count ?? 0)
        case .largeOldFiles:
            pillCount(viewModel.snapshot?.largeOldFiles.items.count ?? 0)
        case .passwordVault:
            if viewModel.vaultViewModel.isUnlocked {
                let compromised = viewModel.vaultViewModel.watchtowerSummary?.compromisedCount ?? 0
                if compromised > 0 {
                    tintedPillCount(compromised, tint: CalmTheme.alert)
                } else {
                    pillCount(viewModel.vaultViewModel.items.count)
                }
            }
        case .securityAudit:
            let suspicious = viewModel.snapshot?.securityAudit.suspiciousCount ?? 0
            if suspicious > 0 {
                tintedPillCount(suspicious, tint: CalmTheme.caution)
            } else {
                pillCount(viewModel.snapshot?.securityAudit.items.count ?? 0)
            }
        case .activityLog:
            let restorable = viewModel.auditRecords.filter {
                $0.outcome == .movedToTrash && $0.trashPath != nil && !viewModel.restoredRecordIDs.contains($0.id)
            }.count
            if restorable > 0 {
                tintedPillCount(restorable, tint: CalmTheme.accent)
            }
        }
    }

    @ViewBuilder
    private func pillCount(_ count: Int) -> some View {
        if count > 0 {
            Text("\(count)")
                .font(CalmTheme.Typography.badge.monospacedDigit())
                .foregroundStyle(CalmTheme.muted)
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(CalmTheme.muted.opacity(0.11), in: Capsule())
        }
    }

    private func tintedPillCount(_ count: Int, tint: Color) -> some View {
        Text("\(count)")
            .font(CalmTheme.Typography.badge.monospacedDigit())
            .foregroundStyle(tint)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(tint.opacity(0.12), in: Capsule())
    }
}

struct BannerStrip: View {
    let text: String
    let tint: Color
    let systemImage: String
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: systemImage)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(tint)
                .accessibilityHidden(true)
            Text(text)
                .font(CalmTheme.Typography.body)
                .foregroundStyle(.primary)
                .lineLimit(2)
            Spacer()
            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss banner")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 9)
        .background(tint.opacity(0.10))
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(CalmTheme.border)
                .frame(height: 0.75)
        }
    }
}

struct RiskBadgePill: View {
    let badge: RiskBadge

    private var color: Color {
        switch badge {
        case .safe: return CalmTheme.safe
        case .review: return CalmTheme.caution
        case .protected: return CalmTheme.alert
        }
    }

    private var icon: String {
        switch badge {
        case .safe: return "checkmark.shield.fill"
        case .review: return "exclamationmark.triangle.fill"
        case .protected: return "lock.shield.fill"
        }
    }

    var body: some View {
        CalmBadge(text: badge.rawValue, systemImage: icon, tint: color)
    }
}
