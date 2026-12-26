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
                    HStack(spacing: 6) {
                        Circle()
                            .fill(viewModel.workspaceMode.isSandboxDemo ? Color.blue : Color.green)
                            .frame(width: 8, height: 8)
                        Text(viewModel.workspaceMode.badgeTitle)
                            .font(.caption)
                            .fontWeight(.medium)
                    }
                    Text("v4.0 • Vault 2SKD+RSA • Trash Only")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
            }
        } detail: {
            VStack(spacing: 0) {
                if let trashNotice = viewModel.pendingTrashedAppNotice {
                    HStack(spacing: 10) {
                        Image(systemName: "trash.circle.fill").foregroundStyle(.purple)
                        Text("'\(trashNotice.appName).app' was moved to Trash. Check for leftover ~/Library files?")
                            .font(.callout)
                        Spacer()
                        Button("Scan Leftovers") {
                            viewModel.pendingTrashedAppNotice = nil
                            viewModel.selectedSection = .orphanedLeftovers
                            viewModel.scanModule(.orphanedLeftovers)
                        }
                        .controlSize(.small)
                        .buttonStyle(.borderedProminent)
                        Button {
                            viewModel.pendingTrashedAppNotice = nil
                        } label: {
                            Image(systemName: "xmark").font(.caption)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(Color.purple.opacity(0.14))
                }

                if let errorBanner = viewModel.errorBanner {
                    BannerStrip(text: errorBanner, tint: .red, systemImage: "exclamationmark.triangle.fill") {
                        viewModel.errorBanner = nil
                    }
                } else if let statusBanner = viewModel.statusBanner {
                    BannerStrip(text: statusBanner, tint: .blue, systemImage: "info.circle.fill") {
                        viewModel.statusBanner = nil
                    }
                }

                if viewModel.isScanning {
                    HStack(spacing: 12) {
                        ProgressView().controlSize(.small)
                        if let p = viewModel.scanProgress {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text("Scanning \(p.moduleName) (\(p.completedModules)/\(p.totalModules))...")
                                        .font(.caption).fontWeight(.semibold)
                                    Spacer()
                                    Text("\(ByteCountFormatter.string(fromByteCount: Int64(min(p.discoveredBytes, UInt64(Int64.max))), countStyle: .file)) found so far")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                                ProgressView(value: p.fraction)
                                    .tint(.accentColor)
                            }
                        } else {
                            Text("Scanning \(viewModel.activeScanModuleLabel)...")
                                .font(.caption).fontWeight(.semibold)
                            Spacer()
                        }
                        Button("Cancel") {
                            viewModel.cancelScan()
                        }
                        .controlSize(.small)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(.ultraThinMaterial)
                    Divider()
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
                        PasswordVaultView(vaultVM: viewModel.vaultViewModel)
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
                        .keyboardShortcut("r", modifiers: .command)
                    }

                    if !viewModel.selectedItems.isEmpty {
                        Button {
                            viewModel.runDryRunPreview()
                        } label: {
                            Label("Dry-Run Preview (\(viewModel.selectedItems.count))", systemImage: "eye")
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
        .sheet(isPresented: $viewModel.showPreviewSheet) {
            DryRunPreviewSheet(viewModel: viewModel)
                .frame(minWidth: 780, minHeight: 540)
        }
    }

    private func sidebarRow(_ section: SidebarSection) -> some View {
        Label {
            HStack {
                Text(section.rawValue)
                Spacer()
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
            let compromised = viewModel.vaultViewModel.watchtowerSummary?.compromisedCount ?? 0
            if compromised > 0 {
                Text("\(compromised)")
                    .font(.caption2).fontWeight(.bold)
                    .foregroundStyle(.white)
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(Color.red, in: Capsule())
            } else if viewModel.vaultViewModel.isUnlocked {
                pillCount(viewModel.vaultViewModel.items.count)
            }
        case .securityAudit:
            let suspicious = viewModel.snapshot?.securityAudit.suspiciousCount ?? 0
            if suspicious > 0 {
                Text("\(suspicious)")
                    .font(.caption2).fontWeight(.bold)
                    .foregroundStyle(.white)
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(Color.orange, in: Capsule())
            } else {
                pillCount(viewModel.snapshot?.securityAudit.items.count ?? 0)
            }
        case .activityLog:
            let restorable = viewModel.auditRecords.filter {
                $0.outcome == .movedToTrash && !viewModel.restoredRecordIDs.contains($0.id)
            }.count
            if restorable > 0 {
                Text("\(restorable)")
                    .font(.caption2)
                    .foregroundStyle(.white)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.accentColor, in: Capsule())
            }
        }
    }

    @ViewBuilder
    private func pillCount(_ count: Int) -> some View {
        if count > 0 {
            Text("\(count)")
                .font(.caption2)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(.quaternary, in: Capsule())
        }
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
                .foregroundStyle(tint)
            Text(text)
                .font(.callout)
                .lineLimit(2)
            Spacer()
            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(tint.opacity(0.12))
    }
}

struct RiskBadgePill: View {
    let badge: RiskBadge

    private var color: Color {
        switch badge {
        case .safe: return .green
        case .review: return .orange
        case .protected: return .red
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
        Label(badge.rawValue, systemImage: icon)
            .font(.caption2)
            .fontWeight(.semibold)
            .foregroundStyle(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.14), in: Capsule())
    }
}
