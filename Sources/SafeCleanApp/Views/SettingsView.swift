import SwiftUI

/// Native macOS Settings window (`Cmd + ,`) exposing persistent scanner preferences,
/// Xcode opt-ins, path exclusions, and vault security parameters.
struct SettingsView: View {
    @Bindable var viewModel: AppViewModel

    var body: some View {
        TabView {
            generalTab
                .tabItem { Label("General & Scanning", systemImage: "slider.horizontal.3") }

            developerTab
                .tabItem { Label("Xcode Opt-Ins", systemImage: "hammer") }

            vaultTab
                .tabItem { Label("Vault Security", systemImage: "lock.shield") }
        }
        .tint(CalmTheme.accent)
        .frame(width: 560, height: 420)
    }

    private var generalTab: some View {
        Form {
            Section {
                LabeledContent("Large file minimum") {
                    HStack(spacing: 6) {
                        TextField("", value: $viewModel.largeFileMinMB, format: .number)
                            .labelsHidden()
                            .multilineTextAlignment(.trailing)
                            .font(CalmTheme.Typography.body.monospacedDigit())
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 82)
                            .accessibilityLabel("Large file minimum in megabytes")
                            .onChange(of: viewModel.largeFileMinMB) { _, _ in viewModel.persistPreferences() }
                        Text("MB")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                LabeledContent("Old file minimum age") {
                    HStack(spacing: 6) {
                        TextField("", value: $viewModel.oldFileMinDays, format: .number)
                            .labelsHidden()
                            .multilineTextAlignment(.trailing)
                            .font(CalmTheme.Typography.body.monospacedDigit())
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 82)
                            .accessibilityLabel("Old file minimum age in days")
                            .onChange(of: viewModel.oldFileMinDays) { _, _ in viewModel.persistPreferences() }
                        Text("days")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                LabeledContent("Duplicate minimum size") {
                    HStack(spacing: 6) {
                        TextField("", value: $viewModel.duplicateMinMB, format: .number)
                            .labelsHidden()
                            .multilineTextAlignment(.trailing)
                            .font(CalmTheme.Typography.body.monospacedDigit())
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 82)
                            .accessibilityLabel("Duplicate minimum size in megabytes")
                            .onChange(of: viewModel.duplicateMinMB) { _, _ in viewModel.persistPreferences() }
                        Text("MB")
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("Thresholds")
                    .font(CalmTheme.Typography.sectionHeader)
            }

            Section {
                TextField(
                    "",
                    text: $viewModel.excludedPatternsText,
                    prompt: Text(".git, node_modules, .photoslibrary")
                )
                .labelsHidden()
                .font(CalmTheme.Typography.mono)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel("Comma-separated excluded path patterns")
                .onChange(of: viewModel.excludedPatternsText) { _, _ in viewModel.persistPreferences() }
            } header: {
                Text("Path Exclusions")
                    .font(CalmTheme.Typography.sectionHeader)
            } footer: {
                Text("Comma-separated path fragments skipped during scans.")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
            }

            Section {
                Toggle("Watch ~/.Trash for newly trashed .app bundles", isOn: Binding(
                    get: { viewModel.trashWatcherEnabled },
                    set: { viewModel.setTrashWatcherEnabled($0) }
                ))
                .font(CalmTheme.Typography.body)
            } header: {
                Text("Automation")
                    .font(CalmTheme.Typography.sectionHeader)
            }

            Section {
                HStack {
                    Text("Restore default thresholds, exclusions, and opt-ins.")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Reset to Safe Defaults") {
                        viewModel.resetPreferencesToDefaults()
                    }
                    .controlSize(.small)
                }
            }
        }
        .formStyle(.grouped)
    }

    private var developerTab: some View {
        Form {
            Section {
                Toggle("Include Xcode DerivedData", isOn: $viewModel.includeXcodeDerivedData)
                    .font(CalmTheme.Typography.body)
                    .onChange(of: viewModel.includeXcodeDerivedData) { _, _ in viewModel.persistPreferences() }
                Toggle("Include Xcode Archives (.xcarchive / dSYMs)", isOn: $viewModel.includeXcodeArchives)
                    .font(CalmTheme.Typography.body)
                    .onChange(of: viewModel.includeXcodeArchives) { _, _ in viewModel.persistPreferences() }
                Toggle("Include Xcode iOS DeviceSupport & SwiftUI Previews", isOn: $viewModel.includeXcodeDeviceSupport)
                    .font(CalmTheme.Typography.body)
                    .onChange(of: viewModel.includeXcodeDeviceSupport) { _, _ in viewModel.persistPreferences() }
            } header: {
                Text("Opt-In Xcode Targets (All Off by Default)")
                    .font(CalmTheme.Typography.sectionHeader)
            } footer: {
                HStack(spacing: 6) {
                    Image(systemName: "lock.shield")
                        .foregroundStyle(CalmTheme.safe)
                        .accessibilityHidden(true)
                    Text("All Xcode targets automatically lock as Protected whenever Xcode is running.")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.top, 4)
            }
        }
        .formStyle(.grouped)
    }

    private var vaultTab: some View {
        Form {
            Section {
                Toggle(
                    "Allow opt-in Have I Been Pwned k-Anonymity checks (5-char SHA-1 prefix + Add-Padding)",
                    isOn: Binding(
                        get: { viewModel.vaultViewModel.allowOnlineKAnonymity },
                        set: { newVal in
                            viewModel.vaultViewModel.allowOnlineKAnonymity = newVal
                            viewModel.persistPreferences()
                        }
                    )
                )
                .font(CalmTheme.Typography.body)
            } header: {
                Text("Watchtower Network Privacy")
                    .font(CalmTheme.Typography.sectionHeader)
            }

            Section {
                LabeledContent("Key Derivation") {
                    Text("2SKD PBKDF2-HMAC-SHA512 (600,000 rounds) + HKDF-SHA256")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                }
                LabeledContent("Cipher & Integrity") {
                    Text("AES-256-GCM with per-item AAD + RSA-4096-OAEP Recovery")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                }
                LabeledContent("Auto-Lock") {
                    Text("5 min idle, display sleep, screen lock, or app quit")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                }
                LabeledContent("Concealed Clipboard") {
                    Text("Auto-clears after 30 seconds")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                }
                LabeledContent("Vault Location") {
                    Text(viewModel.vaultViewModel.vaultDirectoryURL.path)
                        .font(CalmTheme.Typography.mono)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
            } header: {
                Text("Active Vault Hardening Policy (Read-Only)")
                    .font(CalmTheme.Typography.sectionHeader)
            }
        }
        .formStyle(.grouped)
    }
}
