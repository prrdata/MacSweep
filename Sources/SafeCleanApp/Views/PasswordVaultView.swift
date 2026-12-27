import SwiftUI
import VaultCore

struct PasswordVaultView: View {
    @Bindable var vaultVM: VaultViewModel
    var onPreferencesChanged: () -> Void = {}
    @State private var filter: VaultFilter = .all
    @State private var searchText: String = ""
    @State private var revealPassword: Bool = false
    @State private var showAddItemSheet: Bool = false
    @State private var editingItem: VaultItem? = nil
    @State private var itemPendingDelete: VaultItem? = nil
    @State private var showChangeMasterPasswordSheet: Bool = false
    @State private var showHistory: Bool = false

    enum VaultFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case compromised = "Compromised"
        case reused = "Reused"
        case weak = "Weak"
        case insecureHTTP = "HTTP"
        case missing2FA = "No 2FA"
        case healthy = "Healthy"

        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let err = vaultVM.errorMessage {
                vaultNoticeBanner(
                    text: err,
                    tint: CalmTheme.alert,
                    systemImage: "exclamationmark.triangle.fill"
                ) {
                    vaultVM.errorMessage = nil
                }
            } else if let msg = vaultVM.statusMessage {
                vaultNoticeBanner(
                    text: msg,
                    tint: CalmTheme.accent,
                    systemImage: "checkmark.shield.fill"
                ) {
                    vaultVM.statusMessage = nil
                }
            }

            if !vaultVM.isInitialized {
                vaultSetupView
            } else if !vaultVM.isUnlocked {
                vaultLockedView
            } else {
                unlockedVaultWorkspace
            }
        }
        .background(CalmTheme.canvas)
        .onChange(of: vaultVM.isUnlocked) { _, unlocked in
            if !unlocked {
                showAddItemSheet = false
                editingItem = nil
                showChangeMasterPasswordSheet = false
                itemPendingDelete = nil
                revealPassword = false
                showHistory = false
                searchText = ""
            }
        }
        .onChange(of: vaultVM.selectedItemID) { _, _ in
            revealPassword = false
            showHistory = false
            vaultVM.generatedCandidatePassword = ""
            vaultVM.generatedPasswordStrength = nil
        }
        .sheet(isPresented: $showAddItemSheet) {
            AddVaultItemSheet(vaultVM: vaultVM, isPresented: $showAddItemSheet)
        }
        .sheet(item: $editingItem) { itemToEdit in
            EditVaultItemSheet(vaultVM: vaultVM, item: itemToEdit) {
                editingItem = nil
            }
        }
        .sheet(isPresented: $showChangeMasterPasswordSheet) {
            ChangeMasterPasswordSheet(vaultVM: vaultVM, isPresented: $showChangeMasterPasswordSheet)
        }
        .confirmationDialog(
            "Delete Encrypted Login?",
            isPresented: Binding(
                get: { itemPendingDelete != nil },
                set: { if !$0 { itemPendingDelete = nil } }
            ),
            presenting: itemPendingDelete
        ) { target in
            Button("Delete '\(target.title)' Permanently from Vault", role: .destructive) {
                vaultVM.deleteItem(target)
                itemPendingDelete = nil
            }
            .disabled(vaultVM.isBusy)
            Button("Cancel", role: .cancel) {
                itemPendingDelete = nil
            }
        } message: { target in
            Text("This removes '\(target.title)' and its password history from your encrypted vault. This action cannot be undone unless you have a backup.")
        }
        .sheet(isPresented: $vaultVM.showRSARecoverySheet) {
            RSARecoveryExportSheet(vaultVM: vaultVM)
        }
        .sheet(isPresented: $vaultVM.showRSARestoreSheet) {
            RSARecoveryRestoreSheet(vaultVM: vaultVM)
        }
    }

    // MARK: - Subtle Notice Banner

    private func vaultNoticeBanner(
        text: String,
        tint: Color,
        systemImage: String,
        onDismiss: @escaping () -> Void
    ) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: systemImage)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(tint)
                Text(text)
                    .font(CalmTheme.Typography.body)
                    .foregroundStyle(.primary)
                    .lineLimit(2)
                Spacer(minLength: 8)
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Dismiss message")
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 9)
            .background(tint.opacity(0.08))
            Divider()
        }
    }

    // MARK: - 1. Vault Initialization (Apple Passwords Onboarding)

    private var vaultSetupView: some View {
        GeometryReader { geo in
            ScrollView {
                VStack(spacing: 22) {
                    VStack(spacing: 12) {
                        AppleIconBadge(systemImage: "lock.fill", tint: CalmTheme.accent, size: 52)
                        Text("Create Your Password Vault")
                            .font(CalmTheme.Typography.pageTitle)
                            .foregroundStyle(.primary)
                            .multilineTextAlignment(.center)
                        Text("Store logins in an encrypted local vault with Touch ID unlock, private Watchtower audits, and offline emergency recovery.")
                            .font(CalmTheme.Typography.body)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: 480)
                    }
                    .padding(.top, 6)

                    CalmCard(padding: 20) {
                        VStack(alignment: .leading, spacing: 16) {
                            Text("Master Password")
                                .font(CalmTheme.Typography.sectionHeader)
                                .foregroundStyle(.secondary)

                            VStack(spacing: 0) {
                                CalmInputRow(label: "Password") {
                                    SecureField("At least 10 characters", text: $vaultVM.masterPasswordInput)
                                        .textFieldStyle(.plain)
                                        .font(CalmTheme.Typography.body)
                                }

                                if !vaultVM.masterPasswordInput.isEmpty {
                                    let report = PasswordStrengthAnalyzer.analyze(vaultVM.masterPasswordInput)
                                    Divider().padding(.leading, 12)
                                    PasswordStrengthMeter(report: report)
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 9)
                                }

                                Divider().padding(.leading, 12)

                                CalmInputRow(label: "Confirm") {
                                    SecureField("Re-enter master password", text: $vaultVM.confirmPasswordInput)
                                        .textFieldStyle(.plain)
                                        .font(CalmTheme.Typography.body)
                                        .onSubmit {
                                            if vaultVM.masterPasswordInput.count >= 10 && !vaultVM.isBusy {
                                                vaultVM.createNewVault()
                                            }
                                        }
                                }
                            }
                            .background(CalmTheme.heroSurface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                            )

                            if !vaultVM.confirmPasswordInput.isEmpty && vaultVM.masterPasswordInput != vaultVM.confirmPasswordInput {
                                Label("Master passwords do not match.", systemImage: "exclamationmark.circle")
                                    .font(CalmTheme.Typography.caption)
                                    .foregroundStyle(CalmTheme.caution)
                            }

                            HStack(spacing: 12) {
                                AppleIconBadge(systemImage: "touchid", tint: CalmTheme.accent, size: 30)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Unlock with Touch ID")
                                        .font(CalmTheme.Typography.rowTitle)
                                    Text(vaultVM.biometricsAvailable
                                         ? "Stores your unlock key in this Mac's device-only Keychain."
                                         : "Biometric unlock is not available on this Mac.")
                                        .font(CalmTheme.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Toggle("", isOn: $vaultVM.enableTouchIDOnCreate)
                                    .labelsHidden()
                                    .toggleStyle(.switch)
                                    .controlSize(.small)
                                    .disabled(!vaultVM.biometricsAvailable)
                                    .accessibilityLabel("Unlock with Touch ID")
                            }
                            .padding(.top, 2)

                            Button {
                                vaultVM.createNewVault()
                            } label: {
                                HStack(spacing: 8) {
                                    if vaultVM.isBusy {
                                        ProgressView()
                                            .controlSize(.small)
                                    } else {
                                        Image(systemName: "lock.shield.fill")
                                    }
                                    Text("Create Encrypted Vault")
                                        .fontWeight(.medium)
                                }
                                .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(CalmTheme.accent)
                            .controlSize(.large)
                            .disabled(vaultVM.isBusy || vaultVM.masterPasswordInput.count < 10)
                        }
                    }

                    CalmCard(padding: 18) {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Built-In Protection")
                                .font(CalmTheme.Typography.sectionHeader)
                                .foregroundStyle(.secondary)

                            setupGuaranteeRow(
                                icon: "laptopcomputer",
                                tint: CalmTheme.accent,
                                title: "Bound to this Mac",
                                detail: "Encrypted with AES-256-GCM, 2SKD (Master Password + 128-bit Secret Key), and device-only Keychain."
                            )
                            Divider()
                            setupGuaranteeRow(
                                icon: "doc.badge.plus",
                                tint: CalmTheme.safe,
                                title: "Explicit imports only",
                                detail: "Import CSV exports from Apple Passwords, Chrome, 1Password, or Bitwarden—never scrapes browsers silently."
                            )
                            Divider()
                            setupGuaranteeRow(
                                icon: "eye.slash",
                                tint: CalmTheme.muted,
                                title: "Private Watchtower audits",
                                detail: "Detects weak and reused passwords offline, with optional k-Anonymity breach checks."
                            )
                            Divider()
                            setupGuaranteeRow(
                                icon: "lock.rotation",
                                tint: CalmTheme.caution,
                                title: "Auto-lock & RSA-4096 recovery",
                                detail: "Locks automatically on sleep or inactivity, wipes memory keys, and supports offline recovery kits."
                            )
                        }
                    }
                }
                .frame(maxWidth: 640)
                .padding(.horizontal, 28)
                .padding(.vertical, 32)
                .frame(maxWidth: .infinity, minHeight: geo.size.height, alignment: .center)
            }
            .background(CalmTheme.canvas)
        }
    }

    private func setupGuaranteeRow(icon: String, tint: Color, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            AppleIconBadge(systemImage: icon, tint: tint, size: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(CalmTheme.Typography.rowTitle)
                    .foregroundStyle(.primary)
                Text(detail)
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    // MARK: - 2. Locked Vault Screen

    private var vaultLockedView: some View {
        GeometryReader { geo in
            ScrollView {
                CalmCard(padding: 28) {
                    VStack(spacing: 18) {
                        VStack(spacing: 10) {
                            AppleIconBadge(systemImage: "lock.fill", tint: CalmTheme.accent, size: 52)
                            Text("Passwords Locked")
                                .font(CalmTheme.Typography.pageTitle)
                                .foregroundStyle(.primary)
                            Text("All decryption keys are cleared from memory. Unlock with Touch ID or your Master Password.")
                                .font(CalmTheme.Typography.body)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                        }

                        if vaultVM.biometricsAvailable {
                            Button {
                                vaultVM.unlockWithTouchID()
                            } label: {
                                Label("Unlock with Touch ID", systemImage: "touchid")
                                    .fontWeight(.medium)
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(CalmTheme.accent)
                            .controlSize(.large)
                            .disabled(vaultVM.isBusy)

                            HStack(spacing: 10) {
                                Divider()
                                Text("or")
                                    .font(CalmTheme.Typography.caption)
                                    .foregroundStyle(.tertiary)
                                Divider()
                            }
                        }

                        VStack(alignment: .leading, spacing: 12) {
                            HStack(spacing: 8) {
                                SecureField("Master Password", text: $vaultVM.masterPasswordInput)
                                    .textFieldStyle(.plain)
                                    .font(CalmTheme.Typography.body)
                                    .padding(.horizontal, 11)
                                    .padding(.vertical, 8)
                                    .background(CalmTheme.heroSurface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                                            .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                                    )
                                    .onSubmit {
                                        guard !vaultVM.isBusy, !vaultVM.masterPasswordInput.isEmpty else { return }
                                        vaultVM.unlockWithMasterPassword()
                                    }

                                if vaultVM.biometricsAvailable {
                                    Button("Unlock") {
                                        vaultVM.unlockWithMasterPassword()
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.large)
                                    .disabled(vaultVM.isBusy || vaultVM.masterPasswordInput.isEmpty)
                                } else {
                                    Button("Unlock") {
                                        vaultVM.unlockWithMasterPassword()
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(CalmTheme.accent)
                                    .controlSize(.large)
                                    .disabled(vaultVM.isBusy || vaultVM.masterPasswordInput.isEmpty)
                                }
                            }

                            DisclosureGroup("Secret Key Override (Optional)") {
                                VStack(alignment: .leading, spacing: 6) {
                                    SecureField("MS1-XXXXXX-...", text: $vaultVM.secretKeyOverrideInput)
                                        .textFieldStyle(.plain)
                                        .font(CalmTheme.Typography.mono)
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 7)
                                        .background(CalmTheme.heroSurface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                                .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                                        )
                                        .onSubmit {
                                            guard !vaultVM.isBusy, !vaultVM.masterPasswordInput.isEmpty else { return }
                                            vaultVM.unlockWithMasterPassword()
                                        }
                                    Text("Only needed if restoring or unlocking from a backup without Keychain access.")
                                        .font(CalmTheme.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .padding(.top, 6)
                            }
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                        }

                        Divider()

                        HStack {
                            if vaultVM.isBusy {
                                HStack(spacing: 6) {
                                    ProgressView()
                                        .controlSize(.small)
                                    Text("Unlocking vault…")
                                        .font(CalmTheme.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button("Recover with RSA-4096 Key…") {
                                vaultVM.showRSARestoreSheet = true
                            }
                            .buttonStyle(.plain)
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(CalmTheme.accent)
                            .disabled(vaultVM.isBusy)
                        }
                    }
                }
                .frame(maxWidth: 460)
                .padding(28)
                .frame(maxWidth: .infinity, minHeight: geo.size.height, alignment: .center)
            }
            .background(CalmTheme.canvas)
        }
    }

    // MARK: - 3. Unlocked Vault & Watchtower Workspace

    private var unlockedVaultWorkspace: some View {
        VStack(spacing: 0) {
            if let secretKey = vaultVM.newlyCreatedSecretKey {
                secretKeyOneTimeBanner(secretKey)
                Divider()
            }

            if let csvURL = vaultVM.pendingImportedCSVURL {
                pendingCSVSecurityBanner(csvURL)
                Divider()
            }

            topControlBar
            Divider()

            watchtowerSummaryBar
            Divider()

            HSplitView {
                credentialListPane
                    .frame(minWidth: 270, idealWidth: 320, maxWidth: 420)
                    .frame(maxHeight: .infinity)
                credentialDetailPane
                    .frame(minWidth: 440, maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .background(CalmTheme.canvas)
    }

    private func secretKeyOneTimeBanner(_ secretKey: String) -> some View {
        HStack(spacing: 12) {
            AppleIconBadge(systemImage: "key.fill", tint: CalmTheme.caution, size: 32)
            VStack(alignment: .leading, spacing: 3) {
                Text("Save Your Secret Key (Shown Once)")
                    .font(CalmTheme.Typography.sectionHeader)
                    .foregroundStyle(.primary)
                Text("Keep this alongside your Master Password for future recovery.")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
                Text(secretKey)
                    .font(CalmTheme.Typography.mono)
                    .fontWeight(.medium)
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(CalmTheme.surface, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(CalmTheme.caution.opacity(0.30), lineWidth: 0.75)
                    )
                    .padding(.top, 2)
            }
            Spacer(minLength: 10)
            HStack(spacing: 8) {
                Button("Copy Secret Key") {
                    vaultVM.copySecretConcealed(secretKey, label: "Secret Key")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Export RSA-4096 Kit") {
                    vaultVM.generateRSA4096RecoveryKit()
                }
                .buttonStyle(.borderedProminent)
                .tint(CalmTheme.accent)
                .controlSize(.small)
                .disabled(vaultVM.isBusy)

                Button("Dismiss") {
                    vaultVM.newlyCreatedSecretKey = nil
                }
                .buttonStyle(.plain)
                .font(CalmTheme.Typography.caption)
                .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(CalmTheme.caution.opacity(0.08))
    }

    private func pendingCSVSecurityBanner(_ csvURL: URL) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.shield.fill")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(CalmTheme.caution)
            Text("Plaintext CSV '\(csvURL.lastPathComponent)' is still on disk after encrypted import.")
                .font(CalmTheme.Typography.caption)
                .foregroundStyle(.primary)
            Spacer()
            Button("Move Temporary CSV to Trash") {
                vaultVM.trashTemporaryImportedCSV()
            }
            .buttonStyle(.borderedProminent)
            .tint(CalmTheme.caution)
            .controlSize(.small)
            .disabled(vaultVM.isBusy)

            Button("Keep") {
                vaultVM.pendingImportedCSVURL = nil
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 9)
        .background(CalmTheme.caution.opacity(0.07))
    }

    private var topControlBar: some View {
        HStack(spacing: 10) {
            AppleIconBadge(systemImage: "key.fill", tint: CalmTheme.accent, size: 30)
            CalmPageHeader(
                title: "Passwords",
                subtitle: "\(vaultVM.items.count) \(vaultVM.items.count == 1 ? "login" : "logins") • AES-256-GCM"
            )

            Spacer()

            Button {
                showAddItemSheet = true
            } label: {
                Label("New Login", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .tint(CalmTheme.accent)
            .controlSize(.regular)
            .disabled(vaultVM.isBusy)

            Button {
                vaultVM.presentCSVImportPanel()
            } label: {
                Label("Import CSV…", systemImage: "square.and.arrow.down")
            }
            .buttonStyle(.bordered)
            .controlSize(.regular)
            .disabled(vaultVM.isBusy)

            Menu {
                Button {
                    vaultVM.generateRSA4096RecoveryKit()
                } label: {
                    Label("Export RSA-4096 Recovery Kit…", systemImage: "key.radiowaves.forward")
                }
                .disabled(vaultVM.isBusy)

                Button {
                    showChangeMasterPasswordSheet = true
                } label: {
                    Label("Change Master Password…", systemImage: "key.horizontal")
                }
                .disabled(vaultVM.isBusy)

                Divider()

                Button {
                    vaultVM.loadSampleDemoCredentials()
                } label: {
                    Label("Load Sample Demo Logins", systemImage: "sparkles")
                }
                .disabled(vaultVM.isBusy)
            } label: {
                Label("Vault", systemImage: "ellipsis.circle")
            }
            .menuStyle(.borderedButton)
            .fixedSize()

            Button {
                Task { await vaultVM.lockVault() }
            } label: {
                Label("Lock", systemImage: "lock.fill")
            }
            .buttonStyle(.bordered)
            .controlSize(.regular)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(CalmTheme.surface)
    }

    private var watchtowerSummaryBar: some View {
        let summary = vaultVM.watchtowerSummary
        let healthyCount = summary.map { $0.itemAudits.filter { !$0.requiresUrgentRotation }.count } ?? 0

        return HStack(spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                if let summary {
                    Text("\(summary.overallScore)")
                        .font(CalmTheme.Typography.cardMetric)
                        .monospacedDigit()
                        .foregroundStyle(scoreColor(summary.overallScore))
                    Text("/100")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("—")
                        .font(CalmTheme.Typography.cardMetric)
                        .foregroundStyle(CalmTheme.muted)
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text("Watchtower")
                        .font(CalmTheme.Typography.caption)
                        .fontWeight(.medium)
                        .foregroundStyle(.primary)
                    Text(summary?.usedOnlineKAnonymity == true ? "k-Anonymity" : "Offline")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                }
                .padding(.leading, 4)
            }

            Divider()
                .frame(height: 26)

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    watchtowerFilterChip(
                        label: "All",
                        count: summary?.totalItems ?? vaultVM.items.count,
                        target: .all,
                        tint: CalmTheme.accent
                    )
                    watchtowerFilterChip(
                        label: "Compromised",
                        count: summary?.compromisedCount ?? 0,
                        target: .compromised,
                        tint: CalmTheme.alert
                    )
                    watchtowerFilterChip(
                        label: "Reused",
                        count: summary?.reusedCount ?? 0,
                        target: .reused,
                        tint: CalmTheme.caution
                    )
                    watchtowerFilterChip(
                        label: "Weak",
                        count: summary?.weakCount ?? 0,
                        target: .weak,
                        tint: CalmTheme.caution
                    )
                    watchtowerFilterChip(
                        label: "HTTP",
                        count: summary?.insecureHTTPCount ?? 0,
                        target: .insecureHTTP,
                        tint: CalmTheme.caution
                    )
                    watchtowerFilterChip(
                        label: "No 2FA",
                        count: summary?.missing2FACount ?? 0,
                        target: .missing2FA,
                        tint: CalmTheme.muted
                    )
                    watchtowerFilterChip(
                        label: "Healthy",
                        count: healthyCount,
                        target: .healthy,
                        tint: CalmTheme.safe
                    )
                }
            }

            Spacer(minLength: 4)

            Toggle("Online k-Anonymity", isOn: $vaultVM.allowOnlineKAnonymity)
                .toggleStyle(.checkbox)
                .font(CalmTheme.Typography.caption)
                .foregroundStyle(.secondary)
                .help("Opt-in: sends ONLY the first 5 hex characters of SHA-1 with Add-Padding: true to Have I Been Pwned. Passwords never leave your Mac.")
                .onChange(of: vaultVM.allowOnlineKAnonymity) { _, _ in
                    onPreferencesChanged()
                }

            Button {
                Task { await vaultVM.runWatchtowerAudit() }
            } label: {
                HStack(spacing: 5) {
                    if vaultVM.isBusy {
                        ProgressView()
                            .controlSize(.mini)
                    } else {
                        Image(systemName: "checkmark.shield")
                    }
                    Text("Run Watchtower")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(vaultVM.isBusy)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 9)
        .background(CalmTheme.heroSurface)
    }

    private func watchtowerFilterChip(
        label: String,
        count: Int,
        target: VaultFilter,
        tint: Color
    ) -> some View {
        let isSelected = filter == target
        let activeTint: Color = (target == .all || count > 0) ? tint : CalmTheme.muted

        return Button {
            if isSelected && target != .all {
                filter = .all
            } else {
                filter = target
            }
        } label: {
            HStack(spacing: 5) {
                Text("\(count)")
                    .font(CalmTheme.Typography.badge)
                    .fontWeight(.semibold)
                    .monospacedDigit()
                    .foregroundStyle(isSelected ? activeTint : (count > 0 ? activeTint : CalmTheme.muted))
                Text(label)
                    .font(CalmTheme.Typography.badge)
                    .foregroundStyle(isSelected ? .primary : .secondary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                isSelected
                    ? activeTint.opacity(0.14)
                    : (count > 0 && target != .all ? activeTint.opacity(0.06) : CalmTheme.surface),
                in: Capsule()
            )
            .overlay(
                Capsule()
                    .strokeBorder(
                        isSelected ? activeTint.opacity(0.45) : CalmTheme.border,
                        lineWidth: isSelected ? 1 : 0.75
                    )
            )
        }
        .buttonStyle(.plain)
    }

    private func scoreColor(_ score: Int) -> Color {
        if score >= 85 { return CalmTheme.safe }
        if score >= 60 { return CalmTheme.caution }
        return CalmTheme.alert
    }

    private var filteredItems: [VaultItem] {
        let auditByID = Dictionary(uniqueKeysWithValues: (vaultVM.watchtowerSummary?.itemAudits ?? []).map { ($0.itemID, $0) })
        return vaultVM.items.filter { item in
            let audit = auditByID[item.id]
            switch filter {
            case .all:
                break
            case .compromised:
                if audit?.isCompromised != true { return false }
            case .reused:
                if audit?.findings.contains(.reusedPassword) != true { return false }
            case .weak:
                if audit?.findings.contains(.weakPassword) != true { return false }
            case .insecureHTTP:
                if audit?.findings.contains(.insecureHTTP) != true { return false }
            case .missing2FA:
                if audit?.findings.contains(.missing2FA) != true { return false }
            case .healthy:
                if audit?.requiresUrgentRotation == true { return false }
            }
            if !searchText.isEmpty {
                let q = searchText.lowercased()
                return item.title.lowercased().contains(q)
                    || item.urlString.lowercased().contains(q)
                    || item.username.lowercased().contains(q)
            }
            return true
        }
    }

    // MARK: - Left Pane: Login List

    private var credentialListPane: some View {
        let auditByID = Dictionary(uniqueKeysWithValues: (vaultVM.watchtowerSummary?.itemAudits ?? []).map { ($0.itemID, $0) })

        return VStack(spacing: 0) {
            VStack(spacing: 8) {
                HStack(spacing: 7) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                    TextField("Search logins", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(CalmTheme.Typography.body)
                    if !searchText.isEmpty {
                        Button {
                            searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 12))
                                .foregroundStyle(.tertiary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Clear search")
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(CalmTheme.surface, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                )

                if filter != .all {
                    HStack {
                        CalmBadge(text: "Filter: \(filter.rawValue)", systemImage: "line.3.horizontal.decrease", tint: CalmTheme.accent)
                        Spacer()
                        Button("Show All") {
                            filter = .all
                        }
                        .buttonStyle(.plain)
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(CalmTheme.accent)
                    }
                }
            }
            .padding(12)

            if filteredItems.isEmpty {
                Spacer()
                VStack(spacing: 12) {
                    AppleIconBadge(
                        systemImage: vaultVM.items.isEmpty ? "key.fill" : "magnifyingglass",
                        tint: CalmTheme.muted,
                        size: 42
                    )
                    Text(vaultVM.items.isEmpty ? "No Saved Logins" : "No Matching Logins")
                        .font(CalmTheme.Typography.sectionHeader)
                        .foregroundStyle(.primary)
                    Text(vaultVM.items.isEmpty
                         ? "Import a CSV from Apple Passwords, Chrome, 1Password, or Bitwarden, add a login manually, or load sample logins."
                         : "Try a different search or clear your Watchtower filter.")
                        .font(CalmTheme.Typography.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 20)

                    if vaultVM.items.isEmpty {
                        VStack(spacing: 8) {
                            Button("Import CSV…") {
                                vaultVM.presentCSVImportPanel()
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(CalmTheme.accent)
                            .controlSize(.small)
                            .disabled(vaultVM.isBusy)

                            Button("Load Sample Demo Logins") {
                                vaultVM.loadSampleDemoCredentials()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(vaultVM.isBusy)
                        }
                        .padding(.top, 4)
                    } else {
                        Button("Clear Filter & Search") {
                            filter = .all
                            searchText = ""
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(20)
                Spacer()
            } else {
                ScrollView {
                    LazyVStack(spacing: 3) {
                        ForEach(filteredItems) { item in
                            let audit = auditByID[item.id]
                            VaultLoginRow(
                                item: item,
                                audit: audit,
                                isSelected: vaultVM.selectedItemID == item.id,
                                isBusy: vaultVM.isBusy,
                                onSelect: { vaultVM.selectedItemID = item.id },
                                onCopyPassword: { vaultVM.copySecretConcealed(item.password, label: "Password") },
                                onCopyUsername: { vaultVM.copySecretConcealed(item.username, label: "Username") },
                                onEdit: { editingItem = item },
                                onDelete: { itemPendingDelete = item }
                            )
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.bottom, 14)
                }
            }
        }
        .background(CalmTheme.canvas)
    }

    // MARK: - Right Pane: Apple Passwords Detail View

    @ViewBuilder
    private var credentialDetailPane: some View {
        if let selected = vaultVM.items.first(where: { $0.id == vaultVM.selectedItemID }) {
            let audit = vaultVM.watchtowerSummary?.itemAudits.first(where: { $0.itemID == selected.id })
            let headerTint = detailAccentTint(for: audit)

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    // Header
                    HStack(alignment: .center, spacing: 14) {
                        LoginMonogramBadge(
                            title: selected.title,
                            domain: selected.normalizedDomain,
                            size: 46,
                            tint: headerTint
                        )

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(selected.title)
                                    .font(CalmTheme.Typography.pageTitle)
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                if selected.rotationStatus == .rotated && audit?.requiresUrgentRotation != true {
                                    CalmBadge(text: "Rotated", systemImage: "checkmark.circle.fill", tint: CalmTheme.safe)
                                }
                            }
                            Text(detailSubtitle(for: selected))
                                .font(CalmTheme.Typography.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }

                        Spacer()

                        HStack(spacing: 8) {
                            Button {
                                editingItem = selected
                            } label: {
                                Text("Edit")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.regular)
                            .disabled(vaultVM.isBusy)

                            Button(role: .destructive) {
                                itemPendingDelete = selected
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.regular)
                            .disabled(vaultVM.isBusy)
                            .help("Delete login from vault")
                            .accessibilityLabel("Delete login")
                        }
                    }

                    // Card 1: Credentials
                    AppleGroupedSection(title: "Credentials") {
                        VStack(alignment: .leading, spacing: 0) {
                            credentialFieldRow(label: "User Name") {
                                Text(selected.username.isEmpty ? "—" : selected.username)
                                    .font(CalmTheme.Typography.body)
                                    .foregroundStyle(selected.username.isEmpty ? .tertiary : .primary)
                                    .textSelection(.enabled)
                                Spacer()
                                if !selected.username.isEmpty {
                                    Button("Copy") {
                                        vaultVM.copySecretConcealed(selected.username, label: "Username")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }

                            Divider().padding(.vertical, 10)

                            credentialFieldRow(label: "Password") {
                                Group {
                                    if revealPassword {
                                        Text(selected.password)
                                            .textSelection(.enabled)
                                    } else {
                                        Text(String(repeating: "•", count: min(20, max(8, selected.password.count))))
                                    }
                                }
                                .font(CalmTheme.Typography.mono)
                                .foregroundStyle(.primary)
                                Spacer()
                                HStack(spacing: 6) {
                                    Button {
                                        revealPassword.toggle()
                                    } label: {
                                        Label(revealPassword ? "Hide" : "Reveal", systemImage: revealPassword ? "eye.slash" : "eye")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .accessibilityLabel(revealPassword ? "Hide password" : "Reveal password")

                                    Button("Copy") {
                                        vaultVM.copySecretConcealed(selected.password, label: "Password")
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(CalmTheme.accent)
                                    .controlSize(.small)
                                    .help("Copies to concealed clipboard — auto-clears after 30 seconds.")
                                }
                            }

                            if !selected.urlString.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                Divider().padding(.vertical, 10)

                                credentialFieldRow(label: "Website") {
                                    Text(selected.urlString)
                                        .font(CalmTheme.Typography.body)
                                        .foregroundStyle(CalmTheme.accent)
                                        .textSelection(.enabled)
                                        .lineLimit(1)
                                    Spacer()
                                    if selected.usesInsecureHTTP {
                                        CalmBadge(text: "HTTP", systemImage: "exclamationmark.triangle", tint: CalmTheme.caution)
                                    }
                                }
                            }

                            Divider().padding(.vertical, 10)

                            credentialFieldRow(label: "Verification") {
                                if selected.hasTwoFactorConfigured {
                                    CalmBadge(text: "2FA Configured", systemImage: "checkmark.shield", tint: CalmTheme.safe)
                                } else {
                                    Text("No 2FA / TOTP URI stored")
                                        .font(CalmTheme.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                            }
                        }
                    }

                    // Card 2: Security Status & Guided Rotation
                    AppleGroupedSection(
                        title: "Security Status & Guided Rotation",
                        trailingText: audit.map { "\($0.strength.level.rawValue) • \(Int($0.strength.entropyBits)) bits" }
                    ) {
                        VStack(alignment: .leading, spacing: 14) {
                            if let audit {
                                PasswordStrengthMeter(report: audit.strength)

                                if !audit.findings.isEmpty {
                                    VaultFlowLayout(spacing: 6, lineSpacing: 6) {
                                        ForEach(audit.findings, id: \.self) { finding in
                                            let spec = findingBadgeSpec(for: finding, audit: audit)
                                            CalmBadge(text: spec.label, systemImage: spec.icon, tint: spec.tint)
                                        }
                                    }
                                } else {
                                    HStack(spacing: 8) {
                                        Image(systemName: "checkmark.shield.fill")
                                            .foregroundStyle(CalmTheme.safe)
                                        Text("No Watchtower warnings detected for this login.")
                                            .font(CalmTheme.Typography.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }

                                Divider()
                            }

                            // Step 1: Open Reset Page
                            HStack(alignment: .center, spacing: 12) {
                                stepIndexBadge("1")
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Open the site's password settings")
                                        .font(CalmTheme.Typography.rowTitle)
                                    Text("Uses the site's direct security URL or /.well-known/change-password.")
                                        .font(CalmTheme.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button {
                                    vaultVM.openChangePasswordPage(for: selected)
                                } label: {
                                    Label("Open Reset Page", systemImage: "safari")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(PasswordRotationAdvisor.changePasswordURL(for: selected.urlString) == nil)
                            }

                            Divider()

                            // Step 2: Generate Strong Password
                            VStack(alignment: .leading, spacing: 10) {
                                HStack(alignment: .center, spacing: 12) {
                                    stepIndexBadge("2")
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Generate a strong replacement")
                                            .font(CalmTheme.Typography.rowTitle)
                                        Text("Unbiased CSPRNG password or 6-word passphrase.")
                                            .font(CalmTheme.Typography.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Button {
                                        vaultVM.generateFreshRotationPassword()
                                    } label: {
                                        Label("Generate Strong Password", systemImage: "wand.and.stars")
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(CalmTheme.accent)
                                    .controlSize(.small)
                                }

                                HStack(spacing: 14) {
                                    Toggle("6-Word Passphrase", isOn: $vaultVM.rotationUsePassphrase)
                                        .toggleStyle(.checkbox)
                                        .font(CalmTheme.Typography.caption)
                                        .foregroundStyle(.secondary)

                                    if !vaultVM.rotationUsePassphrase {
                                        Stepper(
                                            "Length: \(vaultVM.rotationLength)",
                                            value: $vaultVM.rotationLength,
                                            in: 16...48,
                                            step: 2
                                        )
                                        .font(CalmTheme.Typography.caption)
                                        .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                }
                                .padding(.leading, 32)
                            }

                            // Step 3: Copy & Mark Rotated
                            if !vaultVM.generatedCandidatePassword.isEmpty {
                                Divider()

                                VStack(alignment: .leading, spacing: 10) {
                                    HStack(alignment: .center, spacing: 12) {
                                        stepIndexBadge("3")
                                        Text("Copy to the site, then save to your vault")
                                            .font(CalmTheme.Typography.rowTitle)
                                        Spacer()
                                    }

                                    VStack(alignment: .leading, spacing: 10) {
                                        HStack(spacing: 10) {
                                            Text(vaultVM.generatedCandidatePassword)
                                                .font(CalmTheme.Typography.mono)
                                                .fontWeight(.medium)
                                                .foregroundStyle(.primary)
                                                .textSelection(.enabled)
                                            Spacer()
                                            Button("Copy New (30s)") {
                                                vaultVM.copySecretConcealed(vaultVM.generatedCandidatePassword, label: "New Password")
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                        }
                                        .padding(10)
                                        .background(CalmTheme.heroSurface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                                .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                                        )

                                        if let s = vaultVM.generatedPasswordStrength {
                                            PasswordStrengthMeter(report: s)
                                        }

                                        Button {
                                            vaultVM.commitRotatedPassword(
                                                for: selected,
                                                newPassword: vaultVM.generatedCandidatePassword
                                            )
                                        } label: {
                                            Label("Mark Rotated & Save to Vault", systemImage: "checkmark.shield.fill")
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .tint(CalmTheme.safe)
                                        .controlSize(.regular)
                                        .disabled(vaultVM.isBusy)
                                    }
                                    .padding(.leading, 32)
                                }
                            }
                        }
                    }

                    // Card 3: Notes & History
                    AppleGroupedSection(
                        title: "Notes & History",
                        trailingText: "Updated \(selected.updatedAt.formatted(date: .abbreviated, time: .omitted))"
                    ) {
                        VStack(alignment: .leading, spacing: 12) {
                            if !selected.notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                Text(selected.notes)
                                    .font(CalmTheme.Typography.body)
                                    .foregroundStyle(.primary)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            } else {
                                Text("No notes saved for this login.")
                                    .font(CalmTheme.Typography.caption)
                                    .foregroundStyle(.tertiary)
                            }

                            Divider()

                            HStack {
                                Text("Password Changed")
                                    .font(CalmTheme.Typography.caption)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text(selected.passwordLastChangedAt.formatted(date: .abbreviated, time: .shortened))
                                    .font(CalmTheme.Typography.caption)
                                    .foregroundStyle(.secondary)
                            }

                            if !selected.passwordHistory.isEmpty {
                                Divider()

                                DisclosureGroup(
                                    "Password History (\(selected.passwordHistory.count))",
                                    isExpanded: $showHistory
                                ) {
                                    VStack(alignment: .leading, spacing: 8) {
                                        ForEach(selected.passwordHistory.reversed()) { entry in
                                            HStack(spacing: 10) {
                                                VStack(alignment: .leading, spacing: 2) {
                                                    Text(entry.retiredAt.formatted(date: .abbreviated, time: .shortened))
                                                        .font(CalmTheme.Typography.caption)
                                                        .foregroundStyle(.primary)
                                                    Text(entry.reason)
                                                        .font(.system(size: 11))
                                                        .foregroundStyle(.secondary)
                                                }
                                                Spacer()
                                                Button("Copy Previous") {
                                                    vaultVM.copySecretConcealed(entry.password, label: "Previous Password")
                                                }
                                                .buttonStyle(.bordered)
                                                .controlSize(.mini)
                                            }
                                            .padding(.horizontal, 10)
                                            .padding(.vertical, 7)
                                            .background(CalmTheme.heroSurface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                                        }
                                    }
                                    .padding(.top, 8)
                                }
                                .font(CalmTheme.Typography.rowTitle)
                                .foregroundStyle(.primary)
                            }
                        }
                    }
                }
                .padding(24)
                .frame(maxWidth: 740, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .topLeading)
            }
            .background(CalmTheme.canvas)
        } else {
            VStack(spacing: 12) {
                AppleIconBadge(systemImage: "key.fill", tint: CalmTheme.muted, size: 46)
                Text("Select a Login")
                    .font(CalmTheme.Typography.sectionHeader)
                    .foregroundStyle(.primary)
                Text("Choose an item on the left to inspect credentials, review Watchtower status, or rotate a password.")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 300)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(CalmTheme.canvas)
        }
    }

    private func credentialFieldRow<Content: View>(
        label: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Text(label)
                .font(CalmTheme.Typography.caption)
                .foregroundStyle(.secondary)
                .frame(width: 82, alignment: .leading)
            content()
        }
    }

    private func stepIndexBadge(_ number: String) -> some View {
        Text(number)
            .font(CalmTheme.Typography.badge)
            .fontWeight(.semibold)
            .foregroundStyle(CalmTheme.accent)
            .frame(width: 20, height: 20)
            .background(CalmTheme.accent.opacity(0.11), in: Circle())
    }

    private func detailSubtitle(for item: VaultItem) -> String {
        let host = item.normalizedDomain ?? (item.urlString.isEmpty ? nil : item.urlString)
        if let host {
            return "\(host) • \(item.sourceLabel)"
        }
        return item.sourceLabel
    }

    private func detailAccentTint(for audit: WatchtowerItemAudit?) -> Color {
        if audit?.isCompromised == true { return CalmTheme.alert }
        if audit?.requiresUrgentRotation == true { return CalmTheme.caution }
        return CalmTheme.accent
    }

    private func findingBadgeSpec(
        for finding: WatchtowerFindingKind,
        audit: WatchtowerItemAudit
    ) -> (label: String, icon: String, tint: Color) {
        switch finding {
        case .compromisedBreach:
            let label: String
            if let count = audit.breachCount, count > 0 {
                label = "Breached (\(count.formatted())×)"
            } else {
                label = "Compromised"
            }
            return (label, "exclamationmark.shield.fill", CalmTheme.alert)
        case .reusedPassword:
            let label = audit.reusePeerCount >= 2 ? "Reused (\(audit.reusePeerCount) logins)" : "Reused Password"
            return (label, "doc.on.doc", CalmTheme.caution)
        case .weakPassword:
            return ("Weak Password", "exclamationmark.triangle", CalmTheme.caution)
        case .insecureHTTP:
            return ("Unencrypted HTTP", "lock.slash", CalmTheme.caution)
        case .missing2FA:
            return ("No 2FA Stored", "key.radiowaves.forward", CalmTheme.muted)
        case .stalePassword:
            return ("Over 1 Year Old", "clock", CalmTheme.muted)
        }
    }
}

// MARK: - Supporting Apple Passwords Row & Shared Components

private struct VaultLoginRow: View {
    let item: VaultItem
    let audit: WatchtowerItemAudit?
    let isSelected: Bool
    let isBusy: Bool
    let onSelect: () -> Void
    let onCopyPassword: () -> Void
    let onCopyUsername: () -> Void
    let onEdit: () -> Void
    let onDelete: () -> Void

    @State private var isHovered: Bool = false

    private var iconTint: Color {
        if audit?.isCompromised == true { return CalmTheme.alert }
        if audit?.requiresUrgentRotation == true { return CalmTheme.caution }
        return CalmTheme.accent
    }

    private var secondaryLabel: String {
        if !item.username.isEmpty { return item.username }
        return item.normalizedDomain ?? item.urlString
    }

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 10) {
                LoginMonogramBadge(
                    title: item.title,
                    domain: item.normalizedDomain,
                    size: 30,
                    tint: iconTint
                )

                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title)
                        .font(CalmTheme.Typography.rowTitle)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if !secondaryLabel.isEmpty {
                        Text(secondaryLabel)
                            .font(CalmTheme.Typography.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 6)

                if audit?.isCompromised == true {
                    CalmBadge(text: "Compromised", tint: CalmTheme.alert)
                } else if audit?.findings.contains(.reusedPassword) == true {
                    CalmBadge(text: "Reused", tint: CalmTheme.caution)
                } else if audit?.findings.contains(.weakPassword) == true {
                    CalmBadge(text: "Weak", tint: CalmTheme.caution)
                } else if audit?.findings.contains(.insecureHTTP) == true || audit?.findings.contains(.stalePassword) == true {
                    Circle()
                        .fill(CalmTheme.caution)
                        .frame(width: 7, height: 7)
                        .help("Watchtower notice")
                } else if item.rotationStatus == .rotated {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(CalmTheme.safe)
                        .help("Password rotated")
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(isSelected ? CalmTheme.accent.opacity(0.12) : (isHovered ? Color.primary.opacity(0.04) : .clear))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(isSelected ? CalmTheme.accent.opacity(0.24) : .clear, lineWidth: 0.75)
            )
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
        .contextMenu {
            Button("Copy Password (30s Concealed)", action: onCopyPassword)
            if !item.username.isEmpty {
                Button("Copy Username", action: onCopyUsername)
            }
            Divider()
            Button("Edit Login…", action: onEdit)
                .disabled(isBusy)
            Button("Delete Login…", role: .destructive, action: onDelete)
                .disabled(isBusy)
        }
    }
}

private struct LoginMonogramBadge: View {
    let title: String
    let domain: String?
    var size: CGFloat = 32
    var tint: Color = CalmTheme.accent

    private var initialCharacter: String? {
        let candidate = title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? (domain ?? "")
            : title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let ch = candidate.first(where: { $0.isLetter || $0.isNumber }) else {
            return nil
        }
        return String(ch).uppercased()
    }

    var body: some View {
        Group {
            if let initialCharacter {
                Text(initialCharacter)
                    .font(.system(size: size * 0.46, weight: .semibold, design: .rounded))
                    .foregroundStyle(tint)
            } else {
                Image(systemName: "key.fill")
                    .font(.system(size: size * 0.44, weight: .medium))
                    .foregroundStyle(tint)
            }
        }
        .frame(width: size, height: size)
        .background(tint.opacity(0.11), in: RoundedRectangle(cornerRadius: size * 0.27, style: .continuous))
        .accessibilityHidden(true)
    }
}

private struct PasswordStrengthMeter: View {
    let report: PasswordStrengthReport

    private var activeSegments: Int {
        switch report.level {
        case .critical: return 1
        case .weak: return 2
        case .fair: return 3
        case .strong: return 4
        case .excellent: return 5
        }
    }

    private var tint: Color {
        switch report.level {
        case .critical: return CalmTheme.alert
        case .weak, .fair: return CalmTheme.caution
        case .strong, .excellent: return CalmTheme.safe
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 4) {
                ForEach(1...5, id: \.self) { index in
                    Capsule()
                        .fill(index <= activeSegments ? tint : Color.primary.opacity(0.08))
                        .frame(height: 4)
                }
            }
            HStack(spacing: 6) {
                Text(report.level.rawValue)
                    .font(CalmTheme.Typography.caption)
                    .fontWeight(.semibold)
                    .foregroundStyle(tint)
                Text("• \(Int(report.entropyBits)) bits • Est. crack time: \(report.estimatedCrackTime)")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
    }
}

private struct CalmInputRow<Content: View>: View {
    let label: String
    var labelWidth: CGFloat = 92
    @ViewBuilder let content: () -> Content

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            Text(label)
                .font(CalmTheme.Typography.caption)
                .foregroundStyle(.secondary)
                .frame(width: labelWidth, alignment: .leading)
            content()
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
    }
}

private struct VaultFlowLayout: Layout {
    var spacing: CGFloat = 6
    var lineSpacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var currentX: CGFloat = 0
        var currentY: CGFloat = 0
        var rowHeight: CGFloat = 0
        var usedWidth: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if currentX > 0 && currentX + size.width > maxWidth {
                currentX = 0
                currentY += rowHeight + lineSpacing
                rowHeight = 0
            }
            usedWidth = max(usedWidth, currentX + size.width)
            rowHeight = max(rowHeight, size.height)
            currentX += size.width + spacing
        }
        return CGSize(width: usedWidth, height: currentY + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var currentX = bounds.minX
        var currentY = bounds.minY
        var rowHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if currentX > bounds.minX && currentX + size.width > bounds.maxX {
                currentX = bounds.minX
                currentY += rowHeight + lineSpacing
                rowHeight = 0
            }
            subview.place(
                at: CGPoint(x: currentX, y: currentY),
                anchor: .topLeading,
                proposal: ProposedViewSize(size)
            )
            rowHeight = max(rowHeight, size.height)
            currentX += size.width + spacing
        }
    }
}

// MARK: - Sheets

private struct AddVaultItemSheet: View {
    @Bindable var vaultVM: VaultViewModel
    @Binding var isPresented: Bool

    @State private var title: String = ""
    @State private var url: String = "https://"
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var showPassword: Bool = false
    @State private var notes: String = ""
    @State private var otp: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 12) {
                AppleIconBadge(systemImage: "plus", tint: CalmTheme.accent, size: 36)
                CalmPageHeader(
                    title: "New Login",
                    subtitle: "Stored locally and encrypted with AES-256-GCM."
                )
            }

            CalmCard(padding: 0) {
                VStack(spacing: 0) {
                    CalmInputRow(label: "Title") {
                        TextField("e.g. GitHub", text: $title)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "Website") {
                        TextField("https://example.com", text: $url)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "User Name") {
                        TextField("Email or username", text: $username)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "Password") {
                        HStack(spacing: 6) {
                            Group {
                                if showPassword {
                                    TextField("Password", text: $password)
                                        .font(CalmTheme.Typography.mono)
                                } else {
                                    SecureField("Password", text: $password)
                                        .font(CalmTheme.Typography.body)
                                }
                            }
                            .textFieldStyle(.plain)

                            Button {
                                showPassword.toggle()
                            } label: {
                                Image(systemName: showPassword ? "eye.slash" : "eye")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            .help(showPassword ? "Hide password" : "Reveal password")
                            .accessibilityLabel(showPassword ? "Hide password" : "Reveal password")

                            Button("Generate") {
                                if let pw = try? PasswordGenerator.generatePassword() {
                                    password = pw
                                    showPassword = true
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }

                    if !password.isEmpty {
                        Divider().padding(.leading, 12)
                        PasswordStrengthMeter(report: PasswordStrengthAnalyzer.analyze(password))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                    }

                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "2FA URI") {
                        TextField("Optional otpauth:// URI", text: $otp)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.mono)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "Notes") {
                        TextField("Optional notes", text: $notes)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                }
            }

            if let err = vaultVM.errorMessage {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(CalmTheme.alert)
            }

            HStack {
                if vaultVM.isBusy {
                    ProgressView().controlSize(.small)
                }
                Spacer()
                Button("Cancel") { isPresented = false }
                    .buttonStyle(.bordered)
                    .keyboardShortcut(.cancelAction)
                Button("Save Encrypted") {
                    vaultVM.addManualItem(
                        title: title,
                        urlString: url,
                        username: username,
                        password: password,
                        notes: notes,
                        otpAuthURI: otp
                    ) {
                        isPresented = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(CalmTheme.accent)
                .disabled(password.isEmpty || vaultVM.isBusy)
            }
        }
        .padding(22)
        .frame(width: 480)
        .background(CalmTheme.canvas)
        .onAppear {
            vaultVM.errorMessage = nil
        }
        .onDisappear {
            title = ""
            url = "https://"
            username = ""
            password = ""
            showPassword = false
            notes = ""
            otp = ""
        }
    }
}

private struct RSARecoveryExportSheet: View {
    @Bindable var vaultVM: VaultViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                AppleIconBadge(systemImage: "key.radiowaves.forward.fill", tint: CalmTheme.accent, size: 36)
                CalmPageHeader(
                    title: "Emergency Recovery Kit",
                    subtitle: "Your vault key is wrapped with a new RSA-4096 key. Save both offline—MacSweep never writes them to disk."
                )
            }

            if let envJSON = vaultVM.rsaRecoveryEnvelopeJSON {
                AppleGroupedSection(title: "Recovery Envelope (.msrecovery)") {
                    ScrollView {
                        Text(envJSON)
                            .font(CalmTheme.Typography.mono)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 112)
                }
            }

            if let pem = vaultVM.rsaRecoveryPrivateKeyPEM {
                AppleGroupedSection(title: "RSA-4096 Private Key (PEM)", trailingText: "Keep strictly offline") {
                    ScrollView {
                        Text(pem)
                            .font(CalmTheme.Typography.mono)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 138)
                }
            }

            if let err = vaultVM.errorMessage {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(CalmTheme.alert)
            }

            HStack(spacing: 8) {
                if vaultVM.rsaRecoveryEnvelopeJSON != nil {
                    Button {
                        vaultVM.saveRSAEnvelopeToFile()
                    } label: {
                        Label("Save .msrecovery File…", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.bordered)
                }
                if let pem = vaultVM.rsaRecoveryPrivateKeyPEM {
                    Button {
                        vaultVM.copySecretConcealed(pem, label: "RSA-4096 Private Key")
                    } label: {
                        Label("Copy Private Key PEM", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                }
                Spacer()
                Button("Done") {
                    vaultVM.rsaRecoveryPrivateKeyPEM = nil
                    vaultVM.rsaRecoveryEnvelopeJSON = nil
                    vaultVM.showRSARecoverySheet = false
                }
                .buttonStyle(.borderedProminent)
                .tint(CalmTheme.accent)
            }
        }
        .padding(22)
        .frame(width: 640)
        .background(CalmTheme.canvas)
        .onDisappear {
            vaultVM.rsaRecoveryPrivateKeyPEM = nil
            vaultVM.rsaRecoveryEnvelopeJSON = nil
        }
    }
}

private struct RSARecoveryRestoreSheet: View {
    @Bindable var vaultVM: VaultViewModel
    @State private var envelopeJSON: String = ""
    @State private var privateKeyPEM: String = ""
    @State private var newPassword: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                AppleIconBadge(systemImage: "arrow.counterclockwise", tint: CalmTheme.accent, size: 36)
                CalmPageHeader(
                    title: "Recover Vault with RSA-4096 Key",
                    subtitle: "Load your .msrecovery envelope and offline Private Key PEM to restore access and set a new Master Password."
                )
            }

            VStack(alignment: .leading, spacing: 7) {
                HStack {
                    Text("Recovery Envelope JSON")
                        .font(CalmTheme.Typography.sectionHeader)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Load .msrecovery File…") {
                        if let loaded = vaultVM.loadRSAEnvelopeFromFile() {
                            envelopeJSON = loaded
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(vaultVM.isBusy)
                }
                .padding(.horizontal, 4)

                TextEditor(text: $envelopeJSON)
                    .font(CalmTheme.Typography.mono)
                    .scrollContentBackground(.hidden)
                    .padding(8)
                    .frame(height: 100)
                    .background(CalmTheme.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                    )
                    .accessibilityLabel("Recovery Envelope JSON")
            }

            VStack(alignment: .leading, spacing: 7) {
                Text("RSA-4096 Private Key (PEM)")
                    .font(CalmTheme.Typography.sectionHeader)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 4)

                TextEditor(text: $privateKeyPEM)
                    .font(CalmTheme.Typography.mono)
                    .scrollContentBackground(.hidden)
                    .padding(8)
                    .frame(height: 110)
                    .background(CalmTheme.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(CalmTheme.border, lineWidth: 0.75)
                    )
                    .accessibilityLabel("RSA-4096 Private Key PEM")
            }

            CalmCard(padding: 0) {
                VStack(spacing: 0) {
                    CalmInputRow(label: "New Password", labelWidth: 102) {
                        SecureField("At least 10 characters", text: $newPassword)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    if !newPassword.isEmpty {
                        Divider().padding(.leading, 12)
                        PasswordStrengthMeter(report: PasswordStrengthAnalyzer.analyze(newPassword))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                    }
                }
            }

            if let err = vaultVM.errorMessage {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(CalmTheme.alert)
            }

            HStack {
                if vaultVM.isBusy {
                    ProgressView().controlSize(.small)
                }
                Spacer()
                Button("Cancel") { vaultVM.showRSARestoreSheet = false }
                    .buttonStyle(.bordered)
                    .keyboardShortcut(.cancelAction)
                Button("Recover & Re-Key Vault") {
                    vaultVM.recoverVaultWithRSAKey(
                        envelopeJSON: envelopeJSON,
                        privateKeyPEM: privateKeyPEM,
                        newMasterPassword: newPassword
                    ) {
                        vaultVM.showRSARestoreSheet = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(CalmTheme.accent)
                .disabled(envelopeJSON.isEmpty || privateKeyPEM.isEmpty || newPassword.count < 10 || vaultVM.isBusy)
            }
        }
        .padding(22)
        .frame(width: 620)
        .background(CalmTheme.canvas)
        .onAppear {
            vaultVM.errorMessage = nil
        }
        .onDisappear {
            envelopeJSON = ""
            privateKeyPEM = ""
            newPassword = ""
        }
    }
}

private struct EditVaultItemSheet: View {
    @Bindable var vaultVM: VaultViewModel
    let item: VaultItem
    let onDismiss: () -> Void

    @State private var title: String
    @State private var url: String
    @State private var username: String
    @State private var notes: String
    @State private var otp: String

    init(vaultVM: VaultViewModel, item: VaultItem, onDismiss: @escaping () -> Void) {
        self.vaultVM = vaultVM
        self.item = item
        self.onDismiss = onDismiss
        _title = State(initialValue: item.title)
        _url = State(initialValue: item.urlString)
        _username = State(initialValue: item.username)
        _notes = State(initialValue: item.notes)
        _otp = State(initialValue: item.otpAuthURI ?? "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 12) {
                AppleIconBadge(systemImage: "pencil", tint: CalmTheme.accent, size: 36)
                CalmPageHeader(
                    title: "Edit Login",
                    subtitle: item.title
                )
            }

            CalmCard(padding: 0) {
                VStack(spacing: 0) {
                    CalmInputRow(label: "Title") {
                        TextField("Title", text: $title)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "Website") {
                        TextField("Website URL", text: $url)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "User Name") {
                        TextField("Username / Email", text: $username)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "2FA URI") {
                        TextField("Optional otpauth:// URI", text: $otp)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.mono)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "Notes") {
                        TextField("Notes", text: $notes)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                }
            }

            if let err = vaultVM.errorMessage {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(CalmTheme.alert)
            }

            HStack {
                if vaultVM.isBusy {
                    ProgressView().controlSize(.small)
                }
                Spacer()
                Button("Cancel") { onDismiss() }
                    .buttonStyle(.bordered)
                    .keyboardShortcut(.cancelAction)
                Button("Save Changes") {
                    vaultVM.updateExistingItem(
                        item,
                        title: title,
                        urlString: url,
                        username: username,
                        notes: notes,
                        otpAuthURI: otp
                    ) {
                        onDismiss()
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(CalmTheme.accent)
                .disabled(vaultVM.isBusy)
            }
        }
        .padding(22)
        .frame(width: 480)
        .background(CalmTheme.canvas)
        .onAppear {
            vaultVM.errorMessage = nil
        }
        .onDisappear {
            title = ""
            url = ""
            username = ""
            notes = ""
            otp = ""
        }
    }
}

private struct ChangeMasterPasswordSheet: View {
    @Bindable var vaultVM: VaultViewModel
    @Binding var isPresented: Bool

    @State private var currentPassword: String = ""
    @State private var newPassword: String = ""
    @State private var confirmNew: String = ""
    @State private var localError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 12) {
                AppleIconBadge(systemImage: "key.horizontal.fill", tint: CalmTheme.accent, size: 36)
                CalmPageHeader(
                    title: "Change Master Password",
                    subtitle: "Re-wraps your vault key with a fresh salt while keeping your Secret Key and saved logins intact."
                )
            }

            CalmCard(padding: 0) {
                VStack(spacing: 0) {
                    CalmInputRow(label: "Current", labelWidth: 96) {
                        SecureField("Current Master Password", text: $currentPassword)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "New", labelWidth: 96) {
                        SecureField("At least 10 characters", text: $newPassword)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                    if !newPassword.isEmpty {
                        Divider().padding(.leading, 12)
                        PasswordStrengthMeter(report: PasswordStrengthAnalyzer.analyze(newPassword))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                    }
                    Divider().padding(.leading, 12)
                    CalmInputRow(label: "Confirm", labelWidth: 96) {
                        SecureField("Re-enter new password", text: $confirmNew)
                            .textFieldStyle(.plain)
                            .font(CalmTheme.Typography.body)
                    }
                }
            }

            if let displayedError = localError ?? vaultVM.errorMessage {
                Label(displayedError, systemImage: "exclamationmark.triangle.fill")
                    .font(CalmTheme.Typography.caption)
                    .foregroundStyle(CalmTheme.alert)
            }

            HStack {
                if vaultVM.isBusy {
                    ProgressView().controlSize(.small)
                }
                Spacer()
                Button("Cancel") { isPresented = false }
                    .buttonStyle(.bordered)
                    .keyboardShortcut(.cancelAction)
                Button("Update Master Password") {
                    guard newPassword == confirmNew else {
                        localError = "New passwords do not match."
                        return
                    }
                    localError = nil
                    vaultVM.changeMasterPassword(currentPassword: currentPassword, newPassword: newPassword) {
                        isPresented = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(CalmTheme.accent)
                .disabled(currentPassword.isEmpty || newPassword.count < 10 || vaultVM.isBusy)
            }
        }
        .padding(22)
        .frame(width: 480)
        .background(CalmTheme.canvas)
        .onAppear {
            vaultVM.errorMessage = nil
        }
        .onDisappear {
            currentPassword = ""
            newPassword = ""
            confirmNew = ""
            localError = nil
        }
    }
}
