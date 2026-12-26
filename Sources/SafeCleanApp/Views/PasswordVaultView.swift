import SwiftUI
import VaultCore

struct PasswordVaultView: View {
    @Bindable var vaultVM: VaultViewModel
    @State private var filter: VaultFilter = .all
    @State private var searchText: String = ""
    @State private var revealPassword: Bool = false
    @State private var showAddItemSheet: Bool = false
    @State private var showHistory: Bool = false

    enum VaultFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case urgent = "Compromised / Urgent"
        case reused = "Reused"
        case weak = "Weak"
        case healthy = "Healthy"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let err = vaultVM.errorMessage {
                BannerStrip(text: err, tint: .red, systemImage: "exclamationmark.triangle.fill") {
                    vaultVM.errorMessage = nil
                }
            } else if let msg = vaultVM.statusMessage {
                BannerStrip(text: msg, tint: .teal, systemImage: "lock.shield.fill") {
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
        .sheet(isPresented: $showAddItemSheet) {
            AddVaultItemSheet(vaultVM: vaultVM, isPresented: $showAddItemSheet)
        }
        .sheet(isPresented: $vaultVM.showRSARecoverySheet) {
            RSARecoveryExportSheet(vaultVM: vaultVM)
        }
        .sheet(isPresented: $vaultVM.showRSARestoreSheet) {
            RSARecoveryRestoreSheet(vaultVM: vaultVM)
        }
    }

    // MARK: - 1. Vault Initialization (2SKD + Touch ID)

    private var vaultSetupView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 12) {
                    Image(systemName: "key.viewfinder")
                        .font(.system(size: 38))
                        .foregroundStyle(.teal)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Create Your Encrypted Password Vault")
                            .font(.largeTitle).fontWeight(.bold)
                        Text("1Password-grade Two-Secret Key Derivation (Master Password + 128-bit Secret Key), 600,000-round PBKDF2-HMAC-SHA512, AES-256-GCM with per-item AAD, device-only Keychain, Touch ID, and RSA-4096-OAEP-SHA256 Emergency Recovery.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }

                GroupBox("Zero-Trust Architecture Guarantees") {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Bound strictly to your macOS account & this Mac (kSecAttrAccessibleWhenUnlockedThisDeviceOnly)", systemImage: "laptopcomputer.and.iphone")
                        Label("Explicit CSV import only (Chrome, Apple Passwords, 1Password, Bitwarden) — never scrapes browser databases silently", systemImage: "doc.badge.plus")
                        Label("Offline Watchtower + opt-in k-Anonymity breach check (sends ONLY 5-char SHA-1 prefix + Add-Padding: true)", systemImage: "eye.slash.fill")
                        Label("Auto-locks on screen sleep/lock or inactivity; wipes key buffers with memset_s", systemImage: "lock.rotation")
                    }
                    .font(.caption)
                    .padding(6)
                }

                GroupBox("Set Your Master Password") {
                    VStack(alignment: .leading, spacing: 12) {
                        SecureField("Master Password (min 10 characters)", text: $vaultVM.masterPasswordInput)
                            .textFieldStyle(.roundedBorder)
                        if !vaultVM.masterPasswordInput.isEmpty {
                            let report = PasswordStrengthAnalyzer.analyze(vaultVM.masterPasswordInput)
                            HStack(spacing: 8) {
                                Text("Strength: \(report.level.rawValue)")
                                    .font(.caption).fontWeight(.bold)
                                    .foregroundStyle(strengthColor(report.level))
                                Text("• \(Int(report.entropyBits)) bits • Est. offline crack: \(report.estimatedCrackTime)")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        SecureField("Confirm Master Password", text: $vaultVM.confirmPasswordInput)
                            .textFieldStyle(.roundedBorder)

                        Toggle("Enable Touch ID / macOS Biometric Unlock (Device-Only Keychain)", isOn: $vaultVM.enableTouchIDOnCreate)
                            .disabled(!vaultVM.biometricsAvailable)

                        HStack {
                            Button {
                                vaultVM.createNewVault()
                            } label: {
                                Label("Initialize Encrypted Vault", systemImage: "lock.shield.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.large)
                            .disabled(vaultVM.isBusy || vaultVM.masterPasswordInput.count < 10)

                            if vaultVM.isBusy {
                                ProgressView().controlSize(.small)
                            }
                        }
                    }
                    .padding(8)
                }
            }
            .padding(28)
            .frame(maxWidth: 760)
        }
    }

    // MARK: - 2. Locked Vault Screen

    private var vaultLockedView: some View {
        VStack(spacing: 20) {
            Spacer()
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 54))
                .foregroundStyle(.teal)
            Text("Password Vault Locked")
                .font(.title).fontWeight(.bold)
            Text("All decryption keys are wiped from memory. Unlock with Touch ID or your 2SKD Master Password.")
                .font(.callout)
                .foregroundStyle(.secondary)

            VStack(spacing: 12) {
                if vaultVM.biometricsAvailable {
                    Button {
                        vaultVM.unlockWithTouchID()
                    } label: {
                        Label("Unlock with Touch ID", systemImage: "touchid")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.teal)
                    .controlSize(.large)
                    .disabled(vaultVM.isBusy)
                }

                SecureField("Master Password", text: $vaultVM.masterPasswordInput)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { vaultVM.unlockWithMasterPassword() }

                DisclosureGroup("Optional: Enter Secret Key Override (MS1-...)") {
                    TextField("MS1-XXXXXX-...", text: $vaultVM.secretKeyOverrideInput)
                        .textFieldStyle(.roundedBorder)
                        .font(.caption.monospaced())
                }
                .font(.caption)

                HStack {
                    Button("Unlock with Password") {
                        vaultVM.unlockWithMasterPassword()
                    }
                    .buttonStyle(.bordered)
                    .disabled(vaultVM.isBusy || vaultVM.masterPasswordInput.isEmpty)

                    Spacer()

                    Button("Recover via RSA-4096 Key...") {
                        vaultVM.showRSARestoreSheet = true
                    }
                    .buttonStyle(.link)
                    .font(.caption)
                }
            }
            .frame(maxWidth: 380)
            .padding(20)
            .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 14))
            Spacer()
        }
        .padding(24)
    }

    // MARK: - 3. Unlocked Vault & Watchtower Workspace

    private var unlockedVaultWorkspace: some View {
        VStack(spacing: 0) {
            if let secretKey = vaultVM.newlyCreatedSecretKey {
                HStack(spacing: 12) {
                    Image(systemName: "key.fill").foregroundStyle(.orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Save Your 128-bit Secret Key (Shown Once — Required Alongside Master Password):")
                            .font(.caption).fontWeight(.bold)
                        Text(secretKey)
                            .font(.callout.monospaced()).fontWeight(.semibold)
                            .textSelection(.enabled)
                    }
                    Spacer()
                    Button("Copy Secret Key") {
                        vaultVM.copySecretConcealed(secretKey, label: "Secret Key")
                    }
                    .controlSize(.small)
                    Button("Export RSA-4096 Kit") {
                        vaultVM.generateRSA4096RecoveryKit()
                    }
                    .controlSize(.small)
                    Button("Dismiss") {
                        vaultVM.newlyCreatedSecretKey = nil
                    }
                    .controlSize(.small)
                }
                .padding(12)
                .background(Color.orange.opacity(0.14))
                Divider()
            }

            if let csvURL = vaultVM.pendingImportedCSVURL {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.shield.fill").foregroundStyle(.orange)
                    Text("Security Tip: Plaintext CSV '\(csvURL.lastPathComponent)' is still on disk after encrypted import.")
                        .font(.caption)
                    Spacer()
                    Button("Move Temporary CSV to Trash") {
                        vaultVM.trashTemporaryImportedCSV()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.small)
                    Button("Keep") {
                        vaultVM.pendingImportedCSVURL = nil
                    }
                    .controlSize(.small)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Color.orange.opacity(0.10))
                Divider()
            }

            topControlBar
            Divider()

            if let summary = vaultVM.watchtowerSummary {
                watchtowerBar(summary)
                Divider()
            }

            HSplitView {
                credentialListPane
                    .frame(minWidth: 290, idealWidth: 340)
                credentialDetailPane
                    .frame(minWidth: 440)
            }
        }
    }

    private var topControlBar: some View {
        HStack(spacing: 10) {
            Label("AES-256-GCM + 2SKD", systemImage: "lock.open.fill")
                .font(.caption).fontWeight(.bold)
                .foregroundStyle(.teal)
                .padding(.horizontal, 8).padding(.vertical, 4)
                .background(Color.teal.opacity(0.14), in: Capsule())

            Button {
                vaultVM.presentCSVImportPanel()
            } label: {
                Label("Import CSV...", systemImage: "square.and.arrow.down")
            }

            Button {
                showAddItemSheet = true
            } label: {
                Label("New Login", systemImage: "plus")
            }

            Button {
                vaultVM.generateRSA4096RecoveryKit()
            } label: {
                Label("RSA-4096 Recovery Kit", systemImage: "key.radiowaves.forward")
            }
            .disabled(vaultVM.isBusy)

            Spacer()

            Toggle("Online k-Anonymity Breach Check", isOn: $vaultVM.allowOnlineKAnonymity)
                .toggleStyle(.checkbox)
                .font(.caption)
                .help("Opt-in: sends ONLY the first 5 hex characters of SHA-1 with Add-Padding: true to Have I Been Pwned. Passwords never leave your Mac.")

            Button {
                Task { await vaultVM.runWatchtowerAudit() }
            } label: {
                Label("Run Watchtower", systemImage: "exclamationmark.shield")
            }
            .buttonStyle(.borderedProminent)
            .disabled(vaultVM.isBusy)

            Button {
                Task { await vaultVM.lockVault() }
            } label: {
                Label("Lock", systemImage: "lock.fill")
            }
            .tint(.red)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private func watchtowerBar(_ summary: WatchtowerSummary) -> some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                Text("WATCHTOWER SCORE")
                    .font(.caption2).foregroundStyle(.secondary)
                Text("\(summary.overallScore)/100")
                    .font(.title2).fontWeight(.bold)
                    .foregroundStyle(summary.overallScore >= 85 ? .green : (summary.overallScore >= 60 ? .orange : .red))
            }
            Divider().frame(height: 32)
            scorePill("Compromised", count: summary.compromisedCount, color: .red)
            scorePill("Reused", count: summary.reusedCount, color: .orange)
            scorePill("Weak", count: summary.weakCount, color: .yellow)
            scorePill("HTTP", count: summary.insecureHTTPCount, color: .pink)
            scorePill("No 2FA", count: summary.missing2FACount, color: .blue)
            Spacer()
            Text(summary.usedOnlineKAnonymity ? "k-Anonymity Checked (5-char prefix)" : "Offline Audit Only")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(.quaternary.opacity(0.25))
    }

    private func scorePill(_ label: String, count: Int, color: Color) -> some View {
        HStack(spacing: 4) {
            Text("\(count)").fontWeight(.bold).foregroundStyle(count > 0 ? color : .secondary)
            Text(label).foregroundStyle(.secondary)
        }
        .font(.caption)
        .padding(.horizontal, 8).padding(.vertical, 3)
        .background(count > 0 ? color.opacity(0.14) : Color.secondary.opacity(0.08), in: Capsule())
    }

    private var filteredItems: [VaultItem] {
        let auditByID = Dictionary(uniqueKeysWithValues: (vaultVM.watchtowerSummary?.itemAudits ?? []).map { ($0.itemID, $0) })
        return vaultVM.items.filter { item in
            let audit = auditByID[item.id]
            switch filter {
            case .all: break
            case .urgent:
                if audit?.requiresUrgentRotation != true { return false }
            case .reused:
                if audit?.findings.contains(.reusedPassword) != true { return false }
            case .weak:
                if audit?.findings.contains(.weakPassword) != true { return false }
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

    private var credentialListPane: some View {
        let auditByID = Dictionary(uniqueKeysWithValues: (vaultVM.watchtowerSummary?.itemAudits ?? []).map { ($0.itemID, $0) })
        return VStack(spacing: 0) {
            VStack(spacing: 8) {
                TextField("Search logins, domains, usernames...", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                Picker("Filter", selection: $filter) {
                    ForEach(VaultFilter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .pickerStyle(.segmented)
            }
            .padding(10)

            if filteredItems.isEmpty {
                ContentUnavailableView(
                    vaultVM.items.isEmpty ? "Vault Is Empty" : "No Matching Logins",
                    systemImage: "key.horizontal",
                    description: Text(vaultVM.items.isEmpty
                        ? "Click 'Import CSV...' to import an export from Chrome, Apple Passwords, 1Password, or Bitwarden, or add a login manually."
                        : "Adjust your Watchtower filter or search query.")
                )
            } else {
                List(filteredItems, selection: $vaultVM.selectedItemID) { item in
                    let audit = auditByID[item.id]
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(item.title).fontWeight(.medium)
                                if audit?.isCompromised == true {
                                    Text("COMPROMISED")
                                        .font(.caption2).fontWeight(.bold)
                                        .foregroundStyle(.white)
                                        .padding(.horizontal, 5).padding(.vertical, 1)
                                        .background(Color.red, in: Capsule())
                                } else if audit?.findings.contains(.reusedPassword) == true {
                                    Text("REUSED")
                                        .font(.caption2).fontWeight(.bold)
                                        .foregroundStyle(.orange)
                                        .padding(.horizontal, 5).padding(.vertical, 1)
                                        .background(Color.orange.opacity(0.15), in: Capsule())
                                } else if item.rotationStatus == .rotated {
                                    Text("ROTATED")
                                        .font(.caption2).fontWeight(.bold)
                                        .foregroundStyle(.green)
                                        .padding(.horizontal, 5).padding(.vertical, 1)
                                        .background(Color.green.opacity(0.15), in: Capsule())
                                }
                            }
                            Text(item.username.isEmpty ? (item.normalizedDomain ?? item.urlString) : item.username)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if let level = audit?.strength.level {
                            Text(level.rawValue)
                                .font(.caption2)
                                .foregroundStyle(strengthColor(level))
                        }
                    }
                    .tag(item.id)
                }
            }
        }
    }

    @ViewBuilder
    private var credentialDetailPane: some View {
        if let selected = vaultVM.items.first(where: { $0.id == vaultVM.selectedItemID }) {
            let audit = vaultVM.watchtowerSummary?.itemAudits.first(where: { $0.itemID == selected.id })
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(selected.title).font(.title2).fontWeight(.bold)
                            Text("\(selected.urlString) • Imported from \(selected.sourceLabel)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            vaultVM.deleteItem(selected)
                        } label: {
                            Label("Delete", systemImage: "trash")
                        }
                        .controlSize(.small)
                    }

                    GroupBox("Encrypted Credential Details") {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text("Username:").font(.caption).foregroundStyle(.secondary).frame(width: 80, alignment: .leading)
                                Text(selected.username).font(.callout.monospaced()).textSelection(.enabled)
                                Spacer()
                                Button("Copy") { vaultVM.copySecretConcealed(selected.username, label: "Username") }
                                    .controlSize(.small)
                            }
                            Divider()
                            HStack {
                                Text("Password:").font(.caption).foregroundStyle(.secondary).frame(width: 80, alignment: .leading)
                                Text(revealPassword ? selected.password : String(repeating: "•", count: min(20, max(8, selected.password.count))))
                                    .font(.callout.monospaced())
                                Spacer()
                                Button(revealPassword ? "Hide" : "Reveal") { revealPassword.toggle() }
                                    .controlSize(.small)
                                Button("Copy (30s Concealed)") {
                                    vaultVM.copySecretConcealed(selected.password, label: "Password")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            if let audit {
                                Divider()
                                HStack(spacing: 8) {
                                    Text("Strength: \(audit.strength.level.rawValue) (\(Int(audit.strength.entropyBits)) bits)")
                                        .font(.caption).fontWeight(.semibold)
                                        .foregroundStyle(strengthColor(audit.strength.level))
                                    Text("• Est. crack time: \(audit.strength.estimatedCrackTime)")
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                                if !audit.findings.isEmpty {
                                    HStack(spacing: 6) {
                                        ForEach(audit.findings, id: \.self) { finding in
                                            Text(finding.rawValue)
                                                .font(.caption2).fontWeight(.semibold)
                                                .foregroundStyle(finding == .compromisedBreach ? .red : .orange)
                                                .padding(.horizontal, 6).padding(.vertical, 2)
                                                .background(Color.orange.opacity(0.14), in: Capsule())
                                        }
                                    }
                                }
                            }
                        }
                        .padding(6)
                    }

                    // Guided Compromised Password Rotation Workflow
                    GroupBox("Guided Compromised Password Rotation (1Password-Style)") {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("1. Open the site's official change-password page (uses W3C /.well-known/change-password or direct security settings).")
                                .font(.caption)
                            Button {
                                vaultVM.openChangePasswordPage(for: selected)
                            } label: {
                                Label("Open Site Change-Password Page", systemImage: "safari")
                            }
                            .controlSize(.small)
                            .disabled(PasswordRotationAdvisor.changePasswordURL(for: selected.urlString) == nil)

                            Divider()

                            Text("2. Generate an unbiased CSPRNG replacement password and copy to concealed clipboard:")
                                .font(.caption)

                            HStack(spacing: 10) {
                                Toggle("6-Word Passphrase", isOn: $vaultVM.rotationUsePassphrase)
                                    .font(.caption)
                                if !vaultVM.rotationUsePassphrase {
                                    Stepper("Length: \(vaultVM.rotationLength)", value: $vaultVM.rotationLength, in: 16...48, step: 2)
                                        .font(.caption)
                                }
                                Spacer()
                                Button {
                                    vaultVM.generateFreshRotationPassword()
                                } label: {
                                    Label("Generate Strong Password", systemImage: "wand.and.stars")
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            }

                            if !vaultVM.generatedCandidatePassword.isEmpty {
                                HStack {
                                    Text(vaultVM.generatedCandidatePassword)
                                        .font(.callout.monospaced()).fontWeight(.semibold)
                                        .textSelection(.enabled)
                                    Spacer()
                                    Button("Copy New (30s)") {
                                        vaultVM.copySecretConcealed(vaultVM.generatedCandidatePassword, label: "New Password")
                                    }
                                    .controlSize(.small)
                                }
                                .padding(8)
                                .background(Color.teal.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))

                                if let s = vaultVM.generatedPasswordStrength {
                                    Text("New strength: \(s.level.rawValue) • \(Int(s.entropyBits)) bits entropy • Crack time: \(s.estimatedCrackTime)")
                                        .font(.caption2).foregroundStyle(.green)
                                }

                                Button {
                                    vaultVM.commitRotatedPassword(for: selected, newPassword: vaultVM.generatedCandidatePassword)
                                } label: {
                                    Label("3. Save Rotated Password to Vault (Archives Old Password)", systemImage: "checkmark.shield.fill")
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.green)
                            }
                        }
                        .padding(6)
                    }

                    if !selected.passwordHistory.isEmpty {
                        DisclosureGroup("Encrypted Password History (\(selected.passwordHistory.count))", isExpanded: $showHistory) {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(selected.passwordHistory.reversed()) { entry in
                                    HStack {
                                        Text(entry.retiredAt.formatted(date: .abbreviated, time: .shortened))
                                            .font(.caption2).foregroundStyle(.secondary)
                                        Text(entry.reason).font(.caption2)
                                        Spacer()
                                        Button("Copy Previous") {
                                            vaultVM.copySecretConcealed(entry.password, label: "Previous Password")
                                        }
                                        .controlSize(.mini)
                                    }
                                }
                            }
                            .padding(.top, 6)
                        }
                        .font(.caption)
                    }
                }
                .padding(20)
            }
            .onChange(of: vaultVM.selectedItemID) { _, _ in
                revealPassword = false
                vaultVM.generatedCandidatePassword = ""
            }
        } else {
            ContentUnavailableView("Select a Credential", systemImage: "key.horizontal")
        }
    }

    private func strengthColor(_ level: PasswordStrengthLevel) -> Color {
        switch level {
        case .critical: return .red
        case .weak: return .orange
        case .fair: return .yellow
        case .strong: return .teal
        case .excellent: return .green
        }
    }
}

private struct AddVaultItemSheet: View {
    @Bindable var vaultVM: VaultViewModel
    @Binding var isPresented: Bool

    @State private var title: String = ""
    @State private var url: String = "https://"
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var notes: String = ""
    @State private var otp: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add Encrypted Login").font(.title2).fontWeight(.bold)
            TextField("Title (e.g. GitHub)", text: $title).textFieldStyle(.roundedBorder)
            TextField("Website URL", text: $url).textFieldStyle(.roundedBorder)
            TextField("Username / Email", text: $username).textFieldStyle(.roundedBorder)
            HStack {
                SecureField("Password", text: $password).textFieldStyle(.roundedBorder)
                Button("Generate") {
                    if let pw = try? PasswordGenerator.generatePassword() {
                        password = pw
                    }
                }
            }
            TextField("Optional 2FA / otpauth:// URI", text: $otp).textFieldStyle(.roundedBorder)
            TextField("Notes", text: $notes).textFieldStyle(.roundedBorder)

            HStack {
                Spacer()
                Button("Cancel") { isPresented = false }
                Button("Save Encrypted") {
                    vaultVM.addManualItem(title: title, urlString: url, username: username, password: password, notes: notes, otpAuthURI: otp)
                    isPresented = false
                }
                .buttonStyle(.borderedProminent)
                .disabled(password.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}

private struct RSARecoveryExportSheet: View {
    @Bindable var vaultVM: VaultViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("RSA-4096-OAEP-SHA256 Emergency Recovery Kit")
                .font(.title2).fontWeight(.bold)
            Text("Your AES-256-GCM vault key is wrapped with a freshly generated RSA-4096-OAEP-SHA256 public key. Store the Private Key PEM and Recovery Envelope offline — they are NOT saved on disk by MacSweep.")
                .font(.caption).foregroundStyle(.secondary)

            if let envJSON = vaultVM.rsaRecoveryEnvelopeJSON {
                GroupBox("RSA Recovery Envelope JSON") {
                    ScrollView {
                        Text(envJSON).font(.caption2.monospaced()).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 110)
                }
            }

            if let pem = vaultVM.rsaRecoveryPrivateKeyPEM {
                GroupBox("RSA-4096 Private Key (PEM — Keep Strictly Offline)") {
                    ScrollView {
                        Text(pem).font(.caption2.monospaced()).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 140)
                }
            }

            HStack {
                if let envJSON = vaultVM.rsaRecoveryEnvelopeJSON {
                    Button("Copy Envelope JSON") { vaultVM.copySecretConcealed(envJSON, label: "RSA Envelope") }
                }
                if let pem = vaultVM.rsaRecoveryPrivateKeyPEM {
                    Button("Copy Private Key PEM") { vaultVM.copySecretConcealed(pem, label: "RSA-4096 Private Key") }
                }
                Spacer()
                Button("Done") {
                    vaultVM.rsaRecoveryPrivateKeyPEM = nil
                    vaultVM.rsaRecoveryEnvelopeJSON = nil
                    vaultVM.showRSARecoverySheet = false
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 640, height: 470)
    }
}

private struct RSARecoveryRestoreSheet: View {
    @Bindable var vaultVM: VaultViewModel
    @State private var envelopeJSON: String = ""
    @State private var privateKeyPEM: String = ""
    @State private var newPassword: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Recover Vault with RSA-4096 Private Key").font(.title2).fontWeight(.bold)
            Text("Paste your backed-up RSA Recovery Envelope JSON and RSA-4096 Private Key PEM to unwrap your vault DEK and set a new Master Password + Secret Key.")
                .font(.caption).foregroundStyle(.secondary)

            Text("Recovery Envelope JSON:").font(.caption).fontWeight(.semibold)
            TextEditor(text: $envelopeJSON).font(.caption2.monospaced()).frame(height: 100)
                .border(.quaternary)

            Text("RSA-4096 Private Key PEM:").font(.caption).fontWeight(.semibold)
            TextEditor(text: $privateKeyPEM).font(.caption2.monospaced()).frame(height: 110)
                .border(.quaternary)

            SecureField("New Master Password (min 10 characters)", text: $newPassword)
                .textFieldStyle(.roundedBorder)

            HStack {
                Spacer()
                Button("Cancel") { vaultVM.showRSARestoreSheet = false }
                Button("Recover & Re-Key Vault") {
                    vaultVM.recoverVaultWithRSAKey(envelopeJSON: envelopeJSON, privateKeyPEM: privateKeyPEM, newMasterPassword: newPassword)
                }
                .buttonStyle(.borderedProminent)
                .disabled(envelopeJSON.isEmpty || privateKeyPEM.isEmpty || newPassword.count < 10 || vaultVM.isBusy)
            }
        }
        .padding(20)
        .frame(width: 600, height: 460)
    }
}
