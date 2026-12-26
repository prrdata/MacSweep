import SwiftUI

@main
struct MacSweepApp: App {
    @State private var viewModel = AppViewModel()

    var body: some Scene {
        WindowGroup("MacSweep", id: "main") {
            ContentView(viewModel: viewModel)
                .tint(CalmTheme.accent)
                .frame(minWidth: 1020, minHeight: 680)
        }
        .windowStyle(.automatic)
        .windowToolbarStyle(.unified)
        .defaultSize(width: 1200, height: 780)
        .commands {
            CommandMenu("MacSweep") {
                Button("Scan Current Section") {
                    viewModel.scanModule(viewModel.selectedSection)
                }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(viewModel.isScanning)

                Button("Fast Smart Care Scan") {
                    viewModel.startSmartScan()
                }
                .keyboardShortcut("r", modifiers: [.command, .shift])
                .disabled(viewModel.isScanning)

                Divider()

                Button("Lock Password Vault") {
                    Task { await viewModel.vaultViewModel.lockVault() }
                }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(!viewModel.vaultViewModel.isUnlocked)

                Button("View Scan Diagnostics...") {
                    viewModel.showDiagnosticsSheet = true
                }
                .keyboardShortcut("d", modifiers: [.command, .shift])

                Divider()

                Button("Smart Care") { viewModel.selectedSection = .dashboard }
                    .keyboardShortcut("1", modifiers: .command)
                Button("Dev & App Caches") { viewModel.selectedSection = .devAndAppCaches }
                    .keyboardShortcut("2", modifiers: .command)
                Button("Space Lens") { viewModel.selectedSection = .spaceLens }
                    .keyboardShortcut("3", modifiers: .command)
                Button("Password Vault") { viewModel.selectedSection = .passwordVault }
                    .keyboardShortcut("4", modifiers: .command)
                Button("Activity & Undo Log") { viewModel.selectedSection = .activityLog }
                    .keyboardShortcut("5", modifiers: .command)
            }
        }

        Settings {
            SettingsView(viewModel: viewModel)
        }

        MenuBarExtra("MacSweep", systemImage: "shield.lefthalf.filled") {
            MenuBarHealthView(viewModel: viewModel)
        }
        .menuBarExtraStyle(.window)
    }
}
