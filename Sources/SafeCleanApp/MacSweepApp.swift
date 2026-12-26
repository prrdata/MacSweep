import SwiftUI

@main
struct MacSweepApp: App {
    @State private var viewModel = AppViewModel()

    var body: some Scene {
        WindowGroup("MacSweep", id: "main") {
            ContentView(viewModel: viewModel)
                .frame(minWidth: 1020, minHeight: 680)
        }
        .windowStyle(.automatic)
        .defaultSize(width: 1240, height: 800)

        MenuBarExtra("MacSweep", systemImage: "shield.lefthalf.filled") {
            MenuBarHealthView(viewModel: viewModel)
        }
        .menuBarExtraStyle(.window)
    }
}
