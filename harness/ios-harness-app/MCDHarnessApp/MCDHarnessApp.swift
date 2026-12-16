import MCD
import SwiftUI

@main
struct MCDHarnessApp: App {
    @StateObject private var model = HarnessModel.shared
    @Environment(\.scenePhase) private var phase

    init() {
        // The daily round as a BGProcessingTask, registered before launch finishes.
        MCDBackground.register(identifier: HarnessModel.roundTask) {
            await HarnessModel.shared.startOnce()
            return await HarnessModel.shared.client
        }
    }

    var body: some Scene {
        WindowGroup {
            HarnessView()
                .environmentObject(model)
                .task {
                    await model.startOnce()
                    MCDBackground.schedule()
                }
        }
        .onChange(of: phase) { p in
            // iOS runs processing tasks when it chooses: the foreground covers the other days.
            if p == .active { Task { await model.client?.onForeground(); await model.refresh() } }
        }
    }
}
