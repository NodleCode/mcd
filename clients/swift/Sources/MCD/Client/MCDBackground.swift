#if os(iOS) && canImport(BackgroundTasks)
import BackgroundTasks
import Foundation

/// The daily round as a `BGProcessingTask` (docs/integration/01-api-design.md section 8.3).
///
/// Call `register` in `application(_:didFinishLaunchingWithOptions:)`, before it returns, with the
/// identifier listed in `BGTaskSchedulerPermittedIdentifiers` and the `processing` background mode,
/// then `schedule`. The handler runs the round, cancels it on expiration, and always schedules the
/// next request. Call `MCDClient.onForeground()` on every foreground too: iOS runs processing tasks
/// when it chooses, and some days not at all.
public enum MCDBackground {
    nonisolated(unsafe) private static var identifier: String?
    nonisolated(unsafe) private static var client: (@Sendable () async -> MCDClient?)?

    public static func register(identifier: String, client: @escaping @Sendable () async -> MCDClient?) {
        self.identifier = identifier
        self.client = client
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: nil) { bgTask in
            // `BGTask` is not Sendable. The system hands it over to this handler, and it is used
            // only to report completion and to install the expiration handler.
            let task = TaskBox(task: bgTask)
            let work = Task {
                var ok = false
                if let c = await client() {
                    do {
                        // Same-day first-due / drain wakes stay L2-only; a new UTC day still
                        // runs the full round inside drainDueL2.
                        try await c.drainDueL2()
                        ok = true
                    } catch MCDError.storageLocked {
                        // `StorageProtection.locked` while the phone is locked: the work waits for
                        // `onForeground()`.
                    } catch {}
                }
                await schedule(using: client)
                task.task.setTaskCompleted(success: ok)
            }
            task.task.expirationHandler = { work.cancel() }
        }
    }

    /// Submits the next request at the client's next round time, a random second of the next UTC day.
    public static func schedule() {
        guard let client else { return }
        Task { await schedule(using: client) }
    }

    private static func schedule(using client: @Sendable () async -> MCDClient?) async {
        guard let identifier else { return }
        let request = BGProcessingTaskRequest(identifier: identifier)
        request.requiresNetworkConnectivity = true
        request.requiresExternalPower = false
        let next = await client()?.nextRoundDate()
        request.earliestBeginDate = next ?? MCDClient.nextRoundDate(after: Date())
        try? BGTaskScheduler.shared.submit(request)
    }

    private final class TaskBox: @unchecked Sendable {
        let task: BGTask
        init(task: BGTask) { self.task = task }
    }
}
#endif
