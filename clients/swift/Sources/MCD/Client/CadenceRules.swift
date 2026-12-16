import Foundation

/// L2 scheduling constants and helpers shared with the Kotlin client (architecture 7.2).
enum CadenceRules {
    static let firstDueMin: TimeInterval = 120
    static let firstDueSpan: TimeInterval = 780

    static let foregroundDrainJitterMin: TimeInterval = 90
    static let foregroundDrainJitterSpan: TimeInterval = 60

    static let backgroundDrainMin: TimeInterval = 2 * 3_600
    static let backgroundDrainSpan: TimeInterval = 2 * 3_600

    static func firstDueDelay(randomExtra: TimeInterval) -> TimeInterval {
        precondition((0 ..< firstDueSpan).contains(randomExtra))
        return firstDueMin + randomExtra
    }

    static func introDueForStep(_ n: NumberState, now: Date) -> Bool {
        // `introduction == nil` means looked up but not yet stepped — still due work.
        guard n.lookup == .resolved, !(n.introduction?.left ?? false), !n.excluded, n.inBook else { return false }
        let today = Epoch.day(of: now)
        if n.lastStepDay == today { return false }
        if let i = n.introduction, tokenFree(i, today: today) { return false }
        return (n.dueAt ?? .distantPast) <= now
    }

    static func hasPendingDueL2Work(numbers: [String: NumberState], now: Date) -> Bool {
        numbers.values.contains { introDueForStep($0, now: now) }
    }

    static func hasPendingL2Work(state: ClientState, now: Date) -> Bool {
        if !state.pendingDrops.isEmpty { return true }
        let today = Epoch.day(of: now)
        for n in state.numbers.values {
            guard n.lookup == .resolved, !(n.introduction?.left ?? false) else { continue }
            if let i = n.introduction, i.leaving || (i.firstDay != nil && !i.left) { return true }
            if n.lastStepDay != today { return true }
            if n.introduction?.peer != nil { return true }
        }
        return false
    }

    static func earliestFutureDueAt(numbers: [String: NumberState], now: Date) -> Date? {
        let today = Epoch.day(of: now)
        return numbers.values
            .filter { n in
                n.lookup == .resolved && !(n.introduction?.left ?? false) && !n.excluded && n.inBook
                    && n.lastStepDay != today
                    && (n.dueAt ?? .distantPast) > now
            }
            .compactMap(\.dueAt)
            .min()
    }

    static func scheduleDailyNextRound(
        state: ClientState,
        tokenCount: Int,
        now: Date,
        truncatedL2Drain: Bool,
    ) -> Date {
        if let soon = earliestFutureDueAt(numbers: state.numbers, now: now) { return soon }
        if hasPendingDueL2Work(numbers: state.numbers, now: now) {
            if truncatedL2Drain, tokenCount > 0 {
                let extra = TimeInterval.random(in: 0 ..< backgroundDrainSpan)
                return now.addingTimeInterval(backgroundDrainMin + extra)
            }
            if let soon = earliestFutureDueAt(numbers: state.numbers, now: now) { return soon }
            if tokenCount > 0 {
                let extra = TimeInterval.random(in: 0 ..< foregroundDrainJitterSpan)
                return now.addingTimeInterval(foregroundDrainJitterMin + extra)
            }
            return MCDClient.nextRoundDate(after: now)
        }
        if hasPendingL2Work(state: state, now: now) {
            // Pending drops / in-progress intros that already stepped today: sparse BG drain.
            let extra = TimeInterval.random(in: 0 ..< backgroundDrainSpan)
            return now.addingTimeInterval(backgroundDrainMin + extra)
        }
        return MCDClient.nextRoundDate(after: now)
    }

    private static func tokenFree(_ i: Introduction, today: UInt32) -> Bool {
        i.leaving || (i.firstDay.map { today >= $0 &+ Introduction.unrequitedCapDays } ?? false)
    }
}