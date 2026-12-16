/// Progressive discovery under the L1 quota (architecture section 8.1): one unit per evaluated
/// element, a fixed UTC-day window, and a `429` carrying what is left. The plan is a value the
/// app persists between runs. It holds phone numbers, so it belongs in protected storage and must
/// never be logged.
public struct EvaluationPlan: Codable, Sendable, Equatable, CustomStringConvertible {
    /// Numbers still to evaluate, in order. The own number goes first: the self-check (section 4.4),
    /// `Directory.checkSelf`, needs its output before any lookup.
    public private(set) var pending: [String]
    /// Units left in `day`'s window, once a response or a `429` has said.
    public private(set) var remaining: UInt64?
    public private(set) var day: UInt32
    /// The directory's maximum batch, learned from `400 batch_too_large`.
    public private(set) var maxBatch: Int

    public init(day: UInt32, maxBatch: Int = 500) {
        pending = []
        self.day = day
        self.maxBatch = Swift.max(1, maxBatch)
    }

    /// Appends numbers not already pending. `first` puts them at the front, for the own number.
    public mutating func enqueue(_ numbers: [String], first: Bool = false) {
        var seen = Set(first ? [] : pending)
        let fresh = numbers.filter { E164.isValid($0) && seen.insert($0).inserted }
        pending = first ? fresh + pending.filter { !seen.contains($0) } : pending + fresh
    }

    public var description: String { "EvaluationPlan(pending: \(pending.count), day: \(day))" }

    /// The first batch of a day asks for this many, the smallest tier's whole limit, so an
    /// unattested caller never sends a batch its quota cannot cover. The response's `remaining`
    /// then sizes the rest.
    static let firstChunk: UInt64 = 5

    mutating func startDay(_ today: UInt32) {
        if today != day {
            day = today
            remaining = nil
        }
    }

    var nextChunk: Int {
        // A plan restored from storage may hold any value, so the limit is normalized here too.
        Int(min(UInt64(pending.count), UInt64(Swift.max(1, maxBatch)), remaining ?? Self.firstChunk))
    }

    mutating func completed(_ n: Int, remaining r: UInt64) {
        pending.removeFirst(n)
        remaining = r
    }

    mutating func refused(remaining r: UInt64?) { remaining = r ?? 0 }
    mutating func limitBatch(_ max: Int) { maxBatch = max }
}

/// What one run produced. `outputs` holds every batch that completed, also when a later batch
/// failed: those numbers have left `plan.pending` and their quota is spent, so the caller must keep
/// these outputs whatever `error` says.
public struct EvaluationRun: Sendable {
    public let outputs: [String: [UInt8]]
    /// Why the run stopped early, or nil when it stopped because the plan was done or the day's
    /// quota was.
    public let error: (any Error)?
}

public struct Evaluator: Sendable {
    let client: L1Client

    public init(client: L1Client) {
        self.client = client
    }

    /// Evaluates as much of `plan` as today's quota allows. Anything left waits for the next UTC
    /// day: `plan.pending` is non-empty and `plan.remaining` is 0. Any other failure ends the run,
    /// with the plan as far as it got and the completed outputs returned beside the error.
    public func run(_ plan: inout EvaluationPlan, today: UInt32, manifest: Manifest) async -> EvaluationRun {
        plan.startDay(today)
        var outputs = [String: [UInt8]]()
        while plan.nextChunk > 0 {
            let n = plan.nextChunk
            let chunk = Array(plan.pending.prefix(n))
            do {
                let ev = try await client.evaluate(chunk.compactMap(L1.oprfInput), manifest: manifest)
                for (e164, out) in zip(chunk, ev.outputs) { outputs[e164] = out }
                plan.completed(n, remaining: ev.remaining)
            } catch L1Error.quotaExceeded(let r) {
                // Consume is all-or-nothing, so nothing was charged. A smaller chunk may still fit.
                // A count at least as large as the refused batch is contradictory: stop for today.
                plan.refused(remaining: r.flatMap { $0 < UInt64(n) ? $0 : 0 })
            } catch L1Error.batchTooLarge(let max) where max > 0 && max < n {
                plan.limitBatch(max)
            } catch L1Error.batchTooLarge {
                // A limit that would not shrink the batch would repeat the refusal for ever.
                return EvaluationRun(outputs: outputs, error: L1Error.malformedResponse)
            } catch {
                return EvaluationRun(outputs: outputs, error: error)
            }
        }
        return EvaluationRun(outputs: outputs, error: nil)
    }
}
