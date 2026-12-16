import Foundation

/// Whether an opened envelope's `day` counts (docs/02 section 8).
public enum EpochVerdict: Sendable, Equatable {
    case accepted
    /// More than 21 days behind the receiver's day.
    case tooOld
    /// More than one day ahead.
    case tooNew
    /// Lower than a day already accepted from this peer at this index.
    case rollbackIgnored
}

public enum Epoch {
    public static let maxBehind: Int64 = 21
    public static let maxAhead: Int64 = 1

    public static func judge(day: UInt32, today: UInt32, highestAccepted: UInt32?) -> EpochVerdict {
        let d = Int64(day), t = Int64(today)
        if t - d > maxBehind { return .tooOld }
        if d - t > maxAhead { return .tooNew }
        if let h = highestAccepted, d < Int64(h) { return .rollbackIgnored }
        return .accepted
    }

    /// `floor(unix_seconds / 86400)`.
    public static func day(of date: Date) -> UInt32 {
        UInt32(clamping: Int64((date.timeIntervalSince1970 / 86400).rounded(.down)))
    }
}
