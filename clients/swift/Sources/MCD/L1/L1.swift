public enum L1 {
    /// `"nodle/mcd/l1/v1/" || E164` (docs/03 section 1). Nil for a number that is not canonical.
    public static func oprfInput(_ e164: String) -> [UInt8]? {
        E164.isValid(e164) ? Hash.ascii("nodle/mcd/l1/v1/") + Array(e164.utf8) : nil
    }
}
