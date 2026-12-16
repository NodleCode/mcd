/// The canonical number syntax both layers share: `+[1-9][0-9]{0,14}` over ASCII (docs/02
/// section 1, docs/03 section 1). Unicode digits are rejected: they are canonicalization's job.
public enum E164 {
    public static func isValid(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard u.count >= 2, u.count <= 16, u[0] == UInt8(ascii: "+") else { return false }
        guard (UInt8(ascii: "1")...UInt8(ascii: "9")).contains(u[1]) else { return false }
        return u.dropFirst(2).allSatisfy { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }
    }
}
