/// Slices of a 64-octet OPRF output and the partial-key cuckoo filter (docs/03 sections 2 and 3).
public enum Filter {
    static let slots = 3
    static let tagLength = 4
    static let bucketLength = slots * tagLength
    static let altLabel = Hash.ascii("nodle/mcd/l1/v1/alt")

    static func mask(_ log2m: UInt8) -> UInt64 {
        log2m >= 64 ? .max : (UInt64(1) << log2m) - 1
    }

    static func i1(_ out: [UInt8], log2m: UInt8) -> UInt64 {
        Bytes.readU64(out[0..<8]) & mask(log2m)
    }

    static func tag(_ out: [UInt8]) -> UInt32 {
        let t = Bytes.readU32(out[8..<12])
        return t == 0 ? 1 : t
    }

    static func alt(_ i: UInt64, tag: UInt32, log2m: UInt8) -> UInt64 {
        let h = Hash.sha256(altLabel, Bytes.u32(tag))
        return i ^ (Bytes.readU64(h[0..<8]) & mask(log2m))
    }

    static func h1(_ out: [UInt8], log2m: UInt8) -> UInt64 {
        Bytes.readU64(out[16..<24]) & mask(log2m)
    }

    static func h2(_ out: [UInt8], log2m: UInt8) -> UInt64 {
        Bytes.readU64(out[24..<32]) & mask(log2m)
    }

    static func decodeBucket(_ b: ArraySlice<UInt8>) -> [UInt32] {
        stride(from: b.startIndex, to: b.endIndex, by: tagLength).map { Bytes.readU32(b[$0..<$0 + tagLength]) }
    }

    /// Canonical order: occupied tags ascending, then zero padding.
    static func encodeBucket(_ tags: [UInt32]) -> [UInt8] {
        let occupied = tags.filter { $0 != 0 }.sorted()
        let padded = occupied + [UInt32](repeating: 0, count: slots - occupied.count)
        return padded.flatMap(Bytes.u32)
    }
}
