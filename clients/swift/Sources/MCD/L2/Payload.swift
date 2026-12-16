/// The 228-octet plaintext sealed inside an envelope (docs/02 section 5).
public struct Payload: Sendable, Equatable, Codable, CustomStringConvertible {
    public static let length = 228
    static let headerLength = 48
    public static let maxValueLength = length - headerLength
    static let suiteV1: UInt8 = 0x01
    public static let fieldConnection: UInt8 = 0x01
    static let flagAck: UInt8 = 0x01

    /// The re-assertion epoch: whole UTC days since 1970-01-01.
    public var day: UInt32
    public var fieldTag: UInt8
    public var ack: Bool
    public var manifestEpoch: UInt64
    public var manifestHash: [UInt8]
    /// Connection material, opaque at this layer.
    public var value: [UInt8]

    public init(
        day: UInt32,
        fieldTag: UInt8 = Payload.fieldConnection,
        ack: Bool,
        manifestEpoch: UInt64,
        manifestHash: [UInt8],
        value: [UInt8]
    ) {
        self.day = day
        self.fieldTag = fieldTag
        self.ack = ack
        self.manifestEpoch = manifestEpoch
        self.manifestHash = manifestHash
        self.value = value
    }

    public enum EncodeError: Error, Equatable {
        case invalidFieldTag
        case valueTooLong
        case invalidManifestHash
    }

    /// The padded plaintext. Padding is inside the AEAD, so every ciphertext has one length.
    public func encode() throws(EncodeError) -> [UInt8] {
        guard fieldTag != 0 else { throw .invalidFieldTag }
        guard value.count <= Payload.maxValueLength else { throw .valueTooLong }
        guard manifestHash.count == 32 else { throw .invalidManifestHash }
        var p = [UInt8]()
        p.reserveCapacity(Payload.length)
        p.append(Payload.suiteV1)
        p += Bytes.u32(day)
        p.append(fieldTag)
        p.append(ack ? Payload.flagAck : 0)
        p += Bytes.u64(manifestEpoch)
        p += manifestHash
        p.append(UInt8(value.count))
        p += value
        p += [UInt8](repeating: 0, count: Payload.length - p.count)
        return p
    }

    public var description: String { "Payload(day: \(day), ack: \(ack))" }
}

/// What opening an envelope yields. A failure to open is an ordinary outcome, never an error
/// (docs/02 section 7): the caller treats the index as unmatched and counts it.
public enum Opened: Sendable, Equatable {
    case payload(Payload)
    /// Authenticated, but a field tag this client does not know: skip it, and count it as a failed
    /// open until a suite that uses the tag ships (architecture section 5.4).
    case skippedUnknownFieldTag
    case failsToOpen
}

extension Payload {
    static func decode(_ p: [UInt8]) -> Opened {
        guard p.count == length else { return .failsToOpen }
        let valueLen = Int(p[47])
        guard p[0] == suiteV1, valueLen <= maxValueLength else { return .failsToOpen }
        guard p[5] == fieldConnection else { return .skippedUnknownFieldTag }
        return .payload(Payload(
            day: Bytes.readU32(p[1..<5]),
            fieldTag: p[5],
            ack: p[6] & flagAck != 0,
            manifestEpoch: Bytes.readU64(p[7..<15]),
            manifestHash: Array(p[15..<47]),
            value: Array(p[headerLength..<headerLength + valueLen])
        ))
    }
}
