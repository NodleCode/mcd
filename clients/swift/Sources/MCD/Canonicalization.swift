import libPhoneNumber

/// Raw address-book string to canonical E.164 or a reject, as harness/vectors/canonicalization.md
/// specifies, with libPhoneNumber-iOS at Google's metadata 9.0.43.
public enum Canonicalization {
    /// The metadata release this client pins. It must equal the manifest's
    /// `phone_metadata_version` and the corpus's `metadata_version`.
    public static let metadataVersion = "9.0.43"

    public static let supportedRegions: Set<String> = [
        "BG", "CA", "CC", "CN", "CO", "DE", "FK", "GB", "GE", "GL", "IO", "KR", "PR", "SH", "SM", "TH", "TR", "US",
    ]

    public enum Reject: String, Error, Sendable, CaseIterable {
        case parseFailed = "parse_failed"
        case hasExtension = "has_extension"
        case invalidNumber = "invalid_number"
        case unsupportedRegion = "unsupported_region"
        case unacceptedType = "unaccepted_type"
    }

    /// Maps every Unicode decimal digit (general category Nd) to its ASCII digit. Java's
    /// libphonenumber, which generated the corpus, accepts any Nd digit wherever it accepts `0-9`.
    /// libPhoneNumber-iOS only knows ASCII, fullwidth and the two Arabic-Indic ranges, so a Thai,
    /// Devanagari or Bengali number would otherwise fail to parse.
    static func asciiDigits(_ raw: String) -> String {
        let scalars = raw.unicodeScalars
        let start = scalars.firstIndex { $0 == "+" || $0 == "\u{FF0B}" || $0.properties.numericType == .decimal }
        let alpha = start.map { scalars[$0...].filter { $0.isASCII && $0.properties.isAlphabetic }.count >= 3 } ?? false
        if alpha {
            return String(String.UnicodeScalarView(scalars.filter { $0.isASCII || $0.properties.numericType != .decimal }))
        }
        var out = String.UnicodeScalarView()
        for u in raw.unicodeScalars {
            if u.properties.numericType == .decimal, let v = u.properties.numericValue, (0...9).contains(v) {
                out.append(Unicode.Scalar(UInt8(ascii: "0") + UInt8(v)))
            } else {
                out.append(u)
            }
        }
        return String(out)
    }

    /// Applies the contract's steps in order. The first that fails names the reason.
    public static func canonicalize(_ raw: String, defaultRegion: String) -> Result<String, Reject> {
        let util = NBPhoneNumberUtil.sharedInstance()
        guard let number = try? util.parse(asciiDigits(raw), defaultRegion: defaultRegion) else {
            return .failure(.parseFailed)
        }
        if let ext = number.extension, !ext.isEmpty { return .failure(.hasExtension) }
        guard util.isValidNumber(number) else { return .failure(.invalidNumber) }
        guard let region = util.getRegionCode(for: number), supportedRegions.contains(region) else {
            return .failure(.unsupportedRegion)
        }
        let type = util.getNumberType(number)
        guard type == .MOBILE || type == .FIXED_LINE_OR_MOBILE else { return .failure(.unacceptedType) }
        guard let e164 = try? util.format(number, numberFormat: .E164), E164.isValid(e164) else {
            return .failure(.invalidNumber)
        }
        return .success(e164)
    }
}
