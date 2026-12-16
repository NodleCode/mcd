import Foundation
import XCTest
@testable import MCD

/// harness/vectors/canonicalization.json: every row, through libPhoneNumber-iOS at Google's
/// metadata 9.0.43. On iOS this corpus is the real test (stack doc section 5, point 3).
///
/// Two rules, both hard: an accepted row must produce the corpus's E.164 exactly, and a rejected
/// row must be rejected. A reject whose reason differs from Java's must be listed, with the reason
/// this client gives, in `Resources/canonicalization-known-divergences.json`. That file is a
/// reviewed record of where the port's parser differs from Java's, not a way to skip rows: an
/// entry that stops diverging fails too, so the list cannot go stale.
final class CanonicalizationTests: XCTestCase {
    struct Row: Codable, Hashable {
        let raw: String
        let defaultRegion: String
        let corpus: String
        let swift: String

        enum CodingKeys: String, CodingKey {
            case raw, corpus, swift
            case defaultRegion = "default_region"
        }
    }

    func testCorpus() throws {
        let kat = try Corpus.load("canonicalization.json")
        XCTAssertEqual(try kat.int("version"), 1)
        XCTAssertEqual(try kat.str("metadata_version"), Canonicalization.metadataVersion)
        XCTAssertEqual(Set(try kat.strings("supported_regions")), Canonicalization.supportedRegions)
        XCTAssertEqual(Set(try kat.strings("reasons")), Set(Canonicalization.Reject.allCases.map(\.rawValue)))

        let url = try XCTUnwrap(Bundle.module.url(forResource: "Resources/canonicalization-known-divergences.json",
                                                  withExtension: nil))
        let known = Set(try JSONDecoder().decode([Row].self, from: Data(contentsOf: url)))

        let cases = try kat.list("cases")
        var wrongOutcome = [Row](), reasons = [Row]()
        for c in cases {
            let raw = try c.str("raw"), region = try c.str("default_region")
            let want = (c["e164"] as? String) ?? "reject:\(c.s("reject"))"
            let got: String
            switch Canonicalization.canonicalize(raw, defaultRegion: region) {
            case let .success(e164): got = e164
            case let .failure(r): got = "reject:\(r.rawValue)"
            }
            guard got != want else { continue }
            let row = Row(raw: raw, defaultRegion: region, corpus: want, swift: got)
            if want.hasPrefix("reject:") && got.hasPrefix("reject:") { reasons.append(row) } else { wrongOutcome.append(row) }
        }
        if let path = ProcessInfo.processInfo.environment["MCD_CANON_REPORT"] {
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            try enc.encode(wrongOutcome + reasons).write(to: URL(fileURLWithPath: path))
        }

        XCTAssertEqual(wrongOutcome.count, 0, "\(wrongOutcome.count) rows accept or reject differently from Java: \(wrongOutcome.prefix(5))")
        let unlisted = Set(reasons).subtracting(known)
        XCTAssertEqual(unlisted.count, 0, "\(unlisted.count) reject reasons differ and are not listed: \(unlisted.prefix(5))")
        let stale = known.subtracting(reasons)
        XCTAssertEqual(stale.count, 0, "\(stale.count) listed divergences no longer occur: \(stale.prefix(5))")
        XCTAssertGreaterThan(cases.count, 40000)
    }

    func testUnicodeDigitsParseAsJavaDoes() {
        // Thai, Devanagari and Bengali digits, which the port's own table lacks.
        XCTAssertEqual(try Canonicalization.canonicalize("๐๘๑ ๒๓๔ ๕๖๗๘", defaultRegion: "TH").get(), "+66812345678")
        XCTAssertEqual(Canonicalization.asciiDigits("+१ ५०६"), "+1 506")
        // Three letters after the first digit is Java's alpha path, which drops non-ASCII digits.
        XCTAssertEqual(Canonicalization.asciiDigits("१२३ABC"), "ABC")
        XCTAssertEqual(Canonicalization.asciiDigits("tel:+१२"), "tel:+12")
    }
}
