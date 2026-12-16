/// The client half of RFC 9497 VOPRF (mode 0x01) over ristretto255-SHA512 (docs/03 section 1),
/// built on libsodium's group operations and checked against RFC 9497 Appendix A.1.2.
/// No Swift library implements this suite, so the RFC's own vectors are the gate.
public enum VOPRF {
    static let contextString = Hash.ascii("OPRFV1-") + [0x01] + Hash.ascii("-ristretto255-SHA512")

    /// RFC 9380 section 5.3.1, `expand_message_xmd` with SHA-512.
    static func expandMessageXMD(_ msg: [UInt8], dst: [UInt8], length: Int) -> [UInt8] {
        let bInBytes = 64, rInBytes = 128
        let ell = (length + bInBytes - 1) / bInBytes
        precondition(ell <= 255 && length <= 65535 && dst.count <= 255)
        let dstPrime = dst + [UInt8(dst.count)]
        let zPad = [UInt8](repeating: 0, count: rInBytes)
        let b0 = Hash.sha512(zPad, msg, Bytes.u16(UInt16(length)), [0], dstPrime)
        var bi = Hash.sha512(b0, [1], dstPrime)
        var out = bi
        if ell > 1 {
            for i in 2...ell {
                bi = Hash.sha512(zip(b0, bi).map { $0 ^ $1 }, [UInt8(i)], dstPrime)
                out += bi
            }
        }
        return Array(out.prefix(length))
    }

    static func hashToGroup(_ input: [UInt8]) -> [UInt8] {
        Sodium.fromHash(expandMessageXMD(input, dst: Hash.ascii("HashToGroup-") + contextString, length: 64))
    }

    static func hashToScalar(_ input: [UInt8], dst: [UInt8]? = nil) -> [UInt8] {
        let d = dst ?? (Hash.ascii("HashToScalar-") + contextString)
        return Sodium.reduce(expandMessageXMD(input, dst: d, length: 64))
    }

    static func lp2(_ b: [UInt8]) -> [UInt8] { Bytes.u16(UInt16(b.count)) + b }

    /// One blinded input, kept until the response arrives. Holds the blind, never printed.
    public struct Blinded: Sendable, CustomStringConvertible {
        let input: [UInt8]
        let blind: [UInt8]
        public let element: [UInt8]
        public var description: String { "VOPRF.Blinded(..)" }
    }

    public enum Failure: Error, Equatable, Sendable {
        /// The input hashed to the identity, which RFC 9497 treats as an error.
        case invalidInput
        case countMismatch
        case invalidElement
        case invalidProof
    }

    /// `Blind(input)` with a fresh random blind.
    public static func blind(_ input: [UInt8]) throws(Failure) -> Blinded {
        try blind(input, blind: Sodium.randomScalar())
    }

    static func blind(_ input: [UInt8], blind r: [UInt8]) throws(Failure) -> Blinded {
        let p = hashToGroup(input)
        guard Sodium.isValidElement(p), let b = Sodium.mul(r, p) else { throw .invalidInput }
        return Blinded(input: input, blind: r, element: b)
    }

    /// Verifies the batched DLEQ proof against `publicKey`, then unblinds and finalizes each
    /// output. Nothing is returned unless the proof verifies.
    public static func finalize(
        _ blinded: [Blinded],
        evaluated: [[UInt8]],
        proof: [UInt8],
        publicKey: [UInt8]
    ) throws(Failure) -> [[UInt8]] {
        guard blinded.count == evaluated.count, !blinded.isEmpty else { throw .countMismatch }
        guard evaluated.allSatisfy(Sodium.isValidElement) else { throw .invalidElement }
        guard Sodium.isValidElement(publicKey),
              verifyProof(publicKey: publicKey, c: blinded.map(\.element), d: evaluated, proof: proof)
        else { throw .invalidProof }
        var outputs = [[UInt8]]()
        for (b, e) in zip(blinded, evaluated) {
            guard let inv = Sodium.invert(b.blind), let n = Sodium.mul(inv, e) else { throw .invalidElement }
            outputs.append(Hash.sha512(lp2(b.input), lp2(n), Hash.ascii("Finalize")))
        }
        return outputs
    }

    /// RFC 9497 section 2.2.1 `ComputeComposites`.
    static func composites(publicKey b: [UInt8], c: [[UInt8]], d: [[UInt8]]) -> (m: [UInt8], z: [UInt8])? {
        let seed = Hash.sha512(lp2(b), lp2(Hash.ascii("Seed-") + contextString))
        var m: [UInt8]?, z: [UInt8]?
        for i in c.indices {
            let di = hashToScalar(lp2(seed) + Bytes.u16(UInt16(i)) + lp2(c[i]) + lp2(d[i]) + Hash.ascii("Composite"))
            guard let mi = Sodium.mul(di, c[i]), let zi = Sodium.mul(di, d[i]) else { return nil }
            if let prev = m { m = Sodium.add(mi, prev) } else { m = mi }
            if let prev = z { z = Sodium.add(zi, prev) } else { z = zi }
            guard m != nil, z != nil else { return nil }
        }
        guard let m, let z else { return nil }
        return (m, z)
    }

    static func challenge(_ b: [UInt8], _ m: [UInt8], _ z: [UInt8], _ t2: [UInt8], _ t3: [UInt8]) -> [UInt8] {
        hashToScalar(lp2(b) + lp2(m) + lp2(z) + lp2(t2) + lp2(t3) + Hash.ascii("Challenge"))
    }

    /// RFC 9497 section 2.2.2 `VerifyProof`, with `A` the generator.
    static func verifyProof(publicKey b: [UInt8], c: [[UInt8]], d: [[UInt8]], proof: [UInt8]) -> Bool {
        guard proof.count == 64 else { return false }
        let pc = Array(proof[0..<32]), ps = Array(proof[32..<64])
        guard Sodium.isCanonicalScalar(pc), Sodium.isCanonicalScalar(ps),
              let (m, z) = composites(publicKey: b, c: c, d: d),
              let sa = Sodium.mulBase(ps), let cb = Sodium.mul(pc, b), let t2 = Sodium.add(sa, cb),
              let sm = Sodium.mul(ps, m), let cz = Sodium.mul(pc, z), let t3 = Sodium.add(sm, cz)
        else { return false }
        return Bytes.equal(challenge(b, m, z, t2, t3), pc)
    }
}
