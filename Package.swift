// swift-tools-version:6.0
// The MCD Swift client for apps, resolved by tag (`vX.Y.Z`): SwiftPM only reads a manifest at a
// repository's root (docs/integration/03-releases.md). Development and tests stay in clients/swift,
// whose Package.swift this one mirrors: .github/workflows/release.yml checks they match.
import PackageDescription

let package = Package(
    name: "MCD",
    platforms: [
        // libPhoneNumber-iOS 2.x sets these floors.
        .iOS(.v15),
        .macOS(.v12),
    ],
    products: [
        .library(name: "MCD", targets: ["MCD"]),
    ],
    dependencies: [
        // libsodium (bundled 1.0.22-stable) for ristretto255: stack doc section 4.
        .package(url: "https://github.com/jedisct1/swift-sodium.git", exact: "0.12.0"),
        // Google's metadata at exactly 9.0.43, the canonicalization corpus's pinned release.
        .package(url: "https://github.com/iziz/libPhoneNumber-iOS.git", exact: "2.1.4"),
        // RFC 9474 blind RSA for Privacy Pass token minting (stack doc section 4).
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "4.5.2"),
    ],
    targets: [
        .target(
            name: "MCD",
            dependencies: [
                .product(name: "Clibsodium", package: "swift-sodium"),
                .product(name: "libPhoneNumber", package: "libPhoneNumber-iOS"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            path: "clients/swift/Sources/MCD"
        ),
    ]
)
