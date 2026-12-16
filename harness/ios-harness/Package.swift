// swift-tools-version:6.1
import PackageDescription

let package = Package(
    name: "MCDHarness",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "MCDHarness", targets: ["MCDHarness"]),
    ],
    dependencies: [
        .package(path: "../../clients/swift"),
        // secp256k1 for the harness's SIWE wallet: bitcoin-core's libsecp256k1, recovery module on.
        .package(url: "https://github.com/21-DOT-DEV/swift-secp256k1.git", exact: "0.25.1", traits: ["recovery"]),
        // Keccak-256 for EIP-191 and Ethereum addresses (not SHA3-256, which pads differently).
        .package(url: "https://github.com/krzyzanowskim/CryptoSwift.git", exact: "1.10.0"),
    ],
    targets: [
        .target(
            name: "MCDHarness",
            dependencies: [
                .product(name: "MCD", package: "swift"),
                .product(name: "libsecp256k1", package: "swift-secp256k1"),
                .product(name: "CryptoSwift", package: "CryptoSwift"),
            ]
        ),
        .testTarget(
            name: "MCDHarnessTests",
            dependencies: ["MCDHarness"]
        ),
    ]
)
