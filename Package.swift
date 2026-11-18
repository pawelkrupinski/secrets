// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "secrets",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(
            name: "secrets",
            path: "Sources/secrets"
        ),
        // `swift test`: the vault logic against a software P-256 key and an
        // in-memory item store, never the real Keychain or Secure Enclave.
        .testTarget(
            name: "secretsTests",
            dependencies: ["secrets"],
            path: "Tests/secretsTests"
        )
    ]
)
