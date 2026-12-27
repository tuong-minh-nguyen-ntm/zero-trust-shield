// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ZeroTrustShield",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "ZeroTrustShield", targets: ["ZeroTrustShield"])
    ],
    targets: [
        .executableTarget(
            name: "ZeroTrustShield",
            path: "Sources"
        )
    ]
)
