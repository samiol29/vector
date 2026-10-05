// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "VectorKit",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [.library(name: "VectorKit", targets: ["VectorKit"])],
    targets: [
        .target(name: "VectorKit", path: "Sources/VectorKit"),
        .testTarget(
            name: "VectorKitTests",
            dependencies: ["VectorKit"],
            path: "Tests/VectorKitTests"
        )
    ],
    swiftLanguageModes: [.v6]
)
