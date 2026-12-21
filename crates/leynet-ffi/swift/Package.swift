// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "LeyNet",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        .library(name: "LeyNet", targets: ["LeyNet"]),
    ],
    targets: [
        .systemLibrary(
            name: "CLeyNet",
            path: "Sources/CLeyNet"
        ),
        .target(
            name: "LeyNet",
            dependencies: ["CLeyNet"],
            path: "Sources/LeyNet"
        ),
    ]
)
