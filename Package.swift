// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MacSweep",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "SafetyCore", targets: ["SafetyCore"]),
        .library(name: "ScannerCore", targets: ["ScannerCore"]),
        .library(name: "VaultCore", targets: ["VaultCore"]),
        .executable(name: "MacSweep", targets: ["SafeCleanApp"]),
    ],
    targets: [
        .target(
            name: "SafetyCore",
            path: "Sources/SafetyCore"
        ),
        .target(
            name: "ScannerCore",
            dependencies: ["SafetyCore"],
            path: "Sources/ScannerCore"
        ),
        .target(
            name: "VaultCore",
            dependencies: ["SafetyCore"],
            path: "Sources/VaultCore"
        ),
        .executableTarget(
            name: "SafeCleanApp",
            dependencies: ["SafetyCore", "ScannerCore", "VaultCore"],
            path: "Sources/SafeCleanApp"
        ),
        .target(
            name: "TestSupport",
            dependencies: ["SafetyCore", "ScannerCore", "VaultCore"],
            path: "Tests/TestSupport"
        ),
        .testTarget(
            name: "SafetyCoreTests",
            dependencies: ["SafetyCore", "ScannerCore", "TestSupport"],
            path: "Tests/SafetyCoreTests"
        ),
        .testTarget(
            name: "ScannerCoreTests",
            dependencies: ["SafetyCore", "ScannerCore", "TestSupport"],
            path: "Tests/ScannerCoreTests"
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultCore", "SafetyCore", "TestSupport"],
            path: "Tests/VaultCoreTests"
        ),
    ]
)
