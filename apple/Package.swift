// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "TunKApple",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [
        .library(name: "TunKProfiles", targets: ["TunKProfiles"]),
        .library(name: "TunKPreview", targets: ["TunKPreview"]),
    ],
    targets: [
        .target(name: "TunKProfiles"),
        .target(name: "TunKPreview", dependencies: ["TunKProfiles"]),
        .testTarget(name: "TunKProfilesTests", dependencies: ["TunKProfiles"]),
    ]
)
