// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "TunKApple",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "TunKProfiles", targets: ["TunKProfiles"])],
    targets: [
        .target(name: "TunKProfiles"),
        .testTarget(name: "TunKProfilesTests", dependencies: ["TunKProfiles"]),
    ]
)
