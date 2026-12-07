// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "DriveLink",
    platforms: [.macOS(.v14)],
    products: [.library(name: "DriveLink", targets: ["DriveLink"])],
    targets: [
        .target(name: "DriveLink", path: "Sources/DriveLink"),
        .testTarget(name: "DriveLinkTests", dependencies: ["DriveLink"])
    ]
)
