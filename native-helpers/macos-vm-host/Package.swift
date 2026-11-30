// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "AtomiumVmHost", platforms: [.macOS(.v14)],
    products: [.library(name: "AtomiumVmCore", targets: ["AtomiumVmCore"]),
               .executable(name: "atomium-vm-host", targets: ["AtomiumVmHost"])],
    targets: [.target(name: "VmWire"),
              .target(name: "AtomiumVmCore", dependencies: ["VmWire"]),
              .executableTarget(name: "AtomiumVmHost", dependencies: ["AtomiumVmCore"]),
              .testTarget(name: "AtomiumVmCoreTests", dependencies: ["AtomiumVmCore", "VmWire"])])
