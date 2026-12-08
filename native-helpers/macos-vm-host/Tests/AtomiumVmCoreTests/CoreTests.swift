import CryptoKit
import Darwin
import Foundation
import Virtualization
import VmWire
import XCTest
@testable import AtomiumVmCore

final class CoreTests: XCTestCase {
    private final class WeakBox { weak var value: NSObject? }
    private var roots: [URL] = []
    private func makeStore() throws -> ArtifactStore {
        let root = URL(fileURLWithPath: "/tmp/l3-1-verify-core-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                               attributes: [.posixPermissions: 0o700])
        roots.append(root)
        return try ArtifactStore(parent: root)
    }
    override func tearDownWithError() throws {
        for root in roots { try FileManager.default.removeItem(at: root) }
        roots.removeAll()
    }
    private func fixture(mode: VmMode = .run) throws -> (BoundConfiguration, VmSpec) {
        let c = VZVirtualMachineConfiguration()
        let kernel = URL(fileURLWithPath: "/tmp/kernel")
        let initrd = URL(fileURLWithPath: "/tmp/initrd")
        let boot = VZLinuxBootLoader(kernelURL: kernel)
        boot.initialRamdiskURL = initrd
        boot.commandLine = "test"
        c.bootLoader = boot
        c.cpuCount = 1
        c.memorySize = (mode == .readOnlyExtract ? VmRole.extract : .standard).memorySize
        c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        c.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        let spec = VmSpec(role: mode == .readOnlyExtract ? .extract : .standard, mode: mode, generation: 1, kernel: .init(path: kernel.path, sha256: ""),
                          initrd: .init(path: initrd.path, sha256: ""), disks: [])
        return (.init(configuration: c, kernel: kernel, initrd: initrd, disks: [], commandLine: "test"), spec)
    }
    func testMemoryRolesMatchTheExactVZConfiguration() throws {
        let store = try makeStore()
        let rootfsURL = store.directory.appendingPathComponent("rootfs.img")
        try Data(repeating: 0, count: 4096).write(to: rootfsURL)
        XCTAssertEqual(chmod(rootfsURL.path, 0o400), 0)
        for (role, expectedCPUs, expectedMemory) in [
            (VmRole.probe, 1, UInt64(256 << 20)),
            (.extract, 1, UInt64(256 << 20)),
            (.standard, 1, UInt64(512 << 20)),
            (.heavy, 1, UInt64(1536 << 20)),
            (.browserThin, 2, UInt64(2048 << 20)),
        ] {
            XCTAssertEqual(role.cpuCount, expectedCPUs)
            XCTAssertEqual(role.memorySize, expectedMemory)
            let mode: VmMode = role == .extract ? .readOnlyExtract : .run
            let (base, original) = try fixture(mode: mode)
            var disks = original.disks
            var boundDisks = base.disks
            if role == .browserThin {
                let attachment = try VZDiskImageStorageDeviceAttachment(url: rootfsURL, readOnly: true)
                base.configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: attachment)]
                disks = [DiskSpec(role: "rootfs", path: rootfsURL.path, readOnly: true, generation: 1, initialize: false, sha256: "fixture")]
                boundDisks = [rootfsURL]
            }
            let bound = BoundConfiguration(configuration: base.configuration, kernel: base.kernel,
                                           initrd: base.initrd, disks: boundDisks, commandLine: base.commandLine)
            let spec = VmSpec(role: role, mode: mode, generation: original.generation,
                              kernel: original.kernel, initrd: original.initrd, disks: disks)
            bound.configuration.cpuCount = role.cpuCount
            bound.configuration.memorySize = role.memorySize
            try VmConfiguration.validate(bound, spec: spec)
            bound.configuration.cpuCount = role.cpuCount == 1 ? 2 : 1
            XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
            bound.configuration.cpuCount = role.cpuCount
            bound.configuration.memorySize += 4 << 20
            XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
            bound.configuration.memorySize = role.memorySize
            let wrongMode: VmMode = mode == .run ? .readOnlyExtract : .run
            let wrong = VmSpec(role: role, mode: wrongMode, generation: spec.generation,
                               kernel: spec.kernel, initrd: spec.initrd, disks: spec.disks)
            XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: wrong))
        }
    }
    func testSignedFixtureBoot() throws {
        try XCTSkipUnless(VZVirtualMachine.isSupported, "Virtualization.framework reports VM support unavailable")
        let env = ProcessInfo.processInfo.environment
        try XCTSkipIf(env["L3_FIXTURE"] == nil, "Signed Linux boot fixture was not provisioned")
        for key in ["L3_HELPER", "L3_KERNEL_SHA256", "L3_INITRD_SHA256"] {
            _ = try XCTUnwrap(env[key], "Incomplete signed fixture")
        }
        // Use the signed helper through its normal fd 3 entry point. XCTest itself has no VZ entitlement.
        let test = Process()
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        test.currentDirectoryURL = root
        test.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        test.arguments = ["cargo", "test", "--locked", "-p", "atomium-vm-proto", "--test", "macos_live",
                          "--", "--ignored", "--exact", "production_boot_handoff_freeze_and_rescue"]
        try test.run()
        test.waitUntilExit()
        XCTAssertEqual(test.terminationStatus, 0)
    }
    func testFinalConfigurationPositiveAndUnauthorizedDevices() throws {
        let (bound, spec) = try fixture()
        try VmConfiguration.validate(bound, spec: spec)
        try VmConfiguration.challengeDevicePolicy(bound, spec: spec)
        let c = bound.configuration
        for count in [1, 2] {
            c.networkDevices = (0..<count).map { _ in VZVirtioNetworkDeviceConfiguration() }
            XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
        }
        c.networkDevices = []
        c.directorySharingDevices = [VZVirtioFileSystemDeviceConfiguration(tag: "forbidden")]
        XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
        c.directorySharingDevices = []
        let console = VZVirtioConsoleDeviceConfiguration()
        let port = VZVirtioConsolePortConfiguration()
        port.name = VZSpiceAgentPortAttachment.spiceAgentPortName
        let clipboard = VZSpiceAgentPortAttachment()
        clipboard.sharesClipboard = true
        port.attachment = clipboard
        console.ports[0] = port
        c.consoleDevices = [console]
        XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
        c.consoleDevices = []
        c.graphicsDevices = [VZVirtioGraphicsDeviceConfiguration()]
        XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
        c.graphicsDevices = []
        c.serialPorts = [VZVirtioConsoleDeviceSerialPortConfiguration()]
        XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
        c.serialPorts = []
        c.socketDevices.append(VZVirtioSocketDeviceConfiguration())
        XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
        c.socketDevices.removeLast()
        c.cpuCount = 2
        XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
        c.cpuCount = 1
        (c.bootLoader as! VZLinuxBootLoader).commandLine = "changed"
        XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec))
    }
    func testReadOnlyExtractionRejectsWritableAttachmentAndWrongBinding() throws {
        let store = try makeStore()
        let path = store.directory.appendingPathComponent("disk")
        XCTAssertTrue(FileManager.default.createFile(atPath: path.path, contents: Data(repeating: 0, count: 4096)))
        let (base, _) = try fixture(mode: .readOnlyExtract)
        let disk = DiskSpec(role: "workspace", path: path.path, readOnly: true, generation: 1,
                            initialize: false, sha256: nil)
        let spec = VmSpec(role: .extract, mode: .readOnlyExtract, generation: 1, kernel: .init(path: "", sha256: ""),
                          initrd: .init(path: "", sha256: ""), disks: [disk])
        let bound = BoundConfiguration(configuration: base.configuration, kernel: base.kernel,
                                       initrd: base.initrd, disks: [path], commandLine: base.commandLine)
        for readOnly in [false, true] {
            let attachment = try VZDiskImageStorageDeviceAttachment(url: path, readOnly: readOnly)
            bound.configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: attachment)]
            if readOnly { try VmConfiguration.validate(bound, spec: spec) }
            else { XCTAssertThrowsError(try VmConfiguration.validate(bound, spec: spec)) }
        }
        let wrong = BoundConfiguration(configuration: bound.configuration, kernel: bound.kernel,
                                       initrd: bound.initrd, disks: [path.appendingPathExtension("wrong")], commandLine: bound.commandLine)
        XCTAssertThrowsError(try VmConfiguration.validate(wrong, spec: spec))
    }
    func testConnectionReservationsGenerationAndRevocation() throws {
        let table = ConnectionTable<NSObject>(generation: 2)
        let value = NSObject()
        for id: UInt64 in 0..<32 { try table.reserve(id, generation: 2) }
        XCTAssertEqual(table.count, 32)
        XCTAssertThrowsError(try table.reserve(32, generation: 2))
        XCTAssertThrowsError(try table.reserve(0, generation: 2))
        try table.complete(0, generation: 2, value: value)
        XCTAssertThrowsError(try table.release(0, generation: 1))
        XCTAssertEqual(table.count, 32)
        XCTAssertTrue(try table.release(0, generation: 2) === value)
        try table.reserve(32, generation: 2)
        XCTAssertEqual(table.revoke().count, 0)
        XCTAssertEqual(table.count, 0)
        XCTAssertThrowsError(try table.complete(1, generation: 2, value: value))
        XCTAssertThrowsError(try table.reserve(1, generation: 2))
    }
    func testConnectionTableStrongOwnershipEndsAtRelease() throws {
        let table = ConnectionTable<NSObject>(generation: 1)
        let weak = WeakBox()
        do {
            let value = NSObject()
            weak.value = value
            try table.reserve(1, generation: 1)
            try table.complete(1, generation: 1, value: value)
        }
        XCTAssertNotNil(weak.value)
        do { _ = try table.release(1, generation: 1) }
        XCTAssertNil(weak.value)
    }
    func testArtifactDigestSymlinkAndImmutableCopy() throws {
        let store = try makeStore()
        let source = store.directory.appendingPathComponent("source")
        let bytes = Data("trusted kernel".utf8)
        try bytes.write(to: source)
        XCTAssertEqual(chmod(source.path, 0o400), 0)
        let hash = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        let sealed = try store.seal(.init(path: source.path, sha256: hash), name: "sealed")
        XCTAssertEqual(try Data(contentsOf: sealed), bytes)
        XCTAssertThrowsError(try store.seal(.init(path: source.path, sha256: String(repeating: "0", count: 64)), name: "bad"))
        let link = store.directory.appendingPathComponent("link")
        XCTAssertEqual(symlink(source.path, link.path), 0)
        XCTAssertThrowsError(try store.seal(.init(path: link.path, sha256: hash), name: "linked"))
        XCTAssertEqual(chmod(source.path, 0o600), 0)
        try Data("tampered".utf8).write(to: source)
        XCTAssertEqual(try Data(contentsOf: sealed), bytes)
        XCTAssertThrowsError(try store.seal(.init(path: source.path, sha256: hash), name: "writable"))
    }
    func testStrictSchemaRejectsUnknownFieldsAndWrongVariantFields() throws {
        let valid: [String: Any] = ["version": 1, "generation": 1,
                                   "message": ["type": "open", "conn_id": 1, "purpose": "control"]]
        try ControlWire.validateSchema(JSONSerialization.data(withJSONObject: valid))
        var unknown = valid
        unknown["networkDevices"] = []
        XCTAssertThrowsError(try ControlWire.validateSchema(JSONSerialization.data(withJSONObject: unknown)))
        for message: [String: Any] in [
            ["type": "stop", "conn_id": 1],
            ["type": "release", "conn_id": 1, "purpose": "control"],
            ["type": "open", "conn_id": 1],
            ["type": "other"],
        ] {
            unknown = valid
            unknown["message"] = message
            XCTAssertThrowsError(try ControlWire.validateSchema(JSONSerialization.data(withJSONObject: unknown)))
        }
        let artifact: [String: Any] = ["path": "/tmp/fixture", "sha256": "fixture"]
        var boot: [String: Any] = ["role": "standard", "mode": "run", "generation": 1, "kernel": artifact,
                                  "initrd": artifact, "disks": []]
        var legacyBoot = boot
        legacyBoot.removeValue(forKey: "role")
        unknown["message"] = ["type": "boot", "spec": legacyBoot]
        XCTAssertThrowsError(try ControlWire.validateSchema(JSONSerialization.data(withJSONObject: unknown)))
        boot["networkDevices"] = []
        unknown["message"] = ["type": "boot", "spec": boot]
        XCTAssertThrowsError(try ControlWire.validateSchema(JSONSerialization.data(withJSONObject: unknown)))
    }
    private func bootFixture(mode: VmMode, roles: [String], readOnly: Bool,
                             initialize: Bool = false) throws -> (ArtifactStore, VmSpec) {
        let store = try makeStore()
        func artifact(_ name: String) throws -> ArtifactSpec {
            let path = store.directory.appendingPathComponent("source-" + name)
            let data = Data(name.utf8)
            try data.write(to: path)
            XCTAssertEqual(chmod(path.path, 0o400), 0)
            return .init(path: path.path, sha256: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
        }
        let kernel = try artifact("kernel")
        let initrd = try artifact("initrd")
        var disks: [DiskSpec] = []
        for role in roles {
            let path = store.directory.appendingPathComponent(role)
            try Data(repeating: 0, count: 4096).write(to: path)
            XCTAssertEqual(chmod(path.path, 0o600), 0)
            disks.append(.init(role: role, path: path.path, readOnly: readOnly, generation: 9,
                               initialize: initialize, sha256: nil))
        }
        return (store, .init(role: mode == .readOnlyExtract ? .extract : .standard, mode: mode, generation: 10, kernel: kernel, initrd: initrd, disks: disks))
    }
    func testModeAndDuplicateDiskPolicies() throws {
        for (mode, roles, readOnly, initialize, allowed) in [
            (VmMode.run, ["workspace"], false, true, true),
            (.readOnlyExtract, ["workspace"], true, false, true),
            (.run, ["workspace"], true, false, false),
            (.readOnlyExtract, ["workspace"], false, false, false),
            (.readOnlyExtract, ["workspace"], true, true, false),
            (.readOnlyExtract, ["workspace", "tools"], true, false, false),
            (.readOnlyExtract, ["workspace", "home"], true, false, false),
        ] {
            let (store, spec) = try bootFixture(mode: mode, roles: roles, readOnly: readOnly, initialize: initialize)
            if allowed { _ = try VmConfiguration.prepare(spec, store: store) }
            else { XCTAssertThrowsError(try VmConfiguration.prepare(spec, store: store)) }
        }
        let (store, spec) = try bootFixture(mode: .run, roles: ["workspace"], readOnly: false)
        let alias = DiskSpec(role: "home", path: spec.disks[0].path, readOnly: false,
                             generation: 9, initialize: false, sha256: nil)
        let duplicate = VmSpec(role: .standard, mode: .run, generation: 10, kernel: spec.kernel,
                               initrd: spec.initrd, disks: spec.disks + [alias])
        XCTAssertThrowsError(try VmConfiguration.prepare(duplicate, store: store))
    }
    func testWorkspaceReopenBindingAndAliasesAreChecked() throws {
        let (store, spec) = try bootFixture(mode: .run, roles: ["workspace"], readOnly: false)
        let url = try store.workspace(spec.disks[0])
        try store.verifyBinding(url)
        let aliasedPath = url.deletingLastPathComponent().appendingPathComponent("../" + store.directory.lastPathComponent + "/workspace")
        let alias = DiskSpec(role: "home", path: aliasedPath.path, readOnly: false,
                             generation: 9, initialize: false, sha256: nil)
        XCTAssertThrowsError(try store.workspace(alias))
        try FileManager.default.moveItem(at: url, to: url.appendingPathExtension("old"))
        try Data(repeating: 0, count: 4096).write(to: url)
        XCTAssertEqual(chmod(url.path, 0o600), 0)
        XCTAssertThrowsError(try store.verifyBinding(url))
    }
    func testTwoVerifiedDisksCannotExchangeTheirUrlBindings() throws {
        let (store, spec) = try bootFixture(mode: .run, roles: ["workspace", "home"], readOnly: false)
        let workspace = try store.workspace(spec.disks[0])
        let home = try store.workspace(spec.disks[1])
        try store.verifyBinding(workspace)
        try store.verifyBinding(home)
        let temporary = workspace.appendingPathExtension("moving")
        try FileManager.default.moveItem(at: workspace, to: temporary)
        try FileManager.default.moveItem(at: home, to: workspace)
        try FileManager.default.moveItem(at: temporary, to: home)
        XCTAssertThrowsError(try store.verifyBinding(workspace))
        XCTAssertThrowsError(try store.verifyBinding(home))
    }
    func testSealedCopyCannotBeReplacedByAnotherPrivateReadOnlyFile() throws {
        let (store, spec) = try bootFixture(mode: .run, roles: ["workspace"], readOnly: false)
        let kernel = try store.seal(spec.kernel, name: "sealed-kernel")
        let initrd = try store.seal(spec.initrd, name: "sealed-initrd")
        try store.verifyBinding(kernel)
        try store.verifyBinding(initrd)
        let temporary = kernel.appendingPathExtension("moving")
        try FileManager.default.moveItem(at: kernel, to: temporary)
        try FileManager.default.moveItem(at: initrd, to: kernel)
        try FileManager.default.moveItem(at: temporary, to: initrd)
        XCTAssertThrowsError(try store.verifyBinding(kernel))
        XCTAssertThrowsError(try store.verifyBinding(initrd))
        let unregistered = store.directory.appendingPathComponent("unregistered")
        try Data("unverified".utf8).write(to: unregistered)
        XCTAssertEqual(chmod(unregistered.path, 0o400), 0)
        XCTAssertThrowsError(try store.verifyBinding(unregistered))
    }
    private func pair() throws -> (Int32, Int32) {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw VmFailure.connection }
        XCTAssertEqual(vm_wire_prepare(fds[0]), 0)
        XCTAssertEqual(vm_wire_prepare(fds[1]), 0)
        return (fds[0], fds[1])
    }
    func testCoalescedFramesPreserveBoundaryAndRejectRights() throws {
        let (a, b) = try pair()
        defer { close(a); close(b) }
        let body = Array("{\"version\":1}".utf8)
        XCTAssertEqual(vm_wire_send(a, body, body.count, -1), 0)
        XCTAssertEqual(vm_wire_send(a, body, body.count, -1), 0)
        var received = [UInt8](repeating: 0, count: 65536)
        var count = 0
        for _ in 0..<2 {
            XCTAssertEqual(vm_wire_receive(b, &received, received.count, &count), 0)
            XCTAssertEqual(Array(received.prefix(count)), body)
        }
        XCTAssertEqual(vm_wire_send(a, body, body.count, a), 0)
        XCTAssertEqual(vm_wire_receive(b, &received, received.count, &count), -1)
        var byte: UInt8 = 0
        XCTAssertEqual(recv(a, &byte, 1, 0), 0)
    }
    func testMisalignedRightsAndShortFrameAreFatal() throws {
        for misaligned in [false, true] {
            let (a, b) = try pair()
            defer { close(a); close(b) }
            let prefix: [UInt8] = [0]
            XCTAssertEqual(send(a, prefix, prefix.count, 0), 1)
            if misaligned {
                // Rights arrive on the second header byte instead of a frame boundary.
                let body: [UInt8] = [0]
                XCTAssertEqual(vm_wire_send(a, body, 1, a), 0)
            } else { shutdown(a, SHUT_WR) }
            var received = [UInt8](repeating: 0, count: 65536)
            var count = 0
            XCTAssertEqual(vm_wire_receive(b, &received, received.count, &count), -1)
        }
    }
    func testHalfFrameHasAbsoluteFiveSecondDeadline() throws {
        let (a, b) = try pair()
        defer { close(a); close(b) }
        let byte: [UInt8] = [0]
        XCTAssertEqual(send(a, byte, 1, 0), 1)
        var received = [UInt8](repeating: 0, count: 65536)
        var count = 0
        let start = Date()
        XCTAssertEqual(vm_wire_receive(b, &received, received.count, &count), -1)
        XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(start), 4.9)
        XCTAssertLessThan(Date().timeIntervalSince(start), 6)
    }
    func testOversizedFrameRejectedBeforePayload() throws {
        let (a, b) = try pair()
        defer { close(a); close(b) }
        let header: [UInt8] = [0, 1, 0, 1]
        XCTAssertEqual(send(a, header, header.count, 0), 4)
        var received = [UInt8](repeating: 0, count: 65536)
        var count = 0
        XCTAssertEqual(vm_wire_receive(b, &received, received.count, &count), -1)
    }
    func testDynamicDeviceListCheckFailsClosedOnNonEmptyOrUnexpectedType() throws {
        @objcMembers final class ArrayDeviceFixture: NSObject {
            var customVirtioDevices: [Any] = []
        }
        @objcMembers final class UnexpectedTypeDeviceFixture: NSObject {
            var customVirtioDevices: Any = "unexpected"
        }

        XCTAssertFalse(VmConfiguration.hasNonEmptyDeviceList(NSObject(), key: "customVirtioDevices"))

        let arrayFixture = ArrayDeviceFixture()
        XCTAssertFalse(VmConfiguration.hasNonEmptyDeviceList(arrayFixture, key: "customVirtioDevices"))
        arrayFixture.customVirtioDevices = [NSObject()]
        XCTAssertTrue(VmConfiguration.hasNonEmptyDeviceList(arrayFixture, key: "customVirtioDevices"))

        let invalidFixture = UnexpectedTypeDeviceFixture()
        XCTAssertTrue(VmConfiguration.hasNonEmptyDeviceList(invalidFixture, key: "customVirtioDevices"))

        let config = VZVirtualMachineConfiguration()
        XCTAssertFalse(VmConfiguration.hasNonEmptyDeviceList(config, key: "usbControllers"))
        XCTAssertFalse(VmConfiguration.hasNonEmptyDeviceList(config, key: "customVirtioDevices"))
        XCTAssertFalse(VmConfiguration.hasNonEmptyDeviceList(config, key: "networkDevices"))
        config.networkDevices = [VZVirtioNetworkDeviceConfiguration()]
        XCTAssertTrue(VmConfiguration.hasNonEmptyDeviceList(config, key: "networkDevices"))
    }
    func testBrowserProfileRequiresReadOnlyRootfsAndRunMode() throws {
        let (store, base) = try bootFixture(mode: .run, roles: ["workspace"], readOnly: false)
        let missing = VmSpec(role: .browserThin, mode: .run, generation: base.generation, kernel: base.kernel,
                             initrd: base.initrd, disks: base.disks)
        XCTAssertThrowsError(try VmConfiguration.prepare(missing, store: store))
        let extraction = VmSpec(role: .browserThin, mode: .readOnlyExtract, generation: base.generation, kernel: base.kernel,
                                initrd: base.initrd, disks: base.disks)
        XCTAssertThrowsError(try VmConfiguration.prepare(extraction, store: store))
        var value = try JSONSerialization.jsonObject(with: JSONEncoder().encode(missing)) as! [String: Any]
        value["role"] = "unknown"
        XCTAssertThrowsError(try JSONDecoder().decode(VmSpec.self, from: JSONSerialization.data(withJSONObject: value)))
        var legacyEnvelope: [String: Any] = ["version": 1, "generation": 1, "message": ["type": "boot", "spec": [
            "role": "browser_thin", "profile": "browser_thin", "mode": "run", "generation": 1,
            "kernel": ["path": "/tmp/k", "sha256": "fixture"], "initrd": ["path": "/tmp/r", "sha256": "fixture"], "disks": []
        ]]]
        XCTAssertThrowsError(try ControlWire.validateSchema(JSONSerialization.data(withJSONObject: legacyEnvelope)))
        legacyEnvelope["message"] = ["type": "boot", "spec": [
            "role": "browser_thin", "mode": "run", "generation": 1,
            "kernel": ["path": "/tmp/k", "sha256": "fixture"], "initrd": ["path": "/tmp/r", "sha256": "fixture"], "disks": []
        ]]
        try ControlWire.validateSchema(JSONSerialization.data(withJSONObject: legacyEnvelope))
        let rootPath = store.directory.appendingPathComponent("rootfs")
        let bytes = Data(repeating: 7, count: 4096)
        try bytes.write(to: rootPath)
        XCTAssertEqual(chmod(rootPath.path, 0o400), 0)
        let hash = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        let writableDisk = DiskSpec(role: "rootfs", path: rootPath.path, readOnly: false,
                                    generation: base.generation, initialize: false, sha256: hash)
        let writable = VmSpec(role: .browserThin, mode: .run, generation: base.generation, kernel: base.kernel,
                              initrd: base.initrd, disks: base.disks + [writableDisk])
        XCTAssertThrowsError(try VmConfiguration.prepare(writable, store: store))
        let readOnlyDisk = DiskSpec(role: "rootfs", path: rootPath.path, readOnly: true,
                                    generation: base.generation, initialize: false, sha256: hash)
        let toolsPath = store.directory.appendingPathComponent("tools")
        try bytes.write(to: toolsPath)
        XCTAssertEqual(chmod(toolsPath.path, 0o400), 0)
        let toolsDisk = DiskSpec(role: "tools", path: toolsPath.path, readOnly: true,
                                 generation: base.generation, initialize: false, sha256: hash)
        let withTools = VmSpec(role: .browserThin, mode: .run, generation: base.generation, kernel: base.kernel,
                               initrd: base.initrd, disks: base.disks + [readOnlyDisk, toolsDisk])
        XCTAssertThrowsError(try VmConfiguration.prepare(withTools, store: store))
        let (validStore, validBase) = try bootFixture(mode: .run, roles: ["workspace"], readOnly: false)
        let validSpec = VmSpec(role: .browserThin, mode: .run, generation: validBase.generation, kernel: validBase.kernel,
                               initrd: validBase.initrd, disks: validBase.disks + [readOnlyDisk])
        let prepared = try VmConfiguration.prepare(validSpec, store: validStore)
        let bound = try VmConfiguration.assemble(validSpec, artifacts: prepared, store: validStore)
        XCTAssertEqual(bound.configuration.cpuCount, 2)
        XCTAssertEqual(bound.configuration.memorySize, 2048 << 20)
        XCTAssertTrue(bound.commandLine.contains("atomium.browser_m0=1"))
    }

}
