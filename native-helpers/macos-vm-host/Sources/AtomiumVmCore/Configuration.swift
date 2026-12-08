import Foundation
import Virtualization

public struct BoundConfiguration {
    public let configuration: VZVirtualMachineConfiguration
    public let kernel: URL
    public let initrd: URL
    public let disks: [URL]
    public let commandLine: String
}
public struct PreparedArtifacts: Sendable {
    let kernel: URL
    let initrd: URL
    let disks: [URL]
}
public enum VmConfiguration {
    public static func prepare(_ spec: VmSpec, store: ArtifactStore,
                               cancelled: () -> Bool = { false }) throws -> PreparedArtifacts {
        guard (spec.role == .extract) == (spec.mode == .readOnlyExtract), spec.generation > 0, spec.disks.count <= 5,
              spec.disks.filter({ $0.role == "workspace" }).count == 1,
              spec.disks.first?.role == "workspace",
              Set(spec.disks.map(\.role)).count == spec.disks.count,
              Set(spec.disks.map(\.path)).count == spec.disks.count else { throw VmFailure.configuration }
        guard spec.role != .browserThin || (spec.mode == .run && spec.disks.filter({ $0.role == "rootfs" }).count == 1 && !spec.disks.contains(where: { $0.role == "tools" })) else { throw VmFailure.configuration }
        let kernel = try store.seal(spec.kernel, name: "kernel", cancelled: cancelled)
        let initrd = try store.seal(spec.initrd, name: "initrd", cancelled: cancelled)
        var urls: [URL] = []
        for (index, disk) in spec.disks.enumerated() {
            guard !cancelled(), disk.generation > 0,
                  ["workspace", "rootfs", "tools", "overlay", "home"].contains(disk.role),
                  spec.mode != .readOnlyExtract || (disk.readOnly && !disk.initialize && ["workspace", "rootfs"].contains(disk.role)),
                  !["rootfs", "tools"].contains(disk.role) || disk.readOnly,
                  spec.mode != .run || !["workspace", "overlay", "home"].contains(disk.role) || !disk.readOnly,
                  !disk.initialize || (disk.role == "workspace" && !disk.readOnly && spec.mode == .run) else {
                throw VmFailure.configuration
            }
            if ["rootfs", "tools"].contains(disk.role) {
                guard let hash = disk.sha256 else { throw VmFailure.artifact }
                urls.append(try store.seal(.init(path: disk.path, sha256: hash), name: "disk-\(index)", cancelled: cancelled))
            } else {
                urls.append(try store.workspace(disk))
            }
        }
        return .init(kernel: kernel, initrd: initrd, disks: urls)
    }
    static func assemble(_ spec: VmSpec, artifacts: PreparedArtifacts, store: ArtifactStore) throws -> BoundConfiguration {
        let kernel = artifacts.kernel
        let initrd = artifacts.initrd
        try store.verifyBinding(kernel)
        try store.verifyBinding(initrd)
        let config = VZVirtualMachineConfiguration()
        let boot = VZLinuxBootLoader(kernelURL: kernel)
        boot.initialRamdiskURL = initrd
        let workspace = spec.disks[0]
        let command = "quiet panic=-1 rdinit=/init atomium.mode=\(spec.mode.rawValue) "
            + "atomium.generation=\(spec.generation) atomium.disk_generation=\(workspace.generation) "
            + "atomium.initialize=\(workspace.initialize ? 1 : 0)"
        if let index = spec.disks.firstIndex(where: { $0.role == "tools" }) {
            boot.commandLine = command + " atomium.tools=\(index)"
        } else {
            boot.commandLine = command
        }
        if spec.role == .browserThin, let index = spec.disks.firstIndex(where: { $0.role == "rootfs" }) {
            boot.commandLine += " atomium.browser_m0=\(index)"
        }
        config.bootLoader = boot
        config.cpuCount = spec.role.cpuCount
        config.memorySize = spec.role.memorySize
        config.networkDevices = []
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        // No console device is exposed. Guest output never reaches host diagnostics.
        for (index, disk) in spec.disks.enumerated() {
            let url = artifacts.disks[index]
            try store.verifyBinding(url)
            let attachment = try VZDiskImageStorageDeviceAttachment(url: url, readOnly: disk.readOnly,
                cachingMode: .uncached, synchronizationMode: .full)
            try store.verifyBinding(url)
            config.storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: attachment))
        }
        let bound = BoundConfiguration(configuration: config, kernel: kernel, initrd: initrd,
                                       disks: artifacts.disks, commandLine: boot.commandLine)
        try validate(bound, spec: spec)
        return bound
    }
    public static func build(_ spec: VmSpec, artifacts: PreparedArtifacts, store: ArtifactStore) throws -> BoundConfiguration {
        let bound = try assemble(spec, artifacts: artifacts, store: store)
        try bound.configuration.validate()
        return bound
    }
    /// Challenge copies of the exact configuration passed to VZ. No challenged device is attached.
    static func challengeDevicePolicy(_ bound: BoundConfiguration, spec: VmSpec) throws {
        try validate(bound, spec: spec)
        let changes: [(VZVirtualMachineConfiguration) -> Void] = [
            { $0.networkDevices = [VZVirtioNetworkDeviceConfiguration()] },
            { $0.directorySharingDevices = [VZVirtioFileSystemDeviceConfiguration(tag: "canary")] },
            { $0.consoleDevices = [VZVirtioConsoleDeviceConfiguration()] }
        ]
        for change in changes {
            let copy = bound.configuration.copy() as! VZVirtualMachineConfiguration
            change(copy)
            let challenge = BoundConfiguration(configuration: copy, kernel: bound.kernel, initrd: bound.initrd,
                                               disks: bound.disks, commandLine: bound.commandLine)
            do { try validate(challenge, spec: spec) }
            catch VmFailure.configuration { continue }
            throw VmFailure.configuration
        }
    }
    static func hasNonEmptyDeviceList(_ object: NSObject, key: String) -> Bool {
        guard object.responds(to: NSSelectorFromString(key)) else { return false }
        guard let devices = object.value(forKey: key) as? [Any] else { return true }
        return !devices.isEmpty
    }
    /// Review the constructed objects, including their bindings, before framework validation.
    public static func validate(_ bound: BoundConfiguration, spec: VmSpec) throws {
        let c = bound.configuration
        guard (spec.role == .extract) == (spec.mode == .readOnlyExtract),
              spec.role != .browserThin || (spec.mode == .run && spec.disks.filter({ $0.role == "rootfs" }).count == 1 && !spec.disks.contains(where: { $0.role == "tools" })),
              c.networkDevices.isEmpty, c.directorySharingDevices.isEmpty,
              c.audioDevices.isEmpty, c.consoleDevices.isEmpty, c.serialPorts.isEmpty,
              c.memoryBalloonDevices.isEmpty, c.graphicsDevices.isEmpty,
              c.keyboards.isEmpty, c.pointingDevices.isEmpty,
              c.platform is VZGenericPlatformConfiguration,
              c.socketDevices.count == 1, c.socketDevices[0] is VZVirtioSocketDeviceConfiguration,
              c.entropyDevices.count == 1, c.entropyDevices[0] is VZVirtioEntropyDeviceConfiguration,
              c.cpuCount == spec.role.cpuCount, c.memorySize == spec.role.memorySize,
              let boot = c.bootLoader as? VZLinuxBootLoader,
              boot.kernelURL == bound.kernel, boot.initialRamdiskURL == bound.initrd,
              boot.commandLine == bound.commandLine,
              c.storageDevices.count == spec.disks.count, bound.disks.count == spec.disks.count else {
            throw VmFailure.configuration
        }
        if hasNonEmptyDeviceList(c, key: "usbControllers")
            || hasNonEmptyDeviceList(c, key: "customVirtioDevices") {
            throw VmFailure.configuration
        }
        for (index, device) in c.storageDevices.enumerated() {
            guard device is VZVirtioBlockDeviceConfiguration,
                  let attachment = device.attachment as? VZDiskImageStorageDeviceAttachment,
                  attachment.url == bound.disks[index],
                  attachment.isReadOnly == spec.disks[index].readOnly,
                  spec.mode != .readOnlyExtract || attachment.isReadOnly else { throw VmFailure.configuration }
        }
    }
}

/// Reserved asynchronous opens and connected objects share one capacity budget.
public final class ConnectionTable<Value> {
    private let generation: UInt64
    private var pending: Set<UInt64> = []
    private var active: [UInt64: Value] = [:]
    private var revoked = false
    public init(generation: UInt64) { self.generation = generation }
    public var count: Int { pending.count + active.count }
    public func reserve(_ id: UInt64, generation: UInt64) throws {
        guard !revoked, generation == self.generation, count < 32,
              !pending.contains(id), active[id] == nil else { throw VmFailure.capacity }
        pending.insert(id)
    }
    public func complete(_ id: UInt64, generation: UInt64, value: Value) throws {
        guard !revoked, generation == self.generation, pending.remove(id) != nil else {
            throw VmFailure.connection
        }
        active[id] = value
    }
    public func cancel(_ id: UInt64) { pending.remove(id) }
    @discardableResult public func release(_ id: UInt64, generation: UInt64) throws -> Value {
        guard generation == self.generation, let value = active.removeValue(forKey: id) else {
            throw VmFailure.connection
        }
        return value
    }
    public func revoke() -> [Value] {
        revoked = true
        pending.removeAll()
        let values = Array(active.values)
        active.removeAll()
        return values
    }
}
