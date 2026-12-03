import Darwin
import Foundation
import Virtualization

private final class Cancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    func revoke() { lock.lock(); cancelled = true; lock.unlock() }
    var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }
    func admit(_ action: () -> Void) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !cancelled else { return false }
        action()
        return true
    }
}

public final class VmHost: NSObject, VZVirtualMachineDelegate, VZVirtioSocketListenerDelegate,
                           @unchecked Sendable {
    private let queue = DispatchQueue(label: "atomium.vm")
    private let output = DispatchQueue(label: "atomium.vm.control-output")
    private let wire: ControlWire
    private let cancellation = Cancellation()
    private let parent: pid_t
    private var monitor: (any DispatchSourceProcess)?
    private var vm: VZVirtualMachine?
    private var store: ArtifactStore?
    private var spec: VmSpec?
    private var connections: ConnectionTable<VZVirtioSocketConnection>?
    private var listeners: [VZVirtioSocketListener] = []
    private var nextIncoming: UInt64 = 1 << 63
    private var stopping = false
    private var closing = false
    private var starting = false
    private var notifyStopped = false
    private var terminationPending = false
    private var pendingReplies = 0
    private var stopDeadline: (any DispatchSourceTimer)?
    public init(fd: Int32 = 3) throws {
        wire = try ControlWire(fd: fd)
        parent = getppid()
        super.init()
    }
    public func run() {
        guard parent > 1, getppid() == parent else { terminate() }
        let source = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .global())
        source.setEventHandler { [self] in revoke() }
        monitor = source
        source.resume()
        // Check again after registration so an exit during setup cannot strand a VM.
        if getppid() != parent || kill(parent, 0) != 0 { revoke() }
        DispatchQueue.global().async { [self] in
            do {
                while !cancellation.isCancelled {
                    let frame = try wire.receive()
                    // At most one decoded request awaits the VZ queue.
                    queue.sync { command(frame) }
                }
            } catch { revoke() }
        }
    }
    private func revoke() {
        cancellation.revoke()
        wire.disconnect()
        queue.async { [self] in stop() }
    }
    private func reply(_ type: String, id: UInt64? = nil, purpose: String? = nil,
                       right: Int32 = -1, terminateAfter: Bool = false) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard pendingReplies < 64 else { stop(); return }
        pendingReplies += 1
        let generation = spec?.generation ?? 0
        let copied = right >= 0 ? fcntl(right, F_DUPFD_CLOEXEC, 0) : -1
        if right >= 0 && copied < 0 { stop(); return }
        if terminateAfter { closing = true }
        // The VZ queue never waits for the daemon to drain its control socket.
        output.async { [self] in
            defer {
                if copied >= 0 { close(copied) }
                queue.async { [self] in pendingReplies -= 1 }
            }
            do {
                try wire.send(type, generation: generation, connID: id, purpose: purpose, right: copied)
                if terminateAfter { queue.async { [self] in stop(notify: true) } }
            } catch { queue.async { [self] in stop() } }
        }
    }
    private func command(_ frame: HostEnvelope) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard !stopping, !closing, !cancellation.isCancelled else { return }
        if spec == nil {
            // A revoked reservation can send Stop before the first Boot reaches this queue.
            if frame.message.type == "stop" {
                stopping = true
                output.async { [self] in
                    do { try wire.send("stopped", generation: frame.generation) }
                    catch { queue.async { [self] in terminate(status: 1) }; return }
                    queue.async { [self] in terminate() }
                }
                return
            }
            guard frame.message.type == "boot", let boot = frame.message.spec,
                  boot.generation == frame.generation else { stop(); return }
            spec = boot
            starting = true
            do {
                let artifacts = try ArtifactStore(parent: URL(fileURLWithPath: boot.kernel.path).deletingLastPathComponent())
                store = artifacts
                DispatchQueue.global().async { [self] in
                    let result = Result { try VmConfiguration.prepare(boot, store: artifacts,
                        cancelled: { self.cancellation.isCancelled }) }
                    queue.async { [self] in finishPreparation(result, boot: boot, artifacts: artifacts) }
                }
            } catch { starting = false; reply("rejected", terminateAfter: true) }
            return
        }
        guard frame.generation == spec?.generation else { stop(); return }
        switch frame.message.type {
        case "inspect_policy":
            guard let vm, let spec, let bound = bootConfiguration, vm.state == .running,
                  vm.networkDevices.isEmpty, vm.directorySharingDevices.isEmpty, vm.consoleDevices.isEmpty,
                  vm.graphicsDevices.isEmpty, vm.memoryBalloonDevices.isEmpty,
                  vm.socketDevices.count == 1, vm.socketDevices[0] is VZVirtioSocketDevice else {
                reply("rejected"); return
            }
            if VmConfiguration.hasNonEmptyDeviceList(vm, key: "usbControllers")
                || VmConfiguration.hasNonEmptyDeviceList(vm, key: "customVirtioDevices") {
                reply("rejected"); return
            }
            guard (spec.mode == .readOnlyExtract ? listeners.isEmpty : listeners.count == 2) else { reply("rejected"); return }
            do {
                try VmConfiguration.challengeDevicePolicy(bound, spec: spec)
                reply("policy_verified")
            } catch { reply("rejected") }
        case "open":
            guard !starting, let id = frame.message.connID, id < 1 << 63,
                  let purpose = frame.message.purpose, ["control", "storage"].contains(purpose),
                  let device = vm?.socketDevices.first as? VZVirtioSocketDevice,
                  let table = connections, let generation = spec?.generation else { stop(); return }
            do { try table.reserve(id, generation: generation) }
            catch { reply("rejected"); return }
            device.connect(toPort: purpose == "control" ? 7001 : 7004) { [self] result in
                switch result {
                case .success(let connection):
                    guard !stopping else { shutdown(connection.fileDescriptor, SHUT_RDWR); return }
                    do {
                        try table.complete(id, generation: generation, value: connection)
                        reply("connected", id: id, purpose: purpose, right: connection.fileDescriptor)
                    } catch { shutdown(connection.fileDescriptor, SHUT_RDWR); stop() }
                case .failure:
                    table.cancel(id)
                    if !stopping { reply("rejected") }
                }
            }
        case "release":
            guard let id = frame.message.connID, let generation = spec?.generation,
                  let table = connections else { stop(); return }
            do {
                let connection = try table.release(id, generation: generation)
                shutdown(connection.fileDescriptor, SHUT_RDWR)
                reply("released", id: id)
            } catch { stop() }
        case "stop": stop(notify: true)
        default: stop()
        }
    }
    private var bootConfiguration: BoundConfiguration?
    private func finishPreparation(_ result: Result<PreparedArtifacts, any Error>, boot: VmSpec, artifacts: ArtifactStore) {
        dispatchPrecondition(condition: .onQueue(queue))
        if stopping || cancellation.isCancelled {
            starting = false
            if !stopping { stop() }
            stopMachine()
            return
        }
        do {
            let config = try VmConfiguration.build(boot, artifacts: result.get(), store: artifacts)
            bootConfiguration = config
            connections = ConnectionTable(generation: boot.generation)
            let machine = VZVirtualMachine(configuration: config.configuration, queue: queue)
            machine.delegate = self
            vm = machine
            if boot.mode == .run {
                guard let device = machine.socketDevices.first as? VZVirtioSocketDevice else { throw VmFailure.configuration }
                for port: UInt32 in [7002, 7003] {
                    let listener = VZVirtioSocketListener()
                    listener.delegate = self
                    listeners.append(listener)
                    device.setSocketListener(listener, forPort: port)
                }
            }
            let admitted = cancellation.admit {
                machine.start { [self] result in
                    starting = false
                    if stopping || cancellation.isCancelled {
                        if !stopping { stop() }
                        stopMachine()
                        return
                    }
                    switch result {
                    case .success: reply("started")
                    case .failure: reply("rejected", terminateAfter: true)
                    }
                }
            }
            if !admitted { starting = false; stop() }
        } catch { starting = false; reply("rejected", terminateAfter: true) }
    }
    public func listener(_ listener: VZVirtioSocketListener,
                         shouldAcceptNewConnection connection: VZVirtioSocketConnection,
                         from socketDevice: VZVirtioSocketDevice) -> Bool {
        dispatchPrecondition(condition: .onQueue(queue))
        guard !stopping, !closing, !cancellation.isCancelled, spec?.mode == .run,
              [7002, 7003].contains(connection.destinationPort),
              let generation = spec?.generation, let table = connections else { return false }
        let id = nextIncoming
        guard id < UInt64.max else { return false }
        nextIncoming += 1
        do {
            try table.reserve(id, generation: generation)
            try table.complete(id, generation: generation, value: connection)
            reply("connected", id: id, purpose: connection.destinationPort == 7002 ? "gateway" : "portal",
                  right: connection.fileDescriptor)
            return !stopping
        } catch { return false }
    }
    private func stop(notify: Bool = false) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard !stopping else { return }
        stopping = true
        cancellation.revoke()
        notifyStopped = notify
        for connection in connections?.revoke() ?? [] { shutdown(connection.fileDescriptor, SHUT_RDWR) }
        listeners.removeAll()
        if !notify { wire.disconnect() }
        let deadline = DispatchSource.makeTimerSource(queue: .global())
        deadline.schedule(deadline: .now() + .seconds(4))
        deadline.setEventHandler { _exit(1) }
        stopDeadline = deadline
        deadline.resume()
        if !starting { stopMachine() }
    }
    private func stopMachine() {
        guard let vm else { finishStopped(); return }
        if vm.state == .stopped { finishStopped(); return }
        if vm.state == .error { finishStopped(status: 1); return }
        guard vm.canStop else { return }
        vm.stop { [self] error in finishStopped(status: error == nil ? 0 : 1) }
    }
    private func finishStopped(status: Int32 = 0) {
        guard !terminationPending else { return }
        terminationPending = true
        if notifyStopped, status == 0 {
            let generation = spec?.generation ?? 0
            output.async { [self] in
                do { try wire.send("stopped", generation: generation) }
                catch { queue.async { [self] in terminate(status: 1) }; return }
                queue.async { [self] in terminate() }
            }
        } else { terminate(status: status) }
    }
    private func terminate(status: Int32 = 0) -> Never {
        store?.cleanup()
        exit(status)
    }
    public func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        if stopping { finishStopped() } else { stop() }
    }
    public func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) {
        if stopping { finishStopped(status: 1) } else { stop() }
    }
}
