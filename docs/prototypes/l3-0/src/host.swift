import Darwin
import Foundation
import Virtualization

final class Host: NSObject, VZVirtualMachineDelegate, VZVirtioSocketListenerDelegate,
  @unchecked Sendable
{
  let fd: Int32
  let vm: VZVirtualMachine
  var connections = [Int: VZVirtioSocketConnection]()
  weak var dropProbe: VZVirtioSocketConnection?
  var incoming = [Int: VZVirtioSocketConnection]()
  var listeners = [VZVirtioSocketListener]()
  var nextIncoming = 0
  var device: VZVirtioSocketDevice { vm.socketDevices[0] as! VZVirtioSocketDevice }
  init(_ args: [String]) throws {
    fd = Int32(args[1])!
    let config = VZVirtualMachineConfiguration()
    let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: "tmp/Image"))
    boot.initialRamdiskURL = URL(
      fileURLWithPath: args[2] == "minimal" ? "tmp/min.gz" : "tmp/initrd.gz")
    boot.commandLine = "console=hvc0 quiet panic=-1 rdinit=/init spike.mode=" + args[2]
    config.bootLoader = boot
    config.cpuCount = 1
    config.memorySize = UInt64(args[3])! << 20
    config.networkDevices = []
    config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    let console = VZVirtioConsoleDeviceSerialPortConfiguration()
    console.attachment = VZFileHandleSerialPortAttachment(
      fileHandleForReading: nil, fileHandleForWriting: .standardError)
    config.serialPorts = [console]
    for path in args.dropFirst(4) {
      let readOnly = args[2] == "rescue" || path != "tmp/workspace.ext4"
      let block = try VZDiskImageStorageDeviceAttachment(
        url: URL(fileURLWithPath: path), readOnly: readOnly,
        cachingMode: .uncached, synchronizationMode: .full)
      config.storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: block))
    }
    try config.validate()
    vm = VZVirtualMachine(configuration: config)
    super.init()
    vm.delegate = self
  }
  func reply(_ s: String, _ sent: Int32 = -1) {
    if send_frame(fd, s, sent) < 0 { exit(81) }
  }
  func guestDidStop(_ virtualMachine: VZVirtualMachine) {
    print("GUEST_STOP")
    exit(0)
  }
  func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) {
    print("VM_STOP_ERROR", (error as NSError).code)
    exit(82)
  }
  func listener(
    _ listener: VZVirtioSocketListener, shouldAcceptNewConnection c: VZVirtioSocketConnection,
    from socketDevice: VZVirtioSocketDevice
  ) -> Bool {
    let key = nextIncoming
    nextIncoming += 1
    incoming[key] = c
    let port = c.destinationPort
    let sock = c.fileDescriptor
    DispatchQueue.global().async { [self] in
      let status = port == 7000 ? ready_exchange(sock) : bridge_gateway(sock)
      DispatchQueue.main.async { [self] in
        incoming[key] = nil
        if port == 7000 && status == 0 {
          print("READY")
          fflush(nil)
        }
      }
    }
    return true
  }
  func command(_ line: String) {
    let parts = line.split(separator: " ")
    switch parts.first {
    case "open":
      let id = Int(parts[1])!
      let hold = parts[2] == "hold"
      device.connect(toPort: 7001) { [self] result in
        switch result {
        case .success(let conn):
          if hold {
            connections[id] = conn
            reply("held \(conn.fileDescriptor)", conn.fileDescriptor)
          } else {
            dropProbe = conn
            let copy = dup(conn.fileDescriptor)
            if copy < 0 { exit(83) }
            reply("sent", copy)
            close(copy)
          }
        case .failure(let e): reply("error \((e as NSError).code)")
        }
      }
    case "release":
      let id = Int(parts[1])!
      guard connections.removeValue(forKey: id) != nil else {
        reply("missing")
        return
      }
      reply("released")
    case "barrier": reply(dropProbe == nil ? "deallocated" : "alive")
    default: reply("bad-command")
    }
  }
  func run() {
    for port: UInt32 in [7000, 7002] {
      let l = VZVirtioSocketListener()
      l.delegate = self
      listeners.append(l)
      device.setSocketListener(l, forPort: port)
    }
    vm.start { result in
      if case .failure(let e) = result {
        print("START_ERROR", (e as NSError).code)
        exit(84)
      }
    }
    DispatchQueue.global().async { [self] in
      var buffer = [CChar](repeating: 0, count: 256)
      while true {
        var received: Int32 = -1
        if receive_frame(fd, &buffer, 256, &received) < 0 { exit(85) }
        if received >= 0 {
          close(received)
          exit(86)
        }
        let line = String(
          decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
        DispatchQueue.main.async { [self] in command(line) }
      }
    }
  }
}
signal(SIGPIPE, SIG_IGN)
do {
  let host = try Host(CommandLine.arguments)
  host.run()
  withExtendedLifetime(host) { dispatchMain() }
} catch {
  print("CONFIG_ERROR", (error as NSError).domain, (error as NSError).code)
  exit(87)
}
