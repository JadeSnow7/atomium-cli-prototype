import Darwin
import Foundation
import VmWire

public enum VmFailure: Error { case protocolViolation, artifact, configuration, capacity, connection }
public enum VmMode: String, Codable, Sendable { case run, readOnlyExtract = "read_only_extract" }
public struct ArtifactSpec: Codable, Sendable { public let path: String; public let sha256: String }
public struct DiskSpec: Codable, Sendable {
    public let role: String
    public let path: String
    public let readOnly: Bool
    public let generation: UInt64
    public let initialize: Bool
    public let sha256: String?
    enum CodingKeys: String, CodingKey { case role, path, readOnly = "read_only", generation, initialize, sha256 }
}
public enum VmRole: String, Codable, Sendable {
    case probe, extract, standard, heavy, browserThin = "browser_thin"
    var cpuCount: Int {
        switch self { case .browserThin: return 2; default: return 1 }
    }
    var memorySize: UInt64 {
        switch self {
        case .probe, .extract: return 256 << 20
        case .standard: return 512 << 20
        case .heavy: return 1536 << 20
        case .browserThin: return 2048 << 20
        }
    }
}
public struct VmSpec: Codable, Sendable {
    public let role: VmRole
    public let mode: VmMode
    public let generation: UInt64
    public let kernel: ArtifactSpec
    public let initrd: ArtifactSpec
    public let disks: [DiskSpec]
    public init(role: VmRole, mode: VmMode, generation: UInt64, kernel: ArtifactSpec, initrd: ArtifactSpec, disks: [DiskSpec]) {
        self.role = role; self.mode = mode; self.generation = generation; self.kernel = kernel; self.initrd = initrd; self.disks = disks
    }
}
public struct HostMessage: Decodable, Sendable {
    public let type: String
    public let spec: VmSpec?
    public let connID: UInt64?
    public let purpose: String?
    enum CodingKeys: String, CodingKey { case type, spec, connID = "conn_id", purpose }
}
public struct HostEnvelope: Decodable, Sendable {
    public let version: UInt32
    public let generation: UInt64
    public let message: HostMessage
}
private struct Reply: Encodable {
    let version = 1
    let generation: UInt64
    let message: Message
    struct Message: Encodable {
        let type: String
        let connID: UInt64?
        let purpose: String?
        enum CodingKeys: String, CodingKey { case type, connID = "conn_id", purpose }
    }
}
public final class ControlWire: @unchecked Sendable {
    public let fd: Int32
    private let writer = NSLock()
    public init(fd: Int32) throws {
        guard vm_wire_prepare(fd) == 0 else { throw VmFailure.protocolViolation }
        self.fd = fd
    }
    public func receive() throws -> HostEnvelope {
        var bytes = [UInt8](repeating: 0, count: 65536)
        var count = 0
        guard vm_wire_receive(fd, &bytes, bytes.count, &count) == 0 else { throw VmFailure.protocolViolation }
        let data = Data(bytes.prefix(count))
        try Self.validateSchema(data)
        let result = try JSONDecoder().decode(HostEnvelope.self, from: data)
        guard result.version == 1, result.generation > 0 else { throw VmFailure.protocolViolation }
        return result
    }
    static func validateSchema(_ data: Data) throws {
        func object(_ value: Any?, required: Set<String>, optional: Set<String> = []) throws -> [String: Any] {
            guard let value = value as? [String: Any], required.isSubset(of: Set(value.keys)),
                  Set(value.keys).isSubset(of: required.union(optional)) else { throw VmFailure.protocolViolation }
            return value
        }
        let envelope = try object(JSONSerialization.jsonObject(with: data), required: ["version", "generation", "message"])
        guard let message = envelope["message"] as? [String: Any], let type = message["type"] as? String else {
            throw VmFailure.protocolViolation
        }
        switch type {
        case "boot":
            _ = try object(message, required: ["type", "spec"])
            let spec = try object(message["spec"], required: ["role", "mode", "generation", "kernel", "initrd", "disks"])
            _ = try object(spec["kernel"], required: ["path", "sha256"])
            _ = try object(spec["initrd"], required: ["path", "sha256"])
            guard let disks = spec["disks"] as? [Any], disks.count <= 5 else { throw VmFailure.protocolViolation }
            for disk in disks {
                _ = try object(disk, required: ["role", "path", "read_only", "generation", "initialize"], optional: ["sha256"])
            }
        case "open": _ = try object(message, required: ["type", "conn_id", "purpose"])
        case "release": _ = try object(message, required: ["type", "conn_id"])
        case "stop", "inspect_policy": _ = try object(message, required: ["type"])
        default: throw VmFailure.protocolViolation
        }
    }
    public func send(_ type: String, generation: UInt64, connID: UInt64? = nil,
                     purpose: String? = nil, right: Int32 = -1) throws {
        guard (type == "connected") == (right >= 0) else { throw VmFailure.protocolViolation }
        let body = try JSONEncoder().encode(Reply(generation: generation,
            message: .init(type: type, connID: connID, purpose: purpose)))
        writer.lock()
        defer { writer.unlock() }
        let result = body.withUnsafeBytes { bytes in
            vm_wire_send(fd, bytes.bindMemory(to: UInt8.self).baseAddress, body.count, right)
        }
        guard result == 0 else { throw VmFailure.connection }
    }
    public func disconnect() { shutdown(fd, SHUT_RDWR) }
}
