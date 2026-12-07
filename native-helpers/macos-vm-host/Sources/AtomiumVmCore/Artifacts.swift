import CryptoKit
import Darwin
import Foundation

/// Owns the copies that VZ's URL APIs reopen. Originals are never reopened after verification.
public final class ArtifactStore: @unchecked Sendable {
    public let directory: URL
    private var held: [Int32] = []
    private struct Binding {
        let fd: Int32
        let device: dev_t
        let inode: ino_t
        let permissions: mode_t
    }
    private var bindings: [String: Binding] = [:]
    private var identities: Set<String> = []
    private var cleaned = false
    public init(parent: URL) throws {
        let parentFD = Darwin.open(parent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parentFD >= 0 else { throw VmFailure.artifact }
        defer { close(parentFD) }
        var info = stat()
        guard fstat(parentFD, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw VmFailure.artifact
        }
        var template = Array(parent.appendingPathComponent("vm-artifacts-XXXXXX").path.utf8CString)
        guard let result = mkdtemp(&template) else { throw VmFailure.artifact }
        directory = URL(fileURLWithPath: String(cString: result), isDirectory: true)
        held.append(parentFD)
        // Keep the verified directory alive across every framework URL reopen.
        let copy = fcntl(parentFD, F_DUPFD_CLOEXEC, 0)
        guard copy >= 0 else { held.removeAll(); throw VmFailure.artifact }
        held[0] = copy
    }
    deinit { cleanup() }
    public func cleanup() {
        guard !cleaned else { return }
        cleaned = true
        for fd in held { close(fd) }
        held.removeAll()
        bindings.removeAll()
        do { try FileManager.default.removeItem(at: directory) }
        catch { fputs("artifact_cleanup_failed\n", stderr) }
    }
    private func check(_ fd: Int32, limit: Int64, writable: Bool) throws {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == geteuid() || info.st_uid == 0, info.st_nlink == 1,
              info.st_size > 0, info.st_size <= limit,
              info.st_mode & 0o022 == 0, writable || info.st_mode & 0o222 == 0 else { throw VmFailure.artifact }
        let identity = "\(info.st_dev):\(info.st_ino)"
        guard identities.insert(identity).inserted else { throw VmFailure.artifact }
    }
    private func digest(_ fd: Int32, into output: Int32? = nil,
                        cancelled: () -> Bool) throws -> String {
        guard lseek(fd, 0, SEEK_SET) == 0 else { throw VmFailure.artifact }
        var digest = SHA256()
        var buffer = [UInt8](repeating: 0, count: 65536)
        var total: Int64 = 0
        while true {
            guard !cancelled() else { throw VmFailure.artifact }
            let count = read(fd, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw VmFailure.artifact }
            if count == 0 { break }
            total += Int64(count)
            guard total <= 1 << 30 else { throw VmFailure.artifact }
            digest.update(data: Data(buffer.prefix(count)))
            if let output {
                var offset = 0
                while offset < count {
                    let n = buffer.withUnsafeBytes { write(output, $0.baseAddress! + offset, count - offset) }
                    if n < 0 && errno == EINTR { continue }
                    guard n > 0 else { throw VmFailure.artifact }
                    offset += n
                }
            }
        }
        return digest.finalize().map { String(format: "%02x", $0) }.joined()
    }

    public func seal(_ artifact: ArtifactSpec, name: String,
                     cancelled: () -> Bool = { false }) throws -> URL {
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0") else {
            throw VmFailure.artifact
        }
        let fd = Darwin.open(artifact.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw VmFailure.artifact }
        defer { close(fd) }
        try check(fd, limit: 1 << 30, writable: false)
        guard try digest(fd, cancelled: cancelled) == artifact.sha256 else { throw VmFailure.artifact }
        let directoryFD = Darwin.open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directoryFD >= 0 else { throw VmFailure.artifact }
        defer { close(directoryFD) }
        var source = stat()
        var parent = stat()
        guard fstat(fd, &source) == 0, fstat(directoryFD, &parent) == 0,
              parent.st_uid == geteuid(), parent.st_mode & 0o077 == 0, !cancelled() else {
            throw VmFailure.artifact
        }
        var cloned = false
        if source.st_dev == parent.st_dev {
            if fclonefileat(fd, directoryFD, name, 0) == 0 {
                cloned = true
            } else if errno != EXDEV && errno != ENOTSUP {
                throw VmFailure.artifact
            }
        }
        let url = directory.appendingPathComponent(name)
        let flags = cloned ? O_RDONLY : O_WRONLY | O_CREAT | O_EXCL
        let target = openat(directoryFD, name, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard target >= 0 else {
            if cloned && unlinkat(directoryFD, name, 0) != 0 { fputs("artifact_cleanup_failed\n", stderr) }
            throw VmFailure.artifact
        }
        defer { close(target) }
        var sealed = stat()
        guard fstat(target, &sealed) == 0 else {
            if unlinkat(directoryFD, name, 0) != 0 { fputs("artifact_cleanup_failed\n", stderr) }
            throw VmFailure.artifact
        }
        var published = false
        defer {
            if !published {
                var current = stat()
                if fstatat(directoryFD, name, &current, AT_SYMLINK_NOFOLLOW) == 0,
                   current.st_dev == sealed.st_dev, current.st_ino == sealed.st_ino {
                    if unlinkat(directoryFD, name, 0) != 0 { fputs("artifact_cleanup_failed\n", stderr) }
                }
            }
        }
        guard source.st_dev != sealed.st_dev || source.st_ino != sealed.st_ino else { throw VmFailure.artifact }
        if !cloned {
            guard try digest(fd, into: target, cancelled: cancelled) == artifact.sha256 else {
                throw VmFailure.artifact
            }
        }
        guard fchmod(target, 0o400) == 0, fsync(target) == 0 else { throw VmFailure.artifact }
        let pinned = openat(directoryFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard pinned >= 0 else { throw VmFailure.artifact }
        do {
            var opened = stat()
            guard fstat(pinned, &opened) == 0,
                  sealed.st_dev == opened.st_dev, sealed.st_ino == opened.st_ino,
                  opened.st_nlink == 1, opened.st_uid == geteuid(), opened.st_mode & 0o777 == 0o400,
                  try digest(pinned, cancelled: cancelled) == artifact.sha256 else { throw VmFailure.artifact }
            try bind(url, fd: pinned, permissions: 0o400)
        } catch { close(pinned); throw error }
        published = true
        return url
    }
    public func workspace(_ disk: DiskSpec) throws -> URL {
        let url = URL(fileURLWithPath: disk.path)
        let parent = url.deletingLastPathComponent()
        let directoryFD = Darwin.open(parent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directoryFD >= 0 else { throw VmFailure.artifact }
        defer { close(directoryFD) }
        var info = stat()
        guard fstat(directoryFD, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw VmFailure.artifact
        }
        let fd = openat(directoryFD, url.lastPathComponent, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw VmFailure.artifact }
        do {
            try check(fd, limit: 1 << 30, writable: true)
            guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o177 == 0 else {
                throw VmFailure.artifact
            }
            try bind(url, fd: fd, permissions: info.st_mode & 0o777)
            return url
        } catch { close(fd); throw error }
    }
    private func bind(_ url: URL, fd: Int32, permissions: mode_t) throws {
        var info = stat()
        guard bindings[url.path] == nil, fstat(fd, &info) == 0 else { throw VmFailure.artifact }
        bindings[url.path] = Binding(fd: fd, device: info.st_dev, inode: info.st_ino, permissions: permissions)
        held.append(fd)
    }
    public func verifyBinding(_ url: URL) throws {
        var current = stat()
        var opened = stat()
        guard let binding = bindings[url.path], lstat(url.path, &current) == 0,
              fstat(binding.fd, &opened) == 0, current.st_mode & S_IFMT == S_IFREG,
              current.st_dev == binding.device, current.st_ino == binding.inode,
              opened.st_dev == binding.device, opened.st_ino == binding.inode,
              current.st_uid == geteuid(), current.st_nlink == 1,
              current.st_mode & 0o777 == binding.permissions else {
            throw VmFailure.artifact
        }
    }
}
