import CryptoKit
import Darwin
import Foundation
import XCTest
@testable import AtomiumVmCore

final class ArtifactCloneTests: XCTestCase {
    private var roots: [URL] = []
    private func root(parent: URL = URL(fileURLWithPath: "/tmp")) throws -> URL {
        let root = parent.appendingPathComponent("artifact-clone-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                               attributes: [.posixPermissions: 0o700])
        roots.append(root)
        return root
    }
    override func tearDownWithError() throws {
        for root in roots { try FileManager.default.removeItem(at: root) }
        roots.removeAll()
    }
    private func fixture(_ parent: URL) throws -> ArtifactSpec {
        let source = parent.appendingPathComponent("source")
        let bytes = Data(repeating: 7, count: 3 * 65536)
        try bytes.write(to: source)
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: source.path)
        return .init(path: source.path, sha256: SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined())
    }
    func testCloneIsIndependentAndRejectsExistingOrChangedArtifacts() throws {
        let parent = try root()
        let artifact = try fixture(parent)
        let store = try ArtifactStore(parent: parent)
        let sealed = try store.seal(artifact, name: "kernel")
        defer { store.cleanup() }
        var source = stat()
        var target = stat()
        XCTAssertEqual(lstat(artifact.path, &source), 0)
        XCTAssertEqual(lstat(sealed.path, &target), 0)
        XCTAssertNotEqual(source.st_ino, target.st_ino)
        XCTAssertEqual(target.st_nlink, 1)
        XCTAssertEqual(target.st_mode & 0o777, 0o400)
        try store.verifyBinding(sealed)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: artifact.path)
        try Data(repeating: 9, count: 3 * 65536).write(to: URL(fileURLWithPath: artifact.path))
        XCTAssertEqual(try Data(contentsOf: sealed), Data(repeating: 7, count: 3 * 65536))
        let second = try fixture(try root())
        XCTAssertThrowsError(try store.seal(second, name: "kernel"))
        XCTAssertThrowsError(try store.seal(second, name: "../escape"))
        let bad = try fixture(try root())
        let changed = ArtifactSpec(path: bad.path, sha256: String(repeating: "0", count: 64))
        XCTAssertThrowsError(try store.seal(changed, name: "bad"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.directory.appendingPathComponent("bad").path))
    }
    func testCancellationRemovesAClonedDestination() throws {
        let parent = try root()
        let artifact = try fixture(parent)
        let store = try ArtifactStore(parent: parent)
        defer { store.cleanup() }
        var polls = 0
        XCTAssertThrowsError(try store.seal(artifact, name: "cancelled", cancelled: {
            polls += 1
            return polls == 7
        }))
        XCTAssertGreaterThanOrEqual(polls, 7)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.directory.appendingPathComponent("cancelled").path))
    }
    func testCrossVolumeFallback() throws {
        let path = ProcessInfo.processInfo.environment["ATOMIUM_TEST_OTHER_VOLUME"]
        try XCTSkipIf(path == nil, "Set ATOMIUM_TEST_OTHER_VOLUME for the two-volume acceptance")
        let sourceRoot = try root()
        let destinationRoot = try root(parent: URL(fileURLWithPath: try XCTUnwrap(path)))
        let artifact = try fixture(sourceRoot)
        let store = try ArtifactStore(parent: destinationRoot)
        defer { store.cleanup() }
        var source = stat()
        var parent = stat()
        XCTAssertEqual(lstat(sourceRoot.path, &source), 0)
        XCTAssertEqual(lstat(destinationRoot.path, &parent), 0)
        XCTAssertNotEqual(source.st_dev, parent.st_dev)
        let sealed = try store.seal(artifact, name: "kernel")
        XCTAssertEqual(try Data(contentsOf: sealed), try Data(contentsOf: URL(fileURLWithPath: artifact.path)))
        try store.verifyBinding(sealed)
    }
}
