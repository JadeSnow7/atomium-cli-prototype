import AtomiumVmCore
import Darwin
import Foundation
// The host runs this child only against its own descriptor table during P08.
if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--probe-child-fd" {
    guard let fd = Int32(CommandLine.arguments[2]), fd > 2 else { exit(1) }
    if fcntl(fd, F_GETFD) < 0 { exit(errno == EBADF ? 3 : 1) }
    var address = sockaddr()
    var length = socklen_t(MemoryLayout.size(ofValue: address))
    exit(getpeername(fd, &address, &length) == 0 ? 0 : 1)
}
signal(SIGPIPE, SIG_IGN)
do {
    let host = try VmHost()
    host.run()
    withExtendedLifetime(host) { dispatchMain() }
} catch {
    fputs("vm_host_control_rejected\n", stderr)
    exit(1)
}
