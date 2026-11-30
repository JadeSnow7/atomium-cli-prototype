import AtomiumVmCore
import Darwin
import Foundation
signal(SIGPIPE, SIG_IGN)
do {
    let host = try VmHost()
    host.run()
    withExtendedLifetime(host) { dispatchMain() }
} catch {
    fputs("vm_host_control_rejected\n", stderr)
    exit(1)
}
