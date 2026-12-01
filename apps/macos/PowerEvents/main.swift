/// infraternal-power-events: tells the infraternal agent when this Mac sleeps, wakes
/// or changes its network path (#580).
///
/// The agent starts it and owns it. It prints one line per event, the event's name
/// (`sleep`, `wake` or `path`) and the time in milliseconds since the Unix epoch,
/// and nothing else. It takes no input: it reads its standard input only to notice
/// that the agent closed it, and then exits. It needs no entitlements.

import AppKit
import Network

/// Writes one event line; exits when nobody reads any more.
func emit(_ name: String) {
    let millis = Int64(Date().timeIntervalSince1970 * 1000)
    let line = "\(name) \(millis)\n"
    if line.withCString({ write(STDOUT_FILENO, $0, strlen($0)) }) < 0 { exit(0) }
}

// A closed pipe ends the process through the failed write, not through a signal.
signal(SIGPIPE, SIG_IGN)

// The agent holds our standard input open; its end means the agent is gone.
Thread.detachNewThread {
    var byte: UInt8 = 0
    while true {
        let count = read(STDIN_FILENO, &byte, 1)
        if count == 0 || (count < 0 && errno != EINTR) { exit(0) }
    }
}

/// Where macOS posts that it is about to sleep or has woken.
let workspace = NSWorkspace.shared.notificationCenter
workspace.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in
    emit("sleep")
}
workspace.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in
    emit("wake")
}

/// What of a network path matters here: whether it is usable, and through what.
func summary(_ path: NWPath) -> String {
    let interfaces = path.availableInterfaces.map(\.name).sorted().joined(separator: ",")
    let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")
    return "\(path.status) \(interfaces) \(gateways)"
}

/// The path as last reported; the first report is the state at start, not a change.
var last: String?
/// Watches the network path for as long as the helper runs.
let monitor = NWPathMonitor()
monitor.pathUpdateHandler = { path in
    let now = summary(path)
    if let before = last, before != now { emit("path") }
    last = now
}
monitor.start(queue: .main)

RunLoop.main.run()
