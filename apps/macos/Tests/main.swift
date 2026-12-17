/// Tests of the Mac app's platform-free logic, run by `scripts/macos-app-test` (#580).
///
/// They use only temporary folders, the system shell and `osascript` without any
/// privilege, and send nothing to a network.

import AppKit
import Combine
import Foundation

/// Counts checks and names each failure.
final class Checks {
    /// How many checks held.
    private(set) var passed = 0
    /// How many checks or tests did not.
    private(set) var failed = 0
    /// The test being run, named in each failure.
    private var current = ""

    /// Runs one test; an error it throws is a failure.
    func test(_ name: String, _ body: () throws -> Void) {
        current = name
        do {
            try body()
        } catch {
            failed += 1
            print("FAIL \(name): \(error)")
        }
    }

    /// Counts one check and prints it when it does not hold.
    func expect(_ condition: Bool, _ what: String = "", line: Int = #line) {
        if condition {
            passed += 1
        } else {
            failed += 1
            print("FAIL \(current) line \(line) \(what)")
        }
    }

    /// A test that awaits the app model.
    @MainActor
    func asyncTest(_ name: String, _ body: @MainActor () async throws -> Void) async {
        current = name
        do {
            try await body()
        } catch {
            failed += 1
            print("FAIL \(name): \(error)")
        }
    }

    /// Checks that two values are equal, and shows both when not.
    func equal<T: Equatable>(_ left: T, _ right: T, line: Int = #line) {
        expect(left == right, "\(left) != \(right)", line: line)
    }
}

/// The one counter of this run.
let checks = Checks()

/// Events gathered by a task and read after it signalled.
final class Collected: @unchecked Sendable {
    /// The events, in the order they arrived.
    var events: [BridgeEvent?] = []
}

/// The event one line of command output stands for.
func event(_ json: String) -> BridgeEvent? { BridgeEvent(line: Data(json.utf8)) }

/// The status in a line, or `nil` for any other event.
func status(_ json: String) -> MacStatus? {
    if case let .status(status)? = event(json) { return status }
    return nil
}

/// A user-mode status with the given mesh facts.
func joined(running: Bool = true, mesh: String) -> MacStatus {
    status("""
    {"event":"status","version":"0.1.0","install":"user","helper":"current","server":"https://w.example",
     "host":"abc","agent":{"loaded":true,"running":\(running)},"current":true,"command":"/c","mesh":\(mesh),
     "local_network":"allowed","detail":null}
    """)!
}

/// The mesh part of a status line with these counts.
func mesh(signedIn: Bool, peers: Int, answering: Int, relayed: Int = 0, state: String = "On") -> String {
    """
    {"state":"\(state)","address":"100.64.0.2","signed_in":\(signedIn),"peers":\(peers),
     "answering":\(answering),"relayed":\(relayed)}
    """
}

/// Runs a program and returns its exit status and output.
func run(_ path: String, _ arguments: [String]) throws -> (Int32, String) {
    let process = Process()
    let output = Pipe()
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = arguments
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    let data = try output.fileHandleForReading.readToEnd() ?? Data()
    process.waitUntilExit()
    return (process.terminationStatus, String(decoding: data, as: UTF8.self))
}

/// A new, empty folder under the temporary directory.
func temporaryFolder() throws -> URL {
    let folder = FileManager.default.temporaryDirectory
        .appendingPathComponent("infraternal-app-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    return folder
}

checks.test("events decode, and anything else is ignored") {
    checks.equal(event(#"{"event":"step","step":"joining"}"#), .step("joining"))
    checks.equal(
        event(#"{"event":"done","result":"reachable","server":"https://w.example"}"#),
        .done(result: "reachable", server: "https://w.example")
    )
    checks.equal(
        event(#"{"event":"failed","code":"expired","detail":null}"#),
        .failed(code: "expired", detail: nil)
    )
    for noise in ["", "{}", "infraternal: note", #"{"event":"other"}"#, #"{"ok":true}"#, #"{"event":"done"}"#] {
        checks.equal(event(noise), nil)
    }
}

checks.test("only an HTTPS approval page is accepted") {
    let line = #"{"event":"approval","link":"https://w.example/a#c","machine_key":"ab cd","expires_in":600}"#
    guard case let .approval(approval)? = event(line) else { return checks.expect(false) }
    checks.equal(approval.machineKey, "ab cd")
    checks.equal(approval.link.host, "w.example")
    for link in ["http://w.example/a", "file:///tmp/x", "infraternal://x", "https:/nohost"] {
        checks.equal(event(#"{"event":"approval","link":"\#(link)","machine_key":"a"}"#), nil)
    }
}

checks.test("lines split across reads and overlong lines are dropped") {
    var splitter = LineSplitter()
    checks.equal(splitter.add(Data("one\ntw".utf8)), [Data("one".utf8)])
    checks.equal(splitter.add(Data("o\n\n".utf8)), [Data("two".utf8)])
    checks.equal(splitter.add(Data(repeating: 0x61, count: LineSplitter.longest + 10)), [])
    checks.equal(splitter.add(Data("tail\nnext\n".utf8)), [Data("next".utf8)])
}

checks.test("the app's verbs run under the command's app entry") {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let command = folder.appendingPathComponent("answers")
    // Answers only the app entry, the way the real command does.
    let script = #"#!/bin/sh\n[ "$1" = __app ] || exit 2\nshift\necho "{\"event\":\"done\",\"result\":\"$1 $2\"}"\n"#
    try Data(script.replacingOccurrences(of: "\\n", with: "\n").utf8).write(to: command)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: command.path)
    let stream = try BridgeRun.app(command: command, ["check", "https://w.example"]).lines()
    let done = DispatchSemaphore(value: 0)
    let read = Collected()
    Task.detached {
        for await line in stream { read.events.append(BridgeEvent(line: line)) }
        done.signal()
    }
    checks.expect(done.wait(timeout: .now() + 20) == .success, "the stream never ended")
    checks.equal(read.events, [.done(result: "check https://w.example", server: nil)])
}

checks.test("only a recent handshake counts as connected") {
    checks.equal(
        Standing(joined(mesh: mesh(signedIn: true, peers: 2, answering: 0))).headline,
        "Signed in, no peer path yet"
    )
    let connected = Standing(joined(mesh: mesh(signedIn: true, peers: 3, answering: 1, relayed: 1)))
    checks.equal(connected.headline, "Connected to 1 of 3 peers")
    checks.equal(connected.tone, .good)
    checks.expect(connected.explanation.contains("1 through a relay"))
    checks.equal(
        Standing(joined(mesh: mesh(signedIn: false, peers: 3, answering: 3))).headline,
        "Connecting to the server"
    )
    checks.equal(Standing(joined(mesh: "null")).headline, "Starting")
    checks.equal(Standing(joined(running: false, mesh: "null")).headline, "Not running")
    checks.equal(
        Standing(joined(mesh: mesh(signedIn: true, peers: 1, answering: 1, state: "Off"))).headline,
        "Mesh is off"
    )
}

checks.test("the last wake is shown with the time its first peer took") {
    func row(_ recovery: String) -> (label: String, value: String)? {
        let mesh = mesh(signedIn: true, peers: 2, answering: 2)
            .replacingOccurrences(of: "\"relayed\":", with: "\"recovery\":\(recovery),\"relayed\":")
        return joined(mesh: mesh).mesh?.recovery?.row
    }
    let woke = row("{\"start\":{\"at\":1,\"first_peer_ms\":300,\"after_change_ms\":300},"
        + "\"wake\":{\"at\":2,\"first_peer_ms\":450,\"after_change_ms\":150}}")
    checks.equal(woke?.label, "Last wake")
    checks.equal(woke?.value, "First peer in 450 ms (150 ms after the network)")
    let start = row("{\"start\":{\"at\":1,\"first_peer_ms\":null,\"after_change_ms\":null}}")
    checks.equal(start?.label, "Last start")
    checks.equal(start?.value, "No peer has answered yet")
    checks.equal(joined(mesh: mesh(signedIn: true, peers: 1, answering: 1)).mesh?.recovery?.row?.label, nil)
}

checks.test("a pending update or a newer install is never shown as simply connected") {
    func pending(_ value: String) -> Standing {
        let json = """
        {"event":"status","version":"0.1.0","install":"user","helper":"current","server":"https://w.example",
         "host":"abc","agent":{"loaded":true,"running":true},"current":false,"pending":"\(value)",
         "command":"/c","mesh":\(mesh(signedIn: true, peers: 3, answering: 2)),"local_network":null,"detail":null}
        """
        return Standing(status(json)!)
    }
    let update = pending("update")
    checks.equal(update.headline, "Update pending")
    checks.equal(update.tone, .attention)
    checks.expect(update.explanation.contains("Connected to 2 of 3 peers"), update.explanation)
    let newer = pending("newer_installed")
    checks.equal(newer.headline, "This app is older")
    checks.equal(newer.tone, .attention)
    checks.expect(newer.explanation.contains("Download the newest app"), newer.explanation)
    checks.equal(pending("none").headline, "Connected to 2 of 3 peers")
}

checks.test("installs without a user-mode receipt never look connected") {
    for (install, headline) in [
        ("none", "Not set up"), ("system", "Managed from the command line"),
        ("removing", "Uninstall unfinished"), ("unfinished", "Setup unfinished"),
        ("unreadable", "Couldn't read this Mac's setup"),
    ] {
        let value = status("""
        {"event":"status","version":"1","install":"\(install)","helper":"none","server":null,"host":null,
         "agent":null,"current":null,"command":null,"mesh":null,"local_network":null,"detail":null}
        """)
        checks.equal(value.map { Standing($0).headline }, headline)
        checks.equal(value?.isJoined, false)
    }
}

checks.test("a typed host name means HTTPS, and failures name the fix") {
    checks.equal(Words.serverAddress(" workspace.example/ "), "https://workspace.example")
    checks.equal(Words.serverAddress("http://workspace.example"), "http://workspace.example")
    checks.equal(Words.serverAddress("   "), "")
    checks.expect(
        Words.failure(code: "joined_elsewhere", detail: "https://a", server: "https://b").contains("https://a")
    )
    checks.expect(Words.failure(code: "unreachable", detail: nil, server: "https://b").contains("https://b"))
    checks.expect(!Words.failure(code: "new-code", detail: nil, server: "").isEmpty)
    let terminal = Words.failure(code: "terminal_join", detail: nil, server: "https://b")
    checks.expect(terminal.contains("infraternal up https://b"))
    checks.expect(Words.joinInTerminal(server: "https://b").contains("infraternal up https://b"))
}

checks.test("the setup card says the join goes on in Terminal") {
    checks.equal(Words.setupNext, "Joining opens Terminal, which shows a link to approve from your browser.")
    checks.expect(!Words.setupNext.contains("passkey"), "the card still describes the in-app join")
    checks.expect(!Words.setupNext.contains("administrator"), "the card still describes the helper prompt")
}

checks.test("the Terminal join script runs the exact words and leaves nothing behind") {
    let folder = try temporaryFolder()
    let echo = folder.appendingPathComponent("echo words")
    try Data("#!/bin/sh\nprintf '%s\\n' \"$@\"\n".utf8).write(to: echo)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: echo.path)
    let marker = folder.appendingPathComponent("ran").path
    let tricky = "https://a 'b' \"c\" $(touch \(marker)) `touch \(marker)` \\ z;|&"
    let arguments = TerminalJoin.arguments(command: echo, server: tricky)
    checks.equal(arguments, [echo.path, "up", tricky])
    let own = folder.appendingPathComponent("private", isDirectory: true)
    try FileManager.default.createDirectory(at: own, withIntermediateDirectories: false)
    let script = own.appendingPathComponent("join.command")
    try Data(TerminalJoin.script(arguments).utf8).write(to: script)
    let (status, output) = try run("/bin/sh", [script.path])
    checks.equal(status, 0)
    checks.equal(output, "up\n\(tricky)\n")
    checks.expect(!FileManager.default.fileExists(atPath: script.path), "the script stayed")
    checks.expect(!FileManager.default.fileExists(atPath: own.path), "its folder stayed")
    checks.expect(!FileManager.default.fileExists(atPath: marker), "a word ran as shell syntax")
}

checks.test("the Mac name keeps the server's characters and falls back to Mac") {
    checks.equal(DeviceName.suggested(from: "Kay’s MacBook Pro", fallback: "Mac"), "Kays-MacBook-Pro")
    checks.equal(DeviceName.suggested(from: "💻", fallback: "Mac"), "Mac")
}

checks.test("shell words and AppleScript literals keep every character") {
    let tricky = "/tmp/a 'b' \"c\" $(touch x) `y` \\ z;|&"
    let (status, shell) = try run("/bin/sh", ["-c", "printf %s \(HelperInstall.quoted(tricky))"])
    checks.equal(status, 0)
    checks.equal(shell, tricky)
    let (scriptStatus, script) = try run("/usr/bin/osascript", ["-e", "return \(HelperInstall.literal(tricky))"])
    checks.equal(scriptStatus, 0)
    checks.equal(script, tricky + "\n")
}

checks.test("the requirement accepts only a plain team identifier") {
    checks.expect(HelperInstall.requirement(team: "ABCDE12345")?.contains("identifier \"kayg.infraternal\"") == true)
    for team in ["", "AB\"CD", "A B", "x\\y", "é"] {
        checks.equal(HelperInstall.requirement(team: team), nil)
    }
}

checks.test("a copy that fails the signature check is never run") {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let marker = folder.appendingPathComponent("ran")
    let command = folder.appendingPathComponent("it's a command")
    try Data("#!/bin/sh\n: > '\(marker.path)'\n".utf8).write(to: command)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: command.path)
    let requirement = HelperInstall.requirement(team: "ABCDE12345")!
    let shell = HelperInstall.shell(command: command.path, uid: 501, requirement: requirement)
    let (status, _) = try run("/bin/sh", ["-c", shell])
    checks.expect(status != 0, "unsigned copy must fail")
    checks.expect(!FileManager.default.fileExists(atPath: marker.path), "unsigned copy ran")
}

checks.test("the root step copies nothing through a link") {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let command = folder.appendingPathComponent("infraternal")
    try FileManager.default.createSymbolicLink(atPath: command.path, withDestinationPath: "/dev/zero")
    let requirement = HelperInstall.requirement(team: "ABCDE12345")!
    let started = Date()
    let (status, _) = try run("/bin/sh", ["-c", HelperInstall.shell(command: command.path, uid: 501, requirement: requirement)])
    checks.expect(status != 0, "a link must be refused")
    checks.expect(Date().timeIntervalSince(started) < 10, "the link was followed")
}

/// Runs the root step without privilege. The stand-in for the signature check
/// records how large the copy was.
func rootStep(source: URL, largest: Int) throws -> (status: Int32, copied: Int?) {
    let folder = try temporaryFolder()
    let record = folder.appendingPathComponent("copied")
    let verify = folder.appendingPathComponent("verify")
    // Called as: verify -R <requirement> <copy>.
    try Data("#!/bin/sh\n/usr/bin/stat -f %z \"$3\" > '\(record.path)'\nexit 1\n".utf8).write(to: verify)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: verify.path)
    var tools = HelperInstall.Tools()
    tools.workRoot = folder.path
    tools.verify = verify.path
    tools.asPerson = ""
    tools.largest = largest
    let shell = HelperInstall.shell(
        command: source.path, uid: getuid(), requirement: HelperInstall.requirement(team: "ABCDE12345")!,
        tools: tools
    )
    let (status, _) = try run("/bin/sh", ["-c", shell])
    let size = (try? String(contentsOf: record, encoding: .utf8))
        .flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
    // Nothing of the copy stays behind.
    let left = try FileManager.default.contentsOfDirectory(atPath: folder.path)
        .filter { $0.hasPrefix("infraternal-app.") }
    checks.equal(left, [])
    return (status, size)
}

checks.test("root copies a command up to the limit and no further") {
    let folder = try temporaryFolder()
    let source = folder.appendingPathComponent("infraternal")
    try Data(repeating: 1, count: 3_000_000).write(to: source)
    checks.equal(try rootStep(source: source, largest: 4_000_000).copied, 3_000_000)
    let over = try rootStep(source: source, largest: 1_000_000)
    checks.equal(over.copied, nil)
    checks.expect(over.status != 0)
}

checks.test("a source behind a linked parent that is a device is refused") {
    let folder = try temporaryFolder()
    let parent = folder.appendingPathComponent("parent")
    try FileManager.default.createSymbolicLink(atPath: parent.path, withDestinationPath: "/dev")
    let step = try rootStep(source: parent.appendingPathComponent("zero"), largest: 1_000_000)
    checks.equal(step.copied, nil)
    checks.expect(step.status != 0)
}

checks.test("root reads the command with the person's rights only") {
    let shell = HelperInstall.shell(command: "/Applications/x", uid: 501, requirement: "r")
    checks.expect(shell.contains("/usr/bin/sudo -n -u '#501' /usr/bin/head -c "), shell)
    checks.expect(!shell.contains("/bin/cp "), shell)
}

checks.test("the command link is created, repointed and removed only when it is ours") {
    let home = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: home) }
    let bundled = home.appendingPathComponent("Applications/Infraternal.app/Contents/Helpers/infraternal")
    let link = CommandLink(home: home, bundled: bundled)
    checks.equal(link.state(), .absent)
    try link.create()
    checks.equal(link.state(), .ours(bundled.path))
    // A moved copy of the app is still ours; the installed command wins once present.
    try FileManager.default.createDirectory(
        at: link.installed.deletingLastPathComponent(), withIntermediateDirectories: true
    )
    try Data("#!/bin/sh\n".utf8).write(to: link.installed)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: link.installed.path)
    try link.create()
    checks.equal(link.state(), .ours(link.installed.path))
    try link.removeIfOurs()
    checks.equal(link.state(), .absent)
}

checks.test("a link that can't be replaced stays as it was") {
    let home = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: home) }
    let first = home.appendingPathComponent("Applications/Infraternal.app/Contents/Helpers/infraternal")
    try CommandLink(home: home, bundled: first).create()
    // A target too long for a symbolic link: making the new link fails.
    let long = "/" + Array(repeating: String(repeating: "a", count: 200), count: 12).joined(separator: "/")
        + "/Infraternal.app/Contents/Helpers/infraternal"
    let second = CommandLink(home: home, bundled: URL(fileURLWithPath: long))
    var refused = false
    do { try second.create() } catch { refused = true }
    checks.expect(refused)
    checks.equal(second.state(), .ours(first.path))
    // Nothing temporary stays beside it.
    checks.equal(try FileManager.default.contentsOfDirectory(atPath: second.directory.path), ["infraternal"])
}

checks.test("someone else's file or link is left alone") {
    let home = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: home) }
    let link = CommandLink(home: home, bundled: home.appendingPathComponent("bundled"))
    try FileManager.default.createDirectory(at: link.directory, withIntermediateDirectories: true)
    try Data("mine".utf8).write(to: link.link)
    checks.equal(link.state(), .foreign)
    var refused = false
    do { try link.create() } catch { refused = error as? CommandLinkError == .taken(link.link.path) }
    checks.expect(refused)
    try link.removeIfOurs()
    checks.equal(try String(contentsOf: link.link, encoding: .utf8), "mine")
    try FileManager.default.removeItem(at: link.link)
    try FileManager.default.createSymbolicLink(atPath: link.link.path, withDestinationPath: "/usr/bin/true")
    checks.equal(link.state(), .foreign)
    try link.removeIfOurs()
    checks.equal(try FileManager.default.destinationOfSymbolicLink(atPath: link.link.path), "/usr/bin/true")
}

checks.test("the PATH check finds the link, its absence and an earlier command") {
    let home = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: home) }
    let link = CommandLink(home: home, bundled: home.appendingPathComponent("bundled"))
    let other = home.appendingPathComponent("bin")
    try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
    let command = other.appendingPathComponent("infraternal")
    try Data("#!/bin/sh\n".utf8).write(to: command)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: command.path)
    checks.equal(link.reach(path: "/usr/bin:\(link.directory.path)"), .found)
    checks.equal(link.reach(path: "/usr/bin:/bin"), .notOnPath)
    checks.equal(link.reach(path: "\(other.path):\(link.directory.path)"), .shadowed(command.path))
}

await checks.asyncTest("a status read that works again clears its own error") {
    let command = try FakeCommand("""
    if [ -e "$here/ok" ]; then echo '\(statusLine())'
    else : > "$here/ok"; echo '{"event":"failed","code":"local_state","detail":null}'; fi
    """)
    let app = model(command, FakeMac(home: command.folder))
    await app.refresh()
    checks.expect(app.message != nil, "the failed read is shown")
    await app.refresh()
    checks.equal(app.message, nil)
}

await checks.asyncTest("a good status read keeps the error of an action") {
    let command = try FakeCommand("echo '\(statusLine())'")
    let app = model(command, FakeMac(home: command.folder))
    app.message = "An action failed."
    await app.refresh()
    checks.equal(app.message, "An action failed.")
}

/// Waits up to five seconds for `condition`.
@MainActor
func eventually(_ condition: () -> Bool) async -> Bool {
    for _ in 0..<100 {
        if condition() { return true }
        // sleep: the other side is a separate process.
        try? await Task.sleep(for: .milliseconds(50))
    }
    return condition()
}

/// A command that answers once, then lingers until it is terminated.
let lingering = """
trap ': > "$here/terminated"; exit 0' TERM
echo '{"event":"step","step":"requesting"}'
i=0; while [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
"""

await checks.asyncTest("cancelling the reader of a run stops its process") {
    let command = try FakeCommand(lingering)
    let reader = Task {
        for await _ in try BridgeRun.app(command: command.url, ["status"]).lines() {}
    }
    checks.expect(await eventually { command.calls.count == 1 }, "the command started")
    try? await Task.sleep(for: .milliseconds(300))
    reader.cancel()
    checks.expect(await eventually { command.has("terminated") }, "the process was left running")
}

await checks.asyncTest("a cancelled status read changes nothing") {
    let command = try FakeCommand(lingering)
    let app = model(command, FakeMac(home: command.folder))
    let reading = Task { await app.refresh() }
    checks.expect(await eventually { command.calls.count == 1 }, "the command started")
    reading.cancel()
    await reading.value
    checks.equal(app.message, nil)
}

/// A fake login shell, named so the probe accepts it.
func fakeShell(_ body: String) throws -> URL {
    let shell = try temporaryFolder().appendingPathComponent("zsh")
    try Data(("#!/bin/sh\n" + body + "\n").utf8).write(to: shell)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: shell.path)
    return shell
}

await checks.asyncTest("the shell's PATH is read") {
    let shell = try fakeShell("echo noise from a startup file; printf '\\n__path__/a:/b\\n'")
    checks.equal(await ShellPath.read(shell: shell.path, limit: .seconds(10))?.path, "/a:/b")
}

await checks.asyncTest("the shell's startup folders are read with its PATH") {
    let shell = try fakeShell("printf '\\n__path__/a\\037/z\\037\\n'")
    checks.equal(
        await ShellPath.read(shell: shell.path, limit: .seconds(10)),
        ShellFacts(path: "/a", zdotdir: "/z", xdgConfigHome: nil)
    )
}

await checks.asyncTest("a child left holding the shell's output does not stall the probe") {
    let shell = try fakeShell("sleep 20 &\nprintf '\\n__path__/a\\n'")
    let started = Date()
    checks.equal(await ShellPath.read(shell: shell.path, limit: .seconds(3))?.path, "/a")
    checks.expect(Date().timeIntervalSince(started) < 8, "took \(Date().timeIntervalSince(started)) s")
}

await checks.asyncTest("a shell that never answers is stopped at the limit") {
    let shell = try fakeShell("trap '' TERM INT\ni=0; while [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done")
    let started = Date()
    checks.equal(await ShellPath.read(shell: shell.path, limit: .seconds(1)), nil)
    checks.expect(Date().timeIntervalSince(started) < 8, "took \(Date().timeIntervalSince(started)) s")
}

await checks.asyncTest("a shell the app does not edit gets the PATH line to copy") {
    let command = try FakeCommand("echo '\(statusLine())'")
    let mac = FakeMac(home: command.folder)
    mac.loginShell = "/opt/homebrew/bin/nu"
    let app = model(command, mac)
    checks.equal(app.pathOffer, nil)
    await app.addCommandLink()
    checks.equal(app.pathOffer, .copy("export PATH=\"$HOME/.local/bin:$PATH\""))
    app.addToPath()
    checks.equal(app.addedPathFile, nil)
    for file in [".zshrc", ".bash_profile", ".profile", ".config"] {
        checks.expect(!command.has(file), "the app wrote \(file)")
    }
    app.removeCommandLink()
    checks.equal(app.pathOffer, nil)
}

await checks.asyncTest("an uninstall shows everything the command says stays") {
    let answer = #"""
    {"ok":true,"message":"Removed infraternal from this host.",
     "next":["The server may still list this host. Select Remove."],
     "data":{"server_retired":false,"remaining":["Left a file."],
     "notes":["If your shell configuration includes this PATH line, remove it.\n  export PATH='/x':\"$PATH\"",
              "macOS keeps permissions.\nIn Accessibility, turn off InfraternalCaptureHelper."]}}
    """#.replacingOccurrences(of: "\n", with: " ")
    let command = try FakeCommand("""
    if [ "$1" = uninstall ]; then cat "$here/answer"; else echo '\(statusLine())'; fi
    """)
    try Data(answer.utf8).write(to: command.folder.appendingPathComponent("answer"))
    let app = model(command, FakeMac(home: command.folder))
    await app.uninstall()
    checks.equal(command.calls.first, "uninstall --agent --yes --json")
    let shown = app.afterUninstall.joined(separator: "\n")
    for part in [
        "The server may still list this host.", "Left a file.", "export PATH='/x'",
        "In Accessibility, turn off InfraternalCaptureHelper.",
    ] {
        checks.expect(shown.contains(part), "missing: \(part)\n\(shown)")
    }
}

/// A command for a Mac that is setting up: the join stays until it is stopped.
let settingUp = """
case "$2" in
status) echo '\(statusLine())' ;;
check) echo '{"event":"done","result":"reachable","server":"https://w.example"}' ;;
join)
  trap ': > "$here/join-ended"; exit 1' TERM
  echo '{"event":"helper_needed"}'
  read answer
  : > "$here/waiting"
  i=0; while [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done ;;
cleanup)
  [ -e "$here/join-ended" ] || : > "$here/cleanup-early"
  echo '{"event":"done","result":"removed"}' ;;
esac
"""

await checks.asyncTest("quitting during setup cleans up through the delegate, with no window") {
    let command = try FakeCommand(settingUp)
    let app = model(command, FakeMac(home: command.folder))
    await app.start()
    app.serverField = "w.example"
    await app.continueFromServer()
    let setting = Task { await app.setUp() }
    checks.expect(await eventually { command.has("waiting") }, "\(command.calls)")
    checks.equal(command.calls.last, "__app join https://w.example Test-Mac")
    let delegate = MacAppDelegate(model: app)
    var replies: [Bool] = []
    delegate.reply = { replies.append($0) }
    checks.equal(delegate.applicationShouldTerminate(NSApplication.shared), .terminateLater)
    checks.expect(await eventually { replies == [true] }, "no reply to the quit")
    checks.expect(command.has("join-ended"), "the join was left running")
    checks.expect(command.calls.contains("__app cleanup"), "\(command.calls)")
    checks.expect(!command.has("cleanup-early"), "cleanup ran before the join ended")
    await setting.value
}

await checks.asyncTest("a quit with nothing in progress happens at once") {
    let command = try FakeCommand("echo '\(statusLine())'")
    let delegate = MacAppDelegate(model: model(command, FakeMac(home: command.folder)))
    checks.equal(delegate.applicationShouldTerminate(NSApplication.shared), .terminateNow)
}

/// A joined Mac whose `repair` and `uninstall` take a moment; `verbs` replaces them.
func joinedMac(repair: String = ":", uninstall: String = ":") -> String {
    let line = statusLine(
        install: "user", helper: "stale", server: "https://w.example", host: "abc", agentRunning: true
    )
    return """
    if [ "$1" = uninstall ]; then \(uninstall); exit; fi
    case "$2" in
    status) echo '\(line)' ;;
    repair) \(repair) ;;
    esac
    """
}

await checks.asyncTest("the administrator step waits until the command asks for it") {
    // The command refuses its own checks, so root is never asked.
    let command = try FakeCommand(joinedMac(
        repair: #"echo '{"event":"failed","code":"bundle","detail":null}'"#
    ))
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    await app.repair()
    checks.equal(mac.calls.filter { $0 == "install-helper" }, [])
    checks.expect(app.message?.contains("incomplete") == true, app.message ?? "nil")
}

await checks.asyncTest("the app answers the command's request for the helper") {
    let command = try FakeCommand(joinedMac(repair: """
    echo '{"event":"helper_needed"}'
    read answer; echo "$answer" > "$here/answer"
    echo '{"event":"done","result":"updated"}'
    """))
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    await app.repair()
    checks.equal(mac.calls.filter { $0 == "install-helper" }.count, 1)
    checks.equal(try? String(contentsOf: command.folder.appendingPathComponent("answer"), encoding: .utf8), "ready\n")
    checks.equal(app.message, nil)
}

await checks.asyncTest("a refused administrator step stops the run and says why") {
    let command = try FakeCommand(joinedMac(repair: """
    echo '{"event":"helper_needed"}'
    if read answer; then : > "$here/answered"; else : > "$here/closed"; fi
    """))
    let mac = FakeMac(home: command.folder)
    mac.helperError = CommandLinkError.taken("refused-by-test")
    let app = model(command, mac)
    await app.repair()
    checks.expect(await eventually { command.has("closed") || !command.has("answered") })
    checks.expect(!command.has("answered"), "the command was told to go on")
    checks.expect(app.message?.contains("refused-by-test") == true, app.message ?? "nil")
}

for (verb, fake) in [
    ("repair", joinedMac(repair: """
    sleep 1; : > "$here/finished"; echo '{"event":"done","result":"restarted"}'
    """)),
    ("uninstall", joinedMac(uninstall: """
    sleep 1; : > "$here/finished"; echo '{"ok":true,"message":"Removed."}'
    """)),
] {
    await checks.asyncTest("a quit during \(verb) waits until it finished") {
        let command = try FakeCommand(fake)
        let app = model(command, FakeMac(home: command.folder))
        let working = Task {
            if verb == "repair" { await app.repair() } else { await app.uninstall() }
        }
        checks.expect(await eventually { command.calls.contains { $0.contains(verb) } })
        let delegate = MacAppDelegate(model: app)
        var finishedAtReply: [Bool] = []
        delegate.reply = { _ in finishedAtReply.append(command.has("finished")) }
        checks.equal(delegate.applicationShouldTerminate(NSApplication.shared), .terminateLater)
        _ = await eventually { !finishedAtReply.isEmpty }
        checks.equal(finishedAtReply, [true])
        await working.value
    }
}

func read(_ file: URL) -> String { (try? String(contentsOf: file, encoding: .utf8)) ?? "" }

checks.test("each login shell has its own startup file and line") {
    let home = try temporaryFolder()
    let directory = "/Users/a b/.local/bin"
    func edit(_ shell: String, _ facts: ShellFacts = ShellFacts(path: "")) -> PathEdit? {
        PathEdit(shell: shell, facts: facts, home: home, directory: directory)
    }
    let zsh = edit("/bin/zsh")!
    checks.equal(zsh.file, home.appendingPathComponent(".zshrc"))
    checks.equal(zsh.line, "export PATH='/Users/a b/.local/bin':\"$PATH\"")
    checks.equal(edit("/bin/zsh", ShellFacts(path: "", zdotdir: "/z"))!.file.path, "/z/.zshrc")
    checks.equal(edit("/bin/zsh", ShellFacts(path: "", zdotdir: "relative"))!.file, zsh.file)
    // bash: the first of its login files that exists, else .bash_profile.
    checks.equal(edit("/opt/homebrew/bin/bash")!.file, home.appendingPathComponent(".bash_profile"))
    try Data().write(to: home.appendingPathComponent(".profile"))
    checks.equal(edit("/bin/bash")!.file, home.appendingPathComponent(".profile"))
    try Data().write(to: home.appendingPathComponent(".bash_login"))
    checks.equal(edit("/bin/bash")!.file, home.appendingPathComponent(".bash_login"))
    let fish = edit("/usr/local/bin/fish")!
    checks.equal(fish.file, home.appendingPathComponent(".config/fish/config.fish"))
    checks.equal(fish.line, "set -gx PATH '/Users/a b/.local/bin' $PATH")
    checks.equal(edit("/bin/fish", ShellFacts(path: "", xdgConfigHome: "/x"))!.file.path, "/x/fish/config.fish")
    checks.expect(edit("/usr/local/bin/nu") == nil, "an unknown shell is never edited")
    let quoted = PathEdit(shell: "/bin/zsh", facts: ShellFacts(path: ""), home: home, directory: "/o'k")!
    checks.equal(quoted.line, #"export PATH='/o'\''k':"$PATH""#)
}

checks.test("the added line goes back out, and nothing else does") {
    let home = try temporaryFolder()
    // A dotfile kept elsewhere and linked into place, with no final newline.
    let kept = home.appendingPathComponent("dotfiles")
    try FileManager.default.createDirectory(at: kept, withIntermediateDirectories: true)
    let real = kept.appendingPathComponent("zshrc")
    try Data("alias a=b".utf8).write(to: real)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: real.path)
    let file = home.appendingPathComponent(".zshrc")
    try FileManager.default.createSymbolicLink(atPath: file.path, withDestinationPath: real.path)
    let edit = PathEdit(shell: "/bin/zsh", facts: ShellFacts(path: ""), home: home, directory: "/d")!
    checks.equal(try edit.add(), true)
    checks.equal(read(real), "alias a=b\n" + edit.line + "\n")
    checks.equal(try edit.add(), false)
    try Data((read(real) + "export KEEP=1\n").utf8).write(to: real)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: real.path)
    try PathEdit.remove(line: edit.line, from: file)
    checks.equal(read(real), "alias a=b\nexport KEEP=1\n")
    checks.equal(try FileManager.default.destinationOfSymbolicLink(atPath: file.path), real.path)
    let mode = try FileManager.default.attributesOfItem(atPath: real.path)[.posixPermissions] as? Int
    checks.equal(mode, 0o600)
}

await checks.asyncTest("the app edits the login shell's file and undoes its own line on uninstall") {
    let command = try FakeCommand("""
    if [ "$1" = uninstall ]; then echo '{"ok":true,"message":"Removed."}'; else echo '\(statusLine())'; fi
    """)
    let mac = FakeMac(home: command.folder)
    mac.loginShell = "/opt/homebrew/bin/fish"
    mac.path = "/usr/bin:/bin"
    let app = model(command, mac)
    await app.addCommandLink()
    checks.equal(app.linkReach, .notOnPath)
    checks.equal(app.pathEdit?.file.lastPathComponent, "config.fish")
    app.addToPath()
    let config = command.folder.appendingPathComponent(".config/fish/config.fish")
    checks.expect(read(config).hasPrefix("set -gx PATH '"), read(config))
    checks.equal(app.addedPathFile, config)
    await app.uninstall()
    checks.equal(read(config), "")
    checks.equal(app.addedPathFile, nil)
}

await checks.asyncTest("a line that was there before stays after uninstall") {
    let command = try FakeCommand("""
    if [ "$1" = uninstall ]; then echo '{"ok":true,"message":"Removed."}'; else echo '\(statusLine())'; fi
    """)
    let mac = FakeMac(home: command.folder)
    mac.path = "/usr/bin"
    let app = model(command, mac)
    await app.addCommandLink()
    let mine = app.pathEdit!.line + "\n"
    try Data(mine.utf8).write(to: app.pathEdit!.file)
    app.addToPath()
    checks.equal(app.addedPathFile, nil)
    await app.uninstall()
    checks.equal(read(command.folder.appendingPathComponent(".zshrc")), mine)
}

checks.test("a PATH that already runs the same command counts as found") {
    let home = try temporaryFolder()
    let link = CommandLink(home: home, bundled: home.appendingPathComponent("bundled"))
    try FileManager.default.createDirectory(
        at: link.installed.deletingLastPathComponent(), withIntermediateDirectories: true
    )
    try Data("#!/bin/sh\n".utf8).write(to: link.installed)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: link.installed.path)
    try link.create()
    // `infraternal up` puts the install folder itself on the PATH.
    checks.equal(link.reach(path: link.installed.deletingLastPathComponent().path), .found)
}

/// A joined Mac whose screen recording is granted once the file `grant` exists.
let permissionsCommand = """
case "$2" in
status) echo '\(statusLine(install: "user", helper: "current", server: "https://w.example", agentRunning: true))' ;;
permissions)
  if [ -e "$here/grant" ]; then granted=true; else granted=false; fi
  echo "{\\"event\\":\\"permissions\\",\\"screen_recording\\":$granted,\\"accessibility\\":false}" ;;
request) echo '{"event":"permissions","screen_recording":false,"accessibility":false}' ;;
esac
"""

await checks.asyncTest("a missing grant is requested, its pane opened, and confirmed only when seen") {
    let command = try FakeCommand(permissionsCommand)
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    app.pollEvery = .milliseconds(20)
    await app.readPermissions()
    checks.equal(app.permissions, Permissions(screenRecording: false, accessibility: false))
    let allowing = Task { await app.allow(.screenRecording) }
    checks.expect(await eventually { app.waitingFor == .screenRecording })
    checks.equal(app.granted, nil)
    checks.expect(await eventually { command.calls.contains("__app request screen_recording") })
    checks.equal(app.granted, nil)
    try Data().write(to: command.folder.appendingPathComponent("grant"))
    await allowing.value
    checks.equal(mac.calls, [
        "open x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
    ])
    checks.equal(app.granted, .screenRecording)
    checks.equal(app.waitingFor, nil)
    checks.equal(app.permissions?.screenRecording, true)
}

await checks.asyncTest("opening the pane is not a grant, and waiting can stop") {
    let command = try FakeCommand(permissionsCommand)
    let app = model(command, FakeMac(home: command.folder))
    app.pollEvery = .milliseconds(20)
    let allowing = Task { await app.allow(.accessibility) }
    checks.expect(await eventually { command.calls.filter { $0 == "__app permissions" }.count >= 3 })
    checks.equal(app.granted, nil)
    app.stopWaiting()
    await allowing.value
    checks.equal(app.waitingFor, nil)
    checks.equal(app.granted, nil)
    checks.expect(app.message?.contains("Accessibility") == true, app.message ?? "nil")
}

await checks.asyncTest("Local Network is confirmed by the agent's own answer") {
    let denied = statusLine(install: "user", server: "https://w.example", agentRunning: true)
        .replacingOccurrences(of: "\"local_network\":null", with: "\"local_network\":\"denied\"")
    let allowed = denied.replacingOccurrences(of: "\"denied\"", with: "\"allowed\"")
    let command = try FakeCommand("""
    n=$(cat "$here/asked" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$here/asked"
    if [ $n -ge 4 ]; then echo '\(allowed)'; else echo '\(denied)'; fi
    """)
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    app.pollEvery = .milliseconds(20)
    await app.allow(.localNetwork)
    checks.equal(mac.calls, [
        "open x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork"
    ])
    checks.equal(app.granted, .localNetwork)
}

/// A command whose `join` sends the join to Terminal, as the bundled one does while
/// the app shows no join link (#876, D532).
let terminalJoin = """
case "$2" in
status) echo '\(statusLine())' ;;
check) echo '{"event":"done","result":"reachable","server":"https://w.example"}' ;;
join) echo '{"event":"failed","code":"terminal_join","detail":null}' ;;
esac
"""

await checks.asyncTest("a join the command sends to Terminal opens Terminal with up and the server") {
    let command = try FakeCommand(terminalJoin)
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    await app.start()
    app.serverField = "w.example"
    await app.continueFromServer()
    await app.setUp()
    checks.equal(mac.terminalScripts, [
        TerminalJoin.script([command.url.path, "up", "https://w.example"])
    ])
    checks.equal(app.notice, Words.joinInTerminal(server: "https://w.example"))
    checks.equal(app.message, nil)
    checks.equal(app.screen, .setup)
    checks.expect(!mac.calls.contains("install-helper"), "\(mac.calls)")
}

await checks.asyncTest("when Terminal can't open, the message names the command to run") {
    let command = try FakeCommand(terminalJoin)
    let mac = FakeMac(home: command.folder)
    mac.terminalOpens = false
    let app = model(command, mac)
    await app.start()
    app.serverField = "w.example"
    await app.continueFromServer()
    await app.setUp()
    checks.equal(mac.terminalScripts.count, 1)
    checks.equal(app.message, Words.failure(code: "terminal_join", detail: nil, server: "https://w.example"))
    checks.equal(app.notice, nil)
    checks.equal(app.screen, .setup)
}

await checks.asyncTest("after a setup that finished, a quit has nothing to undo") {
    let joinedLine = statusLine(install: "user", server: "https://w.example", host: "abc", agentRunning: true)
    let command = try FakeCommand("""
    case "$2" in
    status) if [ -e "$here/joined" ]; then echo '\(joinedLine)'; else echo '\(statusLine())'; fi ;;
    check) echo '{"event":"done","result":"reachable","server":"https://w.example"}' ;;
    join) echo '{"event":"helper_needed"}'; read answer; : > "$here/joined"
      echo '{"event":"done","result":"joined"}' ;;
    esac
    """)
    let app = model(command, FakeMac(home: command.folder))
    await app.start()
    app.serverField = "w.example"
    await app.continueFromServer()
    await app.setUp()
    checks.equal(app.screen, .main)
    checks.equal(app.hasQuitWork, false)
}

await checks.asyncTest("the capture app is asked nothing until the person asks for a permission") {
    let command = try FakeCommand(permissionsCommand)
    let app = model(command, FakeMac(home: command.folder))
    app.pollEvery = .milliseconds(20)
    await app.readPermissionsIfAsked()
    checks.equal(command.calls.filter { $0.contains("permissions") }, [])
    try Data().write(to: command.folder.appendingPathComponent("grant"))
    await app.allow(.screenRecording)
    let asked = command.calls.filter { $0 == "__app permissions" }.count
    await app.readPermissionsIfAsked()
    checks.equal(command.calls.filter { $0 == "__app permissions" }.count, asked + 1)
}

await checks.asyncTest("a permission already granted opens no pane and asks macOS nothing") {
    let command = try FakeCommand(permissionsCommand)
    try Data().write(to: command.folder.appendingPathComponent("grant"))
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    await app.allow(.screenRecording)
    checks.equal(app.granted, .screenRecording)
    checks.equal(mac.calls, [])
    checks.equal(command.calls, ["__app permissions"])
}

await checks.asyncTest("a permission the person turned off again is offered again") {
    let command = try FakeCommand(permissionsCommand)
    let grant = command.folder.appendingPathComponent("grant")
    try Data().write(to: grant)
    let app = model(command, FakeMac(home: command.folder))
    app.focusCooldown = .zero
    await app.start()
    await app.allow(.screenRecording)
    checks.equal(app.row(for: .screenRecording), .justGranted)
    try FileManager.default.removeItem(at: grant)
    await app.cameForward()
    checks.equal(app.granted, nil)
    checks.equal(app.row(for: .screenRecording), .off)
    try Data().write(to: grant)
    await app.cameForward()
    checks.equal(app.row(for: .screenRecording), .allowed)
}

await checks.asyncTest("bringing the app forward reads the permissions again") {
    let command = try FakeCommand(permissionsCommand)
    let grant = command.folder.appendingPathComponent("grant")
    try Data().write(to: grant)
    let app = model(command, FakeMac(home: command.folder))
    let delegate = MacAppDelegate(model: app)
    await app.start()
    await app.allow(.screenRecording)
    try FileManager.default.removeItem(at: grant)
    delegate.applicationDidBecomeActive(Notification(name: NSApplication.didBecomeActiveNotification))
    checks.expect(await eventually { app.row(for: .screenRecording) == .off }, "still shown as granted")
}

await checks.asyncTest("opening the browser reads a permission the person asked for again") {
    let command = try FakeCommand(permissionsCommand)
    let grant = command.folder.appendingPathComponent("grant")
    try Data().write(to: grant)
    let app = model(command, FakeMac(home: command.folder))
    await app.start()
    await app.allow(.screenRecording)
    try FileManager.default.removeItem(at: grant)
    app.openInBrowser()
    checks.expect(await eventually { app.row(for: .screenRecording) == .off }, "still shown as granted")
}

await checks.asyncTest("coming back asks the capture app nothing before the person asked") {
    let command = try FakeCommand(permissionsCommand)
    let app = model(command, FakeMac(home: command.folder))
    await app.start()
    await app.cameForward()
    checks.equal(command.calls.filter { $0.contains("permissions") }, [])
}

await checks.asyncTest("a Local Network grant that was turned off is no longer shown as granted") {
    let allowed = statusLine().replacingOccurrences(of: "\"local_network\":null", with: "\"local_network\":\"allowed\"")
    let denied = allowed.replacingOccurrences(of: "\"allowed\"", with: "\"denied\"")
    let command = try FakeCommand("""
    if [ -e "$here/revoked" ]; then echo '\(denied)'; else echo '\(allowed)'; fi
    """)
    let app = model(command, FakeMac(home: command.folder))
    await app.allow(.localNetwork)
    checks.equal(app.row(for: .localNetwork), .justGranted)
    try Data().write(to: command.folder.appendingPathComponent("revoked"))
    await app.refresh()
    checks.equal(app.granted, nil)
    checks.equal(app.row(for: .localNetwork), .off)
}

await checks.asyncTest("a capture app that does not answer is said so, and the wait ends") {
    let command = try FakeCommand("""
    case "$2" in
    status) echo '\(statusLine(install: "user", helper: "current", server: "https://w.example", agentRunning: true))' ;;
    permissions)
      if [ -e "$here/answers" ]; then echo '{"event":"permissions","screen_recording":false,"accessibility":false}'
      else echo '{"event":"failed","code":"permissions","detail":null}'; fi ;;
    esac
    """)
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    app.pollEvery = .milliseconds(20)
    app.retryPause = .milliseconds(20)
    let allowing = Task { await app.allow(.screenRecording) }
    checks.expect(
        await eventually { app.waitingFor == nil && app.row(for: .screenRecording) == .unanswered },
        "the row is \(app.row(for: .screenRecording))"
    )
    app.stopWaiting()
    await allowing.value
    checks.equal(mac.calls, [])
    // Tried three times, then said.
    checks.equal(command.calls, Array(repeating: "__app permissions", count: 3))
    checks.equal(app.row(for: .localNetwork), .off)
    try Data().write(to: command.folder.appendingPathComponent("answers"))
    await app.readPermissions()
    checks.equal(app.row(for: .screenRecording), .off)
}

await checks.asyncTest("after a repair that finished, a quit has nothing to undo") {
    let command = try FakeCommand("""
    case "$2" in
    status) echo '\(statusLine(install: "user", helper: "stale", server: "https://w.example", agentRunning: true))' ;;
    repair) echo '{"event":"helper_needed"}'; read answer
      if [ -e "$here/fails" ]; then echo '{"event":"failed","code":"local_state","detail":null}'
      else echo '{"event":"done","result":"repaired"}'; fi ;;
    esac
    """)
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    await app.start()
    await app.repair()
    checks.equal(mac.calls, ["install-helper"])
    checks.equal(app.hasQuitWork, false)
    // A repair that stopped after the helper step keeps the cleanup for the quit.
    try Data().write(to: command.folder.appendingPathComponent("fails"))
    await app.repair()
    checks.equal(app.hasQuitWork, true)
}

checks.test("fish is asked to join its PATH with colons itself") {
    checks.expect(ShellPath.question(for: "/opt/homebrew/bin/fish").contains("string join : -- $PATH"))
    for shell in ["/bin/zsh", "/bin/bash"] {
        let question = ShellPath.question(for: shell)
        checks.expect(question.contains("\"$PATH\"") && !question.contains("string join"), question)
    }
}

// A real fish, when the runner names one: the fake shells above cannot show how
// fish itself joins its PATH.
if let fish = ProcessInfo.processInfo.environment["INFRATERNAL_TEST_FISH"] {
    for (name, mark) in [("a path variable", ""), ("a PATH that lost its path mark", "--unpath ")] {
        await checks.asyncTest("a real fish reports \(name) as the app reads it") {
            let home = try temporaryFolder()
            defer { try? FileManager.default.removeItem(at: home) }
            let link = CommandLink(home: home, bundled: home.appendingPathComponent("bundled"))
            let other = home.appendingPathComponent("first bin")
            let config = home.appendingPathComponent(".config/fish")
            for folder in [other, config] {
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            }
            let command = other.appendingPathComponent("infraternal")
            try Data("#!/bin/sh\n".utf8).write(to: command)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: command.path)
            // The probe runs the shell by this name, with a home of its own.
            let shell = home.appendingPathComponent("fish")
            try Data(("#!/bin/sh\nunset XDG_CONFIG_HOME XDG_DATA_HOME ZDOTDIR\n"
                + "HOME='\(home.path)' exec '\(fish)' \"$@\"\n").utf8).write(to: shell)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: shell.path)
            let startup = config.appendingPathComponent("config.fish")
            for (folders, wanted) in [
                ("'\(link.directory.path)'", CommandLink.Reach.found),
                ("'\(other.path)' '\(link.directory.path)'", .shadowed(command.path)),
            ] {
                try Data("set -gx \(mark)PATH \(folders) /usr/bin /bin\n".utf8).write(to: startup)
                let facts = await ShellPath.read(shell: shell.path, limit: .seconds(20))
                checks.expect(facts != nil, "fish did not answer")
                checks.equal(link.reach(path: facts?.path ?? ""), wanted)
                checks.equal(facts?.zdotdir, nil)
            }
        }
    }
} else {
    print("SKIP the real fish tests: set INFRATERNAL_TEST_FISH to a fish binary")
}

/// A capture app whose checks fail on the calls listed in `fails`, as macOS does now
/// and then while it launches something else. Granted from the fourth check on.
func flakyPermissions(failing fails: String) throws -> FakeCommand {
    try FakeCommand("""
    case "$2" in
    status) echo '\(statusLine(install: "user", helper: "current", server: "https://w.example", agentRunning: true))' ;;
    permissions)
      n=$(cat "$here/n" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$here/n"
      case " \(fails) " in *" $n "*) echo '{"event":"failed","code":"permissions","detail":null}'; exit 1 ;; esac
      if [ $n -ge 4 ]; then granted=true; else granted=false; fi
      echo "{\\"event\\":\\"permissions\\",\\"screen_recording\\":$granted,\\"accessibility\\":false}" ;;
    request) echo '{"event":"failed","code":"permissions","detail":null}'; exit 1 ;;
    esac
    """)
}

await checks.asyncTest("one failed check does not end the wait for a grant") {
    let command = try flakyPermissions(failing: "2")
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    app.pollEvery = .milliseconds(20)
    app.retryPause = .milliseconds(20)
    await app.allow(.screenRecording)
    checks.equal(app.granted, .screenRecording)
    checks.equal(app.row(for: .screenRecording), .justGranted)
    checks.equal(mac.calls, ["open x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"])
}

await checks.asyncTest("one failed read is tried again before the row says it") {
    let command = try flakyPermissions(failing: "1")
    let app = model(command, FakeMac(home: command.folder))
    app.retryPause = .milliseconds(20)
    await app.readPermissions()
    checks.equal(app.row(for: .screenRecording), .off)
    checks.equal(command.calls.count, 2)
}

/// A capture app that logs each question and answers it only once a test lets it.
let slowPermissions = """
case "$2" in
status) echo '\(statusLine(install: "user", helper: "current", server: "https://w.example", agentRunning: true))' ;;
permissions)
  i=0; while [ -e "$here/hold" ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
  echo '{"event":"permissions","screen_recording":false,"accessibility":false}' ;;
request) echo '{"event":"permissions","screen_recording":false,"accessibility":false}' ;;
esac
"""

/// How often the capture app was asked what it may do.
func questions(_ command: FakeCommand) -> Int {
    command.calls.filter { $0 == "__app permissions" }.count
}

/// Leaves the app as one on which the person has asked for a permission.
@MainActor
func askOnce(_ app: AppModel, _ command: FakeCommand) async {
    app.pollEvery = .milliseconds(20)
    let asking = Task { await app.allow(.screenRecording) }
    _ = await eventually { questions(command) >= 2 }
    app.stopWaiting()
    await asking.value
}

await checks.asyncTest("coming forward while the app waits for a grant asks nothing more") {
    let command = try FakeCommand(slowPermissions)
    let app = model(command, FakeMac(home: command.folder))
    await app.start()
    app.focusCooldown = .zero
    app.pollEvery = .seconds(30)
    let allowing = Task { await app.allow(.screenRecording) }
    checks.expect(await eventually { questions(command) >= 2 }, "the wait began")
    try? await Task.sleep(for: .milliseconds(300))
    let before = command.calls.count
    await app.cameForward()
    app.openInBrowser()
    try? await Task.sleep(for: .milliseconds(300))
    checks.equal(command.calls.count, before)
    app.stopWaiting()
    allowing.cancel()
}

await checks.asyncTest("a read that is still running is not started a second time") {
    let command = try FakeCommand(slowPermissions)
    let app = model(command, FakeMac(home: command.folder))
    await app.start()
    await askOnce(app, command)
    app.focusCooldown = .zero
    let before = questions(command)
    let hold = command.folder.appendingPathComponent("hold")
    try Data().write(to: hold)
    let first = Task { await app.cameForward() }
    checks.expect(await eventually { questions(command) == before + 1 }, "the first read began")
    let second = Task {
        await app.cameForward()
        await app.readPermissionsIfAsked()
    }
    try? await Task.sleep(for: .milliseconds(300))
    checks.equal(questions(command), before + 1)
    try FileManager.default.removeItem(at: hold)
    await first.value
    await second.value
}

await checks.asyncTest("quick switches back to the app read once, and a later one reads again") {
    let command = try FakeCommand(slowPermissions)
    let app = model(command, FakeMac(home: command.folder))
    await app.start()
    await askOnce(app, command)
    let before = command.calls.count
    app.focusCooldown = .seconds(30)
    for _ in 0..<5 { await app.cameForward() }
    // One status read and one permission read.
    checks.equal(command.calls.count, before + 2)
    app.focusCooldown = .milliseconds(50)
    try? await Task.sleep(for: .milliseconds(100))
    await app.cameForward()
    checks.equal(command.calls.count, before + 4)
}

await checks.asyncTest("a quick failure is asked again, three times at most") {
    var asked = 0
    let answer: Int? = await firstAnswer(pause: .milliseconds(1), slow: .seconds(5)) {
        asked += 1
        return nil
    }
    checks.equal(answer, nil)
    checks.equal(asked, 3)
}

await checks.asyncTest("a failure that took as long as the time limit is not asked again") {
    var asked = 0
    let answer: Int? = await firstAnswer(pause: .milliseconds(1), slow: .milliseconds(50)) {
        asked += 1
        try? await Task.sleep(for: .milliseconds(120))
        return nil
    }
    checks.equal(answer, nil)
    checks.equal(asked, 1)
}

await checks.asyncTest("a cancel during the pause asks nothing more") {
    var asked = 0
    let asking = Task { @MainActor () -> Int? in
        await firstAnswer(pause: .seconds(30), slow: .seconds(5)) {
            asked += 1
            return nil
        }
    }
    checks.expect(await eventually { asked == 1 }, "the first attempt was made")
    try? await Task.sleep(for: .milliseconds(100))
    asking.cancel()
    _ = await asking.value
    checks.equal(asked, 1)
}

/// A capture app whose answers a test can hold back.
let heldPermissions = """
held() { i=0; while [ -e "$here/hold-$1" ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done; }
case "$2" in
status) echo '\(statusLine(install: "user", helper: "current", server: "https://w.example", agentRunning: true))' ;;
permissions) held check; echo '{"event":"permissions","screen_recording":false,"accessibility":false}' ;;
request) held request; echo '{"event":"permissions","screen_recording":false,"accessibility":false}' ;;
esac
"""

/// Presses "Stop waiting" and returns how long the wait still ran.
@MainActor
func stop(_ app: AppModel, _ waiting: Task<Void, Never>) async -> Duration {
    let started = ContinuousClock.now
    app.stopWaiting()
    checks.equal(app.waitingFor, nil)
    await waiting.value
    return started.duration(to: .now)
}

await checks.asyncTest("stop waiting during the first check opens nothing and ends at once") {
    let command = try FakeCommand(heldPermissions)
    try Data().write(to: command.folder.appendingPathComponent("hold-check"))
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    let waiting = Task { await app.allow(.screenRecording) }
    checks.expect(await eventually { questions(command) == 1 }, "the check began")
    let left = await stop(app, waiting)
    checks.expect(left < .seconds(2), "the wait ran on for \(left)")
    checks.equal(mac.calls, [])
    checks.equal(command.calls, ["__app permissions"])
    checks.equal(app.row(for: .screenRecording), .off)
}

await checks.asyncTest("stop waiting during the request opens no pane") {
    let command = try FakeCommand(heldPermissions)
    try Data().write(to: command.folder.appendingPathComponent("hold-request"))
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    let waiting = Task { await app.allow(.screenRecording) }
    checks.expect(await eventually { command.calls.contains("__app request screen_recording") }, "it asked")
    let left = await stop(app, waiting)
    checks.expect(left < .seconds(2), "the wait ran on for \(left)")
    checks.equal(mac.calls, [])
}

await checks.asyncTest("stop waiting between checks ends at once and names the next step") {
    let command = try FakeCommand(heldPermissions)
    let mac = FakeMac(home: command.folder)
    let app = model(command, mac)
    app.pollEvery = .seconds(8)
    let waiting = Task { await app.allow(.screenRecording) }
    checks.expect(await eventually { questions(command) == 2 }, "the wait began")
    try? await Task.sleep(for: .milliseconds(300))
    let left = await stop(app, waiting)
    checks.expect(left < .seconds(2), "the wait ran on for \(left)")
    checks.expect(app.message?.contains("Screen Recording is still off") == true, app.message ?? "nil")
}

await checks.asyncTest("a wait started right after a stopped one is its own") {
    let command = try FakeCommand(heldPermissions)
    let hold = command.folder.appendingPathComponent("hold-check")
    try Data().write(to: hold)
    let app = model(command, FakeMac(home: command.folder))
    let first = Task { await app.allow(.screenRecording) }
    checks.expect(await eventually { questions(command) == 1 }, "the check began")
    app.stopWaiting()
    let second = Task { await app.allow(.accessibility) }
    await first.value
    checks.equal(app.waitingFor, .accessibility)
    _ = await stop(app, second)
}

checks.test("the Accessibility pane carries the name this macOS shows") {
    checks.equal(Permission.accessibility.paneName(major: 27), "Privacy & Security > Device Control and Data Access")
    checks.equal(Permission.accessibility.paneName(major: 26), "Privacy & Security > Accessibility")
    // The permission keeps its name on every release.
    checks.equal(Permission.accessibility.name, "Accessibility")
    checks.equal(Permission.screenRecording.paneName(major: 27), "Privacy & Security > Screen & System Audio Recording")
}

checks.test("Console blocks unknown status, relinks after mid-sheet enrollment, and keeps transient nil") {
    // Nil status is unknown and blocks sign-in with an explanation (J1722 P2-D).
    let unknown = MacStatus.consoleEnrollment(nil)
    checks.equal(unknown, .unknown)
    checks.equal(unknown.blocksSignIn, true)
    checks.expect(unknown.signInBlockedReason != nil)
    // An unenrolled Mac (install == "none") is allowed to sign in without a host ID (J1722 P2-B).
    let unenrolled = try JSONDecoder().decode(
        MacStatus.self,
        from: Data(#"{"version":"1.0","install":"none","helper":"none"}"#.utf8)
    )
    let notEnrolled = MacStatus.consoleEnrollment(unenrolled)
    checks.equal(notEnrolled, .notEnrolled)
    checks.equal(notEnrolled.blocksSignIn, false)
    checks.equal(notEnrolled.signInBlockedReason, nil)
    // An enrolled Mac with missing host ID blocks sign-in with an explanation.
    let waitingHost = try JSONDecoder().decode(
        MacStatus.self,
        from: Data(#"{"version":"1.0","install":"user","helper":"none"}"#.utf8)
    )
    let enrolledWaiting = MacStatus.consoleEnrollment(waitingHost)
    checks.equal(enrolledWaiting, .enrolled(hostId: nil))
    checks.equal(enrolledWaiting.blocksSignIn, true)
    checks.expect(enrolledWaiting.signInBlockedReason != nil)
    // An enrolled Mac with a host ID allows sign-in linked to that host ID.
    let enrolled = try JSONDecoder().decode(
        MacStatus.self,
        from: Data(#"{"version":"1.0","install":"user","helper":"none","host":"host-a"}"#.utf8)
    )
    let ready = MacStatus.consoleEnrollment(enrolled)
    checks.equal(ready, .enrolled(hostId: "host-a"))
    checks.equal(ready.blocksSignIn, false)
    checks.equal(ready.hostId, "host-a")

    // Shared coordinator used directly by NativeConsoleModel (J1722 P3-C):
    // Transient unknown/nil/empty or matching host ID keeps the active sign-in alive (P2-A).
    var coordinator = ConsoleEnrollmentCoordinator(enrollment: ready)
    checks.equal(coordinator.didSaveSession(hostId: "host-a"), false)
    checks.equal(coordinator.updateEnrollment(.unknown), false)
    checks.equal(coordinator.updateEnrollment(.notEnrolled), false)
    checks.equal(coordinator.updateEnrollment(.enrolled(hostId: nil)), false)
    checks.equal(coordinator.updateEnrollment(.enrolled(hostId: "")), false)
    checks.equal(coordinator.updateEnrollment(.enrolled(hostId: "host-a")), false)
    // Only a non-empty different host ID triggers relink.
    checks.equal(coordinator.updateEnrollment(.enrolled(hostId: "host-b")), true)
    coordinator.didClearSession()
    checks.equal(coordinator.updateEnrollment(.enrolled(hostId: "host-c")), false)

    // Variant 21 (P2-D): enrollment arrives while the passkey sheet was open for an unlinked sign-in.
    // updateEnrollment saw no active session yet, so didSaveSession must catch the mismatch and relink.
    var midSheet = ConsoleEnrollmentCoordinator(enrollment: .notEnrolled)
    checks.equal(midSheet.updateEnrollment(.enrolled(hostId: "host-a")), false)
    checks.equal(midSheet.didSaveSession(hostId: nil), true)
    midSheet.didClearSession()
    // Restoring or saving a session that already matches does not relink.
    checks.equal(midSheet.didSaveSession(hostId: "host-a"), false)
}

// MARK: - The auto-type card (#888, D491)

/// A stand-in entry for the card's plan: its sequence, user name and password.
func cardEntry(_ id: String, code: Bool = false) -> AutoTypeEntrySummary {
    AutoTypeEntrySummary(
        id: AutoTypeEntryID(raw: id), name: "Entry \(id)", userName: "user-\(id)", symbol: "globe",
        fields: [
            AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "seq"), label: "Sequence", role: .defaultSequence,
                                 shown: .sequence(["User name", "Tab", "Password", "Enter"])),
            AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "std:username"), label: "User name", role: .userName,
                                 shown: .text("user-\(id)")),
            AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "std:password"), label: "Password", role: .password,
                                 shown: .hidden),
        ] + (code ? [AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "otp"), label: "One-time code", role: .code,
                                          shown: .code("Time-based, 6 digits"))] : [])
    )
}

/// A target with `identity` and a readable title.
func cardTarget(_ identity: AutoTypeAppIdentity = .team(teamId: "T", signingId: "s")) -> AutoTypeTarget {
    AutoTypeTarget(app: "App", title: "Sign in \u{2013} Example", identity: identity)
}

/// The plan for entries a, b and c with `matches`.
func cardPlan(
    _ matches: [AutoTypeMatch], identity: AutoTypeAppIdentity = .team(teamId: "T", signingId: "s"),
    action: AutoTypeCardAction = .typeAll
) -> AutoTypeCardPlan {
    AutoTypeCardPlan.make(
        target: cardTarget(identity), entries: [cardEntry("a"), cardEntry("b"), cardEntry("c", code: true)],
        matches: matches, action: action
    )
}

/// Entry `id`'s id.
func eid(_ id: String) -> AutoTypeEntryID { AutoTypeEntryID(raw: id) }

checks.test("only one trusted or verified match is preselected, listed first") {
    let plan = cardPlan([AutoTypeMatch(entry: eid("b"), kind: .trustedRule)])
    checks.equal(plan.selection, .entry(eid("b")))
    checks.equal(plan.order, [eid("b"), eid("a"), eid("c")])
    checks.equal(plan.sections.first?.heading, "Associated with this window")
    checks.equal(plan.canTrust, true)
    checks.equal(plan.unverifiedReason, nil)
    checks.equal(plan.trustOffReason, nil)
    let site = cardPlan([AutoTypeMatch(entry: eid("c"), kind: .verifiedSite)])
    checks.equal(site.selection, .entry(eid("c")))
}

checks.test("a tie, a title match, a plain rule or an unreviewed rule preselects nothing") {
    let tie = cardPlan([AutoTypeMatch(entry: eid("a"), kind: .trustedRule), AutoTypeMatch(entry: eid("b"), kind: .verifiedSite)])
    checks.equal(tie.selection, nil)
    checks.equal(Array(tie.order.prefix(2)), [eid("b"), eid("a")])
    for kind in [AutoTypeMatchKind.rule, .titleOnly, .unreviewed] {
        checks.equal(cardPlan([AutoTypeMatch(entry: eid("a"), kind: kind)]).selection, nil)
    }
    let title = cardPlan([AutoTypeMatch(entry: eid("b"), kind: .titleOnly)])
    checks.equal(title.sections.first?.heading, "Title only, unverified")
    checks.equal(title.sections.first?.warns, true)
    let low = cardPlan([AutoTypeMatch(entry: eid("a"), kind: .unreviewed)])
    checks.equal(low.order.last, eid("a"))
    checks.equal(low.sections.last?.heading, "Imported rule, not reviewed")
    checks.equal(cardPlan([]).sections.map(\.heading), ["Entries"])
}

checks.test("a rule for a whole app, with no readable title, is never trusted") {
    let target = AutoTypeTarget(app: "App", title: nil, identity: .team(teamId: "T", signingId: "s"))
    let plan = AutoTypeCardPlan.make(target: target, entries: [cardEntry("a")], matches: [], action: .typeAll)
    checks.equal(plan.canTrust, false)
    checks.equal(plan.trustOffReason, "Without a readable window title, this rule can't be preselected.")
    checks.equal(AutoTypeCardPlan.trustOffReason(cardTarget()), nil)
    // With no identity, the identity's reason comes first.
    let unsigned = AutoTypeTarget(app: "App", title: nil, identity: .none(.unsigned))
    checks.equal(AutoTypeCardPlan.trustOffReason(unsigned), AutoTypeNoIdentityReason.unsigned.sentence)
}

checks.test("a trusted rule with no readable title preselects nothing, a verified site still does") {
    // Neon r2 P2-1: a trusted rule handed in for a window with no title would be
    // a rule for the whole app, which is never trusted, so it is listed as an
    // unverified rule and selects nothing.
    let untitled = AutoTypeTarget(app: "App", title: nil, identity: .team(teamId: "T", signingId: "s"))
    let entries = [cardEntry("a"), cardEntry("b")]
    let rule = AutoTypeCardPlan.make(
        target: untitled, entries: entries,
        matches: [AutoTypeMatch(entry: eid("b"), kind: .trustedRule)], action: .typeAll
    )
    checks.equal(rule.selection, nil)
    checks.equal(rule.sections.first?.heading, "Associated, unverified")
    checks.equal(rule.sections.first?.warns, true)
    checks.equal(rule.order.first, eid("b"))
    // A verified site does not rest on the title.
    let site = AutoTypeCardPlan.make(
        target: untitled, entries: entries,
        matches: [AutoTypeMatch(entry: eid("b"), kind: .verifiedSite)], action: .typeAll
    )
    checks.equal(site.selection, .entry(eid("b")))
    checks.equal(site.sections.first?.heading, "Verified site")
    // A trusted rule beside a verified site no longer ties with it.
    let both = AutoTypeCardPlan.make(
        target: untitled, entries: entries,
        matches: [AutoTypeMatch(entry: eid("a"), kind: .trustedRule), AutoTypeMatch(entry: eid("b"), kind: .verifiedSite)],
        action: .typeAll
    )
    checks.equal(both.selection, .entry(eid("b")))
}

checks.test("the card stays inside a 1024 by 768 screen and fits its columns to it") {
    // A 1024 by 768 display without its menu bar (25) and Dock (70).
    let small = CGRect(x: 0, y: 70, width: 1024, height: 673)
    let window = CGRect(x: 32, y: 77, width: 960, height: 640)
    let over = AutoTypeCardPlacement.place(screens: [small], anchor: window, pointer: CGPoint(x: 10, y: 10))
    checks.equal(over.metrics, .ideal)
    checks.expect(small.contains(over.frame), "over the window: \(over.frame) inside \(small)")
    checks.equal(over.frame.midX, window.midX)
    // A press with the pointer at the screen's right edge.
    let right = AutoTypeCardPlacement.place(screens: [small], anchor: nil, pointer: CGPoint(x: 1015, y: 400))
    checks.expect(small.contains(right.frame), "at the right edge: \(right.frame)")
    checks.equal(right.frame.maxX, small.maxX - AutoTypeCardPlacement.edge)
    // The pointer over the Dock still picks this screen.
    let dock = AutoTypeCardPlacement.place(screens: [small], anchor: nil, pointer: CGPoint(x: 500, y: 20))
    checks.expect(small.contains(dock.frame), "over the Dock: \(dock.frame)")
}

checks.test("the card opens on the screen under the pointer, or the one showing most of the window") {
    let main = CGRect(x: 0, y: 0, width: 1440, height: 875)
    let second = CGRect(x: 1440, y: 0, width: 1024, height: 743)
    let there = AutoTypeCardPlacement.place(screens: [main, second], anchor: nil, pointer: CGPoint(x: 2400, y: 300))
    checks.expect(second.contains(there.frame), "on the second screen: \(there.frame)")
    // A window mostly on the second screen takes the card there.
    let window = CGRect(x: 1300, y: 100, width: 900, height: 500)
    let over = AutoTypeCardPlacement.place(screens: [main, second], anchor: window, pointer: CGPoint(x: 10, y: 10))
    checks.expect(second.contains(over.frame), "over the window: \(over.frame)")
    // A window on no screen falls back to the pointer.
    let lost = AutoTypeCardPlacement.place(
        screens: [main, second], anchor: CGRect(x: -5000, y: 0, width: 100, height: 100), pointer: CGPoint(x: 700, y: 400)
    )
    checks.expect(main.contains(lost.frame), "back at the pointer: \(lost.frame)")
    // The Debug bare card's clear margin stays on screen too.
    let outset = AutoTypeCardPlacement.place(screens: [second], anchor: nil, pointer: CGPoint(x: 2460, y: 300), outset: 40)
    checks.expect(second.contains(outset.frame), "with a margin: \(outset.frame)")
    checks.equal(outset.frame.width, outset.metrics.width + 80)
}

checks.test("the card keeps its margin on a left screen, a narrow screen and half-point edges") {
    let edge = AutoTypeCardPlacement.edge
    /// Whether `frame` lies inside `screen` with the whole margin on every side.
    func keepsMargin(_ frame: CGRect, _ screen: CGRect) -> Bool {
        frame.minX >= screen.minX + edge && frame.maxX <= screen.maxX - edge
            && frame.minY >= screen.minY + edge && frame.maxY <= screen.maxY - edge
    }
    // A screen to the left of the main one has a negative origin.
    let main = CGRect(x: 0, y: 0, width: 1440, height: 875)
    let left = CGRect(x: -1024, y: 0, width: 1024, height: 743)
    for pointer in [CGPoint(x: -1020, y: 300), CGPoint(x: -4, y: 700)] {
        let placed = AutoTypeCardPlacement.place(screens: [main, left], anchor: nil, pointer: pointer)
        checks.expect(keepsMargin(placed.frame, left), "on the left screen: \(placed.frame)")
    }
    // A visible frame narrower than two columns and their margins (537 points).
    let narrow = CGRect(x: 0, y: 0, width: 500, height: 700)
    let folded = AutoTypeCardPlacement.place(screens: [narrow], anchor: nil, pointer: CGPoint(x: 499, y: 10))
    checks.expect(folded.metrics.oneColumn, "one column")
    checks.expect(keepsMargin(folded.frame, narrow), "narrow: \(folded.frame)")
    // Half-point edges round inwards, never into the margin.
    let half = CGRect(x: 0.5, y: 70.5, width: 1023, height: 672.5)
    for pointer in [CGPoint(x: 1023, y: 80), CGPoint(x: 1, y: 742), CGPoint(x: 512, y: 400)] {
        let placed = AutoTypeCardPlacement.place(screens: [half], anchor: nil, pointer: pointer)
        checks.expect(keepsMargin(placed.frame, half), "half-point screen: \(placed.frame)")
        checks.equal(placed.frame.minX, placed.frame.minX.rounded())
        checks.equal(placed.frame.minY, placed.frame.minY.rounded())
    }
    checks.equal(AutoTypeCardPlacement.inside(3, low: 8.5, high: 100.5), 9)
    checks.equal(AutoTypeCardPlacement.inside(200, low: 8.5, high: 100.5), 100)
}

checks.test("the card stays inside a given part of the screen, such as the mock's stage") {
    let screen = CGRect(x: 0, y: 70, width: 1024, height: 673)
    // A 960 by 640 window whose bottom 110 points are the mock's menus.
    let window = CGRect(x: 32, y: 77, width: 960, height: 640)
    let stage = CGRect(x: window.minX, y: window.minY + 110, width: window.width, height: window.height - 110 - 28)
    let placed = AutoTypeCardPlacement.place(screens: [screen], anchor: window, pointer: .zero, within: stage)
    checks.expect(placed.frame.minY >= stage.minY + AutoTypeCardPlacement.edge, "above the menus: \(placed.frame)")
    checks.expect(placed.frame.maxY <= stage.maxY - AutoTypeCardPlacement.edge, "under the title bar: \(placed.frame)")
    // A stage too short for the ideal height gets a shorter card, not an overlap.
    let short = CGRect(x: 32, y: 300, width: 960, height: 300)
    let squeezed = AutoTypeCardPlacement.place(screens: [screen], anchor: window, pointer: .zero, within: short)
    checks.equal(squeezed.metrics.height, 284)
    checks.expect(short.contains(squeezed.frame), "inside the short stage: \(squeezed.frame)")
    // A part that misses the screen is ignored.
    let missed = AutoTypeCardPlacement.place(
        screens: [screen], anchor: window, pointer: .zero, within: CGRect(x: 5000, y: 0, width: 10, height: 10)
    )
    checks.expect(screen.contains(missed.frame), "on the screen: \(missed.frame)")
    // A part with no room inside its margins, in either direction, is ignored
    // too: the card is placed on the screen, never at zero size. The zero
    // height is the stage of a window shorter than its menus and title bar.
    let whole = AutoTypeCardPlacement.place(screens: [screen], anchor: window, pointer: .zero)
    let margins = 2 * AutoTypeCardPlacement.edge
    for cramped in [
        CGRect(x: 32, y: 300, width: 960, height: 0),
        CGRect(x: 32, y: 300, width: 960, height: margins),
        CGRect(x: 32, y: 300, width: margins, height: 400),
        CGRect(x: 32, y: 300, width: margins - 4, height: margins - 4),
    ] {
        let placed = AutoTypeCardPlacement.place(screens: [screen], anchor: window, pointer: .zero, within: cramped)
        checks.equal(placed.frame, whole.frame)
        checks.equal(placed.metrics, whole.metrics)
        checks.expect(placed.frame.width > 0 && placed.frame.height > 0, "not zero size: \(placed.frame)")
    }
    // With an outset, the margins grow by it on each side.
    let outset: CGFloat = 20
    let thin = CGRect(x: 32, y: 300, width: 960, height: 2 * (AutoTypeCardPlacement.edge + outset))
    let bare = AutoTypeCardPlacement.place(screens: [screen], anchor: window, pointer: .zero, outset: outset)
    let thinPlaced = AutoTypeCardPlacement.place(screens: [screen], anchor: window, pointer: .zero, outset: outset, within: thin)
    checks.equal(thinPlaced.frame, bare.frame)
}

checks.test("the focus check passes only when the target keeps the front and gets the keys back") {
    let me: Int32 = 500
    /// A snapshot with the target (700) frontmost, owning the menu bar and on
    /// top, unless told otherwise.
    func seen(
        key: Bool, appIsActive: Bool = false, front: Int32 = 700, menuBar: Int32 = 700, top: Int32 = 700
    ) -> AutoTypeFocusSnapshot {
        AutoTypeFocusSnapshot(keyIsOurs: key, appIsActive: appIsActive, front: front, menuBar: menuBar, targetTop: top)
    }
    // The mac01 run at ab2a060e3c, stage by stage: this app's isActive reads
    // true while the panel is key, and nothing else moves.
    let before = seen(key: false)
    let up = seen(key: true, appIsActive: true)
    let closed = seen(key: false)
    /// Plays the run: before, shown and open, Escape, shown and open again,
    /// Return. A snapshot left out is the mac01 one; `activatedAt` records an
    /// activation of this app just before that stage.
    func play(
        from start: AutoTypeFocusSnapshot? = nil, open: AutoTypeFocusSnapshot? = nil,
        afterEscape: AutoTypeFocusSnapshot? = nil, afterEnter: AutoTypeFocusSnapshot? = nil,
        escapeFirst: Bool = true, activatedAt: Int? = nil, leaveOut: Int? = nil
    ) -> Bool {
        let open = open ?? up, afterEscape = afterEscape ?? closed, afterEnter = afterEnter ?? closed
        var run = AutoTypeFocusRun(before: start ?? before, me: me)
        let stages: [(inout AutoTypeFocusRun) -> Void] = [
            { $0.open(open) }, { $0.open(open) },
            { $0.closed(afterEscape, expectedCause: escapeFirst) },
            { $0.open(open) }, { $0.open(open) },
            { $0.closed(afterEnter, expectedCause: true) },
        ]
        for (index, stage) in stages.enumerated() where index != leaveOut {
            if index == activatedAt { run.activated() }
            stage(&run)
        }
        return run.passed
    }
    // (a) The run exactly as mac01 saw it passes, isActive and all.
    checks.expect(play(), "the mac01 run passes")
    // (b) Any activation of this app, at any stage, fails the run.
    for stage in 0..<6 { checks.expect(!play(activatedAt: stage), "activation at stage \(stage) fails") }
    // (c) The front app or the menu bar moving at any stage fails.
    checks.expect(!play(open: seen(key: true, front: me)), "this app frontmost while open fails")
    checks.expect(!play(open: seen(key: true, menuBar: me)), "this app owning the menu bar while open fails")
    checks.expect(!play(afterEscape: seen(key: false, front: 900)), "another app frontmost after Escape fails")
    checks.expect(!play(afterEnter: seen(key: false, menuBar: 900)), "another menu bar after Return fails")
    // (d) The target's window not on top after a close fails.
    checks.expect(!play(afterEscape: seen(key: false, top: 900)), "another window on top after Escape fails")
    checks.expect(!play(afterEnter: seen(key: false, top: 0)), "no window on top after Return fails")
    // The keys: this app holds them while open and never after a close.
    checks.expect(!play(open: seen(key: false)), "no key window while open fails")
    checks.expect(!play(afterEscape: seen(key: true)), "a kept key window after Escape fails")
    // The order of closes: Escape first, then Return.
    checks.expect(!play(escapeFirst: false), "a first close other than Escape fails")
    // A run must see every stage: a run judged on its start alone fails, and
    // so does one missing any single open or close.
    checks.expect(!AutoTypeFocusRun(before: before, me: me).passed, "a run with no stages fails")
    for stage in 0..<6 { checks.expect(!play(leaveOut: stage), "a run without stage \(stage) fails") }
    // A close where an open is due, or an extra stage, fails too. The
    // out-of-order runs play all six stages with snapshots and causes that
    // pass on their own, so only the order of the kinds can fail them.
    var outOfOrder = AutoTypeFocusRun(before: before, me: me)
    outOfOrder.open(up)
    outOfOrder.closed(closed, expectedCause: true)
    outOfOrder.open(up)
    outOfOrder.open(up)
    outOfOrder.open(up)
    outOfOrder.closed(closed, expectedCause: true)
    checks.expect(!outOfOrder.passed, "six stages with a close where an open is due fail")
    var opensOnly = AutoTypeFocusRun(before: before, me: me)
    for _ in 0..<6 { opensOnly.open(up) }
    checks.expect(!opensOnly.passed, "six opens and no close fail")
    var extra = AutoTypeFocusRun(before: before, me: me)
    for _ in 0..<2 { extra.open(up); extra.open(up); extra.closed(closed, expectedCause: true) }
    extra.open(up)
    checks.expect(!extra.passed, "a stage after the last fails")
    // A start that proves nothing fails a whole run: this app as the target
    // (consistent in every other signal, so only that fails it), no app, the
    // target not owning the menu bar or not on top, or this app already
    // holding the keys.
    for unfair in [
        seen(key: false, front: me, menuBar: me, top: me), seen(key: false, front: 0, menuBar: 0, top: 0),
        seen(key: false, menuBar: 900), seen(key: false, top: 900), seen(key: true),
    ] {
        checks.expect(!AutoTypeFocusCheck.isFairStart(unfair, me: me), "unfair start \(unfair) is unfair")
        checks.expect(!play(from: unfair), "a run from unfair start \(unfair) fails")
    }
    checks.expect(AutoTypeFocusCheck.isFairStart(before, me: me), "the usual start is fair")
}

checks.test("on a narrow screen the columns shrink to their floors, then fold into one") {
    checks.equal(AutoTypeCardMetrics.fitting(CGSize(width: 2000, height: 2000)), .ideal)
    let shrunk = AutoTypeCardMetrics.fitting(CGSize(width: 600, height: 500))
    checks.equal(shrunk.width, 600)
    checks.equal(shrunk.entries, 250)
    let floor = AutoTypeCardMetrics.fitting(CGSize(width: 521, height: 500))
    checks.equal(floor.entries, AutoTypeCardMetrics.entriesFloor)
    checks.expect(floor.width - 1 - (floor.entries ?? 0) >= AutoTypeCardMetrics.rowsFloor, "rows keep their floor")
    let narrow = AutoTypeCardMetrics.fitting(CGSize(width: 480, height: 300))
    checks.equal(narrow.oneColumn, true)
    checks.equal(narrow.width, 480)
    checks.equal(narrow.height, 300)
}

checks.test("an app with no code-signing identity fails closed") {
    let reasons: [AutoTypeNoIdentityReason] = [.unsigned, .adHocSigned, .noBundle, .interpreter, .invalidSignature]
    for reason in reasons {
        let plan = cardPlan(
            [AutoTypeMatch(entry: eid("b"), kind: .trustedRule), AutoTypeMatch(entry: eid("c"), kind: .verifiedSite)],
            identity: .none(reason)
        )
        checks.equal(plan.selection, nil)
        checks.equal(plan.canTrust, false)
        checks.equal(plan.unverifiedReason, reason.sentence)
        let matched = plan.sections.filter { $0.entries.contains(eid("b")) || $0.entries.contains(eid("c")) }
        checks.expect(!matched.isEmpty && matched.allSatisfy { $0.warns }, "every match is marked unverified")
        checks.expect(!reason.sentence.contains("\n") && !reason.sentence.isEmpty, "one line")
    }
    checks.equal(AutoTypeAppIdentity.apple(signingId: "s").isVerified, true)
    // An identity with an empty id is no identity, with a reason shown.
    for empty in [AutoTypeAppIdentity.apple(signingId: ""), .team(teamId: "", signingId: "s"), .team(teamId: "T", signingId: "")] {
        checks.equal(empty.isVerified, false)
        checks.expect(empty.unverifiedReason != nil, "a reason is shown")
        let plan = cardPlan([AutoTypeMatch(entry: eid("b"), kind: .trustedRule)], identity: empty)
        checks.equal(plan.selection, nil)
        checks.equal(plan.canTrust, false)
    }
}

checks.test("a field shortcut selects its row, and never another field's rule") {
    let whole = [AutoTypeMatch(entry: eid("c"), kind: .trustedRule)]
    checks.equal(cardPlan(whole, action: .password).selection, .field(eid("c"), AutoTypeFieldID(raw: "std:password")))
    checks.equal(cardPlan(whole, action: .code).selection, .field(eid("c"), AutoTypeFieldID(raw: "otp")))
    checks.equal(cardPlan(whole, action: .chooser).selection, nil)
    let bound = [AutoTypeMatch(entry: eid("a"), kind: .trustedRule, field: AutoTypeFieldID(raw: "std:username"))]
    checks.equal(cardPlan(bound, action: .password).selection, nil)
    checks.equal(cardPlan(bound, action: .userName).selection, .field(eid("a"), AutoTypeFieldID(raw: "std:username")))
    checks.equal(cardPlan(bound).selection, .field(eid("a"), AutoTypeFieldID(raw: "std:username")))
    // A rule bound to a field the entry no longer has selects nothing.
    let gone = [AutoTypeMatch(entry: eid("a"), kind: .trustedRule, field: AutoTypeFieldID(raw: "custom:removed"))]
    checks.equal(cardPlan(gone).selection, nil)
    // Two qualifying rules on one entry, bound to two fields, are a tie.
    let twoFields = [
        AutoTypeMatch(entry: eid("a"), kind: .trustedRule, field: AutoTypeFieldID(raw: "std:username")),
        AutoTypeMatch(entry: eid("a"), kind: .verifiedSite, field: AutoTypeFieldID(raw: "std:password")),
    ]
    checks.equal(cardPlan(twoFields).selection, nil)
    checks.equal(cardPlan(twoFields, action: .password).selection, nil)
    // Entry a has no one-time code: the code shortcut selects nothing in its place.
    checks.equal(cardPlan([AutoTypeMatch(entry: eid("a"), kind: .trustedRule)], action: .code).selection, nil)
}

checks.test("Return on an entry types its default sequence, on a field that field") {
    checks.equal(AutoTypeCardRow.entry(eid("a")).typeRequest.entry, eid("a"))
    checks.equal(AutoTypeCardRow.entry(eid("a")).typeRequest.field, nil)
    let row = AutoTypeCardRow.field(eid("a"), AutoTypeFieldID(raw: "std:password"))
    checks.equal(row.typeRequest.field, AutoTypeFieldID(raw: "std:password"))
    // An unreviewed rule bound to a field leaves the entry row alone: nothing is
    // preselected, and the entry row still asks for the default sequence.
    let unreviewed = [AutoTypeMatch(entry: eid("a"), kind: .unreviewed, field: AutoTypeFieldID(raw: "std:password"))]
    checks.equal(cardPlan(unreviewed).selection, nil)
}

checks.test("a secret shows the same mask whatever its length and reads as hidden") {
    let password = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "p"), label: "Password", role: .password, shown: .hidden)
    checks.equal(password.shownText, AutoTypeMask.dots)
    checks.equal(AutoTypeMask.dots.count, 8)
    checks.equal(password.accessibilityLabel, "Password, hidden")
    // An empty field that is not secret says so quietly, in words and to a
    // screen reader.
    let empty = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "n"), label: "Recovery email", role: .other, shown: .empty)
    checks.equal(empty.shownText, "Empty")
    checks.equal(empty.isEmpty, true)
    checks.equal(empty.accessibilityLabel, "Recovery email, empty")
    checks.equal(password.isEmpty, false)
    // Neon r5 P2: an empty secret never says it is empty, which would tell its
    // length. The password and a protected custom field both stay the mask.
    let noPassword = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "p0"), label: "Password", role: .password, shown: .empty)
    let noPin = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "pin"), label: "PIN", role: .other, shown: .empty, protected: true)
    for secret in [noPassword, noPin] {
        checks.equal(secret.shown, .hidden)
        checks.equal(secret.shownText, AutoTypeMask.dots)
        checks.equal(secret.isEmpty, false)
        checks.equal(secret.accessibilityLabel, "\(secret.label), hidden")
        checks.equal(secret.isSecret, true)
    }
    // Nor can a source hand a secret's text to the card by mistake.
    let leaked = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "pin2"), label: "PIN", role: .other, shown: .text("1234"), protected: true)
    checks.equal(leaked.shownText, AutoTypeMask.dots)
    checks.expect(!leaked.accessibilityLabel.contains("1234"), "a protected value is never read out")
    checks.expect(!password.accessibilityLabel.contains("\u{2022}"), "no mask characters are read out")
    let code = AutoTypeFieldSummary(id: AutoTypeFieldID(raw: "o"), label: "One-time code", role: .code, shown: .code("Time-based, 6 digits"))
    checks.equal(code.accessibilityLabel, "One-time code, Time-based, 6 digits")
}

checks.test("the entries column lists matches first, then the rest, then unreviewed rules") {
    let plan = cardPlan([AutoTypeMatch(entry: eid("b"), kind: .titleOnly), AutoTypeMatch(entry: eid("a"), kind: .unreviewed)])
    checks.equal(plan.order, [eid("b"), eid("c"), eid("a")])
    checks.equal(AutoTypeCardRow.field(eid("b"), AutoTypeFieldID(raw: "seq")).entry, eid("b"))
}

checks.test("a title pattern is a plain glob that ignores case") {
    checks.expect(AutoTypeTitlePattern.matches("* \u{2013} example", "Sign in \u{2013} Example"))
    checks.expect(AutoTypeTitlePattern.matches("sign?in*", "Sign in \u{2013} Example"))
    checks.expect(!AutoTypeTitlePattern.matches("* \u{2013} Other", "Sign in \u{2013} Example"))
    checks.expect(!AutoTypeTitlePattern.matches("Sign", "Sign in"))
    // A pattern with no fixed text matches nothing, wherever it came from (#888, S4).
    for empty in ["", "*", "**", "?", "*?*", " * ", "\t?\n"] {
        checks.expect(!AutoTypeTitlePattern.hasFixedText(empty), "no fixed text in \(empty.debugDescription)")
        checks.expect(!AutoTypeTitlePattern.matches(empty, "Sign in"), "\(empty.debugDescription) matches nothing")
    }
    checks.expect(AutoTypeTitlePattern.hasFixedText("*a*"))
    // A long run of stars against a long title finishes at once.
    checks.expect(!AutoTypeTitlePattern.matches(String(repeating: "*a", count: 200) + "b", String(repeating: "a", count: 2000)))
}

/// A card source for the presenter tests: two entries, and a count of closes.
@MainActor
final class FakeCardSource: AutoTypeCardSource {
    /// A signed app with a readable title.
    let target = cardTarget()
    /// Two entries.
    let entries = [cardEntry("a"), cardEntry("b")]
    /// No matches.
    let matches: [AutoTypeMatch] = []
    /// Type all.
    let action = AutoTypeCardAction.typeAll
    /// The gate the test sets.
    @Published var gate: AutoTypeCardGate
    /// How many times the card asked to close.
    var closed = 0

    /// A source behind `gate`.
    init(gate: AutoTypeCardGate) { _gate = Published(wrappedValue: gate) }

    /// Opens the gate.
    func unlock() { gate = .open }
    /// Types nothing.
    func type(entry: AutoTypeEntryID, field: AutoTypeFieldID?) {}
    /// Saves nothing.
    func associate(entry: AutoTypeEntryID, field: AutoTypeFieldID?, pattern: String?, trusted: Bool) -> Bool { false }
    /// Opens nothing.
    func openInSecrets(entry: AutoTypeEntryID?) {}
    /// Opens nothing.
    func openShortcuts() {}
    /// Counts the close.
    func close() { closed += 1 }
}

await checks.asyncTest("a card closes when its panel loses the keys, except while Touch ID is asked") {
    _ = NSApplication.shared
    for gate in [AutoTypeCardGate.open, .touchID, .passkey, .secondPassword, .unavailable] {
        let source = FakeCardSource(gate: gate)
        let presenter = AutoTypeCardPresenter()
        presenter.present(source, icon: nil)
        checks.equal(presenter.sharingType, NSWindow.SharingType.none)
        presenter.panel?.resignKey()
        // Only an unlock prompt may take the keys without closing the card.
        checks.equal(source.closed, gate == .touchID || gate == .passkey ? 0 : 1)
        presenter.dismiss()
        checks.equal(presenter.isPresenting, false)
    }
}

await checks.asyncTest("the auto-type panel is as tall as its card, with no band under it") {
    _ = NSApplication.shared
    // Behind Touch ID the card is as tall as its placement allows, so the
    // panel must be exactly that tall: the title bar is drawn over the card,
    // never added to its size.
    let source = FakeCardSource(gate: .touchID)
    let presenter = AutoTypeCardPresenter()
    presenter.present(source, icon: nil)
    let expected = AutoTypeCardPlacement.place(
        screens: NSScreen.screens.map(\.visibleFrame), anchor: nil, pointer: NSEvent.mouseLocation
    )
    guard let panel = presenter.panel else { return checks.expect(false, "a panel is open") }
    panel.layoutIfNeeded()
    panel.contentViewController?.view.layoutSubtreeIfNeeded()
    checks.equal(panel.frame.height, expected.metrics.height)
    checks.equal(panel.contentViewController?.preferredContentSize.height, expected.metrics.height)
    presenter.dismiss()
}

await checks.asyncTest("a new auto-type panel is kept out of captures before it is ever shown") {
    _ = NSApplication.shared
    // Every frame this binary has; the Debug-only floating card is not in it.
    for chrome in AutoTypeCardChrome.allCases {
        let content = NSViewController()
        content.view = NSView()
        let panel = AutoTypePanel(content: content, chrome: chrome)
        checks.expect(!panel.isVisible, "not shown yet in \(chrome)")
        checks.equal(panel.sharingType, NSWindow.SharingType.none)
    }
}

await checks.asyncTest("the live card's panel stays out of captures and never activates the app") {
    _ = NSApplication.shared
    for chrome in AutoTypeCardChrome.allCases {
        // A controller made in code has no nib, so it gets its view here.
        let content = NSViewController()
        content.view = NSView()
        let panel = AutoTypePanel(content: content, chrome: chrome)
        checks.equal(panel.sharingType, NSWindow.SharingType.none)
        checks.expect(panel.styleMask.contains(.nonactivatingPanel), "non-activating in \(chrome)")
        checks.expect(panel.canBecomeKey, "takes the card's keys")
        checks.expect(!panel.canBecomeMain, "never the main window")
        checks.expect(!panel.hidesOnDeactivate, "stays while the other app is active")
        if chrome == .window {
            checks.expect(panel.styleMask.contains(.titled), "has a frame")
            checks.expect(panel.standardWindowButton(.closeButton) != nil, "has a close button")
            // All three window buttons show; minimize and zoom cannot act.
            for button in [NSWindow.ButtonType.miniaturizeButton, .zoomButton] {
                checks.equal(panel.standardWindowButton(button)?.isHidden, false)
                checks.equal(panel.standardWindowButton(button)?.isEnabled, false)
            }
            // The header is built around the buttons, so their place is known.
            panel.layoutIfNeeded()
            if let place = panel.windowButtonsPlace {
                checks.expect(place.leading > 30 && place.leading < 100, "buttons at the left: \(place)")
                checks.expect(place.centre > 0 && place.centre < 40, "buttons in the title bar: \(place)")
            } else {
                // A panel never shown may not have laid its frame out; the card
                // then uses AutoTypeCardTitleBar.standard. Said, not failed.
                print("note: window buttons not measured on an unshown panel")
            }
        }
        // Placed at its tallest, the card shrinks to its content from the top down.
        panel.place(NSRect(x: 100, y: 100, width: 720, height: 440))
        checks.equal(panel.frame, NSRect(x: 100, y: 100, width: 720, height: 440))
        panel.setFrame(NSRect(x: 100, y: 100, width: 720, height: 300), display: false)
        checks.equal(panel.frame.maxY, 540)
        checks.equal(panel.frame.height, 300)
        // The close button asks the owner instead of closing the window under the card.
        var asked = false
        panel.closeRequested = { asked = true }
        panel.performClose(nil)
        checks.expect(asked, "the close button reaches the owner")
    }
}

/// Resolves one fake program and returns the answer with the fake that gave it.
func resolve(_ program: FakeProgram, as target: CodeTarget = .pid(42)) -> (CodeIdentity, FakeCodeSigning) {
    let service = FakeCodeSigning([target: program])
    return (CodeIdentityResolver(service: service).identity(of: target), service)
}

checks.test("Apple's own apps are known by their signing identifier") {
    let (identity, service) = resolve(FakeProgram(
        claimedBundleID: "com.apple.calculator", signature: .apple, facts: appFacts("com.apple.calculator")))
    checks.equal(identity, .apple(signingID: "com.apple.calculator"))
    checks.equal(identity.key, "apple:com.apple.calculator")
    checks.equal(service.earlyReads, [])
    // Apple's own apps cost one signature check.
    checks.equal(service.checkCalls, 1)
}

checks.test("a Developer ID or App Store app is known by its team and signing identifier") {
    let (identity, service) = resolve(FakeProgram(
        claimedBundleID: "org.example.notes", signature: .developerIDOrAppStore,
        facts: appFacts("org.example.notes", team: "ABCDE12345")))
    checks.equal(identity, .team(teamID: "ABCDE12345", signingID: "org.example.notes"))
    checks.equal(identity.key, "team:ABCDE12345:org.example.notes")
    checks.equal(service.earlyReads, [])
    checks.equal(service.checkCalls, 2)
    // A team-anchored signature that names no team has no usable identity.
    checks.equal(resolve(FakeProgram(claimedBundleID: nil, signature: .developerIDOrAppStore,
                                     facts: appFacts("org.example.notes"))).0, .none(.missingSigningInfo))
}

checks.test("a claimed bundle id never changes the identity") {
    // A Developer ID app whose Info.plist claims to be Terminal stays its own team's app.
    let (signed, _) = resolve(FakeProgram(
        claimedBundleID: "com.apple.Terminal", signature: .developerIDOrAppStore,
        facts: appFacts("org.example.mimic", team: "ZZZZZ99999")))
    checks.equal(signed.key, "team:ZZZZZ99999:org.example.mimic")
    // The same claim on an ad hoc copy gives no identity at all.
    let (adHoc, service) = resolve(FakeProgram(
        claimedBundleID: "com.apple.Terminal", signature: .adHoc,
        facts: appFacts("com.apple.Terminal", adHoc: true)))
    checks.equal(adHoc, .none(.untrustedSigner))
    checks.equal(adHoc.isUsable, false)
    checks.equal(service.factReads, 0)
}

checks.test("ad hoc, unsigned and untrusted signatures have no identity, and nothing is read") {
    for (signature, reason) in [(FakeSignature.adHoc, NoIdentityReason.untrustedSigner),
                                (.unsigned, .unsigned),
                                (.otherCertificate, .untrustedSigner)] {
        let (identity, service) = resolve(FakeProgram(
            claimedBundleID: "org.example.app", signature: signature, facts: appFacts("org.example.app", team: "T")))
        checks.equal(identity, .none(reason))
        checks.equal(service.factReads, 0)
    }
}

checks.test("a signature that fails validity has no identity, and its facts are never read") {
    let (identity, service) = resolve(FakeProgram(
        claimedBundleID: "com.apple.calculator", signature: .broken, facts: appFacts("com.apple.calculator")))
    checks.equal(identity, .none(.failedValidity))
    checks.equal(service.factReads, 0)
    checks.equal(service.earlyReads, [])
}

checks.test("a program with no bundle has no identity") {
    let (identity, _) = resolve(FakeProgram(
        claimedBundleID: nil, signature: .apple, facts: appFacts("com.apple.ls", executable: "ls", bundle: false)))
    checks.equal(identity, .none(.noBundle))
    let (team, _) = resolve(FakeProgram(
        claimedBundleID: nil, signature: .developerIDOrAppStore,
        facts: appFacts("org.example.tool", team: "ABCDE12345", bundle: false)))
    checks.equal(team, .none(.noBundle))
}

checks.test("a shared interpreter runtime has no identity") {
    let runtimes: [SigningFacts] = [
        appFacts("org.python.python", team: "DJ3H93M7VJ", executable: "Python"),
        appFacts("com.apple.python3", executable: "Python"),
        appFacts("org.example.renamed", team: "ABCDE12345", executable: "python3.12"),
        appFacts("com.github.Electron", team: "ABCDE12345", executable: "Electron"),
        appFacts("node", team: "ABCDE12345", executable: "node"),
        appFacts("net.java.openjdk.java", team: "ABCDE12345", executable: "java"),
        appFacts("com.tcltk.wish", executable: "Wish"),
        appFacts("com.github.electron", team: "ABCDE12345", executable: "Shell"),
        appFacts("com.apple.osascript", executable: "osascript"),
        appFacts("com.apple.zsh", executable: "zsh"),
    ]
    for facts in runtimes {
        let signature: FakeSignature = facts.teamID == nil ? .apple : .developerIDOrAppStore
        let (identity, _) = resolve(FakeProgram(claimedBundleID: nil, signature: signature, facts: facts))
        checks.equal(identity, .none(.interpreter))
    }
    // An app built on a runtime keeps its own identity; only the bare runtime is refused.
    checks.equal(InterpreterRule.matches(appFacts("org.example.chat", team: "T", executable: "Chat")), false)
}

checks.test("both signing requirements compile") {
    checks.expect(MacCodeSigning.compile(MacCodeSigning.appleRequirement) != nil, "apple requirement")
    checks.expect(MacCodeSigning.compile(MacCodeSigning.developerIDOrAppStoreRequirement) != nil,
                  "Developer ID or App Store requirement")
    checks.equal(MacCodeSigning.compiledAnchors, [.apple, .developerIDOrAppStore])
}

checks.test("a process that is gone has no identity, and the audit token is preferred") {
    let service = FakeCodeSigning([:])
    checks.equal(CodeIdentityResolver(service: service).identity(of: .pid(7)), .none(.notFound))
    let token = Data(repeating: 1, count: CodeTarget.auditTokenSize)
    checks.equal(CodeTarget.auditTokenSize, 32)
    checks.equal(CodeTarget.preferred(auditToken: token, pid: 7), .auditToken(token))
    checks.equal(CodeTarget.preferred(auditToken: nil, pid: 7), .pid(7))
    checks.equal(CodeTarget.preferred(auditToken: Data(), pid: 7), .pid(7))
    checks.equal(CodeTarget.preferred(auditToken: Data(repeating: 1, count: 31), pid: 7), .pid(7))
    checks.equal(CodeTarget.preferred(auditToken: Data(repeating: 1, count: 33), pid: 7), .pid(7))
}

checks.test("a PID of 0 or below or a token of the wrong size is never looked up") {
    let calculator = FakeProgram(claimedBundleID: nil, signature: .apple, facts: appFacts("com.apple.calculator"))
    let bad: [CodeTarget] = [.pid(0), .pid(-1), .auditToken(Data()), .auditToken(Data(repeating: 0, count: 31)),
                             .auditToken(Data(repeating: 0, count: 33))]
    for target in bad {
        checks.expect(!target.isWellFormed, "\(target)")
        checks.equal(resolve(calculator, as: target).0, .none(.notFound))
        checks.expect(MacCodeSigning().guest(for: target) == nil, "\(target)")
    }
    checks.expect(CodeTarget.pid(1).isWellFormed)
}

sequenceTests()
await runTests()
await secretTests()
identityBridgeTests()
gateTests()
markTests()
await sourceTests()
await sessionTests()
keyCodeTests()
shortcutTests()
await shortcutModelTests()
await failureTests()
await starterTests()
controllerTests()
lookFontTests()

print("MACOS_APP_TESTS passed=\(checks.passed) failed=\(checks.failed)")
exit(checks.failed == 0 ? 0 : 1)
