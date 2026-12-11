/// Tests of the Mac app's platform-free logic, run by `scripts/macos-app-test` (#580).
///
/// They use only temporary folders, the system shell and `osascript` without any
/// privilege, and send nothing to a network.

import AppKit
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
    checks.equal(command.calls.first, "uninstall --yes --json")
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

print("MACOS_APP_TESTS passed=\(checks.passed) failed=\(checks.failed)")
exit(checks.failed == 0 ? 0 : 1)
