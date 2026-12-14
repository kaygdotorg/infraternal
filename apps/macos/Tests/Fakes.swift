/// A fake Mac and a fake bundled command for the app model's tests (#580).

import Foundation

/// A Mac that records what the app asks of it and does nothing else.
@MainActor
final class FakeMac: MacPlatform {
    /// A temporary home folder.
    let home: URL
    /// The fake Mac's own name.
    var computerName = "Test Mac"
    /// What the app did, in order.
    private(set) var calls: [String] = []
    /// Thrown by the next administrator step.
    var helperError: Error?
    /// Runs when the administrator step is asked for.
    var onInstallHelper: () -> Void = {}
    /// The login shell of the fake account.
    var loginShell = "/bin/zsh"
    /// The PATH the fake login shell reports.
    var path: String?

    /// A fake Mac whose account lives in `home`.
    init(home: URL) { self.home = home }

    /// Records the administrator step, and refuses it when a test set an error.
    func installHelper(command: URL) throws {
        calls.append("install-helper")
        onInstallHelper()
        if let helperError { throw helperError }
    }
    /// Records the address instead of opening it.
    func open(_ url: URL) { calls.append("open \(url.absoluteString)") }
    /// Records that the approval page was shown.
    func openApprovalPage(_ url: URL) -> Bool {
        calls.append("approval-page")
        return true
    }
    /// Whether the fake Terminal opens a script.
    var terminalOpens = true
    /// The scripts handed to Terminal, in order.
    private(set) var terminalScripts: [String] = []
    /// Records the script instead of opening Terminal.
    func runInTerminal(_ script: String) -> Bool {
        calls.append("terminal")
        terminalScripts.append(script)
        return terminalOpens
    }
    /// There is no page to close.
    func closeApprovalPage() {}
    /// Records the copy; secret text is not kept.
    func copy(_ text: String, secret: Bool) { calls.append(secret ? "copy-secret" : "copy \(text)") }
    /// The PATH the test set, or no answer.
    func loginShellFacts() async -> ShellFacts? { path.map { ShellFacts(path: $0) } }
    /// The fake Mac's window is always visible.
    func waitUntilVisible() async {}
}

/// A stand-in for the bundled command: a shell script in a temporary folder that
/// logs every call and answers as the test wrote it.
struct FakeCommand {
    /// The folder holding the script, its log and any file the script writes.
    let folder: URL
    /// The script itself.
    var url: URL { folder.appendingPathComponent("infraternal") }

    /// `body` is shell text run after the call is logged. It sees `$@`, and `$here`
    /// names the folder.
    init(_ body: String) throws {
        folder = try temporaryFolder()
        let script = "#!/bin/sh\nhere='\(folder.path)'\necho \"$*\" >> \"$here/calls\"\n" + body + "\n"
        try Data(script.utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    /// Every call so far, one argument list per line.
    var calls: [String] {
        (try? String(contentsOf: folder.appendingPathComponent("calls"), encoding: .utf8))?
            .split(separator: "\n").map(String.init) ?? []
    }

    /// Whether the script left this file.
    func has(_ file: String) -> Bool {
        FileManager.default.fileExists(atPath: folder.appendingPathComponent(file).path)
    }
}

/// One `status` event line as the command prints it.
func statusLine(
    install: String = "none", helper: String = "none", server: String? = nil, host: String? = nil,
    agentRunning: Bool? = nil, extra: String = "\"current\":null"
) -> String {
    let quoted = { (value: String?) in value.map { "\"\($0)\"" } ?? "null" }
    let agent = agentRunning.map { "{\"loaded\":true,\"running\":\($0)}" } ?? "null"
    return "{\"event\":\"status\",\"version\":\"0.1.0\",\"install\":\"\(install)\",\"helper\":\"\(helper)\","
        + "\"server\":\(quoted(server)),\"host\":\(quoted(host)),\"agent\":\(agent),\(extra),"
        + "\"command\":null,\"mesh\":null,\"local_network\":null,\"detail\":null}"
}

/// A model on a fake Mac, with preferences of its own that the test runner removes.
@MainActor
func model(_ command: FakeCommand, _ mac: FakeMac) -> AppModel {
    // The runner names the run, so it can remove exactly these entries afterwards.
    let run = ProcessInfo.processInfo.environment["INFRATERNAL_TEST_RUN"] ?? "manual"
    let suite = "infraternal-app-test-\(run)-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defaults.removePersistentDomain(forName: suite)
    return AppModel(platform: mac, command: command.url, defaults: defaults)
}
