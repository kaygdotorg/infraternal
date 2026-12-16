/// Runs the command bundled in the app and reads its answers (#580).

import Foundation

/// One run of the bundled command.
///
/// The app keeps the run's input pipe open for as long as it wants the work done:
/// a join stops and rolls back when that pipe closes, including when the app quits.
final class BridgeRun: @unchecked Sendable {
    /// The process, configured and not yet started.
    private let process = Process()
    /// Held open until `cancel` or exit.
    private let input = Pipe()
    /// The command's events or result.
    private let output = Pipe()

    /// Prepares a run of `command` with `arguments`. Arguments carry no secret.
    init(command: URL, arguments: [String]) {
        process.executableURL = command
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = output
        // The command explains itself in its events; its terminal notes are not kept.
        process.standardError = FileHandle.nullDevice
    }

    /// A run of one of the app's own verbs, such as `status` or `join`. Every
    /// event the app reads comes from these.
    static func app(command: URL, _ arguments: [String]) -> BridgeRun {
        BridgeRun(command: command, arguments: ["__app"] + arguments)
    }

    /// Starts the run and yields its output lines until it exits.
    func lines() throws -> AsyncStream<Data> {
        let reading = output.fileHandleForReading
        let (stream, continuation) = AsyncStream<Data>.makeStream()
        // A reader that is cancelled, such as a view that went away, stops the
        // process: nobody is left to hear it. The caller may hold only the stream,
        // so this keeps the process and its pipe rather than the run.
        continuation.onTermination = { [process, input] end in
            if case .cancelled = end { BridgeRun.stop(process, input) }
        }
        var splitter = LineSplitter()
        reading.readabilityHandler = { handle in
            let bytes = handle.availableData
            if bytes.isEmpty {
                handle.readabilityHandler = nil
                continuation.finish()
                return
            }
            for line in splitter.add(bytes) { continuation.yield(line) }
        }
        do {
            try process.run()
        } catch {
            reading.readabilityHandler = nil
            continuation.finish()
            throw error
        }
        return stream
    }

    /// Writes one answer line to the run. A run that already ended ignores it.
    func send(_ line: String) {
        try? input.fileHandleForWriting.write(contentsOf: Data((line + "\n").utf8))
    }

    /// Asks the run to stop by closing its input and sending the ordinary
    /// termination signal; it rolls back before it exits.
    func cancel() {
        BridgeRun.stop(process, input)
    }

    /// Closes the input of `process` and asks it to terminate.
    private static func stop(_ process: Process, _ input: Pipe) {
        try? input.fileHandleForWriting.close()
        if process.isRunning { process.terminate() }
    }

    /// Returns once a started run has exited, or after `limit`. Used while the app
    /// is quitting.
    func exited(limit: Duration = .seconds(30)) async {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: limit)
        while process.isRunning && clock.now < deadline {
            // sleep: the process ends on its own schedule.
            try? await Task.sleep(for: .milliseconds(50))
        }
    }

    /// Runs `command` to completion and returns its exit status and whole output.
    /// For commands that print one result, such as `uninstall --agent --json`.
    static func capture(command: URL, arguments: [String]) async throws -> (status: Int32, output: Data) {
        try await Task.detached {
            let process = Process()
            let output = Pipe()
            process.executableURL = command
            process.arguments = arguments
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            try process.run()
            // Read to the end before waiting, so a long result cannot fill the pipe.
            let data = try output.fileHandleForReading.readToEnd() ?? Data()
            process.waitUntilExit()
            return (process.terminationStatus, data)
        }.value
    }
}

/// The part of a command's JSON result that the app shows.
struct CommandAnswer: Decodable, Equatable {
    /// The part of `uninstall`'s data the app uses.
    struct Details: Decodable, Equatable {
        /// What the removal could not delete, as sentences.
        let remaining: [String]?
        /// What stays for the person to act on, as the command words it.
        let notes: [String]?
    }

    /// Whether the command succeeded.
    let ok: Bool
    /// Its one-sentence result.
    let message: String
    /// Follow-ups that are true now.
    let next: [String]?
    /// Typed facts.
    let data: Details?
}
