/// Which build of the app is running (#726): the version, a build number that grows with
/// every shipped build, and the commit it was built from.
///
/// Every build kayg installed used to say "0.1 (1)", so neither the phone nor a shared
/// diagnostics zip could tell two builds apart. `scripts/ios/ship-iphone` now stamps each
/// shipped build with a UTC build number (`yyyymmdd.hhmm`, so a later build always has a
/// higher number) and the short commit. Both targets' Info.plists take them from the build
/// settings `CURRENT_PROJECT_VERSION` and `INFRATERNAL_COMMIT`. A local build keeps the
/// project's `1` and has no commit.
///
/// Foundation only, so the test harness can compile it without a simulator.

import Foundation

/// The running build, read from an Info.plist dictionary.
struct AppBuild: Equatable {
    /// The version people see, `CFBundleShortVersionString`, such as `0.1`.
    let version: String
    /// The build number, `CFBundleVersion`: `20261210.1003` for a shipped build, `1` locally.
    let build: String
    /// The short commit the build came from, or nil for a local build or a value that is
    /// not a commit (an unexpanded `$(INFRATERNAL_COMMIT)` must never be shown).
    let commit: String?

    /// Reads the three facts from `info`; a missing value reads as `?`.
    init(info: [String: Any]) {
        version = info["CFBundleShortVersionString"] as? String ?? "?"
        build = info["CFBundleVersion"] as? String ?? "?"
        let raw = (info["InfraternalCommit"] as? String ?? "").lowercased()
        let hex = !raw.isEmpty && raw.unicodeScalars.allSatisfy { CharacterSet(charactersIn: "0123456789abcdef").contains($0) }
        commit = hex && (7...40).contains(raw.count) ? raw : nil
    }

    /// This app's own build.
    static var current: AppBuild { AppBuild(info: Bundle.main.infoDictionary ?? [:]) }

    /// The version and build number together, as Settings shows them: `0.1 (20261210.1003)`.
    var versionText: String { "\(version) (\(build))" }

    /// One line for the diagnostics summary, with the commit when there is one.
    var summary: String {
        "\(version) build \(build)" + (commit.map { ", commit \($0)" } ?? ", local build")
    }
}
