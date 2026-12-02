/// This Mac: its standing, facts and actions (#580).

import SwiftUI

/// The status of this Mac, read again while the window can be seen.
struct ThisMacView: View {
    /// This Mac's status and actions.
    @ObservedObject var model: AppModel
    /// Whether the uninstall confirmation is open.
    @State private var confirming = false

    /// How often the status is read while visible.
    private static let refreshEvery: Duration = .seconds(5)

    /// The standing, facts, actions and any failure.
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                if let status = model.status {
                    header(Standing(status))
                    if status.isJoined {
                        facts(status)
                        actions(status)
                        permissionRows(status)
                    } else if status.install == "none" {
                        unjoined
                    } else if status.install == "removing" {
                        rows { uninstallRow }
                    }
                } else {
                    ProgressView().controlSize(.small)
                }
                notes
            }
            .padding(32)
            .frame(maxWidth: 640, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .background(Ink.background)
        .task {
            while !Task.isCancelled {
                await model.waitUntilVisible()
                if model.progress == nil { await model.refresh() }
                try? await Task.sleep(for: Self.refreshEvery)
            }
        }
        // Asking the login shell for its PATH starts a shell: once per visit is
        // enough, and again only after the link changes.
        .task(id: model.linkState) { await model.readLinkReach() }
        // After the person has asked for a permission once, a visit shows its state.
        .task(id: model.status?.current) { await model.readPermissionsIfAsked() }
    }

    /// The standing in words, with an icon for its tone.
    private func header(_ standing: Standing) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: standing.tone.symbol)
                .font(.system(size: 18))
                .foregroundStyle(standing.tone.colour)
                .frame(width: 20)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(standing.headline)
                    .font(TypeRole.title)
                    .foregroundStyle(Ink.text)
                    .accessibilityIdentifier("headline")
                Text(standing.explanation)
                    .font(TypeRole.body)
                    .foregroundStyle(Ink.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("explanation")
            }
        }
    }

    /// The values a person might need to read or copy.
    private func facts(_ status: MacStatus) -> some View {
        rows {
            if let server = status.server { ValueRow(label: "Server", value: server) }
            if let name = model.joinedName { ValueRow(label: "Mac name", value: name) }
            if let address = status.mesh?.address { ValueRow(label: "Mesh address", value: address) }
            if let mesh = status.mesh {
                FactRow(label: "Peers", value: "\(mesh.answering) of \(mesh.peers) answering")
                // Always present, so the rows below never move when a relay starts or stops.
                FactRow(label: "Relay", value: mesh.relayed == 0 ? "Not in use" : "\(mesh.relayed) through a relay")
                if let row = mesh.recovery?.row { FactRow(label: row.label, value: row.value) }
            }
            ValueRow(label: "Version", value: status.version)
        }
    }

    /// What a person can do with a joined Mac.
    private func actions(_ status: MacStatus) -> some View {
        rows {
            ActionRow(
                title: "Open in browser",
                detail: "Terminals and app windows on \(model.server.hostName).",
                symbol: "safari",
                identifier: "open-in-browser",
                action: model.openInBrowser
            )
            ActionRow(
                title: "Repair",
                detail: status.pending == "update"
                    ? "Update this Mac to this app's build. Your enrollment is kept."
                    : "Restart the infraternal agent. Your enrollment is kept.",
                symbol: "wrench.and.screwdriver",
                identifier: "repair"
            ) { Task { await model.repair() } }
            commandLineRow
            uninstallRow
        }
    }

    /// The permissions this Mac can use: each with one line about it, and the guided
    /// step for a missing one.
    @ViewBuilder private func permissionRows(_ status: MacStatus) -> some View {
        let shown = Permission.allCases.filter { permission in
            if permission == .localNetwork {
                return status.localNetwork == "denied" || status.localNetwork == "allowed"
                    && model.granted == .localNetwork || model.waitingFor == .localNetwork
            }
            return status.appWindows == true
        }
        if !shown.isEmpty {
            rows {
                ForEach(shown, id: \.self) { permission in
                    permissionRow(permission)
                }
            }
        }
    }

    /// One permission: waiting, just granted, allowed, or the step to allow it.
    @ViewBuilder private func permissionRow(_ permission: Permission) -> some View {
        switch model.row(for: permission) {
        case .waiting:
            VStack(alignment: .leading, spacing: 4) {
                Text("→ Waiting for \(permission.name) for \(permission.entry)…")
                    .font(TypeRole.body)
                    .foregroundStyle(Ink.text)
                Text("Turn it on in System Settings > \(permission.paneName()).")
                    .font(TypeRole.label)
                    .foregroundStyle(Ink.secondary)
                Button("Stop waiting", action: model.stopWaiting)
                    .buttonStyle(QuietButtonStyle())
                    .accessibilityIdentifier("stop-waiting")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        case .justGranted:
            FactRow(label: permission.name, value: "✓ \(permission.name) granted.")
        case .allowed:
            FactRow(label: permission.name, value: "Allowed")
        case .off:
            allowRow(permission, detail: permission.why)
        case .unanswered:
            allowRow(permission, detail: "Couldn't check: \(permission.entry) didn't answer. Choose to try again.")
        }
    }

    /// The step that starts the guided grant.
    private func allowRow(_ permission: Permission, detail: String) -> some View {
        ActionRow(
            title: "Allow \(permission.name)",
            detail: detail,
            symbol: permission.symbol,
            identifier: "allow-\(permission.pane.rawValue)"
        ) { Task { await model.allow(permission) } }
        .disabled(model.waitingFor != nil)
    }

    /// Offer, show or remove the `infraternal` link.
    @ViewBuilder private var commandLineRow: some View {
        switch model.linkState {
        case .absent:
            ActionRow(
                title: "Add infraternal to Terminal",
                detail: "Links ~/.local/bin/infraternal to this Mac's install.",
                symbol: "terminal",
                identifier: "add-command"
            ) { Task { await model.addCommandLink() } }
        case .ours:
            ActionRow(
                title: "Remove infraternal from Terminal",
                detail: linkDetail,
                symbol: "terminal.fill",
                identifier: "remove-command",
                action: model.removeCommandLink
            )
            pathRow
        case .foreign:
            FactRow(label: "Terminal", value: "~/.local/bin/infraternal isn't from this app")
        }
    }

    /// What the shell does with the link.
    private var linkDetail: String {
        switch model.linkReach {
        case .found: "Type infraternal in a new Terminal window."
        case .notOnPath: "~/.local/bin isn't on your PATH yet."
        case let .shadowed(other): "Terminal runs \(other) first."
        case nil: "~/.local/bin/infraternal"
        }
    }

    /// Add the PATH line for the login shell, or say that it is there.
    @ViewBuilder private var pathRow: some View {
        switch model.pathOffer {
        case let .add(edit):
            ActionRow(
                title: "Add ~/.local/bin to your PATH",
                detail: "Adds one line to \(edit.file.path.abbreviatedHome).",
                symbol: "text.append",
                identifier: "add-path"
            ) {
                model.addToPath()
                Task { await model.readLinkReach() }
            }
        case .added:
            FactRow(label: "PATH", value: "Added. Open a new Terminal window.")
        case let .copy(line):
            ValueRow(label: "Add to your shell", value: line)
        case nil:
            EmptyView()
        }
    }

    /// The destructive action, with its small confirmation on the row.
    private var uninstallRow: some View {
        ActionRow(
            title: "Uninstall",
            detail: "Remove infraternal from this Mac and leave the server.",
            symbol: "trash",
            identifier: "uninstall",
            colour: Ink.danger
        ) { confirming = true }
        .popover(isPresented: $confirming, arrowEdge: .bottom) {
            Confirmation(
                question: "Remove infraternal?",
                detail: "This Mac leaves \(model.server.hostName). Its keys are deleted.",
                cancel: { confirming = false },
                confirm: {
                    confirming = false
                    Task { await model.uninstall() }
                }
            )
        }
    }

    /// The actions of a Mac that chose not to join yet.
    private var unjoined: some View {
        rows {
            ActionRow(
                title: "Set up this Mac",
                detail: "Join it to your mesh. An administrator approves it once.",
                symbol: "plus.circle",
                identifier: "set-up",
                action: model.startSetup
            )
            ActionRow(
                title: "Open in browser",
                detail: "Terminals and app windows on \(model.server.hostName).",
                symbol: "safari",
                identifier: "open-in-browser",
                action: model.openInBrowser
            )
        }
    }

    /// Work in progress and what went wrong, below the rows they came from.
    @ViewBuilder private var notes: some View {
        if let progress = model.progress {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(progress).font(TypeRole.label).foregroundStyle(Ink.secondary)
            }
            .accessibilityIdentifier("progress")
        }
        if let message = model.message {
            Label(message, systemImage: "exclamationmark.triangle")
                .font(TypeRole.label)
                .foregroundStyle(Ink.danger)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
                .accessibilityIdentifier("message")
        }
    }

    /// Rows in one card, each as wide as the card.
    private func rows<Rows: View>(@ViewBuilder _ content: () -> Rows) -> some View {
        VStack(spacing: 0) { content() }
            .padding(.vertical, 4)
            .background(Ink.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(Ink.line))
            .disabled(model.progress != nil)
    }
}

/// Paths as people read them.
private extension String {
    /// A path with the home folder written as `~`.
    var abbreviatedHome: String { (self as NSString).abbreviatingWithTildeInPath }
}

/// How a permission looks.
private extension Permission {
    /// The icon before the row.
    var symbol: String {
        switch self {
        case .localNetwork: "network"
        case .screenRecording: "rectangle.dashed.badge.record"
        case .accessibility: "cursorarrow.motionlines"
        }
    }
}

/// How a tone looks.
private extension Tone {
    /// The icon for this tone.
    var symbol: String {
        switch self {
        case .good: "checkmark.circle"
        case .waiting: "clock"
        case .attention: "exclamationmark.triangle"
        case .idle: "circle.dashed"
        }
    }

    /// The colour for this tone.
    var colour: Color {
        switch self {
        case .good: Ink.good
        case .waiting: Ink.accent
        case .attention: Ink.warning
        case .idle: Ink.secondary
        }
    }
}
