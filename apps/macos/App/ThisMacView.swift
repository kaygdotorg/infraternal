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
                await Visibility.waitUntilVisible()
                if model.progress == nil { await model.refresh() }
                try? await Task.sleep(for: Self.refreshEvery)
            }
        }
        // Asking the login shell for its PATH starts a shell: once per visit is
        // enough, and again only after the link changes.
        .task(id: model.linkState) { await model.readLinkReach() }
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
            }
            if status.localNetwork == "denied" {
                ActionRow(
                    title: "Local Network is off",
                    detail: "Turn on infraternal to reach machines on this network directly.",
                    symbol: "network.slash",
                    identifier: "local-network"
                ) {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork") {
                        NSWorkspace.shared.open(url)
                    }
                }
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
                detail: status.current == false
                    ? "This Mac runs another build. Repair updates it to this app's build."
                    : "Restart the infraternal agent. Your enrollment is kept.",
                symbol: "wrench.and.screwdriver",
                identifier: "repair"
            ) { Task { await model.repair() } }
            commandLineRow
            uninstallRow
        }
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
            if model.linkReach == .notOnPath {
                ValueRow(label: "Add to ~/.zshrc", value: CommandLink.pathLine)
            }
        case .foreign:
            FactRow(label: "Terminal", value: "~/.local/bin/infraternal isn't from this app")
        }
    }

    /// What the shell does with the link.
    private var linkDetail: String {
        switch model.linkReach {
        case .found: "Type infraternal in a new Terminal window."
        case .notOnPath: "~/.local/bin isn't on your PATH. Add the line below, then open a new window."
        case let .shadowed(other): "Terminal runs \(other) first."
        case nil: "~/.local/bin/infraternal"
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

/// A label and a value that is not copied.
private struct FactRow: View {
    /// What the value is.
    let label: String
    /// The value shown.
    let value: String

    /// The label and value on one line.
    var body: some View {
        HStack(spacing: 16) {
            Text(label).font(TypeRole.label).foregroundStyle(Ink.secondary)
            Spacer()
            Text(value).font(TypeRole.body).foregroundStyle(Ink.text).lineLimit(1).truncationMode(.middle)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 32)
        .accessibilityElement(children: .combine)
    }
}

/// A value that copies when clicked and says so in place.
private struct ValueRow: View {
    /// What the value is.
    let label: String
    /// The value shown and copied.
    let value: String
    /// Set briefly after a copy.
    @State private var copied = false

    /// The row, answering a click in place.
    var body: some View {
        Button {
            Pasteboard.copy(value)
            copied = true
            Task {
                try? await Task.sleep(for: .seconds(1.5))
                copied = false
            }
        } label: {
            HStack(spacing: 16) {
                Text(label).font(TypeRole.label).foregroundStyle(Ink.secondary)
                Spacer()
                ZStack(alignment: .trailing) {
                    Text(value).lineLimit(1).truncationMode(.middle).opacity(copied ? 0 : 1)
                    Label("Copied", systemImage: "doc.on.clipboard").opacity(copied ? 1 : 0)
                }
                .font(TypeRole.body)
                .foregroundStyle(Ink.text)
                .animation(.easeOut(duration: 0.15), value: copied)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 32)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .linkPointer()
        .help("Copy")
        .accessibilityLabel("\(label), \(value)")
    }
}

/// An action as a settings row: its icon, name and one line about it.
private struct ActionRow: View {
    /// The action's name.
    let title: String
    /// One line about what it does.
    let detail: String
    /// The system symbol before the name.
    let symbol: String
    /// The accessibility identifier.
    let identifier: String
    /// The colour of the icon and name.
    var colour: Color = Ink.text
    /// What a click does.
    let action: () -> Void
    /// Whether the pointer is over the row.
    @State private var hovered = false

    /// The row with a faint fill under the pointer.
    var body: some View {
        Button(action: action) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Image(systemName: symbol).frame(width: 18).foregroundStyle(colour)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(TypeRole.button).foregroundStyle(colour)
                    Text(detail)
                        .font(TypeRole.label)
                        .foregroundStyle(Ink.secondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(hovered ? Ink.text.opacity(0.05) : .clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
        .accessibilityIdentifier(identifier)
    }
}

/// A short question with a cancel and a confirm icon.
private struct Confirmation: View {
    /// What is about to happen.
    let question: String
    /// What changes for the person.
    let detail: String
    /// Keeps things as they are.
    let cancel: () -> Void
    /// Does the destructive action.
    let confirm: () -> Void

    /// The question above its two icons.
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(question).font(TypeRole.button)
            Text(detail)
                .font(TypeRole.label)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Spacer()
                Button(action: cancel) { icon("xmark", Ink.secondary) }
                    .help("Keep")
                    .keyboardShortcut(.cancelAction)
                    .accessibilityLabel("Keep")
                    .accessibilityIdentifier("keep")
                Button(action: confirm) { icon("checkmark", Ink.danger) }
                    .help("Remove")
                    .accessibilityLabel("Remove")
                    .accessibilityIdentifier("confirm-remove")
            }
            // Plain and not focusable: the popover must not ring a button nobody
            // chose. Escape still keeps, and nothing removes by Return.
            .buttonStyle(.plain)
            .focusable(false)
        }
        .padding(16)
        .frame(width: 300)
        // Solid: the rows behind a translucent card made its text hard to read.
        .presentationBackground(Ink.card)
    }

    /// A 28 point icon target.
    private func icon(_ name: String, _ colour: Color) -> some View {
        Image(systemName: name)
            .foregroundStyle(colour)
            .frame(width: 28, height: 28)
            .contentShape(Rectangle())
    }
}

/// Small view helpers for these rows.
private extension View {
    /// The pointing hand over something that acts when clicked, where macOS offers it.
    @ViewBuilder func linkPointer() -> some View {
        if #available(macOS 15.0, *) {
            pointerStyle(.link)
        } else {
            self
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
