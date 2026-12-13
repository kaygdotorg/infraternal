/// The one setup flow: server address, this Mac, passkey approval (#580).

import SwiftUI

/// Step one: which server.
struct ServerStep: View {
    /// Holds the typed address and any failure.
    @ObservedObject var model: AppModel

    /// The address card.
    var body: some View {
        FlowCard(
            title: "Connect to a server",
            detail: "Enter the address you open in your browser.",
            message: model.message,
            progress: model.progress
        ) {
            VStack(alignment: .leading, spacing: 16) {
                ForEach(model.afterUninstall, id: \.self) { fact in
                    Text(fact)
                        .typeRole(.label)
                        .foregroundStyle(Ink.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        // The commands in these notes can be selected and copied.
                        .textSelection(.enabled)
                }
                FlowField(
                    label: "Server address",
                    prompt: "https://workspace.example",
                    text: $model.serverField,
                    identifier: "server-address",
                    submit: next
                )
                .disabled(model.progress != nil)
            }
        } actions: {
            Spacer()
            Button("Continue", action: next)
                .buttonStyle(PrimaryButtonStyle())
                .keyboardShortcut(.defaultAction)
                .disabled(model.progress != nil || model.serverField.isEmpty)
                .accessibilityIdentifier("continue")
        }
    }

    /// Checks the address.
    private func next() {
        Task { await model.continueFromServer() }
    }
}

/// Step two: name this Mac, then one administrator and one passkey approval.
struct SetupStep: View {
    /// Holds the name and the progress of setup.
    @ObservedObject var model: AppModel

    /// The name card, with Cancel while setup runs.
    var body: some View {
        FlowCard(
            title: "Set up this Mac",
            detail: "This Mac joins your mesh and runs terminals for \(model.server.hostName).",
            message: model.message,
            progress: model.progress,
            note: model.notice
        ) {
            VStack(alignment: .leading, spacing: 16) {
                FlowField(
                    label: "Mac name",
                    prompt: "MacBook-Pro",
                    text: $model.name,
                    identifier: "mac-name",
                    submit: next
                )
                .disabled(model.progress != nil)
                Text("Next, macOS asks an administrator to approve the mesh helper once. "
                    + "Then you approve this Mac with your passkey on your server.")
                    .typeRole(.label)
                    .foregroundStyle(Ink.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } actions: {
            if model.progress == nil {
                Button("Back", action: model.back)
                    .buttonStyle(QuietButtonStyle())
                    .accessibilityIdentifier("back")
                Button("Not now") { Task { await model.notNow() } }
                    .buttonStyle(QuietButtonStyle())
                    .accessibilityIdentifier("not-now")
                Spacer()
                Button(model.message == nil ? "Continue" : "Try again", action: next)
                    .buttonStyle(PrimaryButtonStyle())
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.name.isEmpty)
                    .accessibilityIdentifier("continue")
            } else {
                Button("Cancel", action: model.cancelSetup)
                    .buttonStyle(QuietButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("cancel")
                Spacer()
            }
        }
    }

    /// Starts the one continuous setup.
    private func next() {
        Task { await model.setUp() }
    }
}

/// Step three: the passkey approval on the server's own page.
struct ApprovalStep: View {
    /// Holds the approval being waited for.
    @ObservedObject var model: AppModel
    /// Set briefly after the link was copied.
    @State private var copied = false

    /// The waiting card, and the joining card after approval.
    var body: some View {
        FlowCard(
            title: model.screen == .joining ? "Joining" : "Approve this Mac",
            detail: model.screen == .joining
                ? "Approved. Starting infraternal on this Mac."
                : "Sign in with your passkey in the window that opened, then approve \(model.name).",
            message: model.message,
            progress: model.screen == .joining ? model.progress : "Waiting for your approval…"
        ) {
            if model.screen == .approving, let approval = model.approval {
                VStack(alignment: .leading, spacing: 8) {
                    Text("The page must show this host key")
                        .typeRole(.label)
                        .foregroundStyle(Ink.secondary)
                    Text(approval.machineKey)
                        .typeRole(.body)
                        .foregroundStyle(Ink.text)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("machine-key")
                }
            }
        } actions: {
            if model.screen == .approving {
                Button("Cancel", action: model.cancelSetup)
                    .buttonStyle(QuietButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("cancel")
                Button(copied ? "Copied" : "Copy link") {
                    model.copyApprovalLink()
                    copied = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copied = false
                    }
                }
                .buttonStyle(QuietButtonStyle())
                .accessibilityIdentifier("copy-link")
                Spacer()
                Button("Open the page again", action: model.openApproval)
                    .buttonStyle(PrimaryButtonStyle())
                    .accessibilityIdentifier("open-approval")
            }
        }
    }
}
