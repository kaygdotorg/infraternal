/// The one setup flow: server address, this Mac, passkey approval (#580).

import SwiftUI

/// A flow step as the product's floating card, centred in the window.
struct FlowCard<Content: View, Actions: View>: View {
    /// The step's title.
    let title: String
    /// One sentence about the step.
    let detail: String
    /// What went wrong, shown directly above the actions.
    var message: String?
    /// The work in progress, shown directly above the actions.
    var progress: String?
    /// The fields or facts of the step.
    /// The step's buttons, in one row.
    @ViewBuilder let content: Content
    @ViewBuilder let actions: Actions

    /// The centred card, scrolling when the window is short.
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 8) {
                    BrandMark().fill(Ink.text).frame(width: 20, height: 20)
                    Text("infraternal").font(TypeRole.button).foregroundStyle(Ink.text)
                }
                Text(title)
                    .font(TypeRole.title)
                    .foregroundStyle(Ink.text)
                    .padding(.top, 24)
                    .accessibilityAddTraits(.isHeader)
                Text(detail)
                    .font(TypeRole.body)
                    .foregroundStyle(Ink.secondary)
                    .padding(.top, 8)
                    .fixedSize(horizontal: false, vertical: true)
                content.padding(.top, 20)
                if let message {
                    Label(message, systemImage: "exclamationmark.triangle")
                        .font(TypeRole.label)
                        .foregroundStyle(Ink.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 16)
                        .accessibilityIdentifier("message")
                }
                if let progress {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(progress).font(TypeRole.label).foregroundStyle(Ink.secondary)
                    }
                    .padding(.top, 16)
                    .accessibilityIdentifier("progress")
                }
                HStack(spacing: 16) { actions }
                    .padding(.top, 20)
            }
            .padding(32)
            .frame(width: 460, alignment: .leading)
            .background(Ink.card, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 20, style: .continuous).stroke(Ink.line))
            .shadow(color: .black.opacity(0.18), radius: 24, y: 8)
            .padding(32)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .defaultScrollAnchor(.center)
    }
}

/// A labelled single-line field. It takes the keyboard when shown and again when a
/// step that disabled it ends, so a mistake can be fixed without a click.
struct FlowField: View {
    /// False while the step is busy.
    /// The words above the field.
    @Environment(\.isEnabled) private var enabled
    let label: String
    /// The example shown while empty.
    let prompt: String
    /// The field's text.
    /// The accessibility identifier.
    @Binding var text: String
    let identifier: String
    /// Runs when Return is pressed.
    let submit: () -> Void
    /// Whether the keyboard is in this field.
    @FocusState private var focused: Bool

    /// The label above a bordered field.
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(label).font(TypeRole.label).foregroundStyle(Ink.secondary)
            TextField(label, text: $text, prompt: Text(prompt))
                .textFieldStyle(.plain)
                .labelsHidden()
                .autocorrectionDisabled()
                .font(TypeRole.body)
                .foregroundStyle(Ink.text)
                .padding(.horizontal, 12)
                .frame(height: 36)
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(focused ? Ink.accent : Ink.line))
                .focused($focused)
                .onSubmit(submit)
                .accessibilityIdentifier(identifier)
        }
        .onAppear { focused = true }
        .onChange(of: enabled) { _, usable in
            if usable { focused = true }
        }
    }
}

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
                        .font(TypeRole.label)
                        .foregroundStyle(Ink.secondary)
                        .fixedSize(horizontal: false, vertical: true)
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
            progress: model.progress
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
                    .font(TypeRole.label)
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
                    Text("The page must show this machine key")
                        .font(TypeRole.label)
                        .foregroundStyle(Ink.secondary)
                    Text(approval.machineKey)
                        .font(TypeRole.body)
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

/// Reading a host name out of a server origin.
extension String {
    /// The host of a server origin, for sentences; the whole text if it has none.
    var hostName: String { URL(string: self)?.host ?? self }
}
