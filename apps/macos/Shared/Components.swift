/// The product's cards, fields and rows, usable on the Mac and the iPhone (#580).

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

/// A label and a value that is not copied.
struct FactRow: View {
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
struct ValueRow: View {
    /// What the value is.
    let label: String
    /// The value shown and copied.
    let value: String
    /// Set briefly after a copy.
    @State private var copied = false

    /// The row, answering a click in place.
    var body: some View {
        Button {
            Platform.copy(value)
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
struct ActionRow: View {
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
struct Confirmation: View {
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

/// Reading a host name out of a server origin.
extension String {
    /// The host of a server origin, for sentences; the whole text if it has none.
    var hostName: String { URL(string: self)?.host ?? self }
}
