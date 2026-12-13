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
    /// A calm word about where the step went on, such as a join handed to
    /// Terminal; shown above the actions without the warning colour.
    var note: String?
    /// The fields or facts of the step.
    @ViewBuilder let content: Content
    /// The step's buttons, in one row.
    @ViewBuilder let actions: Actions

    /// The centred card, scrolling when the window is short.
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 8) {
                    BrandMark().fill(Ink.text).frame(width: 20, height: 20)
                    Text("infraternal").typeRole(.button).foregroundStyle(Ink.text)
                }
                Text(title)
                    .typeRole(.title)
                    .foregroundStyle(Ink.text)
                    .padding(.top, 24)
                    .accessibilityAddTraits(.isHeader)
                Text(detail)
                    .typeRole(.body)
                    .foregroundStyle(Ink.secondary)
                    .padding(.top, 8)
                    .fixedSize(horizontal: false, vertical: true)
                content.padding(.top, 20)
                if let message {
                    Label(message, systemImage: "exclamationmark.triangle")
                        .typeRole(.label)
                        .foregroundStyle(Ink.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 16)
                        .accessibilityIdentifier("message")
                }
                if let note {
                    Label(note, systemImage: "terminal")
                        .typeRole(.label)
                        .foregroundStyle(Ink.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 16)
                        .accessibilityIdentifier("note")
                }
                if let progress {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(progress).typeRole(.label).foregroundStyle(Ink.secondary)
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
    @Environment(\.isEnabled) private var enabled
    /// The words above the field.
    let label: String
    /// The example shown while empty.
    let prompt: String
    /// The field's text.
    @Binding var text: String
    /// The accessibility identifier.
    let identifier: String
    /// Runs when Return is pressed.
    let submit: () -> Void
    /// Whether the keyboard is in this field.
    @FocusState private var focused: Bool

    /// The label above a bordered field.
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(label).typeRole(.label).foregroundStyle(Ink.secondary)
            TextField(label, text: $text, prompt: Text(prompt))
                .textFieldStyle(.plain)
                .labelsHidden()
                .autocorrectionDisabled()
                .typeRole(.body)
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
///
/// Rows nested under another row pass an `indent`; it moves the words only, so a
/// selected row still tints from edge to edge.
struct FactRow: View {
    /// What the value is.
    let label: String
    /// The value shown.
    let value: String
    /// Extra space before the label, for a row nested under another.
    var indent: CGFloat = 0
    /// Whether the keyboard has this row selected.
    var selected = false
    /// A system symbol after the value, such as the key that acts on the row.
    var accessory: String?
    /// The default a changed value replaced, such as a shortcut's original keys. The
    /// value then carries a small dot just before it, centred on the line and clear
    /// of its first glyph, outside the layout so the value keeps its right edge, and
    /// the pointer tooltip names the default.
    var changedFrom: String?
    /// Whether the value goes on its own line under the label, for a column
    /// too narrow to hold both on one line.
    var stacked = false
    /// Whether the value is a placeholder such as "Empty", drawn as quiet as the
    /// label instead of as a value.
    var quiet = false

    /// The label and value on one line, or on two when `stacked`.
    var body: some View {
        if stacked {
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(label).typeRole(.label).foregroundStyle(Ink.secondary).lineLimit(1)
                    Text(value).typeRole(.body).foregroundStyle(quiet ? Ink.secondary : Ink.text)
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
                if let accessory {
                    Image(systemName: accessory).typeRole(.label).foregroundStyle(Ink.secondary)
                }
            }
            .padding(.leading, 16 + indent)
            .padding(.trailing, 16)
            .padding(.vertical, 6)
            .frame(minHeight: 44)
            .background(selected ? Ink.selection : .clear)
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(selected ? .isSelected : [])
        } else {
            line
        }
    }

    /// The label and value on one line.
    private var line: some View {
        HStack(spacing: 16) {
            Text(label).typeRole(.label).foregroundStyle(Ink.secondary)
            Spacer()
            Text(value).typeRole(.body).foregroundStyle(quiet ? Ink.secondary : Ink.text).lineLimit(1).truncationMode(.middle)
                .overlay(alignment: .leading) {
                    // 6 points wide, ending 6 points before the text, so it never
                    // touches a key glyph such as the ^ of ^⌘V.
                    if changedFrom != nil {
                        Circle().fill(Ink.accent).frame(width: 6, height: 6).offset(x: -12)
                    }
                }
                .help(changedFrom.map { "Changed from \($0)" } ?? "")
            if let accessory {
                Image(systemName: accessory).typeRole(.label).foregroundStyle(Ink.secondary)
            }
        }
        .padding(.leading, 16 + indent)
        .padding(.trailing, 16)
        .frame(minHeight: 32)
        .background(selected ? Ink.selection : .clear)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityHint(changedFrom.map { "Changed from \($0)" } ?? "")
    }
}

/// Rows in one card, each as wide as the card: the grouped look of a settings page.
struct RowGroup<Rows: View>: View {
    /// The rows, top to bottom.
    @ViewBuilder let rows: Rows

    /// The rows on the card with its hairline.
    var body: some View {
        VStack(spacing: 0) { rows }
            .padding(.vertical, 4)
            .background(Ink.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(Ink.line))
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
                Text(label).typeRole(.label).foregroundStyle(Ink.secondary)
                Spacer()
                ZStack(alignment: .trailing) {
                    Text(value).lineLimit(1).truncationMode(.middle).opacity(copied ? 0 : 1)
                    Label("Copied", systemImage: "doc.on.clipboard").opacity(copied ? 1 : 0)
                }
                .typeRole(.body)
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
    /// One line about what it does, or nil for a row whose name says it all.
    let detail: String?
    /// The system symbol before the name.
    let symbol: String
    /// The accessibility identifier.
    let identifier: String
    /// The colour of the icon and name.
    var colour: Color = Ink.text
    /// Whether the keyboard has this row selected, in a list moved through with
    /// the arrow keys.
    var selected = false
    /// A system symbol at the trailing edge, such as the key that acts on the row.
    var accessory: String?
    /// Whether the name and the line about it keep to one line each and end in an
    /// ellipsis, for a list of a fixed width such as the auto-type card. Settings
    /// rows leave it off, so their details wrap.
    var singleLine = false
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
                    Text(title).typeRole(.button).foregroundStyle(colour)
                        .lineLimit(singleLine ? 1 : nil)
                    if let detail {
                        Text(detail)
                            .typeRole(.label)
                            .foregroundStyle(Ink.secondary)
                            .multilineTextAlignment(.leading)
                            .lineLimit(singleLine ? 1 : nil)
                            .fixedSize(horizontal: false, vertical: !singleLine)
                    }
                }
                Spacer(minLength: 0)
                if let accessory {
                    Image(systemName: accessory).typeRole(.label).foregroundStyle(Ink.secondary)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(selected ? Ink.selection : hovered ? Ink.text.opacity(0.05) : .clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
        .accessibilityIdentifier(identifier)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// A 28 point icon button whose name is its tooltip and its accessible label: the
/// icon target of `Confirmation`, for toolbars and card headers.
struct IconButton: View {
    /// The system symbol.
    let symbol: String
    /// What the button does, as its tooltip and accessible label.
    let name: String
    /// The accessibility identifier.
    let identifier: String
    /// The icon's colour.
    var colour: Color = Ink.secondary
    /// What a click does.
    let action: () -> Void

    /// The plain icon in its 28 point target.
    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .foregroundStyle(colour)
                .frame(width: 28, height: 28)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(name)
        .accessibilityLabel(name)
        .accessibilityIdentifier(identifier)
    }
}

/// A short question with a cancel and a confirm icon.
struct Confirmation: View {
    /// What is about to happen.
    let question: String
    /// What changes for the person.
    let detail: String
    /// The confirm icon's name, in its tooltip and accessible label.
    var confirmName = "Remove"
    /// Keeps things as they are.
    let cancel: () -> Void
    /// Does the destructive action.
    let confirm: () -> Void

    /// The question above its two icons.
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(question).typeRole(.button)
            Text(detail)
                .typeRole(.label)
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
                    .help(confirmName)
                    .accessibilityLabel(confirmName)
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
