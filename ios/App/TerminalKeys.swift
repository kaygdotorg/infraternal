/// The terminal's key row on the iPhone keyboard (#726): the keys a shell needs that the
/// system keyboard lacks, at the web phone tray's sizes.
///
/// The row rides on the terminal's own input view as its `inputAccessoryView`. A SwiftUI
/// keyboard toolbar never appears for it, because the terminal's input is a UIKit view.
/// Sizes are the web's `.keybar` (apps/tracer/style.css): 48 pt round keys, 2 pt apart,
/// 7 pt in from the ends of one 48 pt glass capsule, which scrolls sideways when the keys
/// don't fit. Every key gets the same slot, so the spacing is even whatever the glyph.
///
/// ctrl and opt work like the web's: one tap arms the key for the next key typed, a second
/// tap locks it until tapped again (`TerminalModifiers`).

import SwiftUI
import UIKit

/// The row's state and actions for one terminal view. The bytes and modifier rules are
/// `TerminalKeyCode.swift`, tested by `scripts/ios/test-tunnel`.
@MainActor
final class TerminalKeys: ObservableObject {
    /// The held ctrl and opt keys.
    @Published var modifiers = TerminalModifiers()
    /// Sends bytes to the shell.
    private let send: (Data) -> Void
    /// The terminal's input view, to show and hide the keyboard.
    private weak var view: TerminalInputView?

    /// Drives the row for a terminal that sends its bytes through `send`.
    init(send: @escaping (Data) -> Void) { self.send = send }

    /// Puts the row on `view`'s keyboard and routes its typing through the modifiers.
    func attach(to view: TerminalInputView, theme: AppLook.Theme) {
        self.view = view
        let row = UIHostingController(rootView: TerminalKeyRow(keys: self).environment(\.appTheme, theme))
        row.view.backgroundColor = UIColor(Color(web: theme.bg))
        // Room for the 48 pt capsule with 6 pt above and below it.
        row.view.frame = CGRect(x: 0, y: 0, width: 0, height: 60)
        row.view.autoresizingMask = .flexibleWidth
        view.accessory = row.view
        view.encode = { [weak self] text in
            MainActor.assumeIsolated { self?.modifiers.apply(Data(text.utf8)) ?? Data(text.utf8) }
        }
    }

    /// Shows the keyboard for this terminal.
    func showKeyboard() { view?.becomeFirstResponder() }

    /// Hides the keyboard.
    func hideKeyboard() { view?.resignFirstResponder() }

    /// Acts on one key from the row, with the held modifiers.
    func press(_ key: TerminalKey) {
        switch key {
        case .control: modifiers.control = modifiers.control.tapped
        case .option: modifiers.option = modifiers.option.tapped
        case .paste:
            if let text = UIPasteboard.general.string { send(Data(text.utf8)) }
        case .hideKeyboard: hideKeyboard()
        default:
            if let bytes = key.bytes { send(modifiers.apply(bytes)) }
        }
    }
}

/// The row itself: one glass capsule of equal round keys.
struct TerminalKeyRow: View {
    /// The keys' state and where their bytes go.
    @ObservedObject var keys: TerminalKeys
    /// The theme the row's keys are drawn in.
    @Environment(\.appTheme) private var theme
    /// Drives the selection haptic.
    @State private var taps = 0

    /// Each key's size, the gap between keys and the capsule's end padding, in points.
    static let key: CGFloat = 48, gap: CGFloat = 2, inset: CGFloat = 7

    /// One row of keys above the keyboard.
    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: Self.gap) {
                ForEach(TerminalKey.allCases, id: \.self) { key in
                    Button {
                        taps += 1
                        keys.press(key)
                    } label: {
                        face(key)
                            .frame(width: Self.key, height: Self.key)
                            .background {
                                // The web's selection circle: inset 5 pt from the 48 pt target.
                                Circle().fill(Color(web: theme.accent).opacity(held(key) == .off ? 0 : 0.18))
                                    .padding(5)
                            }
                            .overlay(alignment: .bottomTrailing) {
                                if held(key) == .locked {
                                    Circle().fill(Color(web: theme.accent)).frame(width: 5, height: 5).padding(8)
                                }
                            }
                            .contentShape(.circle)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(key.label)
                    .accessibilityValue(held(key) == .off ? "" : held(key) == .armed ? "On for the next key" : "Locked on")
                }
            }
            .padding(.horizontal, Self.inset)
        }
        .frame(height: Self.key)
        // The web fades the ends so a clipped key reads as "more this way".
        .mask(LinearGradient(stops: [.init(color: .clear, location: 0), .init(color: .black, location: 0.04),
                                     .init(color: .black, location: 0.94), .init(color: .clear, location: 1)],
                             startPoint: .leading, endPoint: .trailing))
        .glassEffect(.regular, in: .capsule)
        .padding(.horizontal, 12)
        .frame(maxHeight: .infinity)
        .sensoryFeedback(.selection, trigger: taps)
    }

    /// The key's word or icon, in the accent while its modifier is held.
    @ViewBuilder
    private func face(_ key: TerminalKey) -> some View {
        let colour = Color(web: held(key) == .off ? theme.fg : theme.accent)
        if let text = key.word {
            Text(text).font(.custom("MapleMono-NF-SemiBold", size: 15, relativeTo: .body)).foregroundStyle(colour)
        } else if let icon = key.symbol {
            Image(systemName: icon).font(.system(size: 18, weight: .medium)).foregroundStyle(colour)
        }
    }

    /// The hold state of a modifier key; `.off` for every other key.
    private func held(_ key: TerminalKey) -> TerminalModifiers.Hold {
        switch key {
        case .control: keys.modifiers.control
        case .option: keys.modifiers.option
        default: .off
        }
    }
}
